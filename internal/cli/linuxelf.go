package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/format"
	"go/token"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/moriyoshi/bao/linuxelf"
)

func translateELF(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("translate-elf", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("o", "", "new generated Go package directory")
	pkg := fs.String("package", "native", "Go package name")
	sysroot := fs.String("sysroot", "", "Linux target glibc sysroot (ELF shared libraries)")
	var symbols symbolFlags
	fs.Var(&symbols, "symbol", "native external symbol, repeatable")
	var systemLibraries symbolFlags
	fs.Var(&systemLibraries, "linux-system-library", "additional target shared object in -sysroot, such as libxcb.so.1; repeatable")
	maxTextAlignment := fs.Uint64("linux-max-text-alignment", 0, "link executable sections requesting more alignment at this value; only 4096 is supported")
	var maxSymbolVersions symbolFlags
	fs.Var(&maxSymbolVersions, "linux-max-symbol-version", "newest symbol version an import may bind in its namespace, such as GLIBC_2.17; repeatable")
	sharedObject := fs.String("linux-shared-object", "", "linked PIC shared object to translate with the relocatable input, which may reference its exports")
	var sharedObjectWrap symbolFlags
	fs.Var(&sharedObjectWrap, "linux-shared-object-wrap", "redirect the shared object's imports of SYMBOL to the input's __wrap_SYMBOL, as ld.lld --wrap; repeatable")
	staticTLS := fs.Bool("linux-static-tls", false, staticTLSUsage)
	if err := parseFlags(fs, args, stderr); err != nil {
		return err
	}
	if fs.NArg() != 1 || *out == "" {
		return fmt.Errorf("usage: bao translate-elf -sysroot target-root -o new-directory [-symbol native_fn] combined.o")
	}
	if !token.IsIdentifier(*pkg) || *pkg == "_" {
		return fmt.Errorf("invalid Go package name")
	}
	for _, s := range symbols {
		if !token.IsIdentifier(s) || s == "_" {
			return fmt.Errorf("invalid export name %q", s)
		}
	}
	input, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	opts := linuxelf.Options{SystemLibraries: systemLibraries, MaxTextAlignment: *maxTextAlignment, MaxSymbolVersions: maxSymbolVersions, SharedObjectWrap: sharedObjectWrap, StaticTLS: *staticTLS}
	if *sharedObject != "" {
		if opts.SharedObject, err = os.ReadFile(*sharedObject); err != nil {
			return err
		}
	}
	p, err := linuxelf.TranslateWithOptions(input, *sysroot, symbols, opts)
	if err != nil {
		return err
	}
	formatted, asmSource, err := linuxSource(p, *pkg, symbols)
	if err != nil {
		return err
	}
	manifest, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := os.Mkdir(*out, 0755); err != nil {
		return err
	}
	complete := false
	defer func() {
		if !complete {
			os.RemoveAll(*out)
		}
	}()
	for i, b := range p.Objects {
		if err := writeNew(filepath.Join(*out, fmt.Sprintf("native_%d_linux_%s.syso", i, p.Arch)), b); err != nil {
			return err
		}
	}
	for name, b := range map[string][]byte{"symbols_linux_" + p.Arch + ".go": formatted, "symbols_linux_" + p.Arch + ".s": asmSource, "bao-manifest.json": append(manifest, '\n')} {
		if err := writeNew(filepath.Join(*out, name), b); err != nil {
			return err
		}
	}
	complete = true
	if len(p.ImportsAboveVersionCap) != 0 {
		fmt.Fprintf(stderr, "%d imports have no symbol version at or below -linux-max-symbol-version and stay unversioned, so the target glibc must provide them: %s\n", len(p.ImportsAboveVersionCap), strings.Join(p.ImportsAboveVersionCap, ", "))
	}
	if len(p.RequiredVersions) != 0 {
		fmt.Fprintf(stderr, "the target needs %s\n", requiredVersionsText(p.RequiredVersions))
	}
	if len(p.CappedTextAlignments) != 0 {
		fmt.Fprintf(stderr, "linked %d executable sections below their requested alignment; see linux_capped_text_alignments in bao-manifest.json\n", len(p.CappedTextAlignments))
	}
	fmt.Fprintf(stderr, "translated Linux %s ELF image: %d TLS descriptors, %d import bindings, %d initializer tables; verify target execution separately\n", p.Arch, p.TLSDescriptors, len(p.Imports), len(p.Constructors))
	if so := p.SharedObject; so != nil {
		name := "shared object"
		if so.SONAME != "" {
			name = so.SONAME
		}
		fmt.Fprintf(stderr, "linked %s as one %d-byte image: %d exports, %d function names, pages up to %d bytes\n", name, so.ImageSize, len(so.Exports), so.FunctionSymbols, so.MaxPageSize)
	}
	return nil
}

// requiredVersionsText names each required version with up to three of the
// imports that need it, such as "GLIBC_2.35 or later (_dl_find_object)".
func requiredVersionsText(versions []linuxelf.RequiredVersion) string {
	parts := make([]string, len(versions))
	for i, v := range versions {
		names := v.Imports
		more := ""
		if len(names) > 3 {
			names, more = names[:3], fmt.Sprintf(" and %d more", len(v.Imports)-3)
		}
		parts[i] = fmt.Sprintf("%s or later (%s%s)", v.Version, strings.Join(names, ", "), more)
	}
	return strings.Join(parts, ", ")
}

// linuxSource generates the Go and assembler sources that bind a translated
// ELF plan. Per-entry data is emitted as tables so init has a fixed amount of
// code whatever the fixup, unwind or initializer table counts.
func linuxSource(p *linuxelf.Plan, pkg string, symbols []string) ([]byte, []byte, error) {
	var goSrc, asm strings.Builder
	extra := ""
	if p.SharedObject != nil {
		extra = "\"sort\"\n"
	}
	if p.StaticTLS != nil {
		extra += "\"strconv\"\n"
	}
	if p.SharedObject != nil || p.StaticTLS != nil {
		extra += "\"syscall\"\n"
	}
	fmt.Fprintf(&goSrc, "// Code generated by bao; DO NOT EDIT.\n//go:build linux && %s\n\npackage %s\n\nimport (\n\"github.com/ebitengine/purego\"\n\"os\"\n\"runtime\"\n%s\"sync\"\n\"unsafe\"\n)\n", p.Arch, pkg, extra)
	asm.WriteString("// Code generated by bao; DO NOT EDIT.\n#include \"textflag.h\"\n")
	word := linuxelf.PointerSize(p.Arch)
	move, reg := "MOVD", "R0"
	if p.Arch == "amd64" {
		move, reg = "MOVQ", "AX"
	}
	if p.Arch == "loong64" {
		move, reg = "MOVV", "R4"
	}
	if p.Arch == "ppc64le" {
		reg = "R3"
	}
	if p.Arch == "386" {
		move, reg = "MOVL", "AX"
	}
	accessor := func(local, native string) {
		fmt.Fprintf(&goSrc, "\nfunc %s() uintptr\n", local)
		fmt.Fprintf(&asm, "\nTEXT ·%s(SB),NOSPLIT,$0-%d\n\t%s $%s(SB), %s\n\t%s %s, ret+0(FP)\n\tRET\n", local, word, move, native, reg, move, reg)
	}
	// Per-entry native addresses live in assembler tables walked by one loop
	// each in init; see writeAddressTable.
	addressTable := func(name string, symbols []string) {
		writeAddressTable(&asm, name, symbols, word)
		accessor(name, name+"<>")
	}
	tableSymbols := func(ts []linuxelf.Table) []string {
		symbols := make([]string, len(ts))
		for i, t := range ts {
			symbols[i] = t.Symbol
		}
		return symbols
	}
	tableCount := func(t linuxelf.Table) string { return strconv.Itoa(t.Count) }
	for i, s := range symbols {
		accessor(fmt.Sprintf("SymbolAddr%d", i), s)
	}
	for _, b := range p.Imports {
		// Go's linker records REMOTE#VERSION as a version requirement.
		remote := b.Remote
		if b.Version != "" {
			remote += "#" + b.Version
		}
		fmt.Fprintf(&goSrc, "\n//go:cgo_import_dynamic %s %s %q\n", b.Local, remote, b.Library)
	}
	// Go's linker records a library as needed only when code references one
	// of its symbols. Imports reached only through init-time pointer fixups,
	// as every import of a shared-object image is, need it requested.
	libraries := map[string]bool{}
	for _, b := range p.Imports {
		libraries[b.Library] = true
	}
	if p.RegisterFrame == "" {
		libraries["libgcc_s.so.1"] = true
	} else {
		accessor("registerFrameAddress", p.RegisterFrame)
	}
	for _, lib := range neededOrder(libraries) {
		fmt.Fprintf(&goSrc, "\n//go:cgo_import_dynamic _ _ %q\n", lib)
	}
	accessor("templateAddress", p.TLSTemplateSymbol)
	for _, name := range []string{"tls_configure", "tls_patch_pointer", "tls_live_blocks", "tls_destroyed_blocks", "tls_finalize_current_thread", "runtime_allocate_args", "runtime_set_arg", "runtime_call_constructor", "runtime_read_pointer"} {
		accessor("address_"+name, p.Runtime(name))
	}
	if p.StaticTLS != nil {
		if err := staticTLSSource(&goSrc, p, accessor, addressTable); err != nil {
			return nil, nil, err
		}
	}
	if len(p.LocalFixups) != 0 {
		places := make([]string, len(p.LocalFixups))
		targets := make([]string, len(p.LocalFixups))
		subtracts := make([]string, len(p.LocalFixups))
		for i, f := range p.LocalFixups {
			places[i], targets[i], subtracts[i] = f.Location, f.Target, f.Subtract
		}
		addressTable("localPlaces", places)
		addressTable("localTargets", targets)
		addressTable("localSubtracts", subtracts)
		accessor("address_runtime_patch_u32", p.Runtime("runtime_patch_u32"))
		fmt.Fprintf(&goSrc, "\nvar localFixups = [...]struct{ addend int64; width uint8 }{%s}\n", goList(p.LocalFixups, func(f linuxelf.LocalFixup) string { return fmt.Sprintf("{%d,%d}", f.Addend, f.Width) }))
	}
	if len(p.Fixups) != 0 {
		locations := make([]string, len(p.Fixups))
		for i, f := range p.Fixups {
			locations[i] = f.Location
			if f.Offset != 0 {
				locations[i] += fmt.Sprintf("+%d", f.Offset)
			}
		}
		addressTable("fixupAddresses", locations)
		imports := map[string]linuxelf.Import{}
		for _, b := range p.Imports {
			imports[b.Local] = b
		}
		fmt.Fprintf(&goSrc, "\nvar fixupImports = [...]struct{ name, version string; addend uintptr; weak bool }{%s}\n", goList(p.Fixups, func(f linuxelf.Fixup) string {
			b := imports[f.Import]
			// The addend field is a uintptr: wrap a negative addend at the target's width.
			addend := uint64(f.Addend)
			if word == 4 {
				addend = uint64(uint32(addend))
			}
			return fmt.Sprintf("{%q,%q,%d,%t}", b.Remote, b.Version, addend, b.Weak)
		}))
	}
	if len(p.Unwind) != 0 {
		addressTable("unwindAddresses", p.Unwind)
	}
	if len(p.Constructors) != 0 {
		addressTable("constructorsAddresses", tableSymbols(p.Constructors))
		fmt.Fprintf(&goSrc, "\nvar constructorCounts = [...]uintptr{%s}\n", goList(p.Constructors, tableCount))
	}
	if len(p.Finalizers) != 0 {
		addressTable("finalizersAddresses", tableSymbols(p.Finalizers))
		fmt.Fprintf(&goSrc, "\nvar finalizerCounts = [...]int{%s}\n", goList(p.Finalizers, tableCount))
	}
	if so := p.SharedObject; so != nil {
		sharedObjectSource(&goSrc, &asm, so, accessor, addressTable)
	}
	goSrc.WriteString(addressSliceHelper)
	goSrc.WriteString("\n// FinalizeRuntime runs native fini arrays once. Stop native work, finalize caller TLS and C++ objects before calling.\nvar finalizersOnce sync.Once\nfunc FinalizeRuntime() { finalizersOnce.Do(func() {\n")
	if len(p.Finalizers) != 0 {
		goSrc.WriteString("var readPointer func(uintptr) uintptr\npurego.RegisterFunc(&readPointer, address_runtime_read_pointer())\n")
		fmt.Fprintf(&goSrc, "for t, table := range baoAddresses(finalizersAddresses(), %d) {\nfor i := finalizerCounts[t] - 1; i >= 0; i-- { var finalize func(); purego.RegisterFunc(&finalize, readPointer(table+uintptr(i)*%d)); finalize() }\n}\n", len(p.Finalizers), word)
	}
	goSrc.WriteString("}) }\n")
	goSrc.WriteString(`
var tlsLive func() uint64
var tlsDestroyed func() uint64
var tlsFinalize func()

// lookupOptional returns 0 when no loaded object defines name.
func lookupOptional(name string) uintptr {
    address, _ := purego.Dlsym(purego.RTLD_DEFAULT, name)
    return address
}

func lookup(name string) uintptr {
    if address := lookupOptional(name); address != 0 { return address }
    panic("bao: native symbol unavailable: " + name)
}

var dlvsym func(uintptr, uintptr, uintptr) uintptr

// lookupVersion binds a versioned import exactly, as the dynamic linker would.
// A weak import the target lacks binds 0. glibc's RTLD_DEFAULT is 0.
func lookupVersion(name, version string, weak bool) uintptr {
    if version == "" && weak { return lookupOptional(name) }
    if version == "" { return lookup(name) }
    if dlvsym == nil {
        purego.RegisterFunc(&dlvsym, lookup("dlvsym"))
    }
    n, v := append([]byte(name), 0), append([]byte(version), 0)
    address := dlvsym(0, uintptr(unsafe.Pointer(&n[0])), uintptr(unsafe.Pointer(&v[0])))
    runtime.KeepAlive(n); runtime.KeepAlive(v)
    if address == 0 && !weak { panic("bao: target lacks " + name + "@" + version) }
    return address
}

// TLSLiveBlocks counts this image's allocated native per-thread blocks.
func TLSLiveBlocks() uint64 { return tlsLive() }
// TLSDestroyedBlocks counts blocks released after native TLS destructors.
func TLSDestroyedBlocks() uint64 { return tlsDestroyed() }
// TLSFinalizeCurrentThread must run on the locked OS thread after native teardown,
// with no remaining references to its TLS. Native pthread exits finalize automatically.
func TLSFinalizeCurrentThread() { tlsFinalize() }

var tlsStatic bool

// TLSStatic reports whether this image's TLS is in glibc's static TLS, as
// -linux-static-tls requests when glibc allows it, rather than in Bao's
// per-thread blocks.
func TLSStatic() bool { return tlsStatic }

func init() {
    runtime.LockOSThread()
    defer runtime.UnlockOSThread()
`)
	if p.SharedObject != nil {
		fmt.Fprintf(&goSrc, "    if baoAddresses(sharedObjectBase()+%#x, 1)[0] != sharedObjectBase() { panic(\"bao: the shared object image needs Go's default build mode; -buildmode=pie leaves its pointers unrelocated\") }\n", p.SharedObject.CheckOffset)
		goSrc.WriteString("    sharedObjectProtect(sharedObjectWritable[:], syscall.PROT_READ|syscall.PROT_WRITE, false)\n")
	}
	goSrc.WriteString(`    var configure func(uintptr, uintptr, uintptr) int32
    purego.RegisterFunc(&configure, address_tls_configure())
`)
	fmt.Fprintf(&goSrc, "    if status := configure(templateAddress(), %d, %d); status != 0 { panic(status) }\n", p.TLSTemplateSize, p.TLSTemplateAlignment)
	goSrc.WriteString(`    purego.RegisterFunc(&tlsLive, address_tls_live_blocks())
    purego.RegisterFunc(&tlsDestroyed, address_tls_destroyed_blocks())
    purego.RegisterFunc(&tlsFinalize, address_tls_finalize_current_thread())
`)
	if len(p.Fixups) != 0 {
		goSrc.WriteString("    var patch func(uintptr, uintptr)\n    purego.RegisterFunc(&patch, address_tls_patch_pointer())\n")
		fmt.Fprintf(&goSrc, "    for i, address := range baoAddresses(fixupAddresses(), %d) { f := fixupImports[i]; patch(address, lookupVersion(f.name, f.version, f.weak)+f.addend) }\n", len(p.Fixups))
	}
	if len(p.LocalFixups) != 0 {
		word, u32 := false, false
		for _, f := range p.LocalFixups {
			word = word || f.Width == 8
			u32 = u32 || f.Width == 4
		}
		goSrc.WriteString("    var patchWord func(uintptr, uintptr)\n    var patchU32 func(uintptr, uint32)\n")
		if word {
			goSrc.WriteString("    purego.RegisterFunc(&patchWord, address_tls_patch_pointer())\n")
		}
		if u32 {
			goSrc.WriteString("    purego.RegisterFunc(&patchU32, address_runtime_patch_u32())\n")
		}
		fmt.Fprintf(&goSrc, `    targets, subtracts := baoAddresses(localTargets(), %d), baoAddresses(localSubtracts(), %d)
    for i, place := range baoAddresses(localPlaces(), %d) {
        f := localFixups[i]
        value := int64(targets[i])-int64(subtracts[i])+f.addend
        if f.width == 4 {
            if int64(int32(value))!=value { panic("native relative data overflow") }
            patchU32(place,uint32(value))
        } else {
            patchWord(place,uintptr(value))
        }
    }
`, len(p.LocalFixups), len(p.LocalFixups), len(p.LocalFixups))
	}
	if p.StaticTLS != nil {
		// After every template fixup, so that glibc copies final values, and
		// before RELRO protection, which can cover descriptors.
		goSrc.WriteString("    tlsStatic = useStaticTLS()\n")
	}
	if p.SharedObject != nil && len(p.SharedObject.RELRO) != 0 {
		goSrc.WriteString("    sharedObjectProtect(sharedObjectRELRO[:], syscall.PROT_READ, true)\n")
	}
	if len(p.Unwind) != 0 {
		goSrc.WriteString("    var registerFrame func(uintptr)\n")
		if p.RegisterFrame != "" {
			goSrc.WriteString("    purego.RegisterFunc(&registerFrame, registerFrameAddress())\n")
		} else {
			goSrc.WriteString("    purego.RegisterFunc(&registerFrame, lookup(\"__register_frame\"))\n")
		}
		fmt.Fprintf(&goSrc, "    for _, unwindAddress := range baoAddresses(unwindAddresses(), %d) { registerFrame(unwindAddress) }\n", len(p.Unwind))
	}
	goSrc.WriteString(`    var allocateArgs func(int32) int32
    var setArg func(int32, uintptr) int32
    purego.RegisterFunc(&allocateArgs, address_runtime_allocate_args())
    purego.RegisterFunc(&setArg, address_runtime_set_arg())
    if allocateArgs(int32(len(os.Args))) != 0 { panic("native argv allocation") }
    for i, arg := range os.Args {
        value := append([]byte(arg), 0)
        status := setArg(int32(i), uintptr(unsafe.Pointer(&value[0])))
        runtime.KeepAlive(value)
        if status != 0 { panic("native argv copy") }
    }
`)
	if len(p.Constructors) != 0 {
		goSrc.WriteString("    var readPointer func(uintptr) uintptr\n    var callConstructor func(uintptr)\n    purego.RegisterFunc(&readPointer, address_runtime_read_pointer())\n    purego.RegisterFunc(&callConstructor, address_runtime_call_constructor())\n")
		fmt.Fprintf(&goSrc, "    for t, table := range baoAddresses(constructorsAddresses(), %d) {\n    for off := uintptr(0); off < constructorCounts[t]*%d; off += %d {\n        fn := readPointer(table+off)\n        if fn == 0 { panic(\"null native initializer\") }; callConstructor(fn)\n    }\n    }\n", len(p.Constructors), word, word)
	}
	goSrc.WriteString("}\n")
	formatted, err := format.Source([]byte(goSrc.String()))
	if err != nil {
		return nil, nil, err
	}
	return formatted, []byte(asm.String()), nil
}

// sharedObjectSource emits the run-time support for a linked shared-object
// image: page protection for its writable segments and its export table.
func sharedObjectSource(goSrc, asm *strings.Builder, so *linuxelf.SharedObject, accessor func(string, string), addressTable func(string, []string)) {
	accessor("sharedObjectBase", so.BaseSymbol)
	ranges := func(rs []linuxelf.Range) string {
		return goList(rs, func(r linuxelf.Range) string { return fmt.Sprintf("{%#x,%#x}", r.Start, r.End) })
	}
	fmt.Fprintf(goSrc, "\nvar sharedObjectWritable = [...][2]uintptr{%s}\n", ranges(so.Writable))
	if len(so.RELRO) != 0 {
		fmt.Fprintf(goSrc, "\nvar sharedObjectRELRO = [...][2]uintptr{%s}\n", ranges(so.RELRO))
	}
	fmt.Fprintf(goSrc, `
// The shared object's image is text to Go's linker. Its writable segments
// become read-write, never executable, before native code runs; RELRO becomes
// read-only again after import fixups. inner keeps a partial last page.
func sharedObjectProtect(ranges [][2]uintptr, prot uintptr, inner bool) {
    page := uintptr(os.Getpagesize())
    if page > %d { panic("bao: the shared object image supports pages up to %d bytes") }
    base := sharedObjectBase()
    for _, r := range ranges {
        lo, hi := (base+r[0])&^(page-1), (base+r[1]+page-1)&^(page-1)
        if inner { hi = (base+r[1])&^(page-1) }
        if hi <= lo { continue }
        if _, _, errno := syscall.Syscall(syscall.SYS_MPROTECT, lo, hi-lo, prot); errno != 0 { panic(errno) }
    }
}
`, so.MaxPageSize, so.MaxPageSize)
	// Go assembler operands take C identifiers; other names stay reachable
	// through the native symbol table only.
	var names []string
	for _, e := range so.Exports {
		if cIdentifier(e.Name) {
			names = append(names, e.Name)
		}
	}
	addressTable("sharedObjectExportAddresses", names)
	fmt.Fprintf(goSrc, "\nvar sharedObjectExportNames = [...]string{%s}\n", goList(names, strconv.Quote))
	goSrc.WriteString(`
// SharedObjectExport returns the run-time address of a function or data
// symbol that the shared object exports.
func SharedObjectExport(name string) (uintptr, bool) {
    i := sort.SearchStrings(sharedObjectExportNames[:], name)
    if i == len(sharedObjectExportNames) || sharedObjectExportNames[i] != name { return 0, false }
    return baoAddresses(sharedObjectExportAddresses(), len(sharedObjectExportNames))[i], true
}

// SharedObjectExports lists the names SharedObjectExport accepts, sorted.
func SharedObjectExports() []string { return append([]string(nil), sharedObjectExportNames[:]...) }
`)
}

func cIdentifier(s string) bool {
	for i, r := range s {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return s != ""
}

const staticTLSUsage = "place native TLS in glibc's static TLS at startup, through a module dlopened from a memfd, so each access costs one load; falls back to Bao's per-thread blocks when glibc has too little static TLS left"

// memfd_create, which Go's syscall package does not number on every target.
var memfdCreate = map[string]int{"arm64": 279, "loong64": 279, "amd64": 319, "ppc64le": 360, "386": 356}

// staticTLSSource emits useStaticTLS, which loads p.StaticTLS's module with
// the image's fixed-up template appended and hands its offset to the runtime.
func staticTLSSource(goSrc *strings.Builder, p *linuxelf.Plan, accessor func(string, string), addressTable func(string, []string)) error {
	nr, ok := memfdCreate[p.Arch]
	if !ok {
		return fmt.Errorf("-linux-static-tls is unsupported on %s", p.Arch)
	}
	accessor("address_tls_use_static", p.Runtime("tls_use_static"))
	descriptors := "0"
	if len(p.TLSDescriptorSymbols) != 0 {
		addressTable("tlsDescriptorAddresses", p.TLSDescriptorSymbols)
		descriptors = "tlsDescriptorAddresses()"
	}
	fmt.Fprintf(goSrc, `
const staticTLSPrefix = %q

// useStaticTLS writes a shared object whose PT_TLS image is the fixed-up
// template to a memfd and dlopens it. Its one initial-exec relocation makes
// glibc place it in static TLS, copying the template into every thread, or
// refuse it. The relocated word is then every block's thread-pointer offset.
// Any failure leaves Bao's per-thread blocks in use.
//
// glibc matches a dlopen path against loaded objects' names before opening
// it. The memfd therefore stays open for the life of the process, so that no
// later memfd reuses its number and is handed this module, and the load is
// refused when an earlier object already has the name.
func useStaticTLS() bool {
    image := append([]byte(staticTLSPrefix), unsafe.Slice((*byte)(unsafe.Pointer(templateAddress())), %d)...)
    name := []byte("bao-tls\x00")
    fd, _, errno := syscall.Syscall(%d, uintptr(unsafe.Pointer(&name[0])), 1, 0) // memfd_create(name, MFD_CLOEXEC)
    runtime.KeepAlive(name)
    if errno != 0 { return false }
    loaded := false
    defer func() { if !loaded { syscall.Close(int(fd)) } }()
    for written := 0; written < len(image); {
        n, err := syscall.Write(int(fd), image[written:])
        if err == syscall.EINTR { continue }
        if err != nil { return false }
        written += n
    }
    path := append([]byte("/proc/self/fd/"+strconv.Itoa(int(fd))), 0)
    var staticDlopen func(uintptr, int32) uintptr
    purego.RegisterFunc(&staticDlopen, lookup("dlopen"))
    other := staticDlopen(uintptr(unsafe.Pointer(&path[0])), 4) // RTLD_NOLOAD
    runtime.KeepAlive(path)
    if other != 0 { return false } // another object already has this name; leave its reference
    handle := staticDlopen(uintptr(unsafe.Pointer(&path[0])), 0x1002) // RTLD_NOW|RTLD_NODELETE
    runtime.KeepAlive(path)
    if handle == 0 { return false }
    loaded = true // RTLD_NODELETE: the module, and so its name, stays
    var staticDlinfo func(uintptr, int32, uintptr) int32
    purego.RegisterFunc(&staticDlinfo, lookup("dlinfo"))
    linkMap := new(uintptr)
    status := staticDlinfo(handle, 2, uintptr(unsafe.Pointer(linkMap))) // RTLD_DI_LINKMAP
    runtime.KeepAlive(linkMap)
    if status != 0 { return false }
    var staticReadPointer func(uintptr) uintptr
    purego.RegisterFunc(&staticReadPointer, address_runtime_read_pointer())
    base := staticReadPointer(*linkMap) // l_addr
    if staticReadPointer(*linkMap+%d) != base+%d { return false } // l_ld: not this module
    offset := staticReadPointer(base + %d) // the relocated word
    var staticUse func(uintptr, uintptr, uintptr) int32
    purego.RegisterFunc(&staticUse, address_tls_use_static())
    return staticUse(offset, %s, %d) == 0
}
`, string(p.StaticTLS.Prefix), p.TLSTemplateSize, nr, 2*linuxelf.PointerSize(p.Arch), p.StaticTLS.Dynamic, p.StaticTLS.OffsetWord, descriptors, len(p.TLSDescriptorSymbols))
	return nil
}

// neededOrder orders DT_NEEDED requests: libc.so.6 first, the dynamic
// linker (ld-linux-*.so.*, ld64.so.*) last, the rest by name. Before glibc
// 2.32, rtld rebinds its malloc family to the first definition in the
// global scope. With the dynamic linker searched before libc.so.6 it finds
// its own minimal allocator again and keeps it for the life of the process,
// which is not thread-safe and asserts when RTLD_GLOBAL loads grow the
// global scope.
func neededOrder(libraries map[string]bool) []string {
	rank := func(lib string) int {
		switch {
		case lib == "libc.so.6":
			return 0
		case strings.HasPrefix(lib, "ld-") || strings.HasPrefix(lib, "ld64.so"):
			return 2
		}
		return 1
	}
	return slices.SortedFunc(maps.Keys(libraries), func(a, b string) int {
		if c := rank(a) - rank(b); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
}
