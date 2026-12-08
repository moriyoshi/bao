package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/moriyoshi/bao/bindings"
	"github.com/moriyoshi/bao/linuxelf"
	"github.com/moriyoshi/bao/pecoff"
	"github.com/moriyoshi/bao/toolchain"
	"github.com/moriyoshi/bao/translate"
)

type nativeFlags struct {
	target, output, pkg, sdk, sysroot string
	symbols                           symbolFlags
	asJSON                            bool
	bindings                          string
	signatures                        *bindings.Manifest
	stripDebug                        bool
	stripBitcode                      bool
	windowsImports                    symbolFlags
	windowsImportLibraries            symbolFlags
	windowsMaxDataAlignment           uint
	linuxSystemLibraries              symbolFlags
	linuxMaxSymbolVersions            symbolFlags
	linuxMaxTextAlignment             uint
	linuxSharedObject                 string
	linuxStaticTLS                    bool
	darwinDylib                       string
	windowsDLL                        string
	// linuxSharedObjectWrap, darwinDylibWrap and windowsDLLWrap list the
	// -wrap symbols, which also apply to the library's imports.
	linuxSharedObjectWrap []string
	darwinDylibWrap       []string
	windowsDLLWrap        []string
	config                string
	inlineBindings        []byte
	diagnostics           diagnosticFlags
	diagnosticCommand     string
	diagnosticSource      string
	windowsCXXRuntime     string
	windowsCRT            string
}

func (o *nativeFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.config, "config", "", "JSON file supplying these options, including bindings; defaults to .bao.config.json in the working directory if it exists, and empty disables that; a flag given on the command line replaces its setting")
	fs.StringVar(&o.target, "target", "auto", "GOOS/GOARCH; auto detects native inputs, uses host for Cargo")
	fs.StringVar(&o.output, "o", "", "new generated Go package directory (required)")
	fs.StringVar(&o.pkg, "package", "native", "generated Go package name")
	fs.StringVar(&o.sdk, "sdk", "", "macOS SDK path; auto-discovered with xcrun on macOS")
	fs.StringVar(&o.sysroot, "sysroot", "", "target Linux glibc sysroot; defaults to / on a matching native Linux host")
	fs.Var(&o.symbols, "symbol", "native C ABI export without Mach-O's extra underscore; repeatable, accessor order is preserved")
	fs.Var(&o.windowsImports, "windows-import", "explicit Windows system import SYMBOL=DLL.dll; repeatable")
	fs.Var(&o.windowsImportLibraries, "windows-import-library", "short-import library naming system DLL functions, such as libuser32.a; repeatable, first match wins, never overrides -windows-import or built-in bindings")
	fs.UintVar(&o.windowsMaxDataAlignment, "windows-max-data-alignment", 0, "link read-only data requesting more alignment at this value; only 32 is supported, and capped sections are recorded in the manifest")
	fs.Var(&o.linuxSystemLibraries, "linux-system-library", "additional target shared object in -sysroot, such as libxcb.so.1; repeatable")
	fs.Var(&o.linuxMaxSymbolVersions, "linux-max-symbol-version", "newest symbol version an import may bind in its namespace, such as GLIBC_2.17 for the glibc the inputs were built for; repeatable, one per namespace; without it, imports bind the sysroot's default versions")
	fs.UintVar(&o.linuxMaxTextAlignment, "linux-max-text-alignment", 0, "link executable sections requesting more alignment at this value; only 4096 is supported, and capped sections are recorded in the manifest")
	fs.StringVar(&o.linuxSharedObject, "linux-shared-object", "", "linked PIC shared object to translate with the input, which may reference its exports; a shared object can also be the input itself")
	fs.BoolVar(&o.linuxStaticTLS, "linux-static-tls", false, staticTLSUsage)
	fs.StringVar(&o.windowsDLL, "windows-dll", "", "linked DLL to load with the input, which may reference its exports; a DLL can also be the input itself")
	fs.StringVar(&o.darwinDylib, "darwin-dylib", "", "linked dylib to load with the input object, which may reference its exports; a dylib can also be the input itself")
	fs.StringVar(&o.windowsCXXRuntime, "windows-cxx-runtime", "auto", "Windows C++ runtime: auto (MSVC/libstdc++), libstdc++, or libc++ (LLVM-MinGW)")
	fs.StringVar(&o.windowsCRT, "windows-crt", "ucrt", "Windows system C runtime: ucrt or msvcrt; match the producer toolchain")
	o.diagnostics.register(fs)
	fs.BoolVar(&o.asJSON, "json", false, "print the generated package result as JSON")
	fs.StringVar(&o.bindings, "bindings", "", "signature manifest JSON, or dwarf to infer selected C ABI exports; omission uses purego")
	fs.BoolVar(&o.stripDebug, "strip-debug", true, "strip native debug data after inference; preserve unwind/exception metadata and original input")
	fs.BoolVar(&o.stripBitcode, "strip-bitcode", true, "drop embedded LLVM bitcode (Mach-O __LLVM segment, ELF .llvmbc/.llvmcmd), which Go's linker never loads; Windows COFF always drops it")
}

func (o *nativeFlags) validate() error {
	if o.target != "auto" {
		if _, err := toolchain.ParseTarget(o.target); err != nil {
			return usage("%v", err)
		}
	}
	if o.output == "" {
		return usage("-o new-directory is required")
	}
	if !token.IsIdentifier(o.pkg) || o.pkg == "_" {
		return usage("invalid package name %q", o.pkg)
	}
	for _, name := range o.symbols {
		if !token.IsIdentifier(name) || name == "_" {
			return usage("invalid export name %q", name)
		}
	}
	if o.bindings == "dwarf" && len(o.symbols) == 0 {
		return usage("-bindings dwarf requires selected C ABI exports with -symbol")
	}
	if o.bindings != "" && o.bindings != "dwarf" || o.inlineBindings != nil {
		return o.resolveBindings("", nil)
	}
	return nil
}

func resolveTarget(requested, input string) (toolchain.Target, bool, error) {
	if input == "" {
		if requested == "auto" {
			t, err := toolchain.HostTarget()
			return t, false, err
		}
		t, err := toolchain.ParseTarget(requested)
		return t, false, err
	}
	t, archive, err := toolchain.Detect(input)
	if err != nil {
		return t, archive, err
	}
	if requested != "auto" && requested != t.Name {
		return t, archive, fmt.Errorf("input target is %s, not requested %s", t.Name, requested)
	}
	return t, archive, nil
}

func resolvePlatform(ctx context.Context, o *nativeFlags, target toolchain.Target, run toolchain.RunFunc) error {
	if o.windowsMaxDataAlignment != 0 && o.windowsMaxDataAlignment != 32 {
		return usage("-windows-max-data-alignment supports only 32")
	}
	if len(o.linuxSystemLibraries) > 0 && !strings.HasPrefix(target.Name, "linux/") {
		return usage("-linux-system-library requires a Linux target")
	}
	if target.Name == "linux/386" && (o.bindings != "" || o.inlineBindings != nil) {
		return usage("typed bindings are not yet supported on linux/386; omit -bindings and call exports through purego")
	}
	if len(o.linuxMaxSymbolVersions) > 0 && !strings.HasPrefix(target.Name, "linux/") {
		return usage("-linux-max-symbol-version requires a Linux target")
	}
	if _, err := linuxelf.ParseMaxSymbolVersions(o.linuxMaxSymbolVersions); err != nil {
		return usage("%v", err)
	}
	if o.linuxMaxTextAlignment != 0 && o.linuxMaxTextAlignment != linuxelf.MaxSafeTextAlignment {
		return usage("-linux-max-text-alignment supports only 4096")
	}
	if o.linuxMaxTextAlignment != 0 && !strings.HasPrefix(target.Name, "linux/") {
		return usage("-linux-max-text-alignment requires a Linux target")
	}
	if o.linuxSharedObject != "" && !strings.HasPrefix(target.Name, "linux/") {
		return usage("-linux-shared-object requires a Linux target")
	}
	if o.linuxStaticTLS && !strings.HasPrefix(target.Name, "linux/") {
		return usage("-linux-static-tls requires a Linux target")
	}
	if o.darwinDylib != "" && !strings.HasPrefix(target.Name, "darwin/") {
		return usage("-darwin-dylib requires a darwin target")
	}
	if o.windowsDLL != "" && !strings.HasPrefix(target.Name, "windows/") {
		return usage("-windows-dll requires a Windows target")
	}
	if strings.HasPrefix(target.Name, "windows/") {
		if !o.stripBitcode {
			return usage("Windows COFF always drops linker-remove LLVM bitcode; -strip-bitcode=false is unsupported")
		}
		if o.sdk != "" || o.sysroot != "" {
			return usage("Windows COFF uses system DLL imports; -sdk/-sysroot do not apply")
		}
		return nil
	}
	if len(o.windowsImports) > 0 || len(o.windowsImportLibraries) > 0 || o.windowsMaxDataAlignment != 0 || o.windowsCXXRuntime != "auto" && o.windowsCXXRuntime != "" || o.windowsCRT != "" && o.windowsCRT != "ucrt" {
		return usage("-windows-import/-windows-import-library/-windows-max-data-alignment/-windows-cxx-runtime/-windows-crt requires a Windows target")
	}
	if strings.HasPrefix(target.Name, "darwin/") {
		if o.sysroot != "" {
			return usage("-sysroot is for Linux; use -sdk for darwin/arm64")
		}
		if o.sdk == "" {
			if runtime.GOOS != "darwin" {
				return usage("cross translation to darwin/arm64 requires -sdk")
			}
			b, err := run(ctx, toolchain.Command{Tool: "xcrun", Args: []string{"--show-sdk-path"}})
			if err != nil {
				return err
			}
			o.sdk = trimOutput(b)
		}
		if o.sdk == "" {
			return fmt.Errorf("macOS SDK discovery returned an empty path")
		}
		var err error
		o.sdk, err = filepath.Abs(o.sdk)
		return err
	}
	if o.sdk != "" {
		return usage("-sdk is for macOS; use -sysroot for linux/arm64")
	}
	if o.sysroot == "" {
		if target.Name != runtime.GOOS+"/"+runtime.GOARCH {
			return usage("cross translation to %s requires -sysroot with target glibc/libgcc libraries", target.Name)
		}
		o.sysroot = "/"
	}
	var err error
	o.sysroot, err = filepath.Abs(o.sysroot)
	return err
}

func generateNative(o nativeFlags, target toolchain.Target, input, output string, stdout, stderr io.Writer) error {
	d := o.diagnostics.begin(o.diagnosticCommand, target, input, o.diagnosticSource, stderr)
	if d != nil {
		d.sysroot = o.sysroot
	}
	err := generateWithBindings(o, target, input, output, stdout, stderr)
	return d.finish(err, output)
}

func generateNativeRaw(o nativeFlags, target toolchain.Target, input, output string, stdout, stderr io.Writer) error {
	args := []string{"-o", output, "-package", o.pkg}
	for _, name := range o.symbols {
		args = append(args, "-symbol", name)
	}
	if strings.HasPrefix(target.Name, "linux/") {
		for _, name := range o.linuxSystemLibraries {
			args = append(args, "-linux-system-library", name)
		}
		for _, name := range o.linuxMaxSymbolVersions {
			args = append(args, "-linux-max-symbol-version", name)
		}
		if o.linuxMaxTextAlignment != 0 {
			args = append(args, "-linux-max-text-alignment", strconv.FormatUint(uint64(o.linuxMaxTextAlignment), 10))
		}
		if o.linuxStaticTLS {
			args = append(args, "-linux-static-tls")
		}
		if o.linuxSharedObject != "" {
			args = append(args, "-linux-shared-object", o.linuxSharedObject)
			for _, name := range o.linuxSharedObjectWrap {
				args = append(args, "-linux-shared-object-wrap", name)
			}
		}
		return translateELF(append(args, "-sysroot", o.sysroot, input), stderr)
	}
	if o.darwinDylib != "" {
		args = append(args, "-darwin-dylib", o.darwinDylib)
		for _, name := range o.darwinDylibWrap {
			args = append(args, "-darwin-dylib-wrap", name)
		}
	}
	return runLegacy(append([]string{"translate"}, append(args, "-sdk", o.sdk, input)...), stdout, stderr)
}

type packageResult struct {
	Target   string   `json:"target"`
	Output   string   `json:"output"`
	Manifest string   `json:"manifest"`
	Symbols  []string `json:"symbols"`
	Bindings string   `json:"bindings"`
}

func showPackage(o nativeFlags, target toolchain.Target, stdout io.Writer) error {
	mode := "purego"
	if o.signatures != nil {
		mode = "generated"
	}
	r := packageResult{target.Name, filepath.Clean(o.output), filepath.Join(o.output, "bao-manifest.json"), append([]string{}, o.symbols...), mode}
	if o.asJSON {
		return writeJSON(stdout, r)
	}
	fmt.Fprintf(stdout, "Generated %s for %s\n", r.Output, r.Target)
	if o.signatures != nil {
		fmt.Fprintln(stdout, "Consumer: go build, with cgo enabled or disabled (generated typed bindings; no purego module required)")
		fmt.Fprintln(stdout, "With another cgo dependency: CGO_ENABLED=1 go build -ldflags=-linkmode=internal (see README for verified targets)")
	} else {
		fmt.Fprintln(stdout, "Consumer: CGO_ENABLED=0 go build (requires purego)")
	}
	return nil
}

func translateNative(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("translate", "translate [options] combined.o", "Translate an already-combined native object into a Go package. No native compiler/linker is invoked.")
	o := nativeFlags{diagnosticCommand: "translate"}
	o.register(fs)
	format := fs.String("format", "elf", "linker input container; only elf preserves native alignment")
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	positional, err := o.applyConfig(fs, stderr)
	if err != nil {
		return err
	}
	if err := o.validate(); err != nil {
		return err
	}
	if len(positional) != 1 || *format != "elf" {
		return usage("translate requires one combined object and -format elf; use build for archives, probe-tls for Mach-O diagnostics")
	}
	if err := requireNewOutput(o.output); err != nil {
		return err
	}
	target, archive, err := resolveTarget(o.target, positional[0])
	if err != nil {
		return err
	}
	if archive && !strings.HasPrefix(target.Name, "windows/") {
		return usage("translate requires a combined object; use 'bao build' to combine an archive")
	}
	executor := &toolchain.Executor{Stderr: stderr}
	if err := resolvePlatform(ctx, &o, target, executor.Run); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	inputBytes, err := os.ReadFile(positional[0])
	if err != nil {
		return err
	}
	if err = o.resolveBindings(positional[0], inputBytes); err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(o.output), ".bao-translate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	staged := filepath.Join(work, "package")
	if err := generateNative(o, target, positional[0], staged, stdout, stderr); err != nil {
		return err
	}
	if err = toolchain.Publish(staged, o.output); err != nil {
		return err
	}
	return showPackage(o, target, stdout)
}

func requireNewOutput(output string) error {
	if _, err := os.Lstat(output); err == nil {
		return fmt.Errorf("output %q already exists; choose a new directory", output)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent, err := os.Stat(filepath.Dir(output))
	if err != nil {
		return fmt.Errorf("output parent must exist: %w", err)
	}
	if !parent.IsDir() {
		return fmt.Errorf("output parent is not a directory")
	}
	return nil
}

func buildNative(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("build", "build [options] [library.a|combined.o|Cargo.toml|crate-directory]", "Build a native library into a Go package. Cargo and native ld run only on this producer machine.")
	var o nativeFlags
	o.register(fs)
	manifest := fs.String("manifest-path", "", "Cargo.toml to build; defaults to ./Cargo.toml when no input is given")
	cargoPackage := fs.String("cargo-package", "", "Cargo workspace package containing one staticlib target")
	offline := fs.Bool("offline", false, "pass --offline to Cargo")
	locked := fs.Bool("locked", false, "pass --locked to Cargo")
	linker := fs.String("ld", "", "native/cross linker executable; platform default when omitted")
	minOS := fs.String("min-os", "11.0", "macOS deployment version for archive partial linking")
	var linkArchives, linkNotices symbolFlags
	fs.Var(&linkArchives, "link-archive", "additional static dependency archive; repeatable, searched for unresolved native references")
	fs.Var(&linkNotices, "link-notice", "license/notice file for linked native dependencies; repeatable, retained in the generated package")
	requireStaticRuntime := fs.Bool("require-static-runtime", false, "reject generated imports of standard shared C++/Rust/unwind runtimes; OS libraries remain permitted")
	var edits symbolEditFlags
	edits.register(fs, true, "PATH=PREFIX: prefix the symbols that the input or -link-archive at PATH defines, and references to them from inputs sharing PREFIX; other references keep their names; repeatable")
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	positional, err := o.applyConfig(fs, stderr)
	if err != nil {
		return err
	}
	if err := o.validate(); err != nil {
		return err
	}
	if len(positional) > 1 || (len(positional) == 1 && *manifest != "") {
		return usage("build accepts one input or -manifest-path, not both")
	}
	input := ""
	if len(positional) == 1 {
		input = positional[0]
		if stat, err := os.Stat(input); err == nil && stat.IsDir() {
			*manifest, input = filepath.Join(input, "Cargo.toml"), ""
		} else if filepath.Base(input) == "Cargo.toml" {
			*manifest, input = input, ""
		}
	} else if *manifest == "" {
		*manifest = "Cargo.toml"
	}
	if *manifest == "" && (*cargoPackage != "" || *offline || *locked) {
		return usage("Cargo options require a Cargo manifest or crate directory")
	}
	if err := requireNewOutput(o.output); err != nil {
		return err
	}
	target, archive, err := resolveTarget(o.target, input)
	if err != nil {
		return err
	}
	if strings.HasPrefix(target.Name, "windows/") && *linker != "" {
		return usage("Windows COFF archive selection is built in; -ld is unsupported")
	}
	executor := &toolchain.Executor{Stderr: stderr}
	if err := resolvePlatform(ctx, &o, target, executor.Run); err != nil {
		return err
	}
	// Work beside the destination so final publication is a same-filesystem
	// rename. Cleanup only ever removes this invocation's private directory.
	work, err := os.MkdirTemp(filepath.Dir(o.output), ".bao-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	if *manifest != "" {
		fmt.Fprintf(stderr, "Building Rust staticlib for %s\n", target.RustTriple)
		input, err = toolchain.CargoArchive(ctx, executor.Run, toolchain.CargoOptions{
			Manifest: *manifest, Package: *cargoPackage, Target: target, Offline: *offline, Locked: *locked, Debug: o.bindings == "dwarf",
		}, stderr)
		if err != nil {
			return err
		}
		if _, archive, err = resolveTarget(target.Name, input); err != nil {
			return err
		}
		if !archive {
			return fmt.Errorf("Cargo staticlib artifact is not an ordinary archive")
		}
	}
	inputBytes, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	sourceHash := fmt.Sprintf("%x", sha256.Sum256(inputBytes))
	sharedInput := linuxelf.IsSharedObject(inputBytes) || translate.IsDylib(inputBytes) || pecoff.IsDLL(inputBytes)
	if sharedInput && len(linkArchives) > 0 {
		return usage("-link-archive cannot extend a shared-object input; pass relocatable code as the input and the library with -linux-shared-object, -darwin-dylib or -windows-dll")
	}
	if sharedInput && edits.any() {
		return usage("symbol edits apply to relocatable inputs, not a linked shared object")
	}
	type linkedInput struct {
		Path     string `json:"path"`
		SHA256   string `json:"sha256"`
		Artifact string `json:"artifact,omitempty"`
	}
	// Link immutable private copies, and record the bytes that those copies
	// contain. Changes to caller-owned files during a producer invocation cannot
	// change native inputs after their provenance digests have been recorded.
	// Symbol edits apply to these copies; recorded digests stay those of the
	// caller's files, and the edits themselves are recorded beside them.
	nativeInput := filepath.Join(work, "primary.o")
	if archive {
		nativeInput = filepath.Join(work, "primary.a")
	}
	components := []editComponent{{input, inputBytes}}
	linked := []linkedInput{}
	for _, path := range linkArchives {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		components = append(components, editComponent{path, data})
		linked = append(linked, linkedInput{Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))})
	}
	resolved, err := edits.resolveBuild(components)
	if err != nil {
		return err
	}
	// A hidden symbol usually binds members of one archive together, so the
	// primary archive is partially linked on its own before its bindings
	// change. A -link-archive is searched, so its members are edited
	// separately and must not lose a definition another member uses. Bao
	// selects Windows COFF members itself, without a partial linker, so a
	// Windows primary archive is edited by member too.
	if archive && resolved.changesBindings(0) && !strings.HasPrefix(target.Name, "windows/") {
		fmt.Fprintf(stderr, "Combining the input before changing its symbol bindings\n")
		unedited := filepath.Join(work, "primary-unedited.a")
		if err := writeNew(unedited, inputBytes); err != nil {
			return err
		}
		precombined := filepath.Join(work, "primary-combined.o")
		if err := toolchain.CombineWithArchives(ctx, executor.Run, target, *linker, o.sdk, *minOS, unedited, precombined, nil); err != nil {
			return err
		}
		if components[0].data, err = os.ReadFile(precombined); err != nil {
			return err
		}
		resolved.record.CombinedFirst = true
		archive, nativeInput = false, filepath.Join(work, "primary.o")
	}
	symbolEdits, err := resolved.apply(components, stderr)
	if err != nil {
		return err
	}
	if err := writeNew(nativeInput, components[0].data); err != nil {
		return err
	}
	dependencies := []string{}
	for i, c := range components[1:] {
		snapshot := filepath.Join(work, fmt.Sprintf("dependency-%d.a", i))
		if err := writeNew(snapshot, c.data); err != nil {
			return err
		}
		dependencies = append(dependencies, snapshot)
	}
	notices := []linkedInput{}
	noticeBytes := [][]byte{}
	for i, path := range linkNotices {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name := fmt.Sprintf("bao-linked-license-%d.txt", i)
		notices = append(notices, linkedInput{path, fmt.Sprintf("%x", sha256.Sum256(data)), name})
		noticeBytes = append(noticeBytes, data)
	}
	if err = o.resolveBindings(input, inputBytes); err != nil {
		return err
	}
	combined := nativeInput
	var sharedObject *linkedInput
	if o.linuxSharedObject != "" {
		if sharedInput {
			return usage("the input is already a shared object; -linux-shared-object needs relocatable input")
		}
		data, err := os.ReadFile(o.linuxSharedObject)
		if err != nil {
			return err
		}
		// Translate a private copy, as with the other native inputs.
		snapshot := filepath.Join(work, "shared-object.so")
		if err := writeNew(snapshot, data); err != nil {
			return err
		}
		sharedObject = &linkedInput{Path: o.linuxSharedObject, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
		o.linuxSharedObject = snapshot
		o.linuxSharedObjectWrap = edits.wrap
	}
	var dylib *linkedInput
	if o.darwinDylib != "" {
		if sharedInput {
			return usage("the input is already a dylib; -darwin-dylib needs relocatable input")
		}
		data, err := os.ReadFile(o.darwinDylib)
		if err != nil {
			return err
		}
		snapshot := filepath.Join(work, "library.dylib")
		if err := writeNew(snapshot, data); err != nil {
			return err
		}
		dylib = &linkedInput{Path: o.darwinDylib, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
		o.darwinDylib = snapshot
		o.darwinDylibWrap = edits.wrap
	}
	var dll *linkedInput
	if o.windowsDLL != "" {
		if sharedInput {
			return usage("the input is already a DLL; -windows-dll needs relocatable input")
		}
		data, err := os.ReadFile(o.windowsDLL)
		if err != nil {
			return err
		}
		snapshot := filepath.Join(work, "library.dll")
		if err := writeNew(snapshot, data); err != nil {
			return err
		}
		dll = &linkedInput{Path: o.windowsDLL, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
		o.windowsDLL = snapshot
		o.windowsDLLWrap = edits.wrap
	}
	if archive && !strings.HasPrefix(target.Name, "windows/") || len(linkArchives) > 0 {
		fmt.Fprintf(stderr, "Combining archive for %s\n", target.Name)
		combined = filepath.Join(work, "combined.o")
		if err := toolchain.CombineWithArchives(ctx, executor.Run, target, *linker, o.sdk, *minOS, nativeInput, combined, dependencies); err != nil {
			return err
		}
	}
	// Check linker output as well: an accidental host linker cannot silently
	// switch the requested target or leave an archive as a purported object.
	if _, stillArchive, err := resolveTarget(target.Name, combined); err != nil {
		return err
	} else if stillArchive && !strings.HasPrefix(target.Name, "windows/") {
		return fmt.Errorf("native linker did not produce a combined object")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	staged := filepath.Join(work, "package")
	o.diagnosticSource = nativeInput
	if err := generateNative(o, target, combined, staged, stdout, stderr); err != nil {
		return err
	}
	if *requireStaticRuntime {
		if err := verifyStaticRuntimeImports(staged); err != nil {
			return err
		}
	}
	for i, notice := range notices {
		if err := writeNew(filepath.Join(staged, notice.Artifact), noticeBytes[i]); err != nil {
			return err
		}
	}
	bytes, err := os.ReadFile(combined)
	if err != nil {
		return err
	}
	provenance := struct {
		Schema               int                 `json:"schema_version"`
		Bao                  string              `json:"bao_version"`
		Target               toolchain.Target    `json:"target"`
		Source               string              `json:"source"`
		SourceSHA256         string              `json:"source_sha256"`
		CombinedSHA256       string              `json:"combined_sha256"`
		CargoManifest        string              `json:"cargo_manifest,omitempty"`
		Symbols              []string            `json:"symbols"`
		Commands             []toolchain.Command `json:"producer_commands"`
		LinkedArchives       []linkedInput       `json:"linked_archives,omitempty"`
		SharedObject         *linkedInput        `json:"linux_shared_object,omitempty"`
		Dylib                *linkedInput        `json:"darwin_dylib,omitempty"`
		DLL                  *linkedInput        `json:"windows_dll,omitempty"`
		LinkedNotices        []linkedInput       `json:"linked_notices,omitempty"`
		RequireStaticRuntime bool                `json:"require_static_runtime,omitempty"`
		SymbolEdits          *symbolEditRecord   `json:"symbol_edits,omitempty"`
	}{1, baoVersion(), target, input, sourceHash, fmt.Sprintf("%x", sha256.Sum256(bytes)), *manifest, append([]string{}, o.symbols...), executor.Commands, linked, sharedObject, dylib, dll, notices, *requireStaticRuntime, symbolEdits}
	b, err := json.MarshalIndent(provenance, "", "  ")
	if err != nil {
		return err
	}
	if err := writeNew(filepath.Join(staged, "bao-build.json"), append(b, '\n')); err != nil {
		return err
	}
	if err := requireNewOutput(o.output); err != nil {
		return err
	}
	if err := toolchain.Publish(staged, o.output); err != nil {
		return err
	}
	return showPackage(o, target, stdout)
}
