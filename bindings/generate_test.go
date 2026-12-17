package bindings

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestScalarABIAllocation(t *testing.T) {
	win, space, err := layout("windows/amd64", []string{"int64", "float64", "int64", "float32", "int8", "float64"})
	if err != nil || win[0].reg != "CX" || win[1].reg != "X1" || win[2].reg != "R8" || win[3].reg != "X3" || win[4].reg != "" || win[4].offset != 32 || win[5].offset != 40 || space != 48 {
		t.Fatalf("Win64 ordinal slots and shadow space: %+v %d %v", win, space, err)
	}
	win, space, err = layout("windows/arm64", []string{"int64", "float64", "int64", "float32"})
	if err != nil || win[0].reg != "R0" || win[1].reg != "F0" || win[2].reg != "R1" || win[3].reg != "F1" || space != 0 {
		t.Fatalf("Windows ARM64 fixed scalar register banks: %+v %d %v", win, space, err)
	}
	amd, spill, err := layout("linux/amd64", []string{"int8", "float64", "int64", "int64", "int64", "int64", "int64", "int16", "float32"})
	if err != nil || amd[0].reg != "DI" || amd[1].reg != "X0" || amd[6].reg != "R9" || amd[7].reg != "" || amd[7].offset != 0 || amd[8].reg != "X1" || spill != 8 {
		t.Fatalf("SysV amd64 allocation: %+v %d %v", amd, spill, err)
	}
	params := []string{"int64", "int64", "int64", "int64", "int64", "int64", "int64", "int64", "int8", "int16", "int32"}
	l, _, err := layout("darwin/arm64", params)
	if err != nil {
		t.Fatal(err)
	}
	if l[8].offset != 0 || l[9].offset != 2 || l[10].offset != 4 {
		t.Fatal("Darwin narrow stack arguments must retain natural packing")
	}
	l, _, err = layout("linux/arm64", params)
	if err != nil {
		t.Fatal(err)
	}
	if l[8].offset != 0 || l[9].offset != 8 || l[10].offset != 16 {
		t.Fatal("AAPCS64 stack slots must be eight bytes")
	}
	l, _, err = layout("linux/loong64", []string{"float32", "float32", "float32", "float32", "float32", "float32", "float32", "float32", "float32", "int32"})
	if err != nil {
		t.Fatal(err)
	}
	if l[8].reg != "R4" || l[9].reg != "R5" {
		t.Fatal("LoongArch exhausted FARs must fall back to GARs")
	}
	l, _, err = layout("linux/ppc64le", []string{"float32", "int64", "float64", "int64"})
	if err != nil {
		t.Fatal(err)
	}
	if l[0].reg != "F1" || l[1].reg != "R4" || l[2].reg != "F2" || l[3].reg != "R6" {
		t.Fatal("ELFv2 floating arguments must consume general parameter positions")
	}
}

func TestBundledBootstrapSourceProvenance(t *testing.T) {
	b, err := bootstrap.ReadFile("bootstrap/provenance.json")
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Files map[string]string `json:"files"`
	}
	if err = json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	for name, want := range p.Files {
		path := "bootstrap/" + name
		if name != "LICENSE-GO.txt" && name != "LICENSE-PUREGO.txt" {
			path += ".txt"
		}
		b, err := bootstrap.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(b)) != want {
			t.Fatalf("upstream bootstrap changed: %s", name)
		}
	}
}

func TestBootstrapServesCgoBuilds(t *testing.T) {
	for _, target := range []string{"darwin/arm64", "darwin/amd64", "linux/arm64", "linux/amd64", "linux/loong64", "linux/ppc64le"} {
		goos, arch, _ := strings.Cut(target, "/")
		out := t.TempDir()
		if err := emitBootstrap(out, "native", goos, arch); err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		entries, err := os.ReadDir(out)
		if err != nil {
			t.Fatal(err)
		}
		suffix := goos + "_" + arch
		files := map[string]string{}
		for _, e := range entries {
			b, err := os.ReadFile(filepath.Join(out, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			s := string(b)
			files[e.Name()] = s
			// Only the Go 1.27 cgo file links runtime/cgo.
			if strings.Contains(s, `"runtime/cgo"`) != (e.Name() == "bao_bootstrap_hooks_cgo_go127_"+goos+".go") {
				t.Fatalf("%s: unexpected runtime/cgo import in %s", target, e.Name())
			}
			// Only crosscall2, which runtime/cgo also defines, and the plain
			// hook slots stay cgo-disabled.
			if source := strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), ".s"); source && strings.Contains(s, "!cgo") != (strings.HasPrefix(e.Name(), "bao_bootstrap_asm_") || e.Name() == "bao_bootstrap_hooks_nocgo_"+suffix+".s") {
				t.Fatalf("%s: unexpected cgo constraint in %s", target, e.Name())
			}
			if regexp.MustCompile(`(?m)^var _cgo_\w+ = &|^var _iscgo bool = true|^var _set_crosscall2 = `).MatchString(s) {
				t.Fatalf("%s: static runtime hook definition left in %s", target, e.Name())
			}
		}
		hooks := files["bao_bootstrap_hooks_"+suffix+".s"]
		for _, h := range bootstrapHooks {
			if !strings.Contains(hooks, ", "+h.slot+"(SB)") {
				t.Fatalf("%s: hook %s is not installed", target, h.slot)
			}
		}
		if strings.Contains(hooks, "GLOBL") {
			t.Fatalf("%s: thunk assembly defines a slot", target)
		}
		// The thunk is shared; the slots are chosen by build constraints.
		for name, want := range map[string]struct{ constraint, flags string }{
			"bao_bootstrap_hooks_nocgo_" + suffix + ".s": {"//go:build " + goos + " && !cgo\n", "NOPTR"},
			"bao_bootstrap_hooks_cgo_" + suffix + ".s":   {"//go:build " + goos + " && cgo && !go1.27\n", "DUPOK|NOPTR"},
		} {
			s := files[name]
			if !strings.Contains(s, want.constraint) {
				t.Fatalf("%s: %s lacks %q", target, name, want.constraint)
			}
			if !strings.Contains(s, "DATA\t_cgo_init+0(SB)/8, $bao_cgo_init_thunk(SB)\nDATA\t_cgo_init+8(SB)/8, $0\nGLOBL\t_cgo_init(SB), "+want.flags+", $16\n") {
				t.Fatalf("%s: %s lacks the %s _cgo_init slot", target, name, want.flags)
			}
			for _, id := range syscallHooks {
				if strings.Contains(s, "GLOBL\tsyscall·cgo_libc_"+id+"(SB), "+want.flags+", $16\n") != (goos == "linux") {
					t.Fatalf("%s: %s syscall hook %s slot mismatch", target, name, id)
				}
			}
		}
		if go127 := files["bao_bootstrap_hooks_cgo_go127_"+goos+".go"]; !strings.Contains(go127, "//go:build "+goos+" && cgo && go1.27\n\npackage native\n") || !strings.Contains(go127, "import _ \"runtime/cgo\"\n") {
			t.Fatalf("%s: Go 1.27 cgo file:\n%s", target, go127)
		}
	}
}

func TestI386Adapter(t *testing.T) {
	loc, stack, err := layout("linux/386", []string{"int8", "int64", "float64", "uint16", "float32", "pointer", "uintptr"})
	if err != nil {
		t.Fatal(err)
	}
	offsets := []int{0, 4, 12, 20, 24, 28, 32}
	for i, l := range loc {
		if l.reg != "" || l.offset != offsets[i] {
			t.Fatalf("param %d at %+v, want stack offset %d", i, l, offsets[i])
		}
	}
	if stack != 36 {
		t.Fatalf("stack %d", stack)
	}
	asm, err := callAssembly("linux/386", "native_call", Function{Params: []string{"int8", "int64", "uint16"}, Result: "float64"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{" MOVL 4(SP),AX", " MOVBLSX 16(SI),AX", " MOVL 24(SI),AX\n MOVL AX,4(SP)\n MOVL 28(SI),AX\n MOVL AX,8(SP)", " MOVWLZX 32(SI),AX", " ANDL $~15,SP", " CALL CX", " FMOVDP F0,8(SI)", " LEAL -4(BP),SP"} {
		if !strings.Contains(asm, want) {
			t.Errorf("adapter lacks %q:\n%s", want, asm)
		}
	}
	for result, want := range map[string]string{"int64": " MOVL DX,12(SI)", "float32": " FMOVFP F0,8(SI)", "uint8": " MOVL AX,8(SI)"} {
		asm, err := callAssembly("linux/386", "native_call", Function{Result: result})
		if err != nil || !strings.Contains(asm, want) {
			t.Errorf("%s result lacks %q: %v\n%s", result, want, err, asm)
		}
	}
	if a := accessor("386", "entry", "native_call"); !strings.Contains(a, "$0-4\n MOVL $native_call(SB),AX\n MOVL AX,ret+0(FP)") {
		t.Errorf("accessor %s", a)
	}
	hooks, err := hookAssembly("linux", "386")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hooks, "JMP\tx_cgo_init_trampoline(SB)") {
		t.Errorf("386 hooks lack the bundled x_cgo_init tail")
	}
	slots := hookSlotFiles("linux", "386", "native")
	for name, wants := range map[string][]string{
		"bao_bootstrap_hooks_nocgo_linux_386.s": {"DATA\t_cgo_init+0(SB)/4, $bao_cgo_init_thunk(SB)", "GLOBL\t_cgo_init(SB), NOPTR, $8", "GLOBL\tsyscall·cgo_libc_setuid(SB), NOPTR, $8", "these 8-byte\n// DATA definitions replace the 4-byte runtime BSS placeholders"},
		"bao_bootstrap_hooks_cgo_linux_386.s":   {"DATA\t_cgo_init+0(SB)/4, $bao_cgo_init_thunk(SB)", "GLOBL\t_cgo_init(SB), DUPOK|NOPTR, $8", "GLOBL\tsyscall·cgo_libc_setuid(SB), DUPOK|NOPTR, $8", "these 8-byte DUPOK definitions\n// take precedence over the 4-byte runtime placeholders"},
	} {
		for _, want := range wants {
			if !strings.Contains(slots[name], want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
	}
	if s := hookSlotFiles("linux", "amd64", "native")["bao_bootstrap_hooks_cgo_linux_amd64.s"]; !strings.Contains(s, "these 16-byte DUPOK definitions\n// take precedence over the 8-byte runtime placeholders") {
		t.Error("64-bit hook text changed")
	}
}
