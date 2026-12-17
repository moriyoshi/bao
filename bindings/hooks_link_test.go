package bindings

import (
	"go/version"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestBootstrapHooksLinkAndRun links the bundled bootstrap into a program with
// the host go command and checks which _cgo_init the linker kept. Text checks
// cannot catch a toolchain whose linker resolves duplicate definitions
// differently: Go 1.27 kept the runtime's placeholders over the DUPOK slots,
// and the program then stopped with "cgocall unavailable" or ran without the
// thunk.
func TestBootstrapHooksLinkAndRun(t *testing.T) {
	if testing.Short() {
		t.Skip("links and runs programs with the go command")
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("no bundled bootstrap on %s", runtime.GOOS)
	}
	if _, ok := hookArches[runtime.GOARCH]; !ok {
		t.Skipf("no bundled bootstrap on %s", runtime.GOARCH)
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go command unavailable")
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "native"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := emitBootstrap(filepath.Join(dir, "native"), "native", runtime.GOOS, runtime.GOARCH); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"go.mod":          "module hookcheck\n\ngo 1.26\n",
		"native/use.go":   "package native\n\n// Linked reports that the package is in the program.\nfunc Linked() bool { return true }\n",
		"main.go":         "package main\n\nimport (\n\t\"fmt\"\n\n\t\"hookcheck/native\"\n)\n\nfunc main() { fmt.Println(\"linked\", native.Linked(), setuid()) }\n",
		"setuid_linux.go": "package main\n\nimport \"syscall\"\n\n// Without a working hook slot, cgo-mode Setuid fails with ENOTSUP.\nfunc setuid() error { return syscall.Setuid(syscall.Getuid()) }\n",
		"setuid_other.go": "//go:build !linux\n\npackage main\n\nfunc setuid() error { return nil }\n",
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	env := append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local", "GOPROXY=off")
	// Bazel test actions have no HOME, so the go command has no default cache.
	if os.Getenv("GOCACHE") == "" && os.Getenv("HOME") == "" {
		env = append(env, "GOCACHE="+filepath.Join(dir, "gocache"), "GOPATH="+filepath.Join(dir, "gopath"))
	}
	run := func(cgo string, args ...string) (string, error) {
		cmd := exec.Command(goTool, args...)
		cmd.Dir, cmd.Env = dir, append(env[:len(env):len(env)], "CGO_ENABLED="+cgo)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	goVersion, err := run("0", "env", "GOVERSION")
	if err != nil {
		t.Fatalf("go env GOVERSION: %v\n%s", err, goVersion)
	}
	goVersion = strings.TrimSpace(goVersion)
	go127 := version.IsValid(goVersion) && version.Compare(goVersion, "go1.27") >= 0
	word := "8"
	if runtime.GOARCH == "386" {
		word = "4"
	}
	slot := map[string]string{"8": "16", "4": "8"}[word]

	// symbols maps names to "size type" as go tool nm -size prints them.
	symbols := func(exe string) map[string]string {
		t.Helper()
		out, err := run("0", "tool", "nm", "-size", exe)
		if err != nil {
			t.Fatalf("go tool nm: %v\n%s", err, out)
		}
		m := map[string]string{}
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) == 4 {
				m[f[3]] = f[1] + " " + f[2]
			}
		}
		return m
	}
	check := func(name, cgo string, ldflags []string, bundled bool) {
		t.Run(name, func(t *testing.T) {
			exe := filepath.Join(dir, name)
			args := append([]string{"build", "-o", exe}, ldflags...)
			if out, err := run(cgo, append(args, ".")...); err != nil {
				t.Fatalf("go build: %v\n%s", err, out)
			}
			out, err := exec.Command(exe).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "linked true <nil>" {
				t.Fatalf("%s: %v\n%s", exe, err, out)
			}
			syms := symbols(exe)
			_, thunk := syms["bao_cgo_init_thunk"]
			if bundled {
				// The bundled slot, which points at the thunk, won.
				if got := syms["_cgo_init"]; got != slot+" D" || !thunk {
					t.Fatalf("_cgo_init %q, thunk linked %v; want %s D and the thunk", got, thunk, slot)
				}
				if got := syms["syscall.cgo_libc_setuid"]; runtime.GOOS == "linux" && got != slot+" D" {
					t.Fatalf("syscall.cgo_libc_setuid %q, want %s D", got, slot)
				}
				return
			}
			// runtime/cgo owns the hooks.
			if got := syms["_cgo_init"]; got != word+" D" || thunk {
				t.Fatalf("_cgo_init %q, thunk linked %v; want runtime/cgo's %s D", got, thunk, word)
			}
		})
	}
	t.Logf("%s, %s/%s", goVersion, runtime.GOOS, runtime.GOARCH)
	check("nocgo", "0", nil, true)
	if out, err := run("1", "env", "CC"); err != nil || strings.TrimSpace(out) == "" {
		t.Log("cgo-enabled builds skipped: no C compiler configured")
		return
	} else if _, err := exec.LookPath(strings.Fields(out)[0]); err != nil {
		t.Logf("cgo-enabled builds skipped: %v", err)
		return
	}
	internal := []string{"-ldflags=-linkmode=internal"}
	if go127 {
		// From Go 1.27 the package links runtime/cgo whenever cgo is enabled.
		check("cgo", "1", internal, false)
		return
	}
	check("cgo", "1", nil, true)
	check("cgo-internal", "1", internal, true)
}
