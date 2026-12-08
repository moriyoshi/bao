package toolchain

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func rawObject(linux bool) []byte {
	if linux {
		b := make([]byte, 64)
		copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
		binary.LittleEndian.PutUint16(b[16:], 1)
		binary.LittleEndian.PutUint16(b[18:], 183)
		binary.LittleEndian.PutUint32(b[20:], 1)
		binary.LittleEndian.PutUint16(b[52:], 64)
		binary.LittleEndian.PutUint16(b[58:], 64)
		return b
	}
	b := make([]byte, 32)
	binary.LittleEndian.PutUint32(b, 0xfeedfacf)
	binary.LittleEndian.PutUint32(b[4:], 0x100000c)
	binary.LittleEndian.PutUint32(b[12:], 1)
	return b
}

func TestDetectTargetAndRejectMixedArchives(t *testing.T) {
	dir := t.TempDir()
	for _, linux := range []bool{false, true} {
		path := filepath.Join(dir, fmt.Sprintf("object-%v.o", linux))
		os.WriteFile(path, rawObject(linux), 0o644)
		target, archive, err := Detect(path)
		want := "darwin/arm64"
		if linux {
			want = "linux/arm64"
		}
		if err != nil || archive || target.Name != want {
			t.Fatalf("target=%+v archive=%v err=%v", target, archive, err)
		}
	}
	archive := []byte("!<arch>\n")
	for i, linux := range []bool{false, true} {
		object := rawObject(linux)
		header := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10d`\n", fmt.Sprintf("member%d.o/", i), 0, 0, 0, "644", len(object))
		archive = append(append(archive, header...), object...)
	}
	path := filepath.Join(dir, "mixed.a")
	os.WriteFile(path, archive, 0o644)
	if _, _, err := Detect(path); err == nil || !strings.Contains(err.Error(), "mixes") {
		t.Fatalf("mixed-ABI archive accepted: %v", err)
	}
	elf := rawObject(true)
	binary.LittleEndian.PutUint16(elf[18:], 62)
	os.WriteFile(path, elf, 0o644)
	if target, archive, err := Detect(path); err != nil || archive || target.Name != "linux/amd64" {
		t.Fatalf("x86 ELF target detection: %+v %v %v", target, archive, err)
	}
	binary.LittleEndian.PutUint16(elf[18:], 243) // RISC-V remains unsupported.
	os.WriteFile(path, elf, 0o644)
	if _, _, err := Detect(path); err == nil {
		t.Fatal("unsupported ELF machine accepted")
	}
}

func TestDetectBigObjObject(t *testing.T) {
	big := make([]byte, 56)
	binary.LittleEndian.PutUint16(big[2:], 0xffff)
	binary.LittleEndian.PutUint16(big[4:], 2)
	binary.LittleEndian.PutUint16(big[6:], 0x8664)
	if _, err := detectObject(big); err == nil || !strings.Contains(err.Error(), "bigobj COFF objects are not translated") {
		t.Fatalf("detectObject = %v", err)
	}
}

func TestDetectI386ELF32(t *testing.T) {
	b := make([]byte, 52)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 1, 1, 1})
	binary.LittleEndian.PutUint16(b[16:], 1)  // ET_REL
	binary.LittleEndian.PutUint16(b[18:], 3)  // EM_386
	binary.LittleEndian.PutUint32(b[20:], 1)  // EV_CURRENT
	binary.LittleEndian.PutUint16(b[40:], 52) // e_ehsize
	binary.LittleEndian.PutUint16(b[46:], 40) // e_shentsize
	path := filepath.Join(t.TempDir(), "i386.o")
	os.WriteFile(path, b, 0o644)
	if target, archive, err := Detect(path); err != nil || archive || target.Name != "linux/386" || target.RustTriple != "i686-unknown-linux-gnu" {
		t.Fatalf("i386 ELF target detection: %+v %v %v", target, archive, err)
	}
	b[4] = 2 // an ELF64 header claiming EM_386 is not i386
	os.WriteFile(path, append(b, make([]byte, 12)...), 0o644)
	if target, _, err := Detect(path); err == nil {
		t.Fatalf("ELF64 EM_386 accepted as %s", target.Name)
	}
	// A linked i386 shared object is a whole linux/386 input; an ELF64 one
	// claiming EM_386 is refused.
	b[4] = 1
	binary.LittleEndian.PutUint16(b[16:], 3) // ET_DYN
	os.WriteFile(path, b, 0o644)
	if target, archive, err := Detect(path); err != nil || archive || target.Name != "linux/386" {
		t.Fatalf("i386 shared object detection: %+v %v %v", target, archive, err)
	}
	b64 := make([]byte, 64)
	copy(b64, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(b64[16:], 3) // ET_DYN
	binary.LittleEndian.PutUint16(b64[18:], 3) // EM_386
	binary.LittleEndian.PutUint32(b64[20:], 1) // EV_CURRENT
	binary.LittleEndian.PutUint16(b64[52:], 64)
	binary.LittleEndian.PutUint16(b64[58:], 64)
	os.WriteFile(path, b64, 0o644)
	if _, _, err := Detect(path); err == nil || !strings.Contains(err.Error(), "ELF32 for i386") {
		t.Fatalf("ELF64 EM_386 shared object: %v", err)
	}
	if DefaultLinker(Target{Name: "linux/386"}) != "i686-linux-gnu-ld" && runtime.GOARCH != "386" {
		t.Fatal("linux/386 cross linker")
	}
}
