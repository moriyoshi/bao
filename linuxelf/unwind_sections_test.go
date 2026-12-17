package linuxelf

import (
	"debug/elf"
	"runtime"
	"testing"
)

// After ld -r without an .eh_frame rule, an object can keep two .eh_frame
// sections, such as LLVM's SHT_X86_64_UNWIND one from Rust beside GCC's
// PROGBITS one from libgcc_eh. Each needs its own table symbol: one name for
// both made Go's ELF loader stop with "duplicate symbol reference".
func TestTwoUnwindSectionsInOneObject(t *testing.T) {
	machines := map[string]struct {
		machine elf.Machine
		ret     []byte
		ra      byte
		pcrel   elf.R_AARCH64
	}{
		"amd64": {elf.EM_X86_64, []byte{0xc3}, 16, elf.R_AARCH64(elf.R_X86_64_PC32)},
		"arm64": {elf.EM_AARCH64, []byte{0xc0, 0x03, 0x5f, 0xd6}, 30, elf.R_AARCH64_PREL32},
	}
	host, ok := machines[runtime.GOARCH]
	if runtime.GOOS != "linux" || !ok {
		t.Skipf("needs a linux/amd64 or linux/arm64 host sysroot, not %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	if err := ValidateSysrootTarget("/", runtime.GOARCH); err != nil {
		t.Skipf("host sysroot: %v", err)
	}
	// A CIE and an FDE for answer, and no terminator; translation appends
	// one. A table without an FDE for kept code would be dropped.
	frames := testFrames(host.ra, uint64(len(host.ret)))
	fde := []reloc{{off: testFDEPCBegin, sym: 1, typ: host.pcrel}}
	first := elf.SHT_PROGBITS
	if host.machine == elf.EM_X86_64 {
		first = elf.SectionType(0x70000001) // SHT_X86_64_UNWIND
	}
	m := &image{machine: host.machine, sections: []section{
		{},
		{name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, align: 4, size: uint64(len(host.ret)), data: host.ret},
		{name: ".eh_frame", typ: first, flags: elf.SHF_ALLOC, align: 8, size: uint64(len(frames)), data: frames, relocs: fde},
		{name: ".eh_frame", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, align: 8, size: uint64(len(frames)), data: frames, relocs: fde},
	}, symbols: []symbol{{}, {name: "answer", info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC), sect: 1, size: uint64(len(host.ret))}}}
	b, err := m.encode()
	if err != nil {
		t.Fatal(err)
	}
	p, err := Translate(b, "/", []string{"answer"})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, name := range p.Unwind {
		if seen[name] {
			t.Fatalf("unwind table symbol %s registered twice: %v", name, p.Unwind)
		}
		seen[name] = true
	}
	// Both input sections, plus whatever the bundled runtime image adds.
	if !seen[p.Namespace+"unwind_0_2"] || !seen[p.Namespace+"unwind_0_3"] {
		t.Fatalf("input unwind tables %v, want %sunwind_0_2 and %sunwind_0_3", p.Unwind, p.Namespace, p.Namespace)
	}
}
