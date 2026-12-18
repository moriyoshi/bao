package linuxelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"runtime"
	"strings"
	"testing"
)

// gnuPropertyNote is a .note.gnu.property section body with one
// GNU_PROPERTY_*_FEATURE_1_AND property, as gcc writes for -fcf-protection
// on x86-64 (IBT, SHSTK) or -mbranch-protection on AArch64 (BTI, PAC).
func gnuPropertyNote(kind uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 4) // namesz
	b = binary.LittleEndian.AppendUint32(b, 16)   // descsz
	b = binary.LittleEndian.AppendUint32(b, 5)    // NT_GNU_PROPERTY_TYPE_0
	b = append(b, "GNU\x00"...)
	b = binary.LittleEndian.AppendUint32(b, kind)
	b = binary.LittleEndian.AppendUint32(b, 4) // pr_datasz
	b = binary.LittleEndian.AppendUint32(b, 3) // IBT|SHSTK, or BTI|PAC
	return binary.LittleEndian.AppendUint32(b, 0)
}

func TestGNUPropertyNoteDropped(t *testing.T) {
	machines := map[string]struct {
		machine elf.Machine
		ret     []byte
		kind    uint32
	}{
		"amd64": {elf.EM_X86_64, []byte{0xf3, 0x0f, 0x1e, 0xfa, 0xc3}, 0xc0000002},                    // endbr64; ret
		"arm64": {elf.EM_AARCH64, []byte{0x5f, 0x24, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6}, 0xc0000000}, // bti c; ret
	}
	host, ok := machines[runtime.GOARCH]
	if runtime.GOOS != "linux" || !ok {
		t.Skipf("needs a linux/amd64 or linux/arm64 host sysroot, not %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	if err := ValidateSysrootTarget("/", runtime.GOARCH); err != nil {
		t.Skipf("host sysroot: %v", err)
	}
	note := gnuPropertyNote(host.kind)
	m := &image{machine: host.machine, sections: []section{
		{},
		{name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, align: 4, size: uint64(len(host.ret)), data: host.ret},
		{name: ".note.gnu.property", typ: elf.SHT_NOTE, flags: elf.SHF_ALLOC, align: 8, size: uint64(len(note)), data: note},
	}, symbols: []symbol{{}, {name: "answer", info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC), sect: 1, size: uint64(len(host.ret))}, {info: byte(elf.STB_LOCAL)<<4 | byte(elf.STT_SECTION), sect: 2}}}
	b, err := m.encode()
	if err != nil {
		t.Fatal(err)
	}
	p, err := Translate(b, "/", []string{"answer"})
	if err != nil {
		t.Fatal(err)
	}
	if p.PropertyNotes != 1 {
		t.Fatalf("dropped %d property notes, want 1", p.PropertyNotes)
	}
	for _, o := range p.Objects {
		f, err := elf.NewFile(bytes.NewReader(o))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range f.Sections {
			if s.Type == elf.SHT_NOTE || s.Flags&elf.SHF_ALLOC != 0 && s.Size == uint64(len(note)) && s.Type != elf.SHT_PROGBITS {
				t.Errorf("translated object keeps %s (%s, %d bytes)", s.Name, s.Type, s.Size)
			}
		}
	}
	// Any other allocated note is still refused.
	m.sections[2].name = ".note.other"
	if b, err = m.encode(); err != nil {
		t.Fatal(err)
	}
	if _, err := Translate(b, "/", []string{"answer"}); err == nil || !strings.Contains(err.Error(), "unsupported allocated section .note.other: SHT_NOTE") {
		t.Fatalf("an allocated .note.other: %v", err)
	}
}
