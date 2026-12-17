package linuxelf

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// testFrames lays out an .eh_frame body: one 20-byte CIE (augmentation "zR",
// pc-relative sdata4 pointers, return address in column ra) and one 20-byte
// FDE per range. The FDEs' pc_begin fields, at testFDEPCBegin plus 20 per FDE,
// are left for relocations.
func testFrames(ra byte, ranges ...uint64) []byte {
	b := []byte{16, 0, 0, 0, 0, 0, 0, 0, 1, 'z', 'R', 0, 1, 0x78, ra, 1, 0x1b, 0, 0, 0}
	for _, r := range ranges {
		off := len(b)
		fde := make([]byte, 20)
		binary.LittleEndian.PutUint32(fde, 16)
		binary.LittleEndian.PutUint32(fde[4:], uint32(off+4))
		binary.LittleEndian.PutUint32(fde[12:], uint32(r))
		b = append(b, fde...)
	}
	return b
}

const testFDEPCBegin = 20 + 8

func TestDropUnusedSections(t *testing.T) {
	text := elf.SHF_ALLOC | elf.SHF_EXECINSTR
	global := func(name string, sect uint32) symbol {
		return symbol{name: name, info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC), sect: sect, size: 4}
	}
	sectionSym := func(i uint32) symbol { return symbol{info: byte(elf.STB_LOCAL)<<4 | byte(elf.STT_SECTION), sect: i} }
	mapping := func(off uint64) symbol {
		return symbol{name: "$d", info: byte(elf.STB_LOCAL)<<4 | byte(elf.STT_NOTYPE), sect: 6, value: off}
	}
	pcrel := elf.R_AARCH64_PREL32
	build := func() *image {
		return &image{machine: elf.EM_AARCH64, sections: []section{
			{},
			{name: ".text.add", typ: elf.SHT_PROGBITS, flags: text, align: 4, size: 4, data: make([]byte, 4), relocs: []reloc{{off: 0, sym: 9, typ: elf.R_AARCH64_CALL26}}},
			{name: ".text.unused", typ: elf.SHT_PROGBITS, flags: text, align: 4, size: 4, data: make([]byte, 4), relocs: []reloc{{off: 0, sym: 10, typ: elf.R_AARCH64_ADR_PREL_PG_HI21}}},
			{name: ".text.ctor", typ: elf.SHT_PROGBITS, flags: text, align: 4, size: 4, data: make([]byte, 4)},
			{name: ".init_array", typ: elf.SHT_INIT_ARRAY, flags: elf.SHF_ALLOC | elf.SHF_WRITE, align: 8, size: 8, data: make([]byte, 8), relocs: []reloc{{off: 0, sym: 3, typ: elf.R_AARCH64_ABS64}}},
			{name: ".gcc_except_table.unused", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, align: 4, size: 8, data: make([]byte, 8)},
			// The FDEs of add, unused and ctor, in that order; unused's
			// has an LSDA.
			{name: ".eh_frame", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, align: 8, size: 80, data: testFrames(30, 4, 4, 4), relocs: []reloc{
				{off: testFDEPCBegin, sym: 6, typ: pcrel},
				{off: testFDEPCBegin + 20, sym: 7, typ: pcrel},
				{off: testFDEPCBegin + 28, sym: 8, typ: pcrel},
				{off: testFDEPCBegin + 40, sym: 3, typ: pcrel},
			}},
			{name: ".rodata.used", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, align: 8, size: 8, data: make([]byte, 8)},
			{name: ".rodata.unused", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, align: 8, size: 8, data: make([]byte, 8)},
			{name: ".comment", typ: elf.SHT_PROGBITS, size: 4, data: make([]byte, 4)},
		}, symbols: []symbol{
			{},
			global("add", 1), global("unused", 2), sectionSym(3), sectionSym(4), sectionSym(5),
			global("add", 1), global("unused", 2), sectionSym(5),
			// add calls helper_hook, which the input defines; unused
			// refers to .rodata.unused.
			{name: "helper_hook", info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_NOTYPE)},
			sectionSym(8),
			global("helper_hook", 7),
			// AArch64 GCC marks the table's entries with $d: at the CIE,
			// unused's FDE and ctor's FDE.
			mapping(0), mapping(40), mapping(60),
		}}
	}
	t.Run("from exports", func(t *testing.T) {
		m := build()
		n, size := dropUnusedSections(m, map[string]bool{"add": true})
		var names []string
		for _, s := range m.sections {
			if s.flags&elf.SHF_ALLOC != 0 {
				names = append(names, s.name)
			}
		}
		if n != 3 || size != 20 {
			t.Fatalf("dropped %d sections of %d bytes, want 3 of 20; kept %v", n, size, names)
		}
		want := []string{".text.add", ".text.ctor", ".init_array", ".eh_frame", ".rodata.used"}
		if len(names) != len(want) {
			t.Fatalf("kept %v, want %v", names, want)
		}
		for i := range want {
			if names[i] != want[i] {
				t.Fatalf("kept %v, want %v", names, want)
			}
		}
		if m.sections[9].name != ".comment" {
			t.Fatalf("a non-allocated section was dropped: %q", m.sections[9].name)
		}
		for i, s := range m.symbols {
			if s.name == "unused" || s.sect == 2 && elf.ST_TYPE(s.info) != elf.STT_SECTION {
				t.Fatalf("symbol %d still names dropped code: %+v", i, s)
			}
		}
		// The CIE, then add's FDE, then ctor's, pointing back at the CIE.
		f := m.sections[6]
		if len(f.data) != 60 || f.size != 60 {
			t.Fatalf(".eh_frame is %d bytes, want 60", len(f.data))
		}
		if got := binary.LittleEndian.Uint32(f.data[44:]); got != 44 {
			t.Fatalf("ctor's FDE points %d bytes back for its CIE, want 44", got)
		}
		var marks []string
		for _, s := range m.symbols[12:] {
			marks = append(marks, fmt.Sprintf("%q@%d", s.name, s.value))
		}
		if got := strings.Join(marks, " "); got != `"$d"@0 ""@0 "$d"@40` {
			t.Fatalf("symbols in .eh_frame %s, want the CIE's and ctor's FDE's $d at 0 and 40", got)
		}
		if len(f.relocs) != 2 || f.relocs[0].off != testFDEPCBegin || f.relocs[0].sym != 6 || f.relocs[1].off != testFDEPCBegin+20 || f.relocs[1].sym != 3 {
			t.Fatalf(".eh_frame relocations %+v", f.relocs)
		}
	})
	t.Run("roots by name", func(t *testing.T) {
		m := build()
		// Bao's runtime referring to unused keeps it and its LSDA.
		if n, _ := dropUnusedSections(m, map[string]bool{"add": true, "unused": true}); n != 0 {
			t.Fatalf("dropped %d sections", n)
		}
		if len(m.sections[6].data) != 80 {
			t.Fatalf(".eh_frame lost entries: %d bytes", len(m.sections[6].data))
		}
	})
	t.Run("table referred to", func(t *testing.T) {
		m := build()
		// Code that refers to .eh_frame itself keeps the table whole, and
		// with it every function it describes.
		m.symbols = append(m.symbols, sectionSym(6))
		m.sections[1].relocs = append(m.sections[1].relocs, reloc{off: 0, sym: uint32(len(m.symbols) - 1), typ: elf.R_AARCH64_ABS64})
		n, _ := dropUnusedSections(m, map[string]bool{"add": true})
		if n != 0 || len(m.sections[6].data) != 80 {
			t.Fatalf("dropped %d sections; .eh_frame %d bytes", n, len(m.sections[6].data))
		}
	})
}
