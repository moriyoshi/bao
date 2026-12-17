package linuxelf

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"testing"
)

// manyTextSections returns an AArch64 image with n four-byte text sections,
// each defining a global function g<i>, and a .data.rel.ro table with one
// pointer to each: odd entries against the function, even ones against its
// section symbol with an addend of 2.
func manyTextSections(n int) *image {
	m := &image{machine: elf.EM_AARCH64, sections: []section{{}}, symbols: []symbol{{}}}
	table := section{name: ".data.rel.ro.tab", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_WRITE, align: 8, size: uint64(8 * n), data: make([]byte, 8*n)}
	for i := 0; i < n; i++ {
		sect := m.addSection(section{name: fmt.Sprintf(".text.g%d", i), typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, align: 4, size: 4, data: []byte{0xc0, 0x03, 0x5f, 0xd6}})
		fn := uint32(len(m.symbols))
		m.symbols = append(m.symbols,
			symbol{name: fmt.Sprintf("g%d", i), info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC), sect: sect, size: 4},
			symbol{info: byte(elf.STB_LOCAL)<<4 | byte(elf.STT_SECTION), sect: sect})
		r := reloc{off: uint64(8 * i), sym: fn, typ: elf.R_AARCH64_ABS64}
		if i%2 == 0 {
			r.sym, r.add = fn+1, 2
		}
		table.relocs = append(table.relocs, r)
	}
	m.addSection(table)
	return m
}

func TestExtendedSectionNumbering(t *testing.T) {
	const n = 66000
	m := manyTextSections(n)
	// A reserved index before the extended ones must not shift the
	// SHT_SYMTAB_SHNDX entries after it.
	m.symbols = append(m.symbols[:1], append([]symbol{{name: "abs", info: byte(elf.STB_LOCAL)<<4 | byte(elf.STT_NOTYPE), sect: shnAbs, value: 7}}, m.symbols[1:]...)...)
	for i := range m.sections[n+1].relocs {
		m.sections[n+1].relocs[i].sym++
	}
	b, err := m.encode()
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	// Ours, plus .symtab, .strtab, .symtab_shndx, one .rela and .shstrtab.
	if len(f.Sections) != n+2+5 {
		t.Fatalf("debug/elf reads %d sections, want %d", len(f.Sections), n+2+5)
	}
	again, err := parse(b)
	if err != nil {
		t.Fatal(err)
	}
	var last symbol
	for _, s := range again.symbols {
		if s.name == fmt.Sprintf("g%d", n-1) {
			last = s
		}
	}
	if last.name != fmt.Sprintf("g%d", n-1) || last.sect != n || again.sections[last.sect].name != fmt.Sprintf(".text.g%d", n-1) {
		t.Fatalf("last function %q in section %d (%q)", last.name, last.sect, again.sections[last.sect].name)
	}
	if again.symbols[1].name != "abs" || again.symbols[1].sect != shnAbs {
		t.Fatalf("first symbol %+v", again.symbols[1])
	}
	if got := len(again.sections[n+1].relocs); got != n {
		t.Fatalf("table has %d relocations, want %d", got, n)
	}
}

func TestReduceSectionsMerges(t *testing.T) {
	const n = 66000
	m := manyTextSections(n)
	merged, err := reduceSections(m)
	if err != nil {
		t.Fatal(err)
	}
	if merged != n-1 || outputSections(m) > SectionLimit {
		t.Fatalf("merged %d, %d sections left", merged, outputSections(m))
	}
	text, table := m.sections[1], m.sections[2]
	// Every function keeps Go's 16-byte AArch64 function spacing.
	if text.name != ".text" || text.size != 16*(n-1)+4 || text.align != 16 || table.name != ".data.rel.ro.tab" {
		t.Fatalf("text %q size %d align %d; table %q", text.name, text.size, text.align, table.name)
	}
	for _, i := range []int{0, 1, 2, n - 1} {
		r := table.relocs[i]
		s := m.symbols[r.sym]
		if i%2 == 1 {
			if s.name != fmt.Sprintf("g%d", i) || s.sect != 1 || s.value != uint64(16*i) || r.add != 0 {
				t.Fatalf("entry %d: %q in %d at %d, addend %d", i, s.name, s.sect, s.value, r.add)
			}
			continue
		}
		// Go ignores a section symbol's value, so the offset moves into
		// the addend of a relocation against the merged section's symbol.
		if elf.ST_TYPE(s.info) != elf.STT_SECTION || s.sect != 1 || s.value != 0 || r.add != int64(16*i+2) {
			t.Fatalf("entry %d: section symbol in %d at %d, addend %d", i, s.sect, s.value, r.add)
		}
	}
	if _, err := m.encode(); err != nil {
		t.Fatal(err)
	}
}

func TestReduceSectionsCompactsFirst(t *testing.T) {
	const n = 66000
	m := manyTextSections(n)
	m.sections[len(m.sections)-1].relocs = nil
	roots := map[string]bool{"g7": true}
	if dropped, _ := dropUnusedSections(m, roots); dropped != n {
		t.Fatalf("dropped %d sections, want %d", dropped, n)
	}
	merged, err := reduceSections(m)
	if err != nil || merged != 0 {
		t.Fatalf("merged %d: %v", merged, err)
	}
	if len(m.sections) != 2 || m.sections[1].name != ".text.g7" {
		t.Fatalf("%d sections left, first %q", len(m.sections), m.sections[1].name)
	}
	for _, s := range m.symbols {
		if s.name == "g7" && s.sect != 1 {
			t.Fatalf("g7 in section %d", s.sect)
		}
	}
}

func TestReduceSectionsLimit(t *testing.T) {
	m := &image{machine: elf.EM_AARCH64, sections: []section{{}}, symbols: []symbol{{}}}
	for i := 0; i < 66000; i++ {
		m.addSection(section{name: fmt.Sprintf(".bao_test.%d", i), typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, align: 1, size: 1, data: []byte{0}})
	}
	_, err := reduceSections(m)
	var limit *SectionLimitError
	if !errors.As(err, &limit) || limit.Input != 66001 || limit.Output != 66004 {
		t.Fatalf("error %v", err)
	}
}
