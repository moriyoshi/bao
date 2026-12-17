package linuxelf

import (
	"debug/elf"
	"fmt"
	"strings"
)

// SectionLimit is the most sections a translated object may have. Go's ELF
// loader (cmd/link/internal/loadelf) reads e_shnum as written and does not
// support extended section numbering, so an object needs fewer than
// SHN_LORESERVE sections.
const SectionLimit = int(elf.SHN_LORESERVE) - 1

// sectionMargin leaves room for sections that translation adds after
// reduceSections, such as .bss.bao.common.
const sectionMargin = 64

// SectionLimitError reports an image that still has too many sections after
// unused sections were dropped and the rest merged.
type SectionLimitError struct {
	Input, Output int
}

func (e *SectionLimitError) Error() string {
	return fmt.Sprintf("the translated object would have %d ELF sections (the input had %d), but Go's ELF loader reads at most %d: merge sections with an ld -r script before Bao", e.Output, e.Input, SectionLimit)
}

// outputSections is how many sections encode writes for m: m's own, minus
// none, plus .symtab, .strtab, .shstrtab and one .rela per allocated section
// with relocations.
func outputSections(m *image) int {
	n := len(m.sections) + 3
	for _, s := range m.sections {
		if s.flags&elf.SHF_ALLOC != 0 && len(s.relocs) != 0 {
			n++
		}
	}
	return n
}

// discarded reports a section that encode would replace by an empty
// placeholder or that dropUnusedSections emptied.
func discarded(s section) bool {
	switch s.typ {
	case elf.SHT_REL, elf.SHT_RELA, elf.SHT_SYMTAB, elf.SHT_STRTAB, elf.SHT_GROUP, elf.SHT_SYMTAB_SHNDX:
		return true
	}
	return s.unused
}

// reduceSections brings an image with too many sections for Go's ELF loader
// under SectionLimit. It first removes the sections encode would only keep as
// placeholders (relocation and symbol tables, groups and sections
// dropUnusedSections emptied), and then, if that is not enough, merges
// allocated sections of the same kind as a linker script would:
// .text.* into .text, .rodata.* into .rodata, and so on. It returns how many
// sections merging removed.
func reduceSections(m *image) (int, error) {
	input := len(m.sections)
	if outputSections(m) <= SectionLimit-sectionMargin {
		return 0, nil
	}
	remove := make([]bool, len(m.sections))
	for i, s := range m.sections {
		remove[i] = i != 0 && discarded(s)
	}
	compactSections(m, remove)
	merged := 0
	if outputSections(m) > SectionLimit-sectionMargin {
		merged = mergeSections(m)
	}
	if n := outputSections(m); n > SectionLimit-sectionMargin {
		return merged, &SectionLimitError{Input: input, Output: n}
	}
	return merged, nil
}

// compactSections deletes the sections marked in remove and renumbers the
// rest. Symbols in a deleted section become null section symbols; nothing
// kept may refer to them.
func compactSections(m *image, remove []bool) {
	index := make([]uint32, len(m.sections))
	var kept []section
	for i, s := range m.sections {
		if remove[i] {
			continue
		}
		index[i] = uint32(len(kept))
		kept = append(kept, s)
	}
	remap := func(v uint32) uint32 {
		if v != 0 && int(v) < len(index) && !remove[v] {
			return index[v]
		}
		return 0
	}
	for i := range kept {
		s := &kept[i]
		s.link = remap(s.link)
		if s.flags&elf.SHF_INFO_LINK != 0 {
			s.info = remap(s.info)
		}
	}
	for i := range m.symbols {
		s := &m.symbols[i]
		if s.sect == 0 || s.sect >= shnLoReserve || int(s.sect) >= len(index) {
			continue
		}
		if remove[s.sect] {
			*s = symbol{info: byte(elf.STB_LOCAL)<<4 | byte(elf.STT_SECTION)}
			continue
		}
		s.sect = index[s.sect]
	}
	m.sections = kept
}

// mergeClasses names the sections mergeSections combines: each prefix, alone
// or followed by a dot and a suffix. .data.rel.ro comes before .data.
var mergeClasses = []string{".text", ".rodata", ".data.rel.ro", ".data", ".bss", ".tdata", ".tbss", ".gcc_except_table"}

// goFuncAlign is cmd/link's funcAlign for the image's architecture.
func goFuncAlign(m *image) uint64 {
	if m.effectiveMachine() == elf.EM_X86_64 {
		return 32
	}
	return 16
}

func mergeClass(name string) string {
	for _, c := range mergeClasses {
		if name == c || strings.HasPrefix(name, c+".") {
			return c
		}
	}
	return ""
}

// mergeSections concatenates allocated PROGBITS and NOBITS sections of one
// class, type and set of flags into the first of them, each at its own
// alignment. Symbols in a merged section move with it, and a relocation
// against a merged section's section symbol is redirected to the combined
// section with its offset added, because Go's loader ignores the value of a
// section symbol. Unwind tables, initializer arrays and other sections are
// left alone. It returns how many sections it removed.
func mergeSections(m *image) int {
	type key struct {
		class string
		typ   elf.SectionType
		flags elf.SectionFlag
	}
	const ignored = elf.SHF_MERGE | elf.SHF_STRINGS | elf.SHF_GROUP | shfGNURetain
	into := make([]uint32, len(m.sections)) // 0: not merged into another
	base := make([]uint64, len(m.sections))
	first := map[key]uint32{}
	for i, s := range m.sections {
		class := mergeClass(s.name)
		if i == 0 || class == "" || s.flags&elf.SHF_ALLOC == 0 || s.flags&elf.SHF_LINK_ORDER != 0 || s.typ != elf.SHT_PROGBITS && s.typ != elf.SHT_NOBITS {
			continue
		}
		k := key{class, s.typ, s.flags &^ ignored}
		f, ok := first[k]
		if !ok {
			first[k] = uint32(i)
			continue
		}
		t := &m.sections[f]
		align := s.align
		if s.flags&elf.SHF_EXECINSTR != 0 {
			// Go's linker aligns each host-object text section to its
			// function alignment; merged code keeps that spacing, so the
			// findfunc table sees what it would have without merging.
			align = max(align, goFuncAlign(m))
			t.align = max(t.align, goFuncAlign(m))
		}
		off := (t.size + align - 1) &^ (align - 1)
		if t.typ != elf.SHT_NOBITS {
			t.data = append(t.data, make([]byte, off-t.size)...)
			t.data = append(t.data, s.data...)
		}
		for _, r := range s.relocs {
			r.off += off
			t.relocs = append(t.relocs, r)
		}
		t.size = off + s.size
		t.align = max(t.align, align)
		t.name, t.entsize = class, 0
		t.flags &^= ignored
		into[i], base[i] = f, off
	}
	// A section symbol of each combined section, for redirected relocations.
	sectionSymbol := map[uint32]uint32{}
	for i, s := range m.symbols {
		if elf.ST_TYPE(s.info) == elf.STT_SECTION && s.sect != 0 && s.sect < shnLoReserve && into[s.sect] == 0 {
			if _, ok := sectionSymbol[s.sect]; !ok {
				sectionSymbol[s.sect] = uint32(i)
			}
		}
	}
	redirect := make(map[uint32]uint32) // a merged section's section symbol: its target's
	for i := range m.symbols {
		s := &m.symbols[i]
		if s.sect == 0 || s.sect >= shnLoReserve || into[s.sect] == 0 {
			continue
		}
		f := into[s.sect]
		if elf.ST_TYPE(s.info) == elf.STT_SECTION {
			to, ok := sectionSymbol[f]
			if !ok {
				to = m.addSymbol("", f, 0, 0)
				m.symbols[to].info = byte(elf.STB_LOCAL)<<4 | byte(elf.STT_SECTION)
				sectionSymbol[f] = to
				s = &m.symbols[i]
			}
			redirect[uint32(i)] = to
			continue
		}
		s.value += base[s.sect]
		s.sect = f
	}
	for i := range m.sections {
		for j := range m.sections[i].relocs {
			r := &m.sections[i].relocs[j]
			if to, ok := redirect[r.sym]; ok {
				r.add += int64(base[m.symbols[r.sym].sect])
				r.sym = to
			}
		}
	}
	remove := make([]bool, len(m.sections))
	merged := 0
	for i := range m.sections {
		if into[i] != 0 {
			remove[i] = true
			merged++
		}
	}
	// The merged sections' own section symbols are no longer referenced.
	for from := range redirect {
		m.symbols[from] = symbol{info: byte(elf.STB_LOCAL)<<4 | byte(elf.STT_SECTION)}
	}
	compactSections(m, remove)
	return merged
}
