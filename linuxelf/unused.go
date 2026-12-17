package linuxelf

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

// shfGNURetain is SHF_GNU_RETAIN: the section must survive --gc-sections.
const shfGNURetain = elf.SectionFlag(0x200000)

// frameEntry is one CIE or FDE of an .eh_frame section.
type frameEntry struct {
	start, end uint64
	cie        int // entry index of an FDE's CIE; -1 for a CIE
	relocs     []int
}

type frameTable struct {
	entries []frameEntry
	live    []bool
	// pinned keeps the whole section: it could not be parsed, or something
	// other than its own entries refers to it.
	pinned bool
}

// dropUnusedSections removes the allocated sections of a relocatable image
// that nothing reaches from roots, as ld --gc-sections does, so that Go's
// linker, which keeps whatever a kept section refers to, can drop them too.
//
// Roots are the sections defining a name in roots, initializer and finalizer
// tables, notes, SHF_GNU_RETAIN sections and sections of types Bao does not
// otherwise translate. A relocation from a live section makes its target live.
// .eh_frame is not a root: an FDE is live when the section it describes is,
// and keeps its CIE and what both refer to, such as an LSDA in
// .gcc_except_table or a personality routine. The FDEs of dropped sections are
// removed. Symbols defined in dropped sections become null section symbols, so
// symbol indices stay valid.
//
// It returns the number of sections dropped and their total size.
func dropUnusedSections(m *image, roots map[string]bool) (int, uint64) {
	n := len(m.sections)
	live := make([]bool, n)
	defs := map[string]uint16{}
	for _, s := range m.symbols {
		if s.sect != 0 && s.sect < uint16(elf.SHN_LORESERVE) && s.name != "" && elf.ST_BIND(s.info) != elf.STB_LOCAL {
			defs[s.name] = s.sect
		}
	}
	frames := map[uint16]*frameTable{}
	for i, s := range m.sections {
		if s.flags&elf.SHF_ALLOC != 0 && s.name == ".eh_frame" {
			frames[uint16(i)] = parseFrameTable(s)
		}
	}
	var work []uint16
	mark := func(i uint16) {
		if int(i) < n && !live[i] {
			live[i] = true
			work = append(work, i)
		}
	}
	target := func(sym uint32) (uint16, bool) {
		s := m.symbols[sym]
		if s.sect != 0 && s.sect < uint16(elf.SHN_LORESERVE) {
			return s.sect, true
		}
		if s.sect == 0 && s.name != "" {
			d, ok := defs[s.name]
			return d, ok
		}
		return 0, false
	}
	var liveEntry func(self uint16, f *frameTable, e int)
	liveEntry = func(self uint16, f *frameTable, e int) {
		if f.live[e] {
			return
		}
		f.live[e] = true
		for _, ri := range f.entries[e].relocs {
			// loong64 may pair a relocation against the function with one
			// against a label in the table itself.
			if t, ok := target(m.sections[self].relocs[ri].sym); ok && t != self {
				mark(t)
			}
		}
		if c := f.entries[e].cie; c >= 0 {
			liveEntry(self, f, c)
		}
	}
	// owned lists, per section, the FDEs that describe code in it.
	type fde struct {
		self uint16
		e    int
	}
	owned := map[uint16][]fde{}
	var unowned []fde
	for self, f := range frames {
		if f.pinned {
			continue
		}
		for e, en := range f.entries {
			if en.cie < 0 {
				continue
			}
			owner, found := uint16(0), false
			for _, ri := range en.relocs {
				r := m.sections[self].relocs[ri]
				if r.off != en.start+8 {
					continue
				}
				if t, ok := target(r.sym); ok && t != self {
					owner, found = t, true
					break
				}
			}
			if found {
				owned[owner] = append(owned[owner], fde{self, e})
			} else {
				unowned = append(unowned, fde{self, e})
			}
		}
	}
	for i, s := range m.sections {
		if s.flags&elf.SHF_ALLOC == 0 {
			continue
		}
		if _, ok := frames[uint16(i)]; ok {
			continue
		}
		if s.typ != elf.SHT_PROGBITS && s.typ != elf.SHT_NOBITS || s.flags&shfGNURetain != 0 ||
			s.name == ".init" || s.name == ".fini" || strings.HasPrefix(s.name, ".ctors") || strings.HasPrefix(s.name, ".dtors") ||
			strings.HasPrefix(s.name, ".init_array") || strings.HasPrefix(s.name, ".fini_array") || strings.HasPrefix(s.name, ".preinit_array") {
			mark(uint16(i))
		}
	}
	for name := range roots {
		if d, ok := defs[name]; ok {
			mark(d)
		}
	}
	for _, o := range unowned {
		liveEntry(o.self, frames[o.self], o.e)
	}
	for self, f := range frames {
		// A table that could not be parsed is kept whole, with everything
		// it refers to.
		if f.live == nil {
			mark(self)
		}
	}
	for len(work) > 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		if f, ok := frames[i]; ok && f.live != nil {
			// Something refers to the table itself, so offsets in it must
			// not move: keep every entry.
			f.pinned = true
			for e := range f.entries {
				liveEntry(i, f, e)
			}
			continue
		}
		for _, r := range m.sections[i].relocs {
			if t, ok := target(r.sym); ok {
				mark(t)
			}
		}
		for _, o := range owned[i] {
			liveEntry(o.self, frames[o.self], o.e)
		}
	}
	count, size := 0, uint64(0)
	for i := range m.sections {
		s := &m.sections[i]
		if s.flags&elf.SHF_ALLOC == 0 || live[i] {
			continue
		}
		if f, ok := frames[uint16(i)]; ok && f.live != nil {
			if place, kept := f.rewrite(s); kept {
				// Symbols in the table, such as AArch64 $d mapping
				// symbols, move with their entry or go with it.
				for j := range m.symbols {
					sym := &m.symbols[j]
					if sym.sect != uint16(i) || elf.ST_TYPE(sym.info) == elf.STT_SECTION {
						continue
					}
					if v, ok := place(sym.value); ok {
						sym.value = v
					} else {
						*sym = symbol{info: byte(elf.STB_LOCAL)<<4 | byte(elf.STT_SECTION), sect: uint16(i)}
					}
				}
				continue
			}
		}
		count++
		size += s.size
		*s = section{name: fmt.Sprintf(".bao.unused.%d", i), typ: elf.SHT_PROGBITS, align: 1}
		for j := range m.symbols {
			if m.symbols[j].sect == uint16(i) {
				m.symbols[j] = symbol{info: byte(elf.STB_LOCAL)<<4 | byte(elf.STT_SECTION), sect: uint16(i)}
			}
		}
	}
	return count, size
}

// parseFrameTable splits s into CIEs and FDEs and assigns each relocation to
// its entry. A table it cannot follow is pinned.
func parseFrameTable(s section) *frameTable {
	f := &frameTable{}
	b := s.data
	at := map[uint64]int{}
	for off := uint64(0); off < uint64(len(b)); {
		if uint64(len(b))-off < 4 {
			f.pinned = true
			return f
		}
		n := uint64(binary.LittleEndian.Uint32(b[off:]))
		if n == 0 {
			break
		}
		if n < 4 || n == 0xffffffff || n > uint64(len(b))-off-4 {
			f.pinned = true
			return f
		}
		e := frameEntry{start: off, end: off + 4 + n, cie: -1}
		if id := uint64(binary.LittleEndian.Uint32(b[off+4:])); id != 0 {
			c, ok := at[off+4-id]
			if id > off+4 || !ok || f.entries[c].cie >= 0 {
				f.pinned = true
				return f
			}
			e.cie = c
		}
		at[off] = len(f.entries)
		f.entries = append(f.entries, e)
		off = e.end
	}
	for ri, r := range s.relocs {
		e := sort.Search(len(f.entries), func(i int) bool { return f.entries[i].end > r.off })
		if e == len(f.entries) || r.off < f.entries[e].start {
			f.pinned = true
			return f
		}
		f.entries[e].relocs = append(f.entries[e].relocs, ri)
	}
	f.live = make([]bool, len(f.entries))
	return f
}

// rewrite keeps only live entries of s, pointing each FDE at its CIE's new
// offset. It reports whether any entry is left, and returns where an offset
// in the old table is now: in a kept entry, or at the old table's end.
func (f *frameTable) rewrite(s *section) (func(uint64) (uint64, bool), bool) {
	var out []byte
	var relocs []reloc
	moved := make([]uint64, len(f.entries))
	for e, en := range f.entries {
		if !f.live[e] {
			continue
		}
		off := uint64(len(out))
		moved[e] = off
		out = append(out, s.data[en.start:en.end]...)
		if en.cie >= 0 {
			binary.LittleEndian.PutUint32(out[off+4:], uint32(off+4-moved[en.cie]))
		}
		for _, ri := range en.relocs {
			r := s.relocs[ri]
			r.off = r.off - en.start + off
			relocs = append(relocs, r)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	// Keep a terminator after the last entry, and with it any symbol there.
	last := f.entries[len(f.entries)-1].end
	kept := uint64(len(out))
	out = append(out, s.data[last:]...)
	place := func(off uint64) (uint64, bool) {
		if off >= last {
			return off - last + kept, true
		}
		e := sort.Search(len(f.entries), func(i int) bool { return f.entries[i].end > off })
		if !f.live[e] {
			return 0, false
		}
		return off - f.entries[e].start + moved[e], true
	}
	s.data, s.size, s.relocs = out, uint64(len(out)), relocs
	return place, true
}
