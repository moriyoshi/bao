package translate

import (
	"debug/macho"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

const (
	mhSubsectionsViaSymbols = 0x2000
	nNoDeadStrip            = 0x20
	nAltEntry               = 0x200
	sAttrNoDeadStrip        = 0x10000000
	sAttrLiveSupport        = 0x08000000
)

// How dropUnusedAtoms treats a section.
const (
	unitInert   = iota // not loaded (__DWARF, __LLVM): neither kept nor followed
	unitWhole          // one atom, always kept
	unitAtoms          // split at symbols, as ld64 does with subsections
	unitFrames         // __eh_frame: CIEs and FDEs
	unitCompact        // __LD,__compact_unwind: 32-byte records
)

type atomUnits struct {
	kind   int
	starts []uint64 // section offsets where atoms begin; starts[0] == 0
	live   []bool
	moved  []uint64 // new offset of each live atom
	size   uint64   // new section size
	owner  []int    // frames and compact records: owning reference, or -1
	cie    []int    // frames: the CIE atom of an FDE atom, or -1
	tail   int      // frames: the atom after the last entry, or -1
}

// atomRef is one relocation of a section, with an ADDEND before it (arm64) or
// the UNSIGNED after a SUBTRACTOR.
type atomRef struct {
	first, last int // relocation indices
	site        uint64
	subtractor  bool
	sym, from   int    // the named symbol (or a subtractor's minuend) and its subtrahend; -1 for none
	sect        int    // section of target, or -1 (undefined symbol, GOT, TLV)
	target      uint64 // offset of the address the reference resolves to, in sect
	adjust      int64  // amd64 SIGNED_1/2/4: bytes between the field's end and the instruction's end
	byAddress   bool   // the reference is a section offset, not a symbol (non-extern)
	got         bool   // the reference is to the symbol itself (GOT, TLV, POINTER_TO_GOT)
}

// UnusedAtoms reports what dropUnusedAtoms removed.
type UnusedAtoms struct {
	Atoms         int    `json:"unused_atoms_dropped"`
	Bytes         uint64 `json:"unused_bytes_dropped"`
	UnwindRecords int    `json:"unused_unwind_records_dropped"`
	// Skipped says why nothing was collected.
	Skipped string `json:"unused_collection_skipped,omitempty"`
}

// dropUnusedAtoms removes the code and data of a combined relocatable image
// that nothing reaches from roots, as ld64's -dead_strip does, so that Go's
// linker never sees them. It needs MH_SUBSECTIONS_VIA_SYMBOLS: each symbol,
// other than an alt entry, starts an atom that the compiler guarantees can
// move on its own.
//
// Roots are the atoms defining a name in roots, N_NO_DEAD_STRIP symbols, and
// every allocated section that is not ordinary code or data (initializer
// tables, TLS, literals) or that a section$start/end symbol names: those are
// kept whole. A relocation from a live atom makes its target live: the atom
// of the symbol it names and, when an offset leads elsewhere, the atom at that
// address. An __eh_frame FDE and a __compact_unwind record are live with the
// function they describe, and keep what they refer to (LSDA, personality).
//
// Live atoms move down within their section, keeping their offset modulo the
// section alignment; unwind entries are packed. A reference whose offset
// leads outside its symbol's atom (a section-start symbol plus an offset) is
// re-pointed at the target's new address; a SUBTRACTOR difference keeps its
// addend, as ld64 does. Symbols in dropped atoms are removed. Sections keep
// their indices and addresses.
func (m *objectImage) dropUnusedAtoms(roots map[string]bool) (UnusedAtoms, error) {
	var result UnusedAtoms
	if m.flags&mhSubsectionsViaSymbols == 0 {
		result.Skipped = "input lacks MH_SUBSECTIONS_VIA_SYMBOLS"
		return result, nil
	}
	pinned := map[int]bool{}
	for _, s := range m.symbols {
		parts := strings.Split(s.Name, "$")
		if s.Sect == 0 && len(parts) == 4 && parts[0] == "section" {
			for i, t := range m.sections {
				if t.seg == parts[2] && t.name == parts[3] {
					pinned[i] = true
				}
			}
		}
	}
	units := make([]atomUnits, len(m.sections))
	refs := make([][]atomRef, len(m.sections))
	for i, s := range m.sections {
		u := &units[i]
		u.tail = -1
		switch {
		case s.seg != "__TEXT" && s.seg != "__DATA" && !(s.seg == "__LD" && s.name == "__compact_unwind"):
			u.kind = unitInert
		case s.seg == "__LD":
			u.kind = unitCompact
		case s.name == "__eh_frame":
			u.kind = unitFrames
		case (s.flags&0xff == 0 || s.flags&0xff == 1) && s.flags&(sAttrNoDeadStrip|sAttrLiveSupport) == 0 && !strings.HasPrefix(s.name, "__bao") && !pinned[i]:
			u.kind = unitAtoms
		default:
			u.kind = unitWhole
		}
		if u.kind == unitFrames {
			if err := m.foldSectionDifferences(i); err != nil {
				result.Skipped = err.Error()
				return result, nil
			}
		}
		var err error
		if refs[i], err = m.atomRefs(i); err != nil {
			result.Skipped = err.Error()
			return result, nil
		}
	}
	bySite := make([][]int, len(m.sections))
	for i := range m.sections {
		m.splitAtoms(i, &units[i], refs[i])
		order := make([]int, len(refs[i]))
		for j := range order {
			order[j] = j
		}
		sort.SliceStable(order, func(a, b int) bool { return refs[i][order[a]].site < refs[i][order[b]].site })
		bySite[i] = order
	}
	atomOf := func(sect int, off uint64) int {
		u := &units[sect]
		if len(u.starts) == 0 {
			return -1
		}
		return sort.Search(len(u.starts), func(k int) bool { return u.starts[k] > off }) - 1
	}
	type atom struct{ sect, k int }
	var work []atom
	owned := map[atom][]atom{}
	mark := func(sect, k int) {
		if sect < 0 || k < 0 || units[sect].kind == unitInert || units[sect].live[k] {
			return
		}
		units[sect].live[k] = true
		work = append(work, atom{sect, k})
	}
	markSymbol := func(idx int) {
		if idx < 0 {
			return
		}
		s := m.symbols[idx]
		if s.Sect != 0 && int(s.Sect) <= len(m.sections) {
			sect := int(s.Sect) - 1
			mark(sect, atomOf(sect, s.Value-m.sections[sect].addr))
		}
	}
	// Owned entries become live with their owner.
	for i := range m.sections {
		u := &units[i]
		for k, o := range u.owner {
			if o == -2 || k == u.tail {
				continue
			}
			if o < 0 {
				mark(i, k)
				continue
			}
			r := refs[i][o]
			var owner atom
			if r.subtractor {
				s := m.symbols[r.sym]
				if s.Sect == 0 {
					mark(i, k)
					continue
				}
				owner = atom{int(s.Sect) - 1, atomOf(int(s.Sect)-1, s.Value-m.sections[s.Sect-1].addr)}
			} else if r.sect >= 0 {
				owner = atom{r.sect, atomOf(r.sect, r.target)}
			} else {
				mark(i, k)
				continue
			}
			if owner.k < 0 || units[owner.sect].kind == unitInert {
				mark(i, k)
				continue
			}
			owned[owner] = append(owned[owner], atom{i, k})
		}
		if u.tail >= 0 {
			mark(i, u.tail)
		}
		if u.kind == unitWhole {
			for k := range u.live {
				mark(i, k)
			}
		}
	}
	for idx, s := range m.symbols {
		if s.Type&0xe0 != 0 || s.Sect == 0 {
			continue
		}
		if roots[s.Name] || s.Desc&nNoDeadStrip != 0 {
			markSymbol(idx)
		}
	}
	pin := func(sect int) {
		for k := range units[sect].live {
			mark(sect, k)
		}
	}
	for len(work) > 0 {
		a := work[len(work)-1]
		work = work[:len(work)-1]
		u := &units[a.sect]
		if u.kind == unitFrames && u.cie[a.k] >= 0 {
			mark(a.sect, u.cie[a.k])
		}
		end := m.sections[a.sect].size
		if a.k+1 < len(u.starts) {
			end = u.starts[a.k+1]
		}
		rs, order := refs[a.sect], bySite[a.sect]
		for j := sort.Search(len(order), func(j int) bool { return rs[order[j]].site >= u.starts[a.k] }); j < len(order) && rs[order[j]].site < end; j++ {
			r := rs[order[j]]
			for _, idx := range []int{r.sym, r.from} {
				if idx >= 0 && m.symbols[idx].Sect != 0 {
					t := int(m.symbols[idx].Sect) - 1
					if k := units[t].kind; (k == unitFrames || k == unitCompact) && t != a.sect {
						pin(t)
					}
					markSymbol(idx)
				}
			}
			if r.sect >= 0 && !r.subtractor {
				if k := units[r.sect].kind; (k == unitFrames || k == unitCompact) && r.sect != a.sect {
					pin(r.sect)
				}
				mark(r.sect, atomOf(r.sect, min(r.target, m.sections[r.sect].size)))
			}
		}
		for _, o := range owned[a] {
			mark(o.sect, o.k)
		}
	}
	return result, m.compactAtoms(units, refs, &result)
}

// atomRefs groups section i's relocations into references and resolves each
// to a target symbol and address.
func (m *objectImage) atomRefs(si int) ([]atomRef, error) {
	s := m.sections[si]
	arm64 := m.cpu != macho.CpuAmd64
	var out []atomRef
	content := func(r macho.Reloc) (int64, error) {
		width := uint64(1) << r.Len
		if s.data == nil || uint64(r.Addr)+width > uint64(len(s.data)) {
			return 0, fmt.Errorf("relocation outside %s data", s.name)
		}
		switch width {
		case 4:
			return int64(int32(binary.LittleEndian.Uint32(s.data[r.Addr:]))), nil
		case 8:
			return int64(binary.LittleEndian.Uint64(s.data[r.Addr:])), nil
		}
		return 0, fmt.Errorf("unsupported relocation width %d in %s", width, s.name)
	}
	locate := func(addr uint64) (int, uint64) {
		for i, t := range m.sections {
			if addr >= t.addr && addr <= t.addr+t.size && t.size != 0 {
				return i, addr - t.addr
			}
		}
		return -1, 0
	}
	subtractor := uint8(1)
	if !arm64 {
		subtractor = 5
	}
	for i := 0; i < len(s.relocs); i++ {
		ref := atomRef{first: i, sym: -1, from: -1, sect: -1}
		var addend int64
		r := s.relocs[i]
		if arm64 && r.Type == 10 {
			if i+1 >= len(s.relocs) {
				return nil, fmt.Errorf("dangling addend in %s", s.name)
			}
			addend = int64(int32(r.Value<<8) >> 8)
			i++
			r = s.relocs[i]
		}
		ref.last, ref.site = i, uint64(r.Addr)
		if r.Scattered {
			return nil, fmt.Errorf("scattered relocation in %s", s.name)
		}
		if r.Type == subtractor {
			if i+1 >= len(s.relocs) || s.relocs[i+1].Type != 0 || s.relocs[i+1].Addr != r.Addr || !r.Extern || !s.relocs[i+1].Extern {
				return nil, fmt.Errorf("unsupported subtractor pair in %s", s.name)
			}
			i++
			ref.last, ref.subtractor, ref.from, ref.sym = i, true, int(r.Value), int(s.relocs[i].Value)
			if ref.from >= len(m.symbols) || ref.sym >= len(m.symbols) {
				return nil, fmt.Errorf("invalid subtractor symbol in %s", s.name)
			}
			out = append(out, ref)
			continue
		}
		pcAdjust := int64(0)
		if !arm64 {
			switch r.Type {
			case 6:
				pcAdjust = 1
			case 7:
				pcAdjust = 2
			case 8:
				pcAdjust = 4
			}
		}
		ref.adjust = pcAdjust
		if arm64 {
			ref.got = r.Type >= 5 && r.Type <= 9
		} else {
			ref.got = r.Type == 3 || r.Type == 4 || r.Type == 9
		}
		if r.Type == 0 || !arm64 && !ref.got {
			c, err := content(r)
			if err != nil {
				return nil, err
			}
			addend += c
		}
		if r.Extern {
			if int(r.Value) >= len(m.symbols) {
				return nil, fmt.Errorf("invalid relocation symbol in %s", s.name)
			}
			ref.sym = int(r.Value)
			target := m.symbols[r.Value]
			if target.Sect != 0 && !ref.got {
				if int(target.Sect) > len(m.sections) {
					return nil, fmt.Errorf("invalid symbol section")
				}
				ref.sect = int(target.Sect) - 1
				t := int64(target.Value-m.sections[ref.sect].addr) + addend + pcAdjust
				if t < 0 {
					// An offset before the symbol's section: resolve by address.
					ref.sect, ref.target = locate(uint64(int64(target.Value) + addend + pcAdjust))
				} else {
					ref.target = uint64(t)
					if ref.target > m.sections[ref.sect].size {
						ref.sect, ref.target = locate(target.Value + uint64(addend+pcAdjust))
					}
				}
			}
		} else {
			if r.Value == 0 || int(r.Value) > len(m.sections) {
				return nil, fmt.Errorf("invalid section relocation in %s", s.name)
			}
			ref.byAddress = true
			addr := uint64(addend)
			if r.Pcrel {
				addr = s.addr + uint64(r.Addr) + 4 + uint64(addend+pcAdjust)
			} else if r.Type != 0 {
				return nil, fmt.Errorf("unsupported section relocation type %d in %s", r.Type, s.name)
			}
			t := m.sections[r.Value-1]
			if addr < t.addr || addr > t.addr+t.size {
				return nil, fmt.Errorf("section relocation in %s outside its section %s", s.name, t.name)
			}
			ref.sect, ref.target = int(r.Value)-1, addr-t.addr
		}
		out = append(out, ref)
	}
	return out, nil
}

// splitAtoms divides section si into its atoms and, for unwind tables, finds
// each entry's owner. A table it cannot follow is kept whole.
func (m *objectImage) splitAtoms(si int, u *atomUnits, refs []atomRef) {
	s := m.sections[si]
	u.starts = []uint64{0}
	switch u.kind {
	case unitAtoms:
		var starts []uint64
		for _, sym := range m.symbols {
			if sym.Type&0xe0 == 0 && int(sym.Sect) == si+1 && sym.Desc&nAltEntry == 0 && sym.Value > s.addr && sym.Value < s.addr+s.size {
				starts = append(starts, sym.Value-s.addr)
			}
		}
		sort.Slice(starts, func(a, b int) bool { return starts[a] < starts[b] })
		for _, v := range starts {
			if v != u.starts[len(u.starts)-1] {
				u.starts = append(u.starts, v)
			}
		}
	case unitFrames:
		if !m.splitFrames(si, u, refs) {
			u.kind = unitWhole
			u.starts, u.owner, u.cie, u.tail = []uint64{0}, nil, nil, -1
		}
	case unitCompact:
		if s.size%32 != 0 {
			u.kind = unitWhole
			break
		}
		u.starts = u.starts[:0]
		u.owner = nil
		for at := uint64(0); at < s.size; at += 32 {
			u.starts = append(u.starts, at)
			o := -1
			for j, r := range refs {
				if r.site == at {
					o = j
				}
			}
			u.owner = append(u.owner, o)
		}
		if len(u.starts) == 0 {
			u.starts = []uint64{0}
			u.owner = []int{-1}
		}
	}
	u.live = make([]bool, len(u.starts))
}

// splitFrames divides an __eh_frame into entries. It reports false when the
// table cannot be followed or something in it refers across entries, so it
// must be kept whole.
func (m *objectImage) splitFrames(si int, u *atomUnits, refs []atomRef) bool {
	s := m.sections[si]
	b := s.data
	u.starts = u.starts[:0]
	at := map[uint64]int{}
	off := uint64(0)
	for off < uint64(len(b)) {
		if uint64(len(b))-off < 4 {
			return false
		}
		n := uint64(binary.LittleEndian.Uint32(b[off:]))
		if n == 0 {
			break
		}
		if n < 4 || n == 0xffffffff || n > uint64(len(b))-off-4 {
			return false
		}
		cie := -1
		if id := uint64(binary.LittleEndian.Uint32(b[off+4:])); id != 0 {
			c, ok := at[off+4-id]
			if id > off+4 || !ok || u.cie[c] >= 0 {
				return false
			}
			cie = c
		}
		at[off] = len(u.starts)
		u.starts = append(u.starts, off)
		u.cie = append(u.cie, cie)
		off += 4 + n
	}
	if len(u.starts) == 0 {
		return false
	}
	entry := func(site uint64) int {
		return sort.Search(len(u.starts), func(k int) bool { return u.starts[k] > site }) - 1
	}
	u.owner = make([]int, len(u.starts))
	for k := range u.owner {
		u.owner[k] = -1
	}
	if off < s.size {
		u.tail = len(u.starts)
		u.starts = append(u.starts, off)
		u.cie = append(u.cie, -1)
		u.owner = append(u.owner, -1)
	}
	for j, r := range refs {
		k := entry(r.site)
		if k < 0 || k == u.tail {
			return false
		}
		if r.subtractor {
			from := m.symbols[r.from]
			if int(from.Sect) != si+1 || entry(from.Value-s.addr) != k {
				return false
			}
		}
		if u.cie[k] >= 0 && r.site == u.starts[k]+8 {
			u.owner[k] = j
		}
	}
	for k := range u.owner {
		// A CIE is live with any FDE that uses it.
		if u.cie[k] < 0 && k != u.tail {
			u.owner[k] = -2
		}
	}
	return true
}

// compactAtoms moves the live atoms of each section down, removes symbols in
// dead atoms, and rewrites relocations to match.
func (m *objectImage) compactAtoms(units []atomUnits, refs [][]atomRef, result *UnusedAtoms) error {
	moved := false
	for i := range m.sections {
		u := &units[i]
		s := &m.sections[i]
		u.moved = make([]uint64, len(u.starts))
		u.size = s.size
		all := true
		for _, l := range u.live {
			all = all && l
		}
		if u.kind == unitInert || all {
			copy(u.moved, u.starts)
			continue
		}
		moved = true
		align := uint64(1) << s.align
		if u.kind != unitAtoms {
			align = 1
		}
		var data []byte
		at := uint64(0)
		for k, start := range u.starts {
			end := s.size
			if k+1 < len(u.starts) {
				end = u.starts[k+1]
			}
			if !u.live[k] {
				if u.kind == unitAtoms && end > start {
					result.Atoms++
					result.Bytes += end - start
				} else if u.kind == unitFrames || u.kind == unitCompact {
					result.UnwindRecords++
				}
				continue
			}
			if u.kind == unitAtoms {
				at += (start%align - at%align + align) % align
			}
			u.moved[k] = at
			if s.data != nil {
				data = append(data, make([]byte, at-uint64(len(data)))...)
				data = append(data, s.data[start:end]...)
			}
			at += end - start
		}
		u.size = at
	}
	if !moved {
		return nil
	}
	atomOf := func(sect int, off uint64) int {
		u := &units[sect]
		return sort.Search(len(u.starts), func(k int) bool { return u.starts[k] > off }) - 1
	}
	// newOffset maps an offset in a section; ok is false in a dead atom.
	newOffset := func(sect int, off uint64) (uint64, bool) {
		u := &units[sect]
		if off >= m.sections[sect].size {
			return u.size + off - m.sections[sect].size, true
		}
		k := atomOf(sect, off)
		if !u.live[k] {
			return 0, false
		}
		return u.moved[k] + off - u.starts[k], true
	}
	newAddr := func(sect int, off uint64) (uint64, bool) {
		v, ok := newOffset(sect, off)
		return m.sections[sect].addr + v, ok
	}
	// Symbols.
	newIndex := make([]int, len(m.symbols))
	var symbols []macho.Symbol
	for idx, s := range m.symbols {
		newIndex[idx] = -1
		if s.Sect != 0 && int(s.Sect) <= len(m.sections) && s.Type&0x0e == 0x0e || s.Type&0xe0 != 0 && s.Sect != 0 && int(s.Sect) <= len(m.sections) {
			sect := int(s.Sect) - 1
			if units[sect].kind != unitInert && s.Value >= m.sections[sect].addr {
				v, ok := newAddr(sect, s.Value-m.sections[sect].addr)
				if !ok {
					continue
				}
				s.Value = v
			}
		}
		newIndex[idx] = len(symbols)
		symbols = append(symbols, s)
	}
	// Relocations against the original layout first, then data, so that
	// patches land in the moved bytes.
	type patch struct {
		off   uint64
		width int
		value int64
	}
	newRelocs := make([][]macho.Reloc, len(m.sections))
	newPatches := make([][]patch, len(m.sections))
	for i := range m.sections {
		u := &units[i]
		s := &m.sections[i]
		var relocs []macho.Reloc
		var patches []patch
		for _, r := range refs[i] {
			newSite, live := r.site, true
			if u.kind != unitInert {
				newSite, live = newOffset(i, r.site)
			}
			group := append([]macho.Reloc(nil), s.relocs[r.first:r.last+1]...)
			dropped := false
			for j := range group {
				g := &group[j]
				if g.Extern && !(m.cpu != macho.CpuAmd64 && g.Type == 10) {
					if newIndex[g.Value] < 0 {
						dropped = true
					} else {
						g.Value = uint32(newIndex[g.Value])
					}
				}
				g.Addr = uint32(newSite)
			}
			if !live {
				continue
			}
			if dropped {
				if u.kind == unitInert {
					continue
				}
				return fmt.Errorf("live relocation in %s at %#x names a dropped symbol", s.name, r.site)
			}
			last := &group[len(group)-1]
			if !r.subtractor && !r.got && r.sect >= 0 && units[r.sect].kind != unitInert {
				// The value the field must keep resolving to.
				target, ok := newAddr(r.sect, r.target)
				if !ok {
					if u.kind == unitInert {
						relocs = append(relocs, group...)
						continue
					}
					return fmt.Errorf("live relocation in %s at %#x reaches a dropped atom", s.name, r.site)
				}
				var value int64
				if r.byAddress {
					value = int64(target)
					if last.Pcrel {
						value -= int64(s.addr+newSite) + 4 + r.adjust
					}
				} else {
					sym := m.symbols[r.sym]
					oldSym := sym.Value
					ss := int(sym.Sect) - 1
					symOff := oldSym - m.sections[ss].addr
					k := atomOf(ss, min(symOff, m.sections[ss].size))
					end := m.sections[ss].size
					if k+1 < len(units[ss].starts) {
						end = units[ss].starts[k+1]
					}
					if r.sect == ss && r.target >= units[ss].starts[max(k, 0)] && r.target <= end {
						// Within the symbol's own atom: the addend is unchanged.
						relocs = append(relocs, group...)
						continue
					}
					value = int64(target) - int64(symbols[newIndex[r.sym]].Value) - r.adjust
				}
				if m.cpu != macho.CpuAmd64 && last.Type != 0 {
					if value < -(1<<23) || value >= 1<<23 {
						return fmt.Errorf("re-pointed addend exceeds the arm64 ADDEND range in %s", s.name)
					}
					if group[0].Type == 10 {
						group = group[1:]
					}
					if value != 0 {
						group = append([]macho.Reloc{{Addr: uint32(newSite), Value: uint32(value) & 0xffffff, Type: 10, Len: 2}}, group...)
					}
				} else {
					if group[0].Type == 10 && m.cpu != macho.CpuAmd64 {
						group = group[1:]
					}
					patches = append(patches, patch{newSite, 1 << last.Len, value})
				}
			}
			relocs = append(relocs, group...)
		}
		newRelocs[i], newPatches[i] = relocs, patches
	}
	for i := range m.sections {
		u := &units[i]
		s := &m.sections[i]
		if u.kind != unitInert {
			var data []byte
			if s.data != nil {
				data = make([]byte, u.size)
				for k, start := range u.starts {
					if !u.live[k] {
						continue
					}
					end := s.size
					if k+1 < len(u.starts) {
						end = u.starts[k+1]
					}
					copy(data[u.moved[k]:], s.data[start:end])
				}
			}
			if u.kind == unitFrames {
				for k, c := range u.cie {
					if c >= 0 && u.live[k] {
						binary.LittleEndian.PutUint32(data[u.moved[k]+4:], uint32(u.moved[k]+4-u.moved[c]))
					}
				}
			}
			if s.data != nil {
				s.data = data
			}
			s.size = u.size
		}
		for _, p := range newPatches[i] {
			if p.width == 4 {
				if p.value < -(1<<31) || p.value >= 1<<31 {
					return fmt.Errorf("re-pointed addend overflows a 32-bit field in %s", s.name)
				}
				binary.LittleEndian.PutUint32(s.data[p.off:], uint32(p.value))
			} else {
				binary.LittleEndian.PutUint64(s.data[p.off:], uint64(p.value))
			}
		}
		s.relocs = newRelocs[i]
	}
	m.symbols = symbols
	return nil
}
