package pecoff

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"strings"
)

// dropUnusedCOMDATs removes the COMDAT sections of the selected objects that
// nothing reaches, as link.exe and LLD do with /OPT:REF, so that Go's linker
// never sees them. It runs after member and COMDAT selection, before SEH
// sections are merged.
//
// Only COMDAT sections can go: every other allocated section is a root, as
// are the sections defining a name in roots, /include directives and the
// defaults of weak aliases. A relocation from a live section keeps its target,
// through defs for an undefined name. An associative COMDAT (MSVC and LLVM
// .pdata/.xdata) is live with its parent; so is GNU's .pdata$X and .xdata$X
// with .text$X of the same object, as LLD associates them for MinGW. A dropped
// section's symbols become undefined discard names, as a losing COMDAT's do.
// It returns the number of sections dropped and their size.
func dropUnusedCOMDATs(objects []*object, selected map[int]bool, defs map[string]int, roots []string, namespace string) (int, uint64, error) {
	type info struct {
		candidate bool
		children  []int
	}
	infos := make([][]info, len(objects))
	external := make([]map[string]int, len(objects))
	for oi, o := range objects {
		if !selected[oi] {
			continue
		}
		infos[oi] = make([]info, len(o.sections))
		external[oi] = map[string]int{}
		text := map[string]int{}
		for si, sec := range o.sections {
			if sec.flags&pe.IMAGE_SCN_LNK_COMDAT != 0 && sec.flags&(pe.IMAGE_SCN_MEM_DISCARDABLE|imageSCNLinkRemove|0x200) == 0 && !debugSection(sec.name) {
				infos[oi][si].candidate = true
			}
			if strings.HasPrefix(sec.name, ".text$") {
				text[strings.TrimPrefix(sec.name, ".text$")] = si
			}
		}
		parent := make([]int, len(o.sections))
		for si := range parent {
			parent[si] = -1
		}
		for i := 0; i < len(o.symbols); {
			s := o.symbols[i]
			si := int(s.SectionNumber) - 1
			if s.SectionNumber > 0 && si < len(o.sections) {
				if s.StorageClass == 2 {
					external[oi][o.names[i]] = si
				}
				if s.StorageClass == 3 && s.Value == 0 && s.NumberOfAuxSymbols == 1 && o.names[i] == o.sections[si].name && infos[oi][si].candidate {
					var b bytes.Buffer
					binary.Write(&b, binary.LittleEndian, o.symbols[i+1])
					raw := b.Bytes()
					if raw[14] == 5 {
						parent[si] = int(binary.LittleEndian.Uint16(raw[12:])) - 1
					}
				}
			}
			i += 1 + int(s.NumberOfAuxSymbols)
		}
		for si, sec := range o.sections {
			if !infos[oi][si].candidate || parent[si] >= 0 {
				continue
			}
			for _, prefix := range []string{".pdata$", ".xdata$"} {
				if t, ok := text[strings.TrimPrefix(sec.name, prefix)]; ok && strings.HasPrefix(sec.name, prefix) {
					parent[si] = t
				}
			}
		}
		for si, p := range parent {
			if p >= 0 && p < len(o.sections) && p != si {
				infos[oi][p].children = append(infos[oi][p].children, si)
			} else if p >= 0 {
				return 0, 0, fmt.Errorf("COMDAT %s associates with an invalid section", o.sections[si].name)
			}
		}
	}
	live := make([][]bool, len(objects))
	for oi := range objects {
		if selected[oi] {
			live[oi] = make([]bool, len(objects[oi].sections))
		}
	}
	var work []sectionRef
	mark := func(oi, si int) {
		if oi < 0 || si < 0 || live[oi] == nil || si >= len(live[oi]) || live[oi][si] {
			return
		}
		live[oi][si] = true
		work = append(work, sectionRef{oi, si})
	}
	markName := func(name string) {
		if owner, ok := defs[name]; ok && external[owner] != nil {
			if si, ok := external[owner][name]; ok {
				mark(owner, si)
			}
		}
	}
	var markSymbol func(oi, idx, depth int)
	markSymbol = func(oi, idx, depth int) {
		o := objects[oi]
		if idx >= len(o.symbols) || depth > 8 {
			return
		}
		s := o.symbols[idx]
		switch {
		case s.SectionNumber > 0:
			mark(oi, int(s.SectionNumber)-1)
		case s.StorageClass == 2 && s.SectionNumber == 0:
			markName(o.names[idx])
		case s.StorageClass == 105 && s.NumberOfAuxSymbols == 1 && idx+1 < len(o.symbols):
			markName(o.names[idx])
			var b bytes.Buffer
			binary.Write(&b, binary.LittleEndian, o.symbols[idx+1])
			markSymbol(oi, int(binary.LittleEndian.Uint32(b.Bytes())), depth+1)
		}
	}
	for oi, o := range objects {
		if !selected[oi] {
			continue
		}
		for si, sec := range o.sections {
			if !infos[oi][si].candidate && sec.flags&(pe.IMAGE_SCN_MEM_DISCARDABLE|imageSCNLinkRemove|0x200) == 0 && !debugSection(sec.name) {
				mark(oi, si)
			}
			if sec.name == ".drectve" {
				for _, word := range strings.Fields(string(sec.data)) {
					if k, v := coffDirective(word); k == "include" {
						markName(v)
					}
				}
			}
		}
		for i := 0; i < len(o.symbols); {
			if o.symbols[i].StorageClass == 105 {
				markSymbol(oi, i, 0)
			}
			i += 1 + int(o.symbols[i].NumberOfAuxSymbols)
		}
	}
	for _, name := range roots {
		markName(name)
	}
	for len(work) > 0 {
		r := work[len(work)-1]
		work = work[:len(work)-1]
		o := objects[r.object]
		for _, rel := range o.sections[r.section].relocs {
			markSymbol(r.object, int(rel.SymbolTableIndex), 0)
		}
		for _, c := range infos[r.object][r.section].children {
			mark(r.object, c)
		}
	}
	count, size := 0, uint64(0)
	for oi, o := range objects {
		if !selected[oi] {
			continue
		}
		dead := map[int16]bool{}
		for si := range o.sections {
			if infos[oi][si].candidate && !live[oi][si] {
				dead[int16(si+1)] = true
				count++
				size += uint64(o.sections[si].size)
				o.sections[si] = section{name: ".bao.drop", flags: pe.IMAGE_SCN_MEM_DISCARDABLE}
			}
		}
		if len(dead) == 0 {
			continue
		}
		for i := 0; i < len(o.symbols); {
			s := &o.symbols[i]
			if dead[s.SectionNumber] {
				if s.StorageClass == 2 && defs[o.names[i]] == oi {
					delete(defs, o.names[i])
				}
				o.names[i] = fmt.Sprintf("%sdiscard_%d_%d", namespace, oi, i)
				s.SectionNumber, s.StorageClass, s.Value = 0, 2, 0
			}
			i += 1 + int(s.NumberOfAuxSymbols)
		}
	}
	if count == 0 {
		return 0, 0, nil
	}
	return count, size, dropUndefinedAux(objects, selected)
}

// referencedNames returns the undefined names that the selected objects'
// loaded sections refer to.
func referencedNames(objects []*object, selected map[int]bool) map[string]bool {
	names := map[string]bool{}
	for oi, o := range objects {
		if !selected[oi] {
			continue
		}
		for _, sec := range o.sections {
			if debugSection(sec.name) || sec.flags&pe.IMAGE_SCN_MEM_DISCARDABLE != 0 {
				continue
			}
			for _, r := range sec.relocs {
				if int(r.SymbolTableIndex) < len(o.symbols) {
					s := o.symbols[r.SymbolTableIndex]
					if s.SectionNumber == 0 && (s.StorageClass == 2 || s.StorageClass == 105) {
						names[o.names[r.SymbolTableIndex]] = true
					}
				}
			}
		}
	}
	return names
}
