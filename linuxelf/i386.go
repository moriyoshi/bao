package linuxelf

import (
	"debug/elf"
	"fmt"
	"sort"
	"strings"
)

// i386Field32 reports whether an i386 relocation patches one 32-bit field,
// which in an SHT_REL section holds the addend. R_386_TLS_DESC_CALL marks an
// instruction and has no field.
func i386Field32(t elf.R_386) bool {
	switch t {
	case elf.R_386_32, elf.R_386_PC32, elf.R_386_GOT32, elf.R_386_PLT32, elf.R_386_GOTOFF, elf.R_386_GOTPC, elf.R_386_GOT32X,
		elf.R_386_TLS_TPOFF, elf.R_386_TLS_IE, elf.R_386_TLS_GOTIE, elf.R_386_TLS_LE, elf.R_386_TLS_GD, elf.R_386_TLS_LDM,
		elf.R_386_TLS_LDO_32, elf.R_386_TLS_IE_32, elf.R_386_TLS_LE_32, elf.R_386_TLS_DTPMOD32, elf.R_386_TLS_DTPOFF32,
		elf.R_386_TLS_TPOFF32, elf.R_386_TLS_GOTDESC:
		return true
	}
	return false
}

// i386TLS reports whether t is one of the i386 TLS relocations.
func i386TLS(t elf.R_386) bool {
	return t >= elf.R_386_TLS_TPOFF && t <= elf.R_386_TLS_LE_32 && t != elf.R_386_16 && t != elf.R_386_PC16 && t != elf.R_386_8 && t != elf.R_386_PC8 ||
		t >= elf.R_386_TLS_DTPMOD32 && t <= elf.R_386_TLS_DESC
}

// i386GOTBase reports whether the GOT operand at off has a base register, as
// PIC's foo@GOT(%ebx) does. Without one (mod 00, r/m 101) the field is an
// absolute address, a non-PIC form that Bao does not translate.
func i386GOTBase(data []byte, off uint64) bool {
	return off > 0 && data[off-1]&0xc7 != 0x05
}

// bindI386 binds an i386 image for Go's 386 linker. Go applies R_386_GOTPC,
// R_386_GOTOFF and GOT/PLT references to dynamic imports itself, against the
// GOT of the dynamically linked executable, so %ebx-relative PIC code keeps
// its own instructions. Go rewrites a GOT load of a symbol it defines only for
// MOVL and PUSHL; every such load instead reads a Bao-owned pointer cell
// through R_386_GOTOFF, whatever the instruction.
func (p *Plan) bindI386(images []*image, index map[string]string) error {
	defined, weak, strong := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, m := range images {
		for _, s := range m.symbols {
			if elf.ST_BIND(s.info) == elf.STB_LOCAL || s.name == "_GLOBAL_OFFSET_TABLE_" {
				continue
			}
			if s.sect != 0 {
				defined[s.name] = true
			} else if elf.ST_BIND(s.info) == elf.STB_WEAK {
				weak[s.name] = true
			} else {
				strong[s.name] = true
			}
		}
	}
	var names []string
	for name := range strong {
		if !defined[name] {
			names = append(names, name)
		}
	}
	for name := range weak {
		if !defined[name] && !strong[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	imports, missing := map[string]Import{}, map[string]bool{}
	needed := p.requiredLibraries(images, index)
	var unresolved []string
	for _, name := range names {
		library := index[name]
		if weak[name] && !strong[name] && (!needed[library] || library == "") {
			missing[name] = true
			p.WeakZero = append(p.WeakZero, name)
			continue
		}
		if library == "" {
			unresolved = append(unresolved, name)
			continue
		}
		b := Import{Local: fmt.Sprintf("%simport_%d", p.Namespace, len(p.Imports)), Remote: name, Library: library, Weak: weak[name] && !strong[name]}
		imports[name] = b
		p.Imports = append(p.Imports, b)
	}
	if len(unresolved) != 0 {
		return &UnresolvedError{Names: unresolved}
	}
	for oi, m := range images {
		cells := map[uint32]uint32{} // symbol index to its pointer cell symbol
		var cellSect uint16
		cell := func(sym uint32, value func(*section, uint64)) uint32 {
			if c, ok := cells[sym]; ok {
				return c
			}
			if cellSect == 0 {
				cellSect = m.addSection(section{name: ".bao.got_cells", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_WRITE, align: 4})
			}
			s := &m.sections[cellSect]
			off := uint64(len(s.data))
			s.data = append(s.data, 0, 0, 0, 0)
			s.size = uint64(len(s.data))
			value(s, off)
			c := m.addSymbol(fmt.Sprintf("%sgot_cell_%d_%d", p.Namespace, oi, len(cells)), cellSect, off, 4)
			cells[sym] = c
			return c
		}
		zeroCall := uint32(0)
		for si := range m.sections {
			if m.sections[si].flags&elf.SHF_ALLOC == 0 || si == int(cellSect) && cellSect != 0 {
				continue
			}
			var out []reloc
			for _, r := range m.sections[si].relocs {
				s := &m.sections[si]
				t := elf.R_386(r.typ)
				switch t {
				case elf.R_386_NONE:
					continue
				case elf.R_386_32, elf.R_386_PC32, elf.R_386_PLT32, elf.R_386_GOT32, elf.R_386_GOT32X, elf.R_386_GOTOFF, elf.R_386_GOTPC:
				default:
					return fmt.Errorf("unsupported allocated i386 relocation %s in %s", t, s.name)
				}
				sym := m.symbols[r.sym]
				if r.off+4 > uint64(len(s.data)) || sym.sect == 0 && elf.ST_BIND(sym.info) == elf.STB_LOCAL {
					return fmt.Errorf("invalid i386 relocation layout/target in %s", s.name)
				}
				if (sym.name == "_GLOBAL_OFFSET_TABLE_") != (t == elf.R_386_GOTPC) {
					return fmt.Errorf("unsupported i386 %s against %s in %s", t, sym.name, s.name)
				}
				got := t == elf.R_386_GOT32 || t == elf.R_386_GOT32X
				if got && !i386GOTBase(s.data, r.off) {
					return fmt.Errorf("unsupported i386 GOT reference to %s without a base register in %s+%#x; compile with -fPIC", sym.name, s.name, r.off)
				}
				call := r.off > 0 && (s.data[r.off-1] == 0xe8 || s.data[r.off-1] == 0xe9)
				switch {
				case missing[sym.name]:
					switch {
					case t == elf.R_386_32 && r.add == 0:
						continue // The field is already 0.
					case got:
						// The load, compare or indirect call reads NULL.
						r.typ, r.sym = elf.R_AARCH64(elf.R_386_GOTOFF), cell(r.sym, func(*section, uint64) {})
					case (t == elf.R_386_PLT32 || t == elf.R_386_PC32) && call:
						if zeroCall == 0 {
							code := []byte{0x31, 0xc0, 0xff, 0xe0} // xor %eax,%eax; jmp *%eax
							sec := m.addSection(section{name: ".bao.weak_null_call", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, align: 16, size: uint64(len(code)), data: code})
							zeroCall = m.addSymbol(fmt.Sprintf("%sweak_null_call_%d", p.Namespace, oi), sec, 0, uint64(len(code)))
						}
						r.sym = zeroCall
					default:
						return fmt.Errorf("unsupported i386 reference to missing weak symbol %s at %s+%#x: %s with addend %d", sym.name, s.name, r.off, t, r.add)
					}
				case imports[sym.name].Local != "":
					switch t {
					case elf.R_386_32:
						if s.flags&elf.SHF_WRITE == 0 && s.writable == nil {
							return fmt.Errorf("absolute reference to external %s in read-only %s; compile with -fPIC", sym.name, s.name)
						}
						if err := p.importFixup(m, si, r, imports[sym.name]); err != nil {
							return err
						}
						continue
					case elf.R_386_PC32:
						if !call {
							return fmt.Errorf("external i386 PC-relative reference to %s requires GOT or PLT", sym.name)
						}
						// A non-PIC call; Go's linker gives it a PLT entry.
						r.typ = elf.R_AARCH64(elf.R_386_PLT32)
					case elf.R_386_GOTOFF:
						return fmt.Errorf("i386 GOT-relative reference to external %s", sym.name)
					}
				case got:
					// A GOT load of a symbol the image defines.
					target := r.sym
					r.typ, r.sym = elf.R_AARCH64(elf.R_386_GOTOFF), cell(target, func(c *section, off uint64) {
						c.relocs = append(c.relocs, reloc{off: off, sym: target, typ: elf.R_AARCH64(elf.R_386_32)})
					})
				}
				out = append(out, r)
			}
			m.sections[si].relocs = out
		}
		for i := range m.symbols {
			s := &m.symbols[i]
			switch b, ok := imports[s.name]; {
			case ok:
				s.name, s.info = b.Local, byte(elf.STB_GLOBAL)<<4|byte(elf.STT_NOTYPE)
			case missing[s.name]:
				s.name, s.info = "bao_missing_weak_unused", byte(elf.STB_LOCAL)<<4|byte(elf.STT_NOTYPE)
			case s.sect != 0 && strings.HasPrefix(s.name, "__x86.get_pc_thunk."):
				// Every object carries its own copy; keep each image's private.
				s.info = byte(elf.STB_LOCAL)<<4 | byte(elf.ST_TYPE(s.info))
			}
		}
		dropTextLabels(m)
	}
	return nil
}
