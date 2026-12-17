// Package linuxelf translates supported Linux ELF relocatable inputs for Go's
// internal linker. The native ABI and output executable remain Linux ELF.
package linuxelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
)

type section struct {
	name                 string
	typ                  elf.SectionType
	flags                elf.SectionFlag
	align, entsize, size uint64
	link, info           uint32
	data                 []byte
	relocs               []reloc
	// writable lists the offsets of a shared-object image that the generated
	// package makes writable before native code runs.
	writable []Range
	// unused marks a section dropUnusedSections emptied.
	unused bool
}
type symbol struct {
	name        string
	info, other byte
	// sect is a section index, or a reserved index (SHN_ABS, SHN_COMMON)
	// moved up by shnReserved so that it cannot name a section of an object
	// with extended section numbering.
	sect        uint32
	value, size uint64
}

// shnReserved maps the 16-bit reserved section indices into symbol.sect:
// SHN_LORESERVE (0xff00) to SHN_HIRESERVE (0xffff) become shnLoReserve and up.
const (
	shnReserved  = 0xffff0000
	shnLoReserve = shnReserved | uint32(elf.SHN_LORESERVE)
	shnAbs       = shnReserved | uint32(elf.SHN_ABS)
	shnCommon    = shnReserved | uint32(elf.SHN_COMMON)
)

type reloc struct {
	off uint64
	sym uint32
	typ elf.R_AARCH64
	add int64
}
type image struct {
	sections []section
	symbols  []symbol
	anchors  map[uint32]string
	machine  elf.Machine
	flags    uint32
}

func parse(data []byte) (*image, error) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// i386 is the one ELF32 machine; every other target is ELF64.
	elf32 := f.Machine == elf.EM_386
	if f.Data != elf.ELFDATA2LSB || (f.Machine != elf.EM_AARCH64 && f.Machine != elf.EM_LOONGARCH && f.Machine != elf.EM_PPC64 && f.Machine != elf.EM_X86_64 && !elf32) || f.Class != map[bool]elf.Class{false: elf.ELFCLASS64, true: elf.ELFCLASS32}[elf32] || f.Type != elf.ET_REL {
		return nil, fmt.Errorf("requires a little-endian Linux ELF64 (or i386 ELF32) ET_REL object, not %s/%s/%s", f.Class, f.Machine, f.Type)
	}
	// Objects with SHN_LORESERVE (65,280) or more sections use extended
	// section numbering, which debug/elf reads; symbols then take their
	// section from SHT_SYMTAB_SHNDX.
	if len(f.Progs) != 0 {
		return nil, fmt.Errorf("unsupported ELF program headers in a relocatable object")
	}
	m := &image{machine: f.Machine}
	if elf32 {
		m.flags = binary.LittleEndian.Uint32(data[36:])
	} else {
		m.flags = binary.LittleEndian.Uint32(data[48:])
	}
	if f.Machine == elf.EM_PPC64 && m.flags&3 != 2 {
		return nil, fmt.Errorf("requires PowerPC64 ELFv2 ABI")
	}
	if f.Machine == elf.EM_LOONGARCH {
		// ELF64 plus ABI modifier 3 selects LP64D. Object ABI v1 has the
		// instruction relocations handled here; v0 uses a different model.
		// https://loongson.github.io/LoongArch-Documentation/LoongArch-ELF-ABI-EN.html
		if m.flags&7 != 3 {
			return nil, fmt.Errorf("requires LoongArch LP64D double-float ABI")
		}
		if m.flags&0xc0 != 0x40 {
			return nil, fmt.Errorf("requires LoongArch object ABI v1")
		}
	}
	var symtab *elf.Section
	for _, s := range f.Sections {
		if s.Addralign > 1<<20 || s.Size > 512<<20 {
			return nil, fmt.Errorf("section exceeds translation bounds")
		}
		if s.Addralign != 0 && s.Addralign&(s.Addralign-1) != 0 {
			return nil, fmt.Errorf("section alignment is not a power of two")
		}
		var b []byte
		if s.Type != elf.SHT_NOBITS && s.Type != elf.SHT_NULL {
			b, err = s.Data()
			if err != nil {
				return nil, err
			}
		}
		m.sections = append(m.sections, section{name: s.Name, typ: s.Type, flags: s.Flags, align: max(1, s.Addralign), entsize: s.Entsize, size: s.Size, link: s.Link, info: s.Info, data: bytes.Clone(b)})
		if s.Type == elf.SHT_SYMTAB {
			if symtab != nil {
				return nil, fmt.Errorf("multiple ELF symbol tables")
			}
			symtab = s
		}
	}
	symSize := uint64(24)
	if elf32 {
		symSize = 16
	}
	if symtab == nil || symtab.Entsize != symSize || symtab.Size%symSize != 0 || int(symtab.Link) >= len(f.Sections) {
		return nil, fmt.Errorf("invalid ELF symbol table")
	}
	strings, err := f.Sections[symtab.Link].Data()
	if err != nil {
		return nil, err
	}
	getstr := func(off uint32) (string, error) {
		if int(off) >= len(strings) {
			return "", fmt.Errorf("ELF string outside table")
		}
		end := bytes.IndexByte(strings[off:], 0)
		if end < 0 {
			return "", fmt.Errorf("unterminated ELF string")
		}
		return string(strings[int(off) : int(off)+end]), nil
	}
	var xindex []byte
	for _, s := range f.Sections {
		if s.Type == elf.SHT_SYMTAB_SHNDX && int(s.Link) < len(f.Sections) && f.Sections[s.Link] == symtab {
			if xindex, err = s.Data(); err != nil {
				return nil, err
			}
		}
	}
	data, err = symtab.Data()
	if err != nil {
		return nil, err
	}
	shndx := func(raw uint16) (uint32, error) {
		i := len(m.symbols)
		switch {
		case raw == uint16(elf.SHN_XINDEX):
			if len(xindex) < 4*(i+1) {
				return 0, fmt.Errorf("ELF symbol %d has an extended section index but no SHT_SYMTAB_SHNDX entry", i)
			}
			x := binary.LittleEndian.Uint32(xindex[4*i:])
			if int(x) >= len(m.sections) {
				return 0, fmt.Errorf("ELF symbol %d names section %d of %d", i, x, len(m.sections))
			}
			return x, nil
		case raw >= uint16(elf.SHN_LORESERVE):
			return shnReserved | uint32(raw), nil
		}
		return uint32(raw), nil
	}
	for len(data) > 0 {
		name, err := getstr(binary.LittleEndian.Uint32(data))
		if err != nil {
			return nil, err
		}
		if elf32 {
			// Elf32_Sym: name, value, size, info, other, shndx.
			sect, err := shndx(binary.LittleEndian.Uint16(data[14:]))
			if err != nil {
				return nil, err
			}
			m.symbols = append(m.symbols, symbol{name: name, info: data[12], other: data[13], sect: sect, value: uint64(binary.LittleEndian.Uint32(data[4:])), size: uint64(binary.LittleEndian.Uint32(data[8:]))})
		} else {
			sect, err := shndx(binary.LittleEndian.Uint16(data[6:]))
			if err != nil {
				return nil, err
			}
			m.symbols = append(m.symbols, symbol{name: name, info: data[4], other: data[5], sect: sect, value: binary.LittleEndian.Uint64(data[8:]), size: binary.LittleEndian.Uint64(data[16:])})
		}
		data = data[symSize:]
	}
	for i, s := range m.sections {
		if s.typ != elf.SHT_RELA && s.typ != elf.SHT_REL {
			continue
		}
		if int(s.info) >= len(m.sections) || int(s.link) >= len(m.sections) || m.sections[s.link].typ != elf.SHT_SYMTAB {
			return nil, fmt.Errorf("invalid relocation section")
		}
		if m.sections[s.info].flags&elf.SHF_ALLOC == 0 {
			continue
		}
		if elf32 {
			if err := m.parseRelocs32(s); err != nil {
				return nil, err
			}
			m.sections[i].data = nil
			continue
		}
		if s.typ != elf.SHT_RELA || s.entsize != 24 || len(s.data)%24 != 0 {
			return nil, fmt.Errorf("allocated sections require ELF64 RELA")
		}
		for p := s.data; len(p) > 0; p = p[24:] {
			r := reloc{off: binary.LittleEndian.Uint64(p), sym: uint32(binary.LittleEndian.Uint64(p[8:]) >> 32), typ: elf.R_AARCH64(binary.LittleEndian.Uint32(p[8:])), add: int64(binary.LittleEndian.Uint64(p[16:]))}
			if int(r.sym) >= len(m.symbols) || r.off >= m.sections[s.info].size {
				return nil, fmt.Errorf("relocation outside symbol/section bounds")
			}
			m.sections[s.info].relocs = append(m.sections[s.info].relocs, r)
		}
		// Rebuilt after transformation.
		m.sections[i].data = nil
	}
	return m, nil
}

// parseRelocs32 reads an i386 relocation section. An SHT_REL entry keeps its
// addend in the field it relocates: the addend moves into the reloc and the
// field becomes 0, so the image is in RELA form from here on and encode
// writes ELF32 RELA, whose addends Go's linker reads from the entry.
func (m *image) parseRelocs32(s section) error {
	target := &m.sections[s.info]
	entry := uint64(8)
	if s.typ == elf.SHT_RELA {
		entry = 12
	}
	if s.entsize != entry || uint64(len(s.data))%entry != 0 {
		return fmt.Errorf("invalid i386 relocation section %s", s.name)
	}
	for p := s.data; len(p) > 0; p = p[entry:] {
		info := binary.LittleEndian.Uint32(p[4:])
		r := reloc{off: uint64(binary.LittleEndian.Uint32(p)), sym: info >> 8, typ: elf.R_AARCH64(info & 0xff)}
		if int(r.sym) >= len(m.symbols) || r.off >= target.size {
			return fmt.Errorf("relocation outside symbol/section bounds")
		}
		if s.typ == elf.SHT_RELA {
			r.add = int64(int32(binary.LittleEndian.Uint32(p[8:])))
		} else if t := elf.R_386(r.typ); t != elf.R_386_NONE && t != elf.R_386_TLS_DESC_CALL {
			if !i386Field32(t) {
				return fmt.Errorf("unsupported i386 relocation %s in %s", elf.R_386(r.typ), target.name)
			}
			if target.typ == elf.SHT_NOBITS || r.off+4 > uint64(len(target.data)) {
				return fmt.Errorf("i386 relocation field outside %s", target.name)
			}
			r.add = int64(int32(binary.LittleEndian.Uint32(target.data[r.off:])))
			binary.LittleEndian.PutUint32(target.data[r.off:], 0)
		}
		target.relocs = append(target.relocs, r)
	}
	return nil
}

func (m *image) addSection(s section) uint32 {
	m.sections = append(m.sections, s)
	return uint32(len(m.sections) - 1)
}
func (m *image) addSymbol(name string, sect uint32, value, size uint64) uint32 {
	m.symbols = append(m.symbols, symbol{name: name, info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_OBJECT), sect: sect, value: value, size: size})
	return uint32(len(m.symbols) - 1)
}

// LLVM section types that carry linker directives.
const (
	shtLLVMLinkerOptions      elf.SectionType = 0x6fff4c01
	shtLLVMDependentLibraries elf.SectionType = 0x6fff4c04
)

// encode writes the image as a relocatable object. With SHN_LORESERVE or more
// sections it uses extended section numbering, which Bao's own passes read
// but Go's ELF loader does not; Translate keeps its output below the limit.
func (m *image) encode() ([]byte, error) {
	// Preserve section indices; replace old metadata with empty nonallocated
	// payloads. ELF link/info fields for live relocations are rebuilt below.
	sections := append([]section(nil), m.sections...)
	for i := range sections {
		if sections[i].typ == elf.SHT_RELA || sections[i].typ == elf.SHT_REL || sections[i].typ == elf.SHT_SYMTAB || sections[i].typ == elf.SHT_STRTAB || sections[i].typ == elf.SHT_GROUP || sections[i].typ == elf.SHT_SYMTAB_SHNDX {
			sections[i] = section{name: fmt.Sprintf(".bao.discard.%d", i), typ: elf.SHT_PROGBITS, align: 1}
		}
		// Clang emits empty .linker-options sections (for example with
		// -std=c++20). Go's linker never applied these directives, and cmd/go
		// 1.26.11 rejects .syso files containing either section type.
		if sections[i].typ == shtLLVMLinkerOptions || sections[i].typ == shtLLVMDependentLibraries {
			if sections[i].size != 0 {
				return nil, fmt.Errorf("embedded linker options section %s is unsupported; pass required libraries explicitly", sections[i].name)
			}
			sections[i] = section{name: fmt.Sprintf(".bao.discard.%d", i), typ: elf.SHT_PROGBITS, align: 1}
		}
	}
	var order []int
	for _, local := range []bool{true, false} {
		for i := 1; i < len(m.symbols); i++ {
			if (elf.ST_BIND(m.symbols[i].info) == elf.STB_LOCAL) == local {
				order = append(order, i)
			}
		}
	}
	// ELF32 (i386) differs only in field widths; its relocations are RELA too.
	elf32 := m.ptrSize() == 4
	symSize, relaSize, headerSize, sectionHeaderSize := 24, 24, 64, 64
	if elf32 {
		symSize, relaSize, headerSize, sectionHeaderSize = 16, 12, 52, 40
	}
	word := m.ptrSize()
	indices := make([]uint32, len(m.symbols))
	strtab := []byte{0}
	symtab := make([]byte, symSize)
	// xindex is SHT_SYMTAB_SHNDX: the section of each symbol whose st_shndx
	// is SHN_XINDEX.
	xindex := make([]byte, 4)
	extended := false
	shndx := func(sect uint32) uint16 {
		if sect < shnLoReserve && sect >= uint32(elf.SHN_LORESERVE) {
			extended = true
			xindex = binary.LittleEndian.AppendUint32(xindex, sect)
			return uint16(elf.SHN_XINDEX)
		}
		// One entry per symbol; reserved indices are kept in st_shndx.
		xindex = binary.LittleEndian.AppendUint32(xindex, 0)
		return uint16(sect)
	}
	firstGlobal := uint32(1)
	for _, i := range order {
		s := m.symbols[i]
		indices[i] = uint32(len(symtab) / symSize)
		off := uint32(len(strtab))
		strtab = append(append(strtab, s.name...), 0)
		b := make([]byte, symSize)
		binary.LittleEndian.PutUint32(b, off)
		if elf32 {
			if s.value > 0xffffffff || s.size > 0xffffffff {
				return nil, fmt.Errorf("symbol %s exceeds ELF32", s.name)
			}
			binary.LittleEndian.PutUint32(b[4:], uint32(s.value))
			binary.LittleEndian.PutUint32(b[8:], uint32(s.size))
			b[12] = s.info
			b[13] = s.other
			binary.LittleEndian.PutUint16(b[14:], shndx(s.sect))
		} else {
			b[4] = s.info
			b[5] = s.other
			binary.LittleEndian.PutUint16(b[6:], shndx(s.sect))
			binary.LittleEndian.PutUint64(b[8:], s.value)
			binary.LittleEndian.PutUint64(b[16:], s.size)
		}
		symtab = append(symtab, b...)
		if elf.ST_BIND(s.info) == elf.STB_LOCAL {
			firstGlobal++
		}
	}
	si := uint32(len(sections))
	sections = append(sections, section{name: ".symtab", typ: elf.SHT_SYMTAB, align: word, entsize: uint64(symSize), link: si + 1, info: firstGlobal, data: symtab}, section{name: ".strtab", typ: elf.SHT_STRTAB, align: 1, data: strtab})
	if extended {
		sections = append(sections, section{name: ".symtab_shndx", typ: elf.SHT_SYMTAB_SHNDX, align: 4, entsize: 4, link: si, data: xindex})
	}
	for i, s := range m.sections {
		if len(s.relocs) == 0 || s.flags&elf.SHF_ALLOC == 0 {
			continue
		}
		var b bytes.Buffer
		for _, r := range s.relocs {
			if elf32 {
				if r.off > 0xffffffff || r.add != int64(int32(r.add)) || indices[r.sym] >= 1<<24 || r.typ > 0xff {
					return nil, fmt.Errorf("relocation in %s exceeds ELF32", s.name)
				}
				_ = binary.Write(&b, binary.LittleEndian, [3]uint32{uint32(r.off), indices[r.sym]<<8 | uint32(r.typ), uint32(int32(r.add))})
				continue
			}
			_ = binary.Write(&b, binary.LittleEndian, [3]uint64{r.off, uint64(indices[r.sym])<<32 | uint64(r.typ), uint64(r.add)})
		}
		sections = append(sections, section{name: fmt.Sprintf(".rela.bao.%d", i), typ: elf.SHT_RELA, align: word, entsize: uint64(relaSize), link: si, info: uint32(i), data: b.Bytes()})
	}
	names := []byte{0}
	nameoffs := make([]uint32, len(sections)+1)
	sections = append(sections, section{name: ".shstrtab", typ: elf.SHT_STRTAB, align: 1})
	for i, s := range sections {
		nameoffs[i] = uint32(len(names))
		names = append(append(names, s.name...), 0)
	}
	sections[len(sections)-1].data = names
	out := make([]byte, headerSize)
	copy(out, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(out[16:], uint16(elf.ET_REL))
	binary.LittleEndian.PutUint16(out[18:], uint16(m.effectiveMachine()))
	binary.LittleEndian.PutUint32(out[20:], 1)
	// Offsets of e_flags and the header and section-count fields.
	flagsAt, sizesAt := 48, 52
	if elf32 {
		out[4] = 1
		flagsAt, sizesAt = 36, 40
	}
	binary.LittleEndian.PutUint32(out[flagsAt:], m.flags)
	binary.LittleEndian.PutUint16(out[sizesAt:], uint16(headerSize))
	binary.LittleEndian.PutUint16(out[sizesAt+6:], uint16(sectionHeaderSize))
	// Extended numbering keeps the count in section 0's sh_size and the
	// name table's index in its sh_link.
	shnum, shstrndx := uint64(len(sections)), uint32(len(sections)-1)
	if shnum >= uint64(elf.SHN_LORESERVE) {
		sections[0].size = shnum
		shnum = 0
	}
	if shstrndx >= uint32(elf.SHN_LORESERVE) {
		sections[0].link = shstrndx
		shstrndx = uint32(elf.SHN_XINDEX)
	}
	binary.LittleEndian.PutUint16(out[sizesAt+8:], uint16(shnum))
	binary.LittleEndian.PutUint16(out[sizesAt+10:], uint16(shstrndx))
	offsets := make([]uint64, len(sections))
	for i := 1; i < len(sections); i++ {
		s := &sections[i]
		align := max(1, s.align)
		if align&(align-1) != 0 {
			return nil, fmt.Errorf("non-power-of-two section alignment")
		}
		for uint64(len(out))%align != 0 {
			out = append(out, 0)
		}
		offsets[i] = uint64(len(out))
		if s.typ != elf.SHT_NOBITS {
			s.size = uint64(len(s.data))
			out = append(out, s.data...)
		}
	}
	for uint64(len(out))%word != 0 {
		out = append(out, 0)
	}
	if elf32 {
		if uint64(len(out)) > 0xffffffff {
			return nil, fmt.Errorf("object exceeds ELF32")
		}
		binary.LittleEndian.PutUint32(out[32:], uint32(len(out)))
		for i, s := range sections {
			b := make([]byte, sectionHeaderSize)
			if i > 0 {
				binary.LittleEndian.PutUint32(b, nameoffs[i])
				binary.LittleEndian.PutUint32(b[4:], uint32(s.typ))
				binary.LittleEndian.PutUint32(b[8:], uint32(s.flags))
				binary.LittleEndian.PutUint32(b[16:], uint32(offsets[i]))
				binary.LittleEndian.PutUint32(b[20:], uint32(s.size))
				binary.LittleEndian.PutUint32(b[24:], s.link)
				binary.LittleEndian.PutUint32(b[28:], s.info)
				binary.LittleEndian.PutUint32(b[32:], uint32(max(1, s.align)))
				binary.LittleEndian.PutUint32(b[36:], uint32(s.entsize))
			} else {
				binary.LittleEndian.PutUint32(b[20:], uint32(s.size))
				binary.LittleEndian.PutUint32(b[24:], s.link)
			}
			out = append(out, b...)
		}
		return out, nil
	}
	binary.LittleEndian.PutUint64(out[40:], uint64(len(out)))
	for i, s := range sections {
		b := make([]byte, 64)
		if i > 0 {
			binary.LittleEndian.PutUint32(b, nameoffs[i])
			binary.LittleEndian.PutUint32(b[4:], uint32(s.typ))
			binary.LittleEndian.PutUint64(b[8:], uint64(s.flags))
			binary.LittleEndian.PutUint64(b[24:], offsets[i])
			binary.LittleEndian.PutUint64(b[32:], s.size)
			binary.LittleEndian.PutUint32(b[40:], s.link)
			binary.LittleEndian.PutUint32(b[44:], s.info)
			binary.LittleEndian.PutUint64(b[48:], max(1, s.align))
			binary.LittleEndian.PutUint64(b[56:], s.entsize)
		} else {
			binary.LittleEndian.PutUint64(b[32:], s.size)
			binary.LittleEndian.PutUint32(b[40:], s.link)
		}
		out = append(out, b...)
	}
	return out, nil
}

func (m *image) effectiveMachine() elf.Machine {
	if m.machine == 0 {
		return elf.EM_AARCH64
	}
	return m.machine
}

// ptrSize is the width in bytes of a native pointer, and so of each word in
// the tables and descriptors Bao lays out in native data.
func (m *image) ptrSize() uint64 {
	return uint64(PointerSize(m.arch()))
}

// putPtr stores v as one native pointer word.
func (m *image) putPtr(b []byte, v uint64) {
	if m.ptrSize() == 4 {
		binary.LittleEndian.PutUint32(b, uint32(v))
		return
	}
	binary.LittleEndian.PutUint64(b, v)
}

// absReloc is the machine's relocation for one absolute pointer word.
func (m *image) absReloc() elf.R_AARCH64 {
	return map[elf.Machine]elf.R_AARCH64{elf.EM_AARCH64: elf.R_AARCH64_ABS64, elf.EM_X86_64: elf.R_AARCH64(elf.R_X86_64_64), elf.EM_LOONGARCH: elf.R_AARCH64(elf.R_LARCH_64), elf.EM_PPC64: elf.R_AARCH64(elf.R_PPC64_ADDR64), elf.EM_386: elf.R_AARCH64(elf.R_386_32)}[m.effectiveMachine()]
}

// PointerSize is the native pointer width in bytes on a Linux GOARCH.
func PointerSize(arch string) int {
	if arch == "386" {
		return 4
	}
	return 8
}

func (m *image) arch() string {
	switch m.effectiveMachine() {
	case elf.EM_X86_64:
		return "amd64"
	case elf.EM_LOONGARCH:
		return "loong64"
	case elf.EM_PPC64:
		return "ppc64le"
	case elf.EM_386:
		return "386"
	}
	return "arm64"
}
