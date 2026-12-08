package linuxelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"
)

// TestI386RELAddendsMoveIntoRelocs checks that an SHT_REL entry's implicit
// addend leaves the field for the reloc, so the encoded RELA cannot apply it
// twice, and that a stale field would be ignored.
func TestI386RELAddendsMoveIntoRelocs(t *testing.T) {
	text := make([]byte, 16)
	binary.LittleEndian.PutUint32(text[0:], 0xfffffffc) // PC32: -4
	binary.LittleEndian.PutUint32(text[8:], 12)         // R_386_32: +12
	m := &image{machine: elf.EM_386, sections: []section{{}, {name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, size: 16, data: text}}, symbols: []symbol{{}, {name: "f"}}}
	var rel []byte
	for _, e := range [][2]uint32{{0, 1<<8 | uint32(elf.R_386_PC32)}, {8, 1<<8 | uint32(elf.R_386_32)}, {12, 1<<8 | uint32(elf.R_386_TLS_DESC_CALL)}} {
		rel = binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(rel, e[0]), e[1])
	}
	binary.LittleEndian.PutUint32(text[12:], 0x10ff) // call *(%eax): no field to read
	if err := m.parseRelocs32(section{name: ".rel.text", typ: elf.SHT_REL, entsize: 8, info: 1, data: rel}); err != nil {
		t.Fatal(err)
	}
	got := m.sections[1].relocs
	if len(got) != 3 || got[0].add != -4 || got[1].add != 12 || got[2].add != 0 {
		t.Fatalf("addends %+v", got)
	}
	if binary.LittleEndian.Uint32(text[0:]) != 0 || binary.LittleEndian.Uint32(text[8:]) != 0 || binary.LittleEndian.Uint32(text[12:]) != 0x10ff {
		t.Fatalf("fields after parse: % x", text)
	}
	bad := binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, 0), 1<<8|uint32(elf.R_386_16))
	if err := m.parseRelocs32(section{name: ".rel.text", typ: elf.SHT_REL, entsize: 8, info: 1, data: bad}); err == nil {
		t.Fatal("16-bit i386 relocation accepted")
	}
}

// TestI386ELF32RoundTrip checks the encoded object is ELF32 RELA that both
// debug/elf and Bao's parser read back with signed addends.
func TestI386ELF32RoundTrip(t *testing.T) {
	m := &image{machine: elf.EM_386, sections: []section{{}, {name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, align: 16, size: 8, data: make([]byte, 8), relocs: []reloc{{off: 4, sym: 2, typ: elf.R_AARCH64(elf.R_386_PC32), add: -4}}}},
		symbols: []symbol{{}, {name: "local", info: byte(elf.STB_LOCAL)<<4 | byte(elf.STT_FUNC), sect: 1, size: 8}, {name: "ext", info: byte(elf.STB_GLOBAL) << 4}}}
	b, err := m.encode()
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if f.Class != elf.ELFCLASS32 || f.Machine != elf.EM_386 || f.Type != elf.ET_REL {
		t.Fatalf("header %s/%s/%s", f.Class, f.Machine, f.Type)
	}
	rela := f.Section(".rela.bao.1")
	if rela == nil || rela.Type != elf.SHT_RELA || rela.Entsize != 12 {
		t.Fatalf("relocation section %+v", rela)
	}
	syms, err := f.Symbols()
	if err != nil || len(syms) != 2 || syms[0].Name != "local" || syms[1].Name != "ext" {
		t.Fatalf("symbols %+v %v", syms, err)
	}
	again, err := parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if r := again.sections[1].relocs; len(r) != 1 || r[0].off != 4 || elf.R_386(r[0].typ) != elf.R_386_PC32 || r[0].add != -4 || again.sections[1].align != 16 {
		t.Fatalf("round trip %+v", again.sections[1])
	}
	if again.arch() != "386" || again.ptrSize() != 4 {
		t.Fatalf("arch %s", again.arch())
	}
}

func i386Image(text []byte, relocs []reloc, symbols ...symbol) *image {
	return &image{machine: elf.EM_386, sections: []section{{}, {name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, align: 16, size: uint64(len(text)), data: text, relocs: relocs},
		{name: ".data", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_WRITE, align: 4, size: 8, data: make([]byte, 8)}}, symbols: append([]symbol{{}}, symbols...)}
}

func TestBindI386(t *testing.T) {
	text := []byte{
		0x81, 0xc3, 0, 0, 0, 0, // 0: addl $_GLOBAL_OFFSET_TABLE_, %ebx (GOTPC at 2)
		0xff, 0x93, 0, 0, 0, 0, // 6: call *f@GOT(%ebx) (GOT32X at 8)
		0x8b, 0x83, 0, 0, 0, 0, // 12: movl puts@GOT(%ebx), %eax (GOT32X at 14)
		0xe8, 0, 0, 0, 0, // 18: call puts (PC32 at 19)
		0xe8, 0, 0, 0, 0, // 23: call optional (PLT32 at 24)
		0x83, 0xbb, 0, 0, 0, 0, 0, // 28: cmpl $0, optional@GOT(%ebx) (GOT32 at 30)
		0xc3,
	}
	g := func(off uint64, sym uint32, typ elf.R_386, add int64) reloc {
		return reloc{off: off, sym: sym, typ: elf.R_AARCH64(typ), add: add}
	}
	global := func(name string, sect uint16, typ elf.SymType) symbol {
		return symbol{name: name, info: byte(elf.STB_GLOBAL)<<4 | byte(typ), sect: sect}
	}
	m := i386Image(text, []reloc{g(2, 1, elf.R_386_GOTPC, 2), g(8, 2, elf.R_386_GOT32X, 0), g(14, 3, elf.R_386_GOT32X, 0), g(19, 3, elf.R_386_PC32, -4), g(24, 4, elf.R_386_PLT32, -4), g(30, 4, elf.R_386_GOT32, 0)},
		global("_GLOBAL_OFFSET_TABLE_", 0, elf.STT_NOTYPE), global("f", 1, elf.STT_FUNC), global("puts", 0, elf.STT_NOTYPE),
		symbol{name: "optional", info: byte(elf.STB_WEAK) << 4}, symbol{name: "__x86.get_pc_thunk.bx", info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC), other: byte(elf.STV_HIDDEN), sect: 1})
	m.sections[2].relocs = []reloc{g(4, 3, elf.R_386_32, 0)}
	p := &Plan{Namespace: "t_"}
	if err := p.bind([]*image{m}, map[string]string{"puts": "libc.so.6"}); err != nil {
		t.Fatal(err)
	}
	r := m.sections[1].relocs
	types := []elf.R_386{elf.R_386_GOTPC, elf.R_386_GOTOFF, elf.R_386_GOT32X, elf.R_386_PLT32, elf.R_386_PLT32, elf.R_386_GOTOFF}
	if len(r) != len(types) {
		t.Fatalf("relocs %+v", r)
	}
	for i, want := range types {
		if elf.R_386(r[i].typ) != want {
			t.Fatalf("reloc %d is %s, want %s", i, elf.R_386(r[i].typ), want)
		}
	}
	name := func(i uint32) string { return m.symbols[i].name }
	if name(r[0].sym) != "_GLOBAL_OFFSET_TABLE_" || name(r[2].sym) != "t_import_0" || name(r[3].sym) != "t_import_0" || !strings.HasPrefix(name(r[4].sym), "t_weak_null_call") {
		t.Fatalf("targets %s %s %s %s", name(r[0].sym), name(r[2].sym), name(r[3].sym), name(r[4].sym))
	}
	// The defined f is read through a cell holding its address; the missing
	// weak through a cell holding 0.
	fCell, zeroCell := m.symbols[r[1].sym], m.symbols[r[5].sym]
	cells := m.sections[fCell.sect]
	if cells.name != ".bao.got_cells" || fCell.sect != zeroCell.sect || fCell.value == zeroCell.value || len(cells.relocs) != 1 || cells.relocs[0].off != fCell.value || name(cells.relocs[0].sym) != "f" || elf.R_386(cells.relocs[0].typ) != elf.R_386_32 {
		t.Fatalf("cells %+v %+v %+v", fCell, zeroCell, cells)
	}
	if d := m.sections[2]; len(d.relocs) != 0 || len(p.Fixups) != 1 || p.Imports[0].Remote != "puts" {
		t.Fatalf("data pointer to an import must become a fixup: %+v %+v", d.relocs, p.Fixups)
	}
	if s := m.symbols[5]; elf.ST_BIND(s.info) != elf.STB_LOCAL {
		t.Fatalf("pc thunk stays %s", elf.ST_BIND(s.info))
	}
	if len(p.WeakZero) != 1 || p.WeakZero[0] != "optional" {
		t.Fatalf("weak zero %v", p.WeakZero)
	}
}

func TestBindI386Rejections(t *testing.T) {
	global := func(name string) symbol { return symbol{name: name, info: byte(elf.STB_GLOBAL) << 4} }
	for _, tc := range []struct {
		name string
		text []byte
		r    reloc
		want string
	}{
		{"non-call PC32 to import", []byte{0x8d, 0x05, 0, 0, 0, 0}, reloc{off: 2, sym: 1, typ: elf.R_AARCH64(elf.R_386_PC32)}, "requires GOT or PLT"},
		{"absolute import in text", []byte{0xa1, 0, 0, 0, 0}, reloc{off: 1, sym: 1, typ: elf.R_AARCH64(elf.R_386_32)}, "compile with -fPIC"},
		{"GOT without base", []byte{0xff, 0x15, 0, 0, 0, 0}, reloc{off: 2, sym: 1, typ: elf.R_AARCH64(elf.R_386_GOT32X)}, "without a base register"},
		{"GOTOFF to import", []byte{0x8d, 0x83, 0, 0, 0, 0}, reloc{off: 2, sym: 1, typ: elf.R_AARCH64(elf.R_386_GOTOFF)}, "GOT-relative reference to external"},
		{"16-bit", []byte{0x66, 0, 0, 0, 0}, reloc{off: 1, sym: 1, typ: elf.R_AARCH64(elf.R_386_16)}, "unsupported allocated i386 relocation"},
	} {
		m := i386Image(tc.text, []reloc{tc.r}, global("puts"))
		if err := (&Plan{Namespace: "t_"}).bind([]*image{m}, map[string]string{"puts": "libc.so.6"}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// i386TLSImage has .tdata with x at 0 and y at 8, and text using them.
func i386TLSImage(text []byte, relocs []reloc) *image {
	tls := func(name string, value uint64) symbol {
		return symbol{name: name, info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_TLS), sect: 3, value: value, size: 4}
	}
	m := i386Image(text, relocs, tls("x", 0), tls("y", 8), symbol{name: "t_tls_get_addr", info: byte(elf.STB_GLOBAL) << 4}, symbol{name: "_TLS_MODULE_BASE_", info: byte(elf.STB_GLOBAL) << 4})
	m.sections = append(m.sections, section{name: ".tdata", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_WRITE | elf.SHF_TLS, align: 4, size: 16, data: make([]byte, 16)})
	return m
}

func i386Reloc(off uint64, sym uint32, t elf.R_386, add int64) reloc {
	return reloc{off: off, sym: sym, typ: elf.R_AARCH64(t), add: add}
}

func TestI386GDLDLowering(t *testing.T) {
	text := []byte{
		0x8d, 0x04, 0x1d, 0, 0, 0, 0, // 0: leal x@tlsgd(,%ebx,1), %eax
		0xe8, 0, 0, 0, 0, // 7: call ___tls_get_addr@PLT
		0x8d, 0x83, 0, 0, 0, 0, // 12: leal y@tlsldm(%ebx), %eax
		0xff, 0x93, 0, 0, 0, 0, // 18: call *___tls_get_addr@GOT(%ebx)
		0x8b, 0x80, 0, 0, 0, 0, // 24: movl y@dtpoff+4(%eax), %eax
	}
	m := i386TLSImage(text, []reloc{i386Reloc(3, 1, elf.R_386_TLS_GD, 0), i386Reloc(8, 3, elf.R_386_PLT32, -4), i386Reloc(14, 2, elf.R_386_TLS_LDM, 0), i386Reloc(20, 3, elf.R_386_GOT32X, 0), i386Reloc(26, 2, elf.R_386_TLS_LDO_32, 4)})
	p := &Plan{Namespace: "t_"}
	if err := p.lowerDynamicTLS(m); err != nil {
		t.Fatal(err)
	}
	r := m.sections[1].relocs
	if len(r) != 4 || elf.R_386(r[0].typ) != elf.R_386_GOTOFF || elf.R_386(r[1].typ) != elf.R_386_PLT32 || elf.R_386(r[2].typ) != elf.R_386_GOTOFF || elf.R_386(r[3].typ) != elf.R_386_GOT32X {
		t.Fatalf("relocs %+v", r)
	}
	gd, ld := m.symbols[r[0].sym], m.symbols[r[2].sym]
	desc := m.sections[gd.sect]
	if gd.size != 8 || ld.size != 8 || gd.sect != ld.sect || desc.name != ".bao.tls_descriptors" || len(desc.relocs) != 0 {
		t.Fatalf("descriptors %+v %+v %+v", gd, ld, desc)
	}
	// GD's second word is x's template offset; LD's is the block base, 0.
	if binary.LittleEndian.Uint32(desc.data[gd.value+4:]) != 0 || binary.LittleEndian.Uint32(desc.data[ld.value+4:]) != 0 || gd.value == ld.value {
		t.Fatalf("descriptor words % x", desc.data)
	}
	if got := binary.LittleEndian.Uint32(text[26:]); got != 12 {
		t.Fatalf("y@dtpoff+4 folded to %d", got)
	}
	if !bytes.Equal(text[:3], []byte{0x8d, 0x04, 0x1d}) || text[7] != 0xe8 || text[18] != 0xff {
		t.Fatal("instructions changed")
	}
}

func TestI386GNU2Lowering(t *testing.T) {
	text := []byte{
		0x8d, 0x83, 0, 0, 0, 0, // 0: leal y@tlsdesc(%ebx), %eax
		0xff, 0x10, // 6: call *y@tlscall(%eax)
		0x8d, 0x83, 0, 0, 0, 0, // 8: leal _TLS_MODULE_BASE_@tlsdesc(%ebx), %eax
		0xff, 0x10, // 14: call *_TLS_MODULE_BASE_@tlscall(%eax)
	}
	m := i386TLSImage(text, []reloc{i386Reloc(2, 2, elf.R_386_TLS_GOTDESC, 0), i386Reloc(6, 2, elf.R_386_TLS_DESC_CALL, 0), i386Reloc(10, 4, elf.R_386_TLS_GOTDESC, 0), i386Reloc(14, 4, elf.R_386_TLS_DESC_CALL, 0)})
	p := &Plan{Namespace: "t_"}
	if err := p.lowerDynamicTLS(m); err != nil {
		t.Fatal(err)
	}
	r := m.sections[1].relocs
	if len(r) != 2 || elf.R_386(r[0].typ) != elf.R_386_GOTOFF || elf.R_386(r[1].typ) != elf.R_386_GOTOFF {
		t.Fatalf("relocs %+v", r)
	}
	y, base := m.symbols[r[0].sym], m.symbols[r[1].sym]
	desc := m.sections[y.sect]
	if binary.LittleEndian.Uint32(desc.data[y.value+4:]) != 8 || binary.LittleEndian.Uint32(desc.data[base.value+4:]) != 0 {
		t.Fatalf("descriptor words % x", desc.data)
	}
	if len(desc.relocs) != 2 || elf.R_386(desc.relocs[0].typ) != elf.R_386_32 || m.symbols[desc.relocs[0].sym].name != "t_tls_thunk" || desc.relocs[0].off != y.value {
		t.Fatalf("thunk words %+v", desc.relocs)
	}
	if m.symbols[4].name == "_TLS_MODULE_BASE_" || len(p.TLSDescriptorSymbols) != 2 {
		t.Fatal("module base not retired or descriptors not listed")
	}
}

func TestI386TLSRejections(t *testing.T) {
	for _, tc := range []struct {
		name   string
		text   []byte
		relocs []reloc
		want   string
	}{
		{"initial exec", []byte{0x8b, 0x83, 0, 0, 0, 0}, []reloc{i386Reloc(2, 1, elf.R_386_TLS_GOTIE, 0)}, "unsupported i386 TLS model"},
		{"local exec", []byte{0x65, 0xa1, 0, 0, 0, 0}, []reloc{i386Reloc(2, 1, elf.R_386_TLS_LE_32, 0)}, "unsupported i386 TLS model"},
		{"Sun GD", []byte{0x8d, 0x83, 0, 0, 0, 0}, []reloc{i386Reloc(2, 1, elf.R_386_TLS_GD_32, 0)}, "unsupported i386 TLS model"},
		{"GD without call", []byte{0x8d, 0x04, 0x1d, 0, 0, 0, 0}, []reloc{i386Reloc(3, 1, elf.R_386_TLS_GD, 0)}, "incomplete i386 GD/LD"},
		{"GD calling another function", []byte{0x8d, 0x04, 0x1d, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0}, []reloc{i386Reloc(3, 1, elf.R_386_TLS_GD, 0), i386Reloc(8, 2, elf.R_386_PLT32, -4)}, "resolver call"},
		{"GD with a gap before the call", []byte{0x8d, 0x04, 0x1d, 0, 0, 0, 0, 0x90, 0xe8, 0, 0, 0, 0}, []reloc{i386Reloc(3, 1, elf.R_386_TLS_GD, 0), i386Reloc(9, 3, elf.R_386_PLT32, -4)}, "resolver call"},
		{"GD into another register", []byte{0x8d, 0x8b, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0}, []reloc{i386Reloc(2, 1, elf.R_386_TLS_GD, 0), i386Reloc(7, 3, elf.R_386_PLT32, -4)}, "GD/LD TLS LEA"},
		{"TLSDESC MOV", []byte{0x8b, 0x83, 0, 0, 0, 0}, []reloc{i386Reloc(2, 1, elf.R_386_TLS_GOTDESC, 0)}, "TLSDESC LEA"},
		{"TLSDESC call form", []byte{0xff, 0x13}, []reloc{i386Reloc(0, 1, elf.R_386_TLS_DESC_CALL, 0)}, "CALL *(%eax)"},
		{"dtpoff of non-TLS", []byte{0, 0, 0, 0}, []reloc{i386Reloc(0, 3, elf.R_386_TLS_LDO_32, 0)}, "local-dynamic TLS offset"},
	} {
		m := i386TLSImage(tc.text, tc.relocs)
		if err := (&Plan{Namespace: "t_"}).lowerDynamicTLS(m); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
