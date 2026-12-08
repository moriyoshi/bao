package linuxelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"
)

// soFixture describes a small shared object, AArch64 unless machine says
// otherwise: a read-only executable segment holding the dynamic metadata,
// code and unwind tables, and a writable segment at rw holding .dynamic,
// .init_array, GOT slots, data and the TLS initializer. An i386 fixture is
// ELF32 with REL tables, its addends written into the relocated slots.
type soFixture struct {
	machine  elf.Machine // AArch64 when zero
	codeEnd  uint64      // end of the executable segment's memory
	rw       uint64
	pie      bool
	textrel  bool
	extra    []dynReloc
	noShdrs  bool
	exportTL bool
	imported string   // the import's name, puts when empty
	foreign  bool     // also carry the other relocation format's table tag
	relr     []uint64 // packed relative relocation entries
	inPlace  map[uint64]uint64
}

const (
	soText     = 0x800
	soEHFrame  = 0x900
	soEHHdr    = 0x980
	soDynsym   = 0x200
	soDynstr   = 0x300
	soRela     = 0x400
	soRelr     = 0x600
	soDynSize  = 0xc0
	soInitOff  = soDynSize        // .init_array
	soGOT      = soInitOff + 8    // GLOB_DAT puts
	soDesc     = soGOT + 8        // TLSDESC pair
	soPtr      = soDesc + 16      // RELATIVE -> obj
	soObj      = soPtr + 8        // exported obj
	soTData    = soObj + 8        // TLS initializer, RELATIVE -> fn
	soFileSize = soTData + 8 + 16 // a little trailing data
)

// soType returns the lowest dynamic relocation type of a kind on a machine.
func soType(machine elf.Machine, kind soKind) elf.R_AARCH64 {
	best := uint32(1 << 31)
	for t, k := range soArches[machine].kinds {
		if k == kind && t < best {
			best = t
		}
	}
	return elf.R_AARCH64(best)
}

func (o soFixture) build() []byte {
	if o.machine == 0 {
		o.machine = elf.EM_AARCH64
	}
	if o.imported == "" {
		o.imported = "puts"
	}
	elf32 := o.machine == elf.EM_386
	word, symEnt, relEnt, ehSize, phEnt, shEnt := uint64(8), 24, 24, 64, 56, 64
	if elf32 {
		word, symEnt, relEnt, ehSize, phEnt, shEnt = 4, 16, 8, 52, 32, 40
	}
	le := binary.LittleEndian
	put := func(b []byte, v uint64) {
		if elf32 {
			le.PutUint32(b, uint32(v))
		} else {
			le.PutUint64(b, v)
		}
	}
	typ := func(k soKind) elf.R_AARCH64 { return soType(o.machine, k) }
	if o.codeEnd == 0 {
		o.codeEnd = 0x1000
	}
	if o.rw == 0 {
		o.rw = 0x20000
	}
	rx := make([]byte, 0x1000)
	rwData := make([]byte, soFileSize)
	strtab := []byte("\x00" + o.imported + "\x00fn\x00obj\x00tv\x00")
	nameFn := uint32(len(o.imported) + 2)
	copy(rx[soDynstr:], strtab)
	sym := func(i int, name uint32, info byte, shndx uint16, value, size uint64) {
		b := rx[soDynsym+symEnt*i:]
		le.PutUint32(b, name)
		if elf32 {
			le.PutUint32(b[4:], uint32(value))
			le.PutUint32(b[8:], uint32(size))
			b[12] = info
			le.PutUint16(b[14:], shndx)
			return
		}
		b[4] = info
		le.PutUint16(b[6:], shndx)
		le.PutUint64(b[8:], value)
		le.PutUint64(b[16:], size)
	}
	tvBind := elf.STB_LOCAL
	if o.exportTL {
		tvBind = elf.STB_GLOBAL
	}
	sym(1, 1, byte(elf.STB_GLOBAL)<<4|byte(elf.STT_FUNC), 0, 0, 0)                   // puts
	sym(2, nameFn, byte(elf.STB_GLOBAL)<<4|byte(elf.STT_FUNC), 4, soText, 8)         // fn
	sym(3, nameFn+3, byte(elf.STB_GLOBAL)<<4|byte(elf.STT_OBJECT), 9, o.rw+soObj, 8) // obj
	sym(4, nameFn+7, byte(tvBind)<<4|byte(elf.STT_TLS), 8, 8, 8)                     // tv, TLS offset 8
	le.PutUint32(rx[soText:], 0xd65f03c0)                                            // ret
	le.PutUint32(rx[soText+4:], 0xd65f03c0)                                          // ret
	le.PutUint32(rx[soEHFrame:], 0)                                                  // terminator only
	copy(rx[soEHHdr:], []byte{1, 0x1b, 0x03, 0x3b})                                  // version, pcrel|sdata4
	delta := int32(soEHFrame - (soEHHdr + 4))
	le.PutUint32(rx[soEHHdr+4:], uint32(delta)) // eh_frame_ptr
	relocs := []dynReloc{
		{off: o.rw + soInitOff, typ: typ(soRelative), add: soText},
		{off: o.rw + soGOT, typ: typ(soAbsolute), sym: 1},
		{off: o.rw + soPtr, typ: typ(soRelative), add: int64(o.rw + soObj)},
		{off: o.rw + soTData, typ: typ(soRelative), add: soText + 4},
	}
	// A descriptor where Bao has a thunk, else a __tls_get_addr pair.
	if soArches[o.machine].descriptors {
		relocs = append(relocs, dynReloc{off: o.rw + soDesc, typ: typ(soDescriptor), sym: 4})
	} else {
		relocs = append(relocs, dynReloc{off: o.rw + soDesc, typ: typ(soModule), sym: 4}, dynReloc{off: o.rw + soDesc + 8, typ: typ(soTLSOffset), sym: 4})
	}
	if o.textrel {
		relocs = append(relocs, dynReloc{off: soText, typ: typ(soRelative)})
	}
	relocs = append(relocs, o.extra...)
	for i, r := range relocs {
		b := rx[soRela+relEnt*i:]
		if !elf32 {
			le.PutUint64(b, r.off)
			le.PutUint64(b[8:], uint64(r.sym)<<32|uint64(r.typ))
			le.PutUint64(b[16:], uint64(r.add))
			continue
		}
		le.PutUint32(b, uint32(r.off))
		le.PutUint32(b[4:], r.sym<<8|uint32(r.typ)&0xff)
		// REL: the addend lives in the slot, a descriptor's in its argument.
		at := r.off
		if elf.R_386(r.typ) == elf.R_386_TLS_DESC {
			at += 4
		}
		switch {
		case at >= o.rw && at+4 <= o.rw+soFileSize:
			le.PutUint32(rwData[at-o.rw:], uint32(r.add))
		case at+4 <= uint64(len(rx)):
			le.PutUint32(rx[at:], uint32(r.add))
		}
	}
	for off, v := range o.inPlace {
		put(rwData[off-o.rw:], v)
	}
	relTag, relSzTag, relEntTag, relSect, relType := elf.DT_RELA, elf.DT_RELASZ, elf.DT_RELAENT, ".rela.dyn", elf.SHT_RELA
	foreign := elf.DT_REL
	if elf32 {
		relTag, relSzTag, relEntTag, relSect, relType = elf.DT_REL, elf.DT_RELSZ, elf.DT_RELENT, ".rel.dyn", elf.SHT_REL
		foreign = elf.DT_RELA
	}
	dyn := [][2]uint64{
		{uint64(relTag), soRela}, {uint64(relSzTag), uint64(relEnt * len(relocs))}, {uint64(relEntTag), uint64(relEnt)},
		{uint64(elf.DT_SYMTAB), soDynsym}, {uint64(elf.DT_STRTAB), soDynstr}, {uint64(elf.DT_STRSZ), uint64(len(strtab))}, {uint64(elf.DT_SYMENT), uint64(symEnt)},
		{uint64(elf.DT_INIT_ARRAY), o.rw + soInitOff}, {uint64(elf.DT_INIT_ARRAYSZ), word},
	}
	if o.pie {
		dyn = append(dyn, [2]uint64{uint64(elf.DT_FLAGS_1), uint64(elf.DF_1_PIE)})
	}
	if o.foreign {
		dyn = append(dyn, [2]uint64{uint64(foreign), soRela})
	}
	if len(o.relr) != 0 {
		for i, e := range o.relr {
			put(rx[soRelr+uint64(i)*word:], e)
		}
		dyn = append(dyn, [2]uint64{uint64(dtRELR), soRelr}, [2]uint64{uint64(dtRELRSZ), uint64(len(o.relr)) * word}, [2]uint64{uint64(dtRELRENT), word})
	}
	for i, d := range dyn {
		put(rwData[2*word*uint64(i):], d[0])
		put(rwData[2*word*uint64(i)+word:], d[1])
	}

	// File: ELF header and program headers inside the first page, the
	// writable segment's bytes at 0x1000, then section headers.
	out := append([]byte{}, rx...)
	out = append(out, rwData...)
	shoff := uint64(len(out))
	type shdr struct {
		name            string
		typ             elf.SectionType
		flags           elf.SectionFlag
		addr, off, size uint64
		link, info      uint32
		align, entsize  uint64
	}
	shdrs := []shdr{{},
		{".dynsym", elf.SHT_DYNSYM, elf.SHF_ALLOC, soDynsym, soDynsym, 5 * uint64(symEnt), 2, 4, word, uint64(symEnt)},
		{".dynstr", elf.SHT_STRTAB, elf.SHF_ALLOC, soDynstr, soDynstr, uint64(len(strtab)), 0, 0, 1, 0},
		{relSect, relType, elf.SHF_ALLOC, soRela, soRela, uint64(relEnt * len(relocs)), 1, 0, word, uint64(relEnt)},
		{".text", elf.SHT_PROGBITS, elf.SHF_ALLOC | elf.SHF_EXECINSTR, soText, soText, 8, 0, 0, 4, 0},
		{".eh_frame", elf.SHT_PROGBITS, elf.SHF_ALLOC, soEHFrame, soEHFrame, 4, 0, 0, word, 0},
		{".eh_frame_hdr", elf.SHT_PROGBITS, elf.SHF_ALLOC, soEHHdr, soEHHdr, 12, 0, 0, 4, 0},
		{".dynamic", elf.SHT_DYNAMIC, elf.SHF_ALLOC | elf.SHF_WRITE, o.rw, 0x1000, soDynSize, 2, 0, word, 2 * word},
		{".tdata", elf.SHT_PROGBITS, elf.SHF_ALLOC | elf.SHF_WRITE | elf.SHF_TLS, o.rw + soTData, 0x1000 + soTData, 8, 0, 0, 8, 0},
		{".data", elf.SHT_PROGBITS, elf.SHF_ALLOC | elf.SHF_WRITE, o.rw + soInitOff, 0x1000 + soInitOff, soTData - soInitOff, 0, 0, 8, 0},
		{".shstrtab", elf.SHT_STRTAB, 0, 0, 0, 0, 0, 0, 1, 0},
	}
	if o.noShdrs {
		shdrs = shdrs[:1]
	}
	var names []byte
	nameOff := make([]uint32, len(shdrs))
	for i, s := range shdrs {
		nameOff[i] = uint32(len(names))
		names = append(append(names, s.name...), 0)
	}
	shstr := uint64(len(out)) + uint64(shEnt*len(shdrs))
	if !o.noShdrs {
		shdrs[len(shdrs)-1].off, shdrs[len(shdrs)-1].size = shstr, uint64(len(names))
	}
	for i, s := range shdrs {
		b := make([]byte, shEnt)
		if i > 0 && elf32 {
			for j, v := range []uint64{uint64(nameOff[i]), uint64(s.typ), uint64(s.flags), s.addr, s.off, s.size, uint64(s.link), uint64(s.info), s.align, s.entsize} {
				le.PutUint32(b[4*j:], uint32(v))
			}
		} else if i > 0 {
			le.PutUint32(b, nameOff[i])
			le.PutUint32(b[4:], uint32(s.typ))
			le.PutUint64(b[8:], uint64(s.flags))
			le.PutUint64(b[16:], s.addr)
			le.PutUint64(b[24:], s.off)
			le.PutUint64(b[32:], s.size)
			le.PutUint32(b[40:], s.link)
			le.PutUint32(b[44:], s.info)
			le.PutUint64(b[48:], s.align)
			le.PutUint64(b[56:], s.entsize)
		}
		out = append(out, b...)
	}
	out = append(out, names...)

	class := byte(elf.ELFCLASS64)
	if elf32 {
		class = byte(elf.ELFCLASS32)
	}
	copy(out, []byte{0x7f, 'E', 'L', 'F', class, 1, 1})
	le.PutUint16(out[16:], uint16(elf.ET_DYN))
	le.PutUint16(out[18:], uint16(o.machine))
	le.PutUint32(out[20:], 1)
	phdrs := []elf.ProgHeader{
		{Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_X, Off: 0, Vaddr: 0, Filesz: 0x1000, Memsz: o.codeEnd, Align: 0x10000},
		{Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_W, Off: 0x1000, Vaddr: o.rw, Filesz: soFileSize, Memsz: 0x200, Align: 0x10000},
		{Type: elf.PT_DYNAMIC, Flags: elf.PF_R | elf.PF_W, Off: 0x1000, Vaddr: o.rw, Filesz: soDynSize, Memsz: soDynSize, Align: word},
		{Type: elf.PT_TLS, Flags: elf.PF_R, Off: 0x1000 + soTData, Vaddr: o.rw + soTData, Filesz: 8, Memsz: 16, Align: 8},
		{Type: elf.PT_GNU_RELRO, Flags: elf.PF_R, Off: 0x1000, Vaddr: o.rw, Filesz: soObj, Memsz: soObj, Align: 1},
		{Type: elf.PT_GNU_EH_FRAME, Flags: elf.PF_R, Off: soEHHdr, Vaddr: soEHHdr, Filesz: 12, Memsz: 12, Align: 4},
	}
	if elf32 {
		// e_entry, e_phoff, e_shoff, e_flags, then the 16-bit sizes and counts.
		le.PutUint32(out[28:], uint32(ehSize))
		le.PutUint32(out[32:], uint32(shoff))
		for i, v := range []int{ehSize, phEnt, len(phdrs), shEnt, len(shdrs), len(shdrs) - 1} {
			le.PutUint16(out[40+2*i:], uint16(v))
		}
		for i, p := range phdrs {
			b := out[ehSize+phEnt*i:]
			for j, v := range []uint64{uint64(p.Type), p.Off, p.Vaddr, p.Vaddr, p.Filesz, p.Memsz, uint64(p.Flags), p.Align} {
				le.PutUint32(b[4*j:], uint32(v))
			}
		}
		return out
	}
	le.PutUint32(out[48:], map[elf.Machine]uint32{elf.EM_PPC64: 2, elf.EM_LOONGARCH: 0x43}[o.machine])
	le.PutUint64(out[32:], uint64(ehSize)) // phoff
	le.PutUint64(out[40:], shoff)
	le.PutUint16(out[52:], uint16(ehSize))
	le.PutUint16(out[54:], uint16(phEnt))
	le.PutUint16(out[56:], uint16(len(phdrs)))
	le.PutUint16(out[58:], uint16(shEnt))
	le.PutUint16(out[60:], uint16(len(shdrs)))
	le.PutUint16(out[62:], uint16(len(shdrs)-1))
	for i, p := range phdrs {
		b := out[ehSize+phEnt*i:]
		le.PutUint32(b, uint32(p.Type))
		le.PutUint32(b[4:], uint32(p.Flags))
		le.PutUint64(b[8:], p.Off)
		le.PutUint64(b[16:], p.Vaddr)
		le.PutUint64(b[24:], p.Vaddr)
		le.PutUint64(b[32:], p.Filesz)
		le.PutUint64(b[40:], p.Memsz)
		le.PutUint64(b[48:], p.Align)
	}
	return out
}

func TestDelinkSharedObject(t *testing.T) {
	for _, machine := range []elf.Machine{elf.EM_AARCH64, elf.EM_X86_64, elf.EM_LOONGARCH, elf.EM_PPC64, elf.EM_386} {
		t.Run(machine.String(), func(t *testing.T) { testDelink(t, machine) })
	}
}

func testDelink(t *testing.T, machine elf.Machine) {
	in := soFixture{machine: machine}.build()
	if !IsSharedObject(in) {
		t.Fatal("fixture is not ET_DYN")
	}
	d, err := delink(in, "t_")
	if err != nil {
		t.Fatal(err)
	}
	m, info := d.m, d.info
	abs := soArches[machine].abs
	blob := m.sections[1]
	if m.machine != machine || blob.flags != elf.SHF_ALLOC|elf.SHF_EXECINSTR || blob.align != 4096 || uint64(len(blob.data)) != 0x20200+sharedObjectPad || info.ImageSize != uint64(len(blob.data)) {
		t.Fatalf("image section %+v", blob.flags)
	}
	if binary.LittleEndian.Uint32(blob.data[soText:]) != 0xd65f03c0 {
		t.Fatal("code not carried at its image offset")
	}
	want := map[uint64]reloc{
		0x20000 + soInitOff: {typ: abs, sym: 1, add: soText},
		0x20000 + soPtr:     {typ: abs, sym: 1, add: 0x20000 + soObj},
		0x20000 + soTData:   {typ: abs, sym: 1, add: soText + 4},
		0x20200:             {typ: abs, sym: 1}, // PIE check
	}
	if soArches[machine].descriptors {
		want[0x20000+soDesc] = reloc{typ: relocImageTLSDescriptor, add: 8}
	} else {
		want[0x20000+soDesc+8] = reloc{typ: relocImageTLSOffset, add: 8}
	}
	for _, r := range blob.relocs {
		if r.off == 0x20000+soGOT {
			if s := m.symbols[r.sym]; s.name != "puts" || s.sect != 0 || r.typ != abs {
				t.Fatalf("GOT import became %+v against %+v", r, s)
			}
			continue
		}
		w, ok := want[r.off]
		if !ok || r.typ != w.typ || r.add != w.add || (w.sym != 0 && r.sym != w.sym) {
			t.Fatalf("unexpected image relocation %+v", r)
		}
		if (r.typ == relocImageTLSDescriptor || r.typ == relocImageTLSOffset) && (m.symbols[r.sym].sect == 0 || m.sections[m.symbols[r.sym].sect].flags&elf.SHF_TLS == 0) {
			t.Fatal("TLS slot does not name the TLS template")
		}
		delete(want, r.off)
	}
	if len(want) != 0 {
		t.Fatalf("missing image relocations %+v", want)
	}
	var tdata, init *section
	for i := range m.sections {
		switch m.sections[i].name {
		case ".tdata":
			tdata = &m.sections[i]
		case ".init_array":
			init = &m.sections[i]
		}
	}
	if tdata == nil || tdata.size != 16 || len(tdata.relocs) != 1 || tdata.relocs[0].off != 0 || tdata.relocs[0].add != soText+4 {
		t.Fatalf("TLS initializer pointer not relocated in the template: %+v", tdata)
	}
	if init == nil || init.typ != elf.SHT_INIT_ARRAY || len(init.relocs) != 1 || init.relocs[0].add != soText {
		t.Fatalf("constructor table %+v", init)
	}
	if len(info.Exports) != 2 || info.Exports[0] != (Export{"fn", "func", soText, 8}) || info.Exports[1] != (Export{"obj", "object", 0x20000 + soObj, 8}) {
		t.Fatalf("exports %+v", info.Exports)
	}
	if info.MaxPageSize != 65536 || len(info.Writable) != 1 || info.Writable[0] != (Range{0x20000, 0x20200}) || len(info.RELRO) != 1 || info.RELRO[0] != (Range{0x20000, 0x20000 + soObj}) {
		t.Fatalf("protection plan %+v %+v %+v", info.MaxPageSize, info.Writable, info.RELRO)
	}
	if info.CheckOffset != 0x20200 {
		t.Fatalf("base check at %#x", info.CheckOffset)
	}
	if d.ehFrame != soEHFrame {
		t.Fatalf("unwind table at %#x", d.ehFrame)
	}
}

func TestDelinkLimitsPageSizeToSegmentGaps(t *testing.T) {
	d, err := delink(soFixture{codeEnd: 0x1c000}.build(), "t_")
	if err != nil || d.info.MaxPageSize != 16384 {
		t.Fatalf("16 KiB gap: %v %+v", err, d)
	}
	if _, err := delink(soFixture{codeEnd: 0x1f800}.build(), "t_"); err == nil || !strings.Contains(err.Error(), "within 4 KiB of executable code") {
		t.Fatalf("2 KiB gap accepted: %v", err)
	}
}

func TestDelinkRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		o    soFixture
		want string
	}{
		"text relocation": {soFixture{textrel: true}, "text relocations are unsupported"},
		"ifunc":           {soFixture{extra: []dynReloc{{off: 0x20000 + soObj + 8, typ: elf.R_AARCH64_IRELATIVE}}}, "indirect functions"},
		"initial-exec":    {soFixture{extra: []dynReloc{{off: 0x20000 + soObj + 8, typ: elf.R_AARCH64_TLS_TPREL64, sym: 4}}}, "initial-exec TLS"},
		"overlap":         {soFixture{extra: []dynReloc{{off: 0x20000 + soPtr, typ: elf.R_AARCH64_RELATIVE}}}, "overlapping"},
		"tls address":     {soFixture{extra: []dynReloc{{off: 0x20000 + soObj + 8, typ: elf.R_AARCH64_ABS64, sym: 4}}}, "thread-local"},
		"copy":            {soFixture{extra: []dynReloc{{off: 0x20000 + soObj + 8, typ: elf.R_AARCH64_COPY, sym: 3}}}, "copy relocations"},
		"arm64 resolver":  {soFixture{extra: []dynReloc{{off: 0x20000 + soObj + 8, typ: elf.R_AARCH64_TLS_DTPMOD64, sym: 4}}}, "TLS runtime does not provide"},
		"loong64 desc":    {soFixture{machine: elf.EM_LOONGARCH, extra: []dynReloc{{off: 0x20000 + soObj + 8, typ: elf.R_AARCH64(elf.R_LARCH_TLS_DESC64), sym: 4}}}, "TLS runtime does not provide"},
		"amd64 ifunc":     {soFixture{machine: elf.EM_X86_64, extra: []dynReloc{{off: 0x20000 + soObj + 8, typ: elf.R_AARCH64(elf.R_X86_64_IRELATIVE)}}}, "indirect functions"},
		"pie":             {soFixture{pie: true}, "position-independent executable"},
		"no headers":      {soFixture{noShdrs: true}, "section headers"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := delink(tc.o.build(), "t_"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// A shared object's TLS descriptor slot becomes a Bao descriptor in place,
// and its GOT import a fixup addressed from the image base.
func TestSharedObjectTLSAndImportLowering(t *testing.T) {
	d, err := delink(soFixture{}.build(), "test_")
	if err != nil {
		t.Fatal(err)
	}
	m := d.m
	p := &Plan{Namespace: "test_", SharedObject: d.info}
	if err := p.lowerTLS(m); err != nil {
		t.Fatal(err)
	}
	if p.TLSDescriptors != 1 || p.TLSTemplateSize != 16 {
		t.Fatalf("descriptors %d template %d", p.TLSDescriptors, p.TLSTemplateSize)
	}
	// Static TLS repoints the descriptor through a symbol at its slot.
	if len(p.TLSDescriptorSymbols) != 1 {
		t.Fatalf("descriptor symbols %v", p.TLSDescriptorSymbols)
	}
	for _, s := range m.symbols {
		if s.name == p.TLSDescriptorSymbols[0] && (s.sect != 1 || s.value != 0x20000+soDesc) {
			t.Fatalf("descriptor symbol at section %d offset %#x", s.sect, s.value)
		}
	}
	blob := &m.sections[1]
	if got := binary.LittleEndian.Uint64(blob.data[0x20000+soDesc+8:]); got != 8 {
		t.Fatalf("descriptor offset %d", got)
	}
	if err := p.bind([]*image{m, thunkHelper()}, map[string]string{"puts": "libc.so.6"}); err != nil {
		t.Fatal(err)
	}
	if len(p.Fixups) != 1 || p.Fixups[0] != (Fixup{Location: "test_so_base", Offset: 0x20000 + soGOT, Import: "test_import_0"}) {
		t.Fatalf("fixups %+v", p.Fixups)
	}
	for _, r := range blob.relocs {
		if r.off == 0x20000+soDesc && m.symbols[r.sym].name != "test_tls_thunk" {
			t.Fatalf("descriptor resolver %s", m.symbols[r.sym].name)
		}
	}
	var template *section
	for i := range m.sections {
		if m.sections[i].name == ".bao.tls_template" {
			template = &m.sections[i]
		}
	}
	if template == nil || len(template.relocs) != 1 || template.relocs[0].sym != 1 || template.relocs[0].add != soText+4 {
		t.Fatalf("template pointer %+v", template)
	}
}

func TestMergeKeepsRelocatableInputReferences(t *testing.T) {
	d, err := delink(soFixture{}.build(), "t_")
	if err != nil {
		t.Fatal(err)
	}
	glue := &image{sections: []section{{}, {name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, align: 4, size: 4, data: make([]byte, 4), relocs: []reloc{{off: 0, sym: 2, typ: elf.R_AARCH64_CALL26}}}},
		symbols: []symbol{{}, {name: "glue", info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC), sect: 1, size: 4}, {name: "fn", info: byte(elf.STB_GLOBAL) << 4}}}
	sections, symbols := len(d.m.sections), len(d.m.symbols)
	if err := d.m.merge(glue); err != nil {
		t.Fatal(err)
	}
	g := d.m.sections[sections]
	if g.name != ".text" || d.m.symbols[g.relocs[0].sym].name != "fn" || d.m.symbols[symbols].sect != uint16(sections) {
		t.Fatal("merged references renumbered incorrectly")
	}
	dup := &image{sections: []section{{}, {name: ".text", flags: elf.SHF_ALLOC}}, symbols: []symbol{{}, {name: "fn", info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC), sect: 1}}}
	if err := d.m.merge(dup); err == nil || !strings.Contains(err.Error(), "defined by both") {
		t.Fatalf("duplicate definition accepted: %v", err)
	}
}

func TestIsSharedObjectRejectsRelocatable(t *testing.T) {
	m := &image{sections: []section{{}}, symbols: []symbol{{}}}
	b, err := m.encode()
	if err != nil || IsSharedObject(b) || IsSharedObject(bytes.Repeat([]byte{0}, 64)) {
		t.Fatal("relocatable or garbage input reported as a shared object")
	}
}

func TestPPC64DirectCallsIntoImageRejected(t *testing.T) {
	d, err := delink(soFixture{machine: elf.EM_PPC64}.build(), "t_")
	if err != nil {
		t.Fatal(err)
	}
	call := func(typ elf.R_PPC64) *image {
		return &image{machine: elf.EM_PPC64, sections: []section{{}, {name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, align: 4, size: 8, data: make([]byte, 8), relocs: []reloc{{off: 0, sym: 1, typ: elf.R_AARCH64(typ)}}}},
			symbols: []symbol{{}, {name: "fn", info: byte(elf.STB_GLOBAL) << 4}}}
	}
	if err := d.m.merge(call(elf.R_PPC64_ADDR64)); err != nil || checkImageCalls(d.m) != nil {
		t.Fatalf("function pointer to the image rejected: %v", err)
	}
	if err := d.m.merge(call(elf.R_PPC64_REL24)); err != nil {
		t.Fatal(err)
	}
	if err := checkImageCalls(d.m); err == nil || !strings.Contains(err.Error(), "function pointer") {
		t.Fatalf("direct call into the image accepted: %v", err)
	}
}

// -wrap redirects the shared object's imports to the input's wrapper.
func TestWrapSharedObjectImports(t *testing.T) {
	imported := func(d *delinked) map[string]bool {
		out := map[string]bool{}
		for _, s := range d.m.symbols {
			if s.sect == 0 && s.name != "" && elf.ST_BIND(s.info) != elf.STB_LOCAL {
				out[s.name] = true
			}
		}
		return out
	}
	d, err := delink(soFixture{}.build(), "t_")
	if err != nil {
		t.Fatal(err)
	}
	if !imported(d)["puts"] {
		t.Fatalf("fixture imports %v, not puts", imported(d))
	}
	glue := &image{sections: []section{{}, {name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, align: 4, size: 4, data: make([]byte, 4)}},
		symbols: []symbol{{}, {name: "__wrap_puts", info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC), sect: 1, size: 4}}}
	if err := d.wrapImports([]string{"puts", "not_imported"}, glue); err != nil {
		t.Fatal(err)
	}
	if got := imported(d); got["puts"] || !got["__wrap_puts"] {
		t.Fatalf("imports after -wrap: %v", got)
	}
	if err := d.m.merge(glue); err != nil {
		t.Fatal(err)
	}
	d, _ = delink(soFixture{}.build(), "t_")
	empty := &image{sections: []section{{}}, symbols: []symbol{{}}}
	if err := d.wrapImports([]string{"puts"}, empty); err == nil || !strings.Contains(err.Error(), "defines no __wrap_puts") {
		t.Fatalf("missing wrapper: %v", err)
	}
	// An import of __wrap_puts the library already has binds to the same
	// wrapper.
	d, _ = delink(soFixture{}.build(), "t_")
	d.m.symbols = append(d.m.symbols, symbol{name: "__wrap_puts", info: byte(elf.STB_GLOBAL) << 4})
	if err := d.wrapImports([]string{"puts"}, glue); err != nil {
		t.Fatal(err)
	}
	if got := imported(d); got["puts"] || !got["__wrap_puts"] {
		t.Fatalf("imports after -wrap: %v", got)
	}
	// A library that defines its own __wrap_puts, weak or not, is refused
	// rather than left to compete with the input's.
	for _, bind := range []elf.SymBind{elf.STB_GLOBAL, elf.STB_WEAK} {
		d, _ = delink(soFixture{}.build(), "t_")
		d.m.symbols = append(d.m.symbols, symbol{name: "__wrap_puts", info: byte(bind)<<4 | byte(elf.STT_FUNC), sect: 1})
		if err := d.wrapImports([]string{"puts"}, glue); err == nil || !strings.Contains(err.Error(), "the shared object itself defines __wrap_puts") {
			t.Fatalf("library's own %v wrapper: %v", bind, err)
		}
	}
}

// i386 REL tables keep addends in the relocated slots, which glibc's ld.so
// reads for every type except GLOB_DAT, JUMP_SLOT (whose slot holds a lazy
// PLT address) and DTPMOD32; a descriptor's is in its argument word.
func TestDelinkI386ImplicitAddends(t *testing.T) {
	rw := uint64(0x20000)
	find := func(m *image, off uint64) reloc {
		t.Helper()
		for _, r := range m.sections[1].relocs {
			if r.off == off {
				return r
			}
		}
		t.Fatalf("no image relocation at %#x", off)
		return reloc{}
	}
	d, err := delink(soFixture{machine: elf.EM_386, inPlace: map[uint64]uint64{rw + soDesc + 4: 4}, extra: []dynReloc{
		{off: rw + soTData + 8, typ: elf.R_AARCH64(elf.R_386_JMP_SLOT), sym: 1, add: 0x1234},
		{off: rw + soTData + 12, typ: elf.R_AARCH64(elf.R_386_TLS_DTPMOD32), sym: 4, add: 0x55},
		{off: rw + soTData + 16, typ: elf.R_AARCH64(elf.R_386_TLS_DTPOFF32), sym: 4, add: 4},
	}}.build(), "t_")
	if err != nil {
		t.Fatal(err)
	}
	blob := d.m.sections[1].data
	if r := find(d.m, rw+soTData+8); r.add != 0 || d.m.symbols[r.sym].name != "puts" || binary.LittleEndian.Uint32(blob[rw+soTData+8:]) != 0 {
		t.Fatalf("lazy JUMP_SLOT address kept: %+v", r)
	}
	if binary.LittleEndian.Uint32(blob[rw+soTData+12:]) != 0 {
		t.Fatal("module word not cleared")
	}
	if r := find(d.m, rw+soTData+16); r.typ != relocImageTLSOffset || r.add != 12 {
		t.Fatalf("DTPOFF32 became %+v", r)
	}
	if r := find(d.m, rw+soDesc); r.typ != relocImageTLSDescriptor || r.add != 12 || binary.LittleEndian.Uint32(blob[rw+soDesc+4:]) != 0 {
		t.Fatalf("descriptor became %+v", r)
	}
	if d.info.CheckOffset != rw+0x200 || d.info.Relocations["R_386_TLS_DESC"] != 1 || d.info.Relocations["R_386_JMP_SLOT"] != 1 {
		t.Fatalf("plan %+v", d.info)
	}

	// RELR words are 4 bytes, and a bitmap covers the next 31 words.
	d, err = delink(soFixture{machine: elf.EM_386, relr: []uint64{rw + soTData + 8, 1 | 1<<1 | 1<<3, 1 | 1<<31},
		inPlace: map[uint64]uint64{rw + soTData + 8: soText, rw + soTData + 12: soText + 4, rw + soTData + 20: rw + soObj}}.build(), "t_")
	if err != nil {
		t.Fatal(err)
	}
	for off, add := range map[uint64]int64{rw + soTData + 8: soText, rw + soTData + 12: soText + 4, rw + soTData + 20: int64(rw + soObj), rw + soTData + 12 + 31*4 + 30*4: 0} {
		if r := find(d.m, off); r.sym != 1 || r.add != add || r.typ != elf.R_AARCH64(elf.R_386_32) {
			t.Fatalf("RELR slot %#x became %+v", off, r)
		}
	}
	if d.info.Relocations["RELR"] != 4 {
		t.Fatalf("RELR count %v", d.info.Relocations)
	}
}

func TestDelinkI386Rejects(t *testing.T) {
	extra := func(t elf.R_386, sym uint32) []dynReloc {
		return []dynReloc{{off: 0x20000 + soTData + 8, typ: elf.R_AARCH64(t), sym: sym}}
	}
	for name, tc := range map[string]struct {
		o    soFixture
		want string
	}{
		"text relocation": {soFixture{textrel: true}, "text relocations are unsupported"},
		"tpoff":           {soFixture{extra: extra(elf.R_386_TLS_TPOFF, 4)}, "initial-exec TLS"},
		"tpoff32":         {soFixture{extra: extra(elf.R_386_TLS_TPOFF32, 4)}, "initial-exec TLS"},
		"ifunc":           {soFixture{extra: extra(elf.R_386_IRELATIVE, 0)}, "indirect functions"},
		"copy":            {soFixture{extra: extra(elf.R_386_COPY, 3)}, "copy relocations"},
		"pc32":            {soFixture{extra: extra(elf.R_386_PC32, 1)}, "unsupported dynamic relocation R_386_PC32"},
		"sun dialect":     {soFixture{imported: "__tls_get_addr"}, "Sun-dialect"},
		"rela":            {soFixture{foreign: true}, "DT_RELA, which is unsupported"},
	} {
		t.Run(name, func(t *testing.T) {
			tc.o.machine = elf.EM_386
			if _, err := delink(tc.o.build(), "t_"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := delink(soFixture{machine: elf.EM_X86_64, foreign: true}.build(), "t_"); err == nil || !strings.Contains(err.Error(), "DT_REL, which is unsupported") {
		t.Fatalf("amd64 DT_REL: %v", err)
	}
}

// An i386 image's descriptor gets Bao's thunk and a 4-byte template offset,
// a GD pair's offset word is filled, and its GOT import becomes a fixup.
func TestSharedObjectI386Lowering(t *testing.T) {
	rw := uint64(0x20000)
	d, err := delink(soFixture{machine: elf.EM_386, extra: []dynReloc{
		{off: rw + soTData + 8, typ: elf.R_AARCH64(elf.R_386_TLS_DTPMOD32), sym: 4},
		{off: rw + soTData + 12, typ: elf.R_AARCH64(elf.R_386_TLS_DTPOFF32), sym: 4, add: 2},
	}}.build(), "test_")
	if err != nil {
		t.Fatal(err)
	}
	m := d.m
	p := &Plan{Namespace: "test_", SharedObject: d.info}
	if err := p.lowerTLSForMachine(m); err != nil {
		t.Fatal(err)
	}
	blob := &m.sections[1]
	le := binary.LittleEndian
	if p.TLSDescriptors != 2 || len(p.TLSDescriptorSymbols) != 1 || le.Uint32(blob.data[rw+soDesc+4:]) != 8 || le.Uint32(blob.data[rw+soTData+12:]) != 10 || le.Uint32(blob.data[rw+soTData+8:]) != 0 {
		t.Fatalf("descriptors %d %v, offsets % x", p.TLSDescriptors, p.TLSDescriptorSymbols, blob.data[rw+soTData+8:rw+soTData+16])
	}
	if err := p.bind([]*image{m, thunkHelper()}, map[string]string{"puts": "libc.so.6"}); err != nil {
		t.Fatal(err)
	}
	if len(p.Fixups) != 1 || p.Fixups[0] != (Fixup{Location: "test_so_base", Offset: rw + soGOT, Import: "test_import_0"}) {
		t.Fatalf("fixups %+v", p.Fixups)
	}
	thunk := false
	for _, r := range blob.relocs {
		if r.off == rw+soDesc {
			thunk = m.symbols[r.sym].name == "test_tls_thunk" && r.typ == elf.R_AARCH64(elf.R_386_32)
		}
	}
	if !thunk {
		t.Fatal("descriptor does not call Bao's thunk")
	}
}
