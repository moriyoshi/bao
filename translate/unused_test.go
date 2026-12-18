package translate

import (
	"debug/macho"
	"encoding/binary"
	"testing"
)

// unusedFixture is a combined arm64 image: _used calls _helper and reads the
// constant at ltmp1+32 (l_b); _dead reads l_dead and calls an import; _kept is
// no-dead-strip. __eh_frame has a CIE and FDEs for _used and _dead, and
// __compact_unwind records for _helper and _dead.
func unusedFixture() *objectImage {
	eh := make([]byte, 80)
	binary.LittleEndian.PutUint32(eh[0:], 12) // CIE
	binary.LittleEndian.PutUint32(eh[16:], 28)
	binary.LittleEndian.PutUint32(eh[20:], 20) // FDE for _used: CIE at 20 bytes back
	binary.LittleEndian.PutUint64(eh[24:], ^uint64(7))
	binary.LittleEndian.PutUint32(eh[48:], 28)
	binary.LittleEndian.PutUint32(eh[52:], 52)
	binary.LittleEndian.PutUint64(eh[56:], ^uint64(7))
	compact := make([]byte, 64)
	for at := 0; at < 64; at += 32 {
		binary.LittleEndian.PutUint32(compact[at+8:], 16)
		binary.LittleEndian.PutUint32(compact[at+12:], 0x04000000)
	}
	constants := make([]byte, 48)
	for i := range constants {
		constants[i] = byte(i)
	}
	addend := func(at uint32, v int) macho.Reloc {
		return macho.Reloc{Addr: at, Value: uint32(v) & 0xffffff, Type: 10, Len: 2}
	}
	return &objectImage{
		flags: mhSubsectionsViaSymbols,
		cpu:   macho.CpuArm64,
		sections: []imageSection{
			{name: "__text", seg: "__TEXT", addr: 0, size: 64, align: 2, flags: 0x80000400, data: make([]byte, 64), relocs: []macho.Reloc{
				{Addr: 4, Value: 1, Type: 2, Len: 2, Pcrel: true, Extern: true},
				addend(8, 32), {Addr: 8, Value: 4, Type: 3, Len: 2, Pcrel: true, Extern: true},
				addend(12, 32), {Addr: 12, Value: 4, Type: 4, Len: 2, Extern: true},
				addend(36, 16), {Addr: 36, Value: 4, Type: 3, Len: 2, Pcrel: true, Extern: true},
				{Addr: 40, Value: 10, Type: 2, Len: 2, Pcrel: true, Extern: true},
			}},
			{name: "__const", seg: "__TEXT", addr: 64, size: 48, align: 4, data: constants},
			{name: "__eh_frame", seg: "__TEXT", addr: 112, size: 80, align: 3, data: eh, relocs: []macho.Reloc{
				{Addr: 24, Value: 8, Type: 1, Len: 3, Extern: true}, {Addr: 24, Value: 0, Type: 0, Len: 3, Extern: true},
				{Addr: 56, Value: 9, Type: 1, Len: 3, Extern: true}, {Addr: 56, Value: 2, Type: 0, Len: 3, Extern: true},
			}},
			{name: "__compact_unwind", seg: "__LD", addr: 192, size: 64, align: 3, flags: 0x2000000, data: compact, relocs: []macho.Reloc{
				{Addr: 0, Value: 1, Type: 0, Len: 3, Extern: true},
				{Addr: 32, Value: 2, Type: 0, Len: 3, Extern: true},
			}},
		},
		symbols: []macho.Symbol{
			{Name: "_used", Type: 0xf, Sect: 1, Value: 0},
			{Name: "_helper", Type: 0xe, Sect: 1, Value: 16},
			{Name: "_dead", Type: 0xf, Sect: 1, Value: 32},
			{Name: "_kept", Type: 0xf, Sect: 1, Value: 48, Desc: nNoDeadStrip},
			{Name: "ltmp1", Type: 0xe, Sect: 2, Value: 64},
			{Name: "l_dead", Type: 0xe, Sect: 2, Value: 80},
			{Name: "l_b", Type: 0xe, Sect: 2, Value: 96},
			{Name: "eh_cie", Type: 0xe, Sect: 3, Value: 112},
			{Name: "eh_used", Type: 0xe, Sect: 3, Value: 128},
			{Name: "eh_dead", Type: 0xe, Sect: 3, Value: 160},
			{Name: "_imported", Type: 1},
		},
	}
}

func TestDropUnusedAtoms(t *testing.T) {
	m := unusedFixture()
	result, err := m.dropUnusedAtoms(map[string]bool{"_used": true})
	if err != nil {
		t.Fatal(err)
	}
	if result != (UnusedAtoms{Atoms: 2, Bytes: 32, UnwindRecords: 2}) {
		t.Fatalf("result %+v", result)
	}
	symbols := map[string]macho.Symbol{}
	for _, s := range m.symbols {
		symbols[s.Name] = s
	}
	for _, name := range []string{"_dead", "l_dead", "eh_dead"} {
		if _, ok := symbols[name]; ok {
			t.Errorf("%s survived", name)
		}
	}
	for name, value := range map[string]uint64{"_used": 0, "_helper": 16, "_kept": 32, "ltmp1": 64, "l_b": 80, "eh_cie": 112, "eh_used": 128, "_imported": 0} {
		if s, ok := symbols[name]; !ok || s.Value != value {
			t.Errorf("%s: %+v", name, s)
		}
	}
	text, constants, eh, compact := m.sections[0], m.sections[1], m.sections[2], m.sections[3]
	if text.size != 48 || constants.size != 32 || eh.size != 48 || compact.size != 32 || len(constants.data) != 32 {
		t.Fatalf("sizes %d %d %d %d", text.size, constants.size, eh.size, compact.size)
	}
	if constants.data[16] != 32 {
		t.Fatal("l_b's bytes did not move with it")
	}
	// The reads of ltmp1+32 now reach l_b at ltmp1+16; the dead code's
	// relocations are gone.
	if len(text.relocs) != 5 || text.relocs[1].Type != 10 || int32(text.relocs[1].Value<<8)>>8 != 16 || text.relocs[3].Value != 16 {
		t.Fatalf("text relocations %+v", text.relocs)
	}
	if m.symbols[text.relocs[0].Value].Name != "_helper" || m.symbols[text.relocs[2].Value].Name != "ltmp1" {
		t.Fatal("relocations name the wrong symbols")
	}
	if binary.LittleEndian.Uint32(eh.data[20:]) != 20 || len(eh.relocs) != 2 || m.symbols[eh.relocs[0].Value].Name != "eh_used" || m.symbols[eh.relocs[1].Value].Name != "_used" {
		t.Fatalf("frame table %+v", eh.relocs)
	}
	if len(compact.relocs) != 1 || m.symbols[compact.relocs[0].Value].Name != "_helper" {
		t.Fatalf("compact unwind %+v", compact.relocs)
	}
	data, err := m.encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readImage(Object{Name: "collected.o", Data: data}); err != nil {
		t.Fatal(err)
	}
}

func TestDropUnusedAtomsKeepsWhatItCannotSplit(t *testing.T) {
	m := unusedFixture()
	m.flags = 0
	if result, err := m.dropUnusedAtoms(map[string]bool{"_used": true}); err != nil || result.Skipped == "" || m.sections[0].size != 64 || len(m.symbols) != 11 {
		t.Fatalf("collected without MH_SUBSECTIONS_VIA_SYMBOLS: %+v %v", result, err)
	}
	// section$start/end names a section that must stay whole.
	m = unusedFixture()
	m.symbols = append(m.symbols, macho.Symbol{Name: "section$start$__TEXT$__const", Type: 1})
	result, err := m.dropUnusedAtoms(map[string]bool{"_used": true})
	if err != nil || result.Atoms != 1 || m.sections[1].size != 48 {
		t.Fatalf("pinned section was split: %+v %v", result, err)
	}
	// A reference from outside into the frame table keeps every entry.
	m = unusedFixture()
	m.sections[1].relocs = []macho.Reloc{{Addr: 0, Value: 9, Type: 0, Len: 3, Extern: true}}
	clear(m.sections[1].data[:8])
	if _, err := m.dropUnusedAtoms(map[string]bool{"_used": true}); err != nil || m.sections[2].size != 80 {
		t.Fatalf("frame table referred to from outside was split: %v", err)
	}
}
