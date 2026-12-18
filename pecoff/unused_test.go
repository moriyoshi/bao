package pecoff

import (
	"debug/pe"
	"testing"

	"github.com/moriyoshi/bao/internal/ar"
)

// The export calls used, whose unwind records are associative COMDATs. dead
// calls Sleep, reads rconst and has GNU-style .pdata$dead/.xdata$dead.
func unusedCOMDATObject() *object {
	code := uint32(pe.IMAGE_SCN_CNT_CODE | pe.IMAGE_SCN_MEM_READ | pe.IMAGE_SCN_MEM_EXECUTE | pe.IMAGE_SCN_LNK_COMDAT | 0x500000)
	rdata := uint32(pe.IMAGE_SCN_CNT_INITIALIZED_DATA | pe.IMAGE_SCN_MEM_READ | pe.IMAGE_SCN_LNK_COMDAT | 0x300000)
	o := fixture(pe.IMAGE_FILE_MACHINE_AMD64)
	o.sections[0].relocs = []pe.Reloc{{VirtualAddress: 4, Type: 4, SymbolTableIndex: 1}}
	o.sections = append(o.sections,
		section{name: ".text$used", flags: code, size: 16, data: make([]byte, 16)},
		section{name: ".text$dead", flags: code, size: 16, data: make([]byte, 16), relocs: []pe.Reloc{{VirtualAddress: 4, Type: 4, SymbolTableIndex: 3}, {VirtualAddress: 8, Type: 4, SymbolTableIndex: 4}}},
		section{name: ".rdata$rconst", flags: rdata, size: 8, data: make([]byte, 8)},
		section{name: ".xdata", flags: rdata, size: 4, data: []byte{1, 0, 0, 0}},
		section{name: ".pdata", flags: rdata, size: 12, data: make([]byte, 12), relocs: []pe.Reloc{{Type: 3, SymbolTableIndex: 1}, {VirtualAddress: 4, Type: 3, SymbolTableIndex: 1}, {VirtualAddress: 8, Type: 3, SymbolTableIndex: 5}}},
		section{name: ".xdata$dead", flags: rdata, size: 4, data: []byte{1, 0, 0, 0}},
		section{name: ".pdata$dead", flags: rdata, size: 12, data: make([]byte, 12), relocs: []pe.Reloc{{Type: 3, SymbolTableIndex: 2}, {VirtualAddress: 4, Type: 3, SymbolTableIndex: 2}, {VirtualAddress: 8, Type: 3, SymbolTableIndex: 6}}},
	)
	o.sections[2].data[3] = 0xe8 // call Sleep
	o.addSymbol("used", 2, 0)
	o.addSymbol("dead", 3, 0)
	o.addSymbol("Sleep", 0, 0)
	o.addSymbol("rconst", 4, 0)
	o.addSymbol("xused", 5, 0)
	o.addSymbol("xdead", 7, 0)
	for _, i := range []int{1, 2, 3} {
		o.symbols[i].Type = 0x20
	}
	o.symbols[5].StorageClass, o.symbols[6].StorageClass = 3, 3
	comdatMetadata(o, 1, 1, -1)
	comdatMetadata(o, 2, 1, -1)
	comdatMetadata(o, 3, 2, -1)
	comdatMetadata(o, 4, 5, 1)
	comdatMetadata(o, 5, 5, 1)
	comdatMetadata(o, 6, 2, -1)
	comdatMetadata(o, 7, 2, -1)
	return o
}

func TestUnusedCOMDATsAreDropped(t *testing.T) {
	input, _ := archiveFixture([]ar.Member{{Name: "a.obj", Data: encoded(t, unusedCOMDATObject())}})
	p, err := Translate(input, Options{Symbols: []string{"example"}, StripDebug: true})
	if err != nil {
		t.Fatal(err)
	}
	// .text$dead, .rdata$rconst, .xdata$dead and .pdata$dead.
	if p.UnusedSections != 4 || p.UnusedBytes != 16+8+4+12 {
		t.Fatalf("dropped %d sections, %d bytes", p.UnusedSections, p.UnusedBytes)
	}
	for _, im := range p.Imports {
		if im.Name == "Sleep" {
			t.Fatal("an import only dropped code used is still bound")
		}
	}
	if len(p.Unwind) != 1 || p.Unwind[0].Count != 1 {
		t.Fatalf("unwind tables %+v", p.Unwind)
	}
	o, err := parse(p.Objects[0])
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range o.names {
		if name == p.Namespace+"dead" || name == p.Namespace+"rconst" {
			t.Fatalf("%s survived as symbol %d", name, i)
		}
	}
	// Called from the export, dead keeps everything.
	keep := unusedCOMDATObject()
	keep.sections[0].relocs = append(keep.sections[0].relocs, pe.Reloc{VirtualAddress: 8, Type: 4, SymbolTableIndex: 2})
	input, _ = archiveFixture([]ar.Member{{Name: "a.obj", Data: encoded(t, keep)}})
	if p, err = Translate(input, Options{Symbols: []string{"example"}, StripDebug: true}); err != nil {
		t.Fatal(err)
	}
	if p.UnusedSections != 0 || len(p.Unwind) != 1 || p.Unwind[0].Count != 2 {
		t.Fatalf("reachable COMDATs were dropped: %d sections, unwind %+v", p.UnusedSections, p.Unwind)
	}
}
