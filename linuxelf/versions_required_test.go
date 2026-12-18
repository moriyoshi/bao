package linuxelf

import (
	"debug/elf"
	"reflect"
	"testing"
)

func TestRequiredVersions(t *testing.T) {
	imports := []Import{
		{Local: "i0", Remote: "fstat64", Version: ""},                             // strong, above the cap: oldest version
		{Local: "i1", Remote: "_dl_find_object", Version: "GLIBC_2.35"},           // strong, code reference
		{Local: "i2", Remote: "memcpy", Version: "GLIBC_2.14"},                    // strong
		{Local: "i3", Remote: "getentropy", Version: "GLIBC_2.25", Weak: true},    // weak, fixup only
		{Local: "i4", Remote: "sem_clockwait", Version: "GLIBC_2.39", Weak: true}, // weak, but code refers to it
		{Local: "i5", Remote: "dladdr1", Version: "GLIBC_2.35"},                   // ties i1
		{Local: "i6", Remote: "_ZSt4cout", Version: "GLIBCXX_3.4"},
		{Local: "i7", Remote: "private", Version: "GLIBC_PRIVATE"}, // no release: ignored
	}
	m := &image{sections: []section{{}, {name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, relocs: []reloc{
		{sym: 1, typ: elf.R_AARCH64_CALL26},
		{sym: 2, typ: elf.R_AARCH64_CALL26},
	}}}, symbols: []symbol{{}, {name: "i1"}, {name: "i4"}, {name: "i3"}}}
	got := requiredVersions([]*image{m}, imports, []string{"fstat64@GLIBC_2.33"})
	want := []RequiredVersion{
		{Version: "GLIBC_2.39", Imports: []string{"sem_clockwait"}},
		{Version: "GLIBCXX_3.4", Imports: []string{"_ZSt4cout"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// Without the code reference, the weak import no longer counts, and the
	// newest strong GLIBC versions are the two at 2.35.
	m.sections[1].relocs = m.sections[1].relocs[:1]
	got = requiredVersions([]*image{m}, imports, []string{"fstat64@GLIBC_2.33"})
	want[0] = RequiredVersion{Version: "GLIBC_2.35", Imports: []string{"_dl_find_object", "dladdr1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// Under the cap, the unversioned import counts at its oldest version.
	got = requiredVersions(nil, imports[:1], []string{"fstat64@GLIBC_2.33"})
	if want := []RequiredVersion{{Version: "GLIBC_2.33", Imports: []string{"fstat64"}}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
