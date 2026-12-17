package cli

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testTextSection struct {
	align   uint64
	size    uint64
	symbols []testSymbol
}

type testSymbol struct {
	name  string
	value uint64
	local bool
}

// writeTextObject writes a little-endian ELF64 relocatable object for machine
// with the given text sections and their symbols.
func writeTextObject(t *testing.T, path string, machine elf.Machine, sections []testTextSection) {
	t.Helper()
	var shstr, str bytes.Buffer
	name := func(b *bytes.Buffer, s string) uint32 {
		off := uint32(b.Len())
		b.WriteString(s)
		b.WriteByte(0)
		return off
	}
	name(&shstr, "")
	name(&str, "")
	var body bytes.Buffer
	body.Write(make([]byte, 64)) // header, written last
	shdrs := []elf.Section64{{}}
	for i, s := range sections {
		off := uint64(body.Len())
		body.Write(make([]byte, s.size))
		shdrs = append(shdrs, elf.Section64{Name: name(&shstr, fmt.Sprintf(".text.%d", i)), Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR), Off: off, Size: s.size, Addralign: s.align})
	}
	syms := []elf.Sym64{{}}
	var globals []elf.Sym64
	for i, s := range sections {
		for _, sym := range s.symbols {
			bind := elf.STB_GLOBAL
			if sym.local {
				bind = elf.STB_LOCAL
			}
			e := elf.Sym64{Name: name(&str, sym.name), Info: elf.ST_INFO(bind, elf.STT_FUNC), Shndx: uint16(i + 1), Value: sym.value, Size: 4}
			if sym.local {
				syms = append(syms, e)
			} else {
				globals = append(globals, e)
			}
		}
	}
	firstGlobal := uint32(len(syms))
	syms = append(syms, globals...)
	symOff := uint64(body.Len())
	for _, s := range syms {
		binary.Write(&body, binary.LittleEndian, s)
	}
	strOff := uint64(body.Len())
	body.Write(str.Bytes())
	symtab := uint32(len(shdrs))
	shdrs = append(shdrs,
		elf.Section64{Name: name(&shstr, ".symtab"), Type: uint32(elf.SHT_SYMTAB), Off: symOff, Size: uint64(len(syms)) * 24, Link: symtab + 1, Info: firstGlobal, Addralign: 8, Entsize: 24},
		elf.Section64{Name: name(&shstr, ".strtab"), Type: uint32(elf.SHT_STRTAB), Off: strOff, Size: uint64(str.Len()), Addralign: 1},
	)
	shstrndx := uint16(len(shdrs))
	shdrs = append(shdrs, elf.Section64{Name: name(&shstr, ".shstrtab"), Type: uint32(elf.SHT_STRTAB), Size: uint64(shstr.Len()), Addralign: 1})
	shdrs[shstrndx].Off = uint64(body.Len())
	body.Write(shstr.Bytes())
	for body.Len()%8 != 0 {
		body.WriteByte(0)
	}
	shoff := uint64(body.Len())
	for _, h := range shdrs {
		binary.Write(&body, binary.LittleEndian, h)
	}
	b := body.Bytes()
	var hdr elf.Header64
	copy(hdr.Ident[:], elf.ELFMAG)
	hdr.Ident[elf.EI_CLASS], hdr.Ident[elf.EI_DATA], hdr.Ident[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)
	hdr.Type, hdr.Machine, hdr.Version = uint16(elf.ET_REL), uint16(machine), uint32(elf.EV_CURRENT)
	hdr.Shoff, hdr.Ehsize, hdr.Shentsize, hdr.Shnum, hdr.Shstrndx = shoff, 64, 64, uint16(len(shdrs)), shstrndx
	var h bytes.Buffer
	binary.Write(&h, binary.LittleEndian, hdr)
	copy(b, h.Bytes())
	if err := os.WriteFile(path, b, 0644); err != nil {
		t.Fatal(err)
	}
}

// packed returns n symbols spaced step bytes apart from start.
func packed(prefix string, n int, start, step uint64) []testSymbol {
	var out []testSymbol
	for i := 0; i < n; i++ {
		out = append(out, testSymbol{name: fmt.Sprintf("%s%d", prefix, i), value: start + uint64(i)*step})
	}
	return out
}

func TestFindfuncEntriesFollowGoLoader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "native_0_linux_arm64.syso")
	writeTextObject(t, path, elf.EM_AARCH64, []testTextSection{
		{align: 4, size: 8, symbols: []testSymbol{{name: "a", value: 0}, {name: "a_alias", value: 0}, {name: "$x", value: 0, local: true}, {name: "b", value: 4}}},
		{align: 4, size: 4}, // no symbols: the section is the function
		{align: 64, size: 4, symbols: []testSymbol{{name: "c", value: 0, local: true}}},
	})
	entries, end, ok, err := elfFindfuncEntries([]string{path}, 16)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, fmt.Sprintf("%s@%d", e.name, e.offset))
	}
	// Sections start at max(alignment, 16): 0, 16 and 64.
	if want := "a@0 a_alias@0 b@4 .text.1@16 c@64"; strings.Join(got, " ") != want || end != 68 {
		t.Fatalf("entries %q end %d, want %q end 68", strings.Join(got, " "), end, want)
	}
}

func TestDensestFindfuncWindow(t *testing.T) {
	entries := func(syms []testSymbol) []findfuncEntry {
		var out []findfuncEntry
		for _, s := range syms {
			out = append(out, findfuncEntry{offset: s.value, name: s.name})
		}
		return out
	}
	for _, tc := range []struct {
		name           string
		syms           []testSymbol
		end            uint64
		count, natives int
	}{
		// One function per 16-byte slot, as with one function per section:
		// 240, whether at the edge (with neighbors) or in the interior.
		{"aligned", packed("f", 2000, 0, 16), 32000, 240, -1},
		// A dense run that phase 0 would split across buckets 0 and 1 still
		// fits one bucket at another phase.
		{"phase", append(packed("pad", 400, 0, 16), packed("g", 256, 6400+3600, 4)...), 20000, 256, 256},
		// At the edge of the text, the window holds the package's functions
		// and at most findfuncNeighbors more.
		{"edge", packed("e", 200, 0, 4), 800, 263, 200},
		{"small edge", packed("s", 10, 0, 4), 40, 73, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := densestFindfuncWindow(entries(tc.syms), tc.end, 16)
			if d.count != tc.count || tc.natives >= 0 && (d.count-d.neighbors != tc.natives || len(d.entries) != tc.natives) {
				t.Fatalf("count %d with %d neighbors and %d named; want %d with %d native", d.count, d.neighbors, len(d.entries), tc.count, tc.natives)
			}
		})
	}
}

func TestCheckFindfunc(t *testing.T) {
	for _, tc := range []struct {
		name    string
		symbols []testSymbol
		fail    bool
	}{
		{"one per slot", packed("f", 1000, 0, 16), false},
		{"packed", packed("f", 1000, 0, 4), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			// The second image's functions follow the first's.
			writeTextObject(t, filepath.Join(dir, "native_0_linux_arm64.syso"), elf.EM_AARCH64, []testTextSection{{align: 16, size: 16000, symbols: tc.symbols}})
			writeTextObject(t, filepath.Join(dir, "native_1_linux_arm64.syso"), elf.EM_AARCH64, []testTextSection{{align: 16, size: 64, symbols: packed("rt", 4, 0, 16)}})
			err := checkFindfunc("linux/arm64", dir)
			var ff *findfuncError
			if tc.fail != errors.As(err, &ff) {
				t.Fatalf("error %v", err)
			}
			if tc.fail && !strings.Contains(err.Error(), "native_0_linux_arm64.syso section .text.0") {
				t.Fatalf("error does not name the section: %v", err)
			}
			if err := checkFindfunc("windows/arm64", dir); err != nil {
				t.Fatalf("COFF targets are not modeled: %v", err)
			}
		})
	}
}
