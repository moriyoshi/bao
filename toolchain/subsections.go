package toolchain

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/moriyoshi/bao/internal/ar"
)

const mhSubsectionsViaSymbols = 0x2000

// FlagSubsections returns a copy of a Mach-O object or archive in which each
// object that lacks MH_SUBSECTIONS_VIA_SYMBOLS, but whose defined symbols all
// sit at the start of their sections, has the flag set, and how many objects
// changed. With every symbol at its section's start, each section is one atom
// with or without the flag, so the flag changes nothing about such an object;
// compiler_builtins' outline-atomics objects in a Rust staticlib are like
// this. ld -r sets the flag on its output only when every input has it, and
// Bao collects unused code only in an output that has it. Other objects are
// left alone. It returns data itself when nothing changed.
func FlagSubsections(data []byte) ([]byte, int, error) {
	if len(data) >= 8 && string(data[:8]) == "!<arch>\n" {
		members, err := ar.Parse(data)
		if err != nil {
			return nil, 0, err
		}
		var out []byte
		n := 0
		for _, m := range members {
			if !needsSubsections(m.Data) {
				continue
			}
			size, err := strconv.Atoi(strings.TrimSpace(string(data[m.Offset+48 : m.Offset+58])))
			if err != nil || size < len(m.Data) {
				return nil, 0, fmt.Errorf("archive member %s: bad size", m.Name)
			}
			start := m.Offset + 60 + size - len(m.Data)
			if !bytes.Equal(data[start:start+len(m.Data)], m.Data) {
				return nil, 0, fmt.Errorf("archive member %s: cannot locate its data", m.Name)
			}
			if out == nil {
				out = bytes.Clone(data)
			}
			setSubsections(out[start:])
			n++
		}
		if out == nil {
			return data, 0, nil
		}
		return out, n, nil
	}
	if !needsSubsections(data) {
		return data, 0, nil
	}
	out := bytes.Clone(data)
	setSubsections(out)
	return out, 1, nil
}

func setSubsections(object []byte) {
	binary.LittleEndian.PutUint32(object[24:], binary.LittleEndian.Uint32(object[24:])|mhSubsectionsViaSymbols)
}

// needsSubsections reports whether object is a 64-bit Mach-O relocatable
// object without the flag whose defined symbols all start their sections.
func needsSubsections(object []byte) bool {
	if len(object) < 32 || binary.LittleEndian.Uint32(object) != macho.Magic64 || binary.LittleEndian.Uint32(object[12:]) != uint32(macho.TypeObj) {
		return false
	}
	if binary.LittleEndian.Uint32(object[24:])&mhSubsectionsViaSymbols != 0 {
		return false
	}
	f, err := macho.NewFile(bytes.NewReader(object))
	if err != nil || f.Symtab == nil {
		return false
	}
	defer f.Close()
	for _, s := range f.Symtab.Syms {
		if s.Type&0xe0 != 0 || s.Type&0x0e != 0x0e {
			continue // debugging, undefined or absolute
		}
		if s.Sect == 0 || int(s.Sect) > len(f.Sections) || s.Value != f.Sections[s.Sect-1].Addr {
			return false
		}
	}
	return true
}
