package toolchain

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"testing"
)

// subsectionsObject is an arm64 MH_OBJECT with one 16-byte __text section and
// a defined symbol at each of values.
func subsectionsObject(flags uint32, values ...uint64) []byte {
	var b bytes.Buffer
	w := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	cmdsize := 72 + 80 + 24
	data := 32 + cmdsize
	symoff := data + 16
	w([8]uint32{0xfeedfacf, 0x100000c, 0, 1, 2, uint32(cmdsize), flags, 0})
	w([2]uint32{25, 72 + 80})
	w([16]byte{})
	w([4]uint64{0, 16, uint64(data), 16})
	w([4]uint32{7, 7, 1, 0})
	var name, seg [16]byte
	copy(name[:], "__text")
	copy(seg[:], "__TEXT")
	w(name)
	w(seg)
	w([2]uint64{0, 16})
	w([8]uint32{uint32(data), 2, 0, 0, 0x80000400, 0, 0, 0})
	strtab := []byte{0}
	var syms bytes.Buffer
	for i, v := range values {
		_ = binary.Write(&syms, binary.LittleEndian, uint32(len(strtab)))
		_ = binary.Write(&syms, binary.LittleEndian, [4]uint8{0x0f, 1, 0, 0})
		_ = binary.Write(&syms, binary.LittleEndian, v)
		strtab = append(strtab, fmt.Sprintf("_f%d", i)...)
		strtab = append(strtab, 0)
	}
	w([6]uint32{2, 24, uint32(symoff), uint32(len(values)), uint32(symoff + syms.Len()), uint32(len(strtab))})
	b.Write(make([]byte, 16))
	b.Write(syms.Bytes())
	b.Write(strtab)
	return b.Bytes()
}

func TestFlagSubsectionsOnlyWhereItChangesNothing(t *testing.T) {
	atStart := subsectionsObject(0, 0, 0)      // two names for one atom
	inside := subsectionsObject(0, 0, 8)       // a second symbol inside: must stay unsplittable
	flagged := subsectionsObject(0x2000, 0, 8) // already flagged
	path := t.TempDir() + "/lib.a"
	staticArchiveFixture(t, path, atStart, inside, flagged, []byte("not an object"))
	archive, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out, n, err := FlagSubsections(archive)
	if err != nil || n != 1 {
		t.Fatalf("flagged %d objects: %v", n, err)
	}
	if len(out) != len(archive) {
		t.Fatal("archive size changed")
	}
	diff := 0
	for i := range out {
		if out[i] != archive[i] {
			diff++
			if out[i] != archive[i]|0x20 {
				t.Fatalf("unexpected change at %d", i)
			}
		}
	}
	if diff != 1 || !bytes.Contains(out, subsectionsObject(0x2000, 0, 0)) || !bytes.Contains(out, inside) || !bytes.Contains(out, flagged) {
		t.Fatal("changed more than the qualifying member's flag")
	}
	if again, n, err := FlagSubsections(out); err != nil || n != 0 || !bytes.Equal(again, out) {
		t.Fatalf("not idempotent: %d %v", n, err)
	}
	if one, n, err := FlagSubsections(atStart); err != nil || n != 1 || !bytes.Equal(one, subsectionsObject(0x2000, 0, 0)) {
		t.Fatalf("single object: %d %v", n, err)
	}
	if _, n, _ := FlagSubsections(inside); n != 0 {
		t.Fatal("flagged an object with a symbol inside a section")
	}
}
