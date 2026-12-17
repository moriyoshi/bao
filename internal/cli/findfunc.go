package cli

import (
	"bytes"
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Go's findfunc table (cmd/link/internal/ld/pcln.go findfunctab) splits text
// into 4 KiB buckets of 16 sub-buckets, measured from the start of text. Each
// sub-bucket stores, in one byte, the index of the function covering its start
// relative to the function covering the bucket's start. A link therefore fails
// with "too many functions in a findfunc bucket!" once 256 functions start in
// (B, B+3840] for some bucket start B.
const (
	findfuncBucket       = 4096
	findfuncLastSubStart = findfuncBucket - findfuncBucket/16
	findfuncMaxPerBucket = 255
	// findfuncNeighbors is how many functions outside the package a bucket
	// at its edge is assumed to hold, as linuxelf's shared-object path leaves
	// room for (sharedObjectSymbolsPerBucket). Go 1.26.11 and 1.27.4 start 15
	// and 13 functions in the 3840 bytes after the native text on linux/arm64.
	findfuncNeighbors = 63
)

// findfuncAlign is cmd/link's funcAlign per GOARCH. The linker aligns every
// text symbol, including each host-object text section, to at least this.
var findfuncAlign = map[string]uint64{"amd64": 32, "arm64": 16, "loong64": 16, "ppc64le": 16, "386": 16}

type findfuncEntry struct {
	offset uint64 // in the modeled layout of the package's text
	name   string
	where  string // file and section
}

type findfuncDensity struct {
	count       int // most functions starting in (B, B+3840] for any bucket start B
	neighbors   int // of count, functions assumed outside the package's text
	first, last findfuncEntry
	entries     []string // the package's functions in that window, for evidence
}

// elfFindfuncEntries lists what Go's ELF loader (cmd/link/internal/loadelf)
// adds to the function table for each text section of the given objects, laid
// out as the linker places host-object text: in file and section order, each
// section aligned to at least align. A text section with symbols contributes
// each FUNC, OBJECT or NOTYPE symbol in it; the section itself is then only a
// container. A section without symbols is one function. ok is false when a
// file is not ELF.
func elfFindfuncEntries(files []string, align uint64) (entries []findfuncEntry, end uint64, ok bool, err error) {
	cursor := uint64(0)
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, 0, false, err
		}
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			return nil, 0, false, nil
		}
		symbols, err := f.Symbols()
		if err != nil && err != elf.ErrNoSymbols {
			return nil, 0, false, err
		}
		bySection := map[int][]elf.Symbol{}
		for _, s := range symbols {
			kind, bind := elf.ST_TYPE(s.Info), elf.ST_BIND(s.Info)
			if s.Section == elf.SHN_UNDEF || s.Section >= elf.SHN_LORESERVE || kind != elf.STT_FUNC && kind != elf.STT_OBJECT && kind != elf.STT_NOTYPE {
				continue
			}
			// readelfsym drops ARM mapping symbols; loong64 keeps relaxation
			// labels as symbols but out of the function table.
			if f.Machine == elf.EM_AARCH64 && bind == elf.STB_LOCAL && (strings.HasPrefix(s.Name, "$a") || strings.HasPrefix(s.Name, "$d") || strings.HasPrefix(s.Name, "$x")) {
				continue
			}
			if f.Machine == elf.EM_LOONGARCH && (strings.HasPrefix(s.Name, ".L") || s.Name == "L0\001") {
				continue
			}
			bySection[int(s.Section)] = append(bySection[int(s.Section)], s)
		}
		for i, s := range f.Sections {
			if s.Flags&elf.SHF_ALLOC == 0 || s.Flags&elf.SHF_EXECINSTR == 0 {
				continue
			}
			a := max(s.Addralign, align)
			cursor = (cursor + a - 1) &^ (a - 1)
			where := fmt.Sprintf("%s section %s", filepath.Base(path), s.Name)
			syms := bySection[i]
			if len(syms) == 0 {
				entries = append(entries, findfuncEntry{cursor, s.Name, where})
			}
			for _, sym := range syms {
				entries = append(entries, findfuncEntry{cursor + sym.Value, sym.Name, where})
			}
			cursor += s.Size
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].offset < entries[j].offset })
	return entries, cursor, true, nil
}

// densestFindfuncWindow returns the most functions starting in (B, B+3840]
// over every bucket start B. The package's text occupies [0, end).
//
// cmd/link puts reachable host-object text first (loader.AssignTextSymbolOrder),
// so without other host objects the package starts the text segment, at
// bucket 0, and Go functions follow it. runtime/cgo and other cgo packages add
// host objects that may come first. The model therefore allows any bucket
// start that is a multiple of align. A bucket that reaches past the package's
// text also holds neighbors: one function per align bytes at most, as every Go
// function is aligned to align, and no more than findfuncNeighbors.
func densestFindfuncWindow(entries []findfuncEntry, end, align uint64) findfuncDensity {
	var best findfuncDensity
	a := int64(align)
	after := (int64(end) + a - 1) / a // first neighbor slot after the package, in units of align
	lo, hi := 0, 0                    // entries[:lo] start at or before B; entries[:hi] at or before B+3840
	for b := -int64(findfuncLastSubStart); b <= after*a; b += a {
		for lo < len(entries) && int64(entries[lo].offset) <= b {
			lo++
		}
		for hi < len(entries) && int64(entries[hi].offset) <= b+findfuncLastSubStart {
			hi++
		}
		if hi == lo {
			continue
		}
		// Neighbor slots m*align in (b, b+3840]: m <= -1 before, m >= after after.
		first, last := b/a+1, (b+findfuncLastSubStart)/a
		neighbors := min(findfuncNeighbors, max(0, min(last, -1)-first+1)+max(0, last-max(first, after)+1))
		if n := hi - lo + int(neighbors); n > best.count {
			best = findfuncDensity{count: n, neighbors: int(neighbors), first: entries[lo], last: entries[hi-1]}
			for _, e := range entries[lo:hi] {
				best.entries = append(best.entries, e.name)
			}
		}
	}
	return best
}

// packageFindfuncDensity models the generated package's text as Go will link
// it. ok is false for targets or object formats the model does not cover.
func packageFindfuncDensity(target, output string) (d findfuncDensity, ok bool, err error) {
	_, arch, _ := strings.Cut(target, "/")
	align, known := findfuncAlign[arch]
	if !known || strings.HasPrefix(target, "windows/") {
		return d, false, nil
	}
	entries, end, ok, err := elfFindfuncEntries(sysoFiles(output), align)
	if err != nil || !ok || len(entries) == 0 {
		return d, false, err
	}
	return densestFindfuncWindow(entries, end, align), true, nil
}

// findfuncError reports a package that go build could fail to link.
type findfuncError struct{ density findfuncDensity }

func (e *findfuncError) detail() string {
	d := e.density
	where := d.first.where
	if d.last.where != where {
		where += " to " + d.last.where
	}
	return fmt.Sprintf("%d functions can start within %d bytes: %d native (%s, %s to %s) and up to %d Go functions beside them; Go's findfunc table allows %d per 4 KiB bucket", d.count, findfuncLastSubStart, d.count-d.neighbors, where, d.first.name, d.last.name, d.neighbors, findfuncMaxPerBucket)
}

func (e *findfuncError) Error() string {
	return e.detail() + `, so go build would fail with "too many functions in a findfunc bucket". Keep functions in separate text sections (-ffunction-sections, and no ld -r script that merges .text.*), or space them further apart (gcc/clang -falign-functions=32; rustc -C llvm-args=-align-all-functions=5)`
}

// checkFindfunc fails generation when go build could fail to link the package
// for some length of the consumer's own Go text.
func checkFindfunc(target, output string) error {
	d, ok, err := packageFindfuncDensity(target, output)
	if err != nil || !ok || d.count <= findfuncMaxPerBucket {
		return err
	}
	return &findfuncError{d}
}
