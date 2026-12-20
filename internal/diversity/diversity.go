// Package diversity measures how different two builds of the same program are, for the build
// diversification of the moving gateway (docs/design_mtd.md section 13).
//
// The metric is ROP gadget survival. The ingestion binary is a static, non-PIE Go executable,
// so its code is loaded at fixed virtual addresses and an exploit can hard-code the addresses
// of the code snippets ("gadgets") it chains together. A gadget is approximated here as the
// Window bytes that end in a near return (0xc3) anywhere in .text, including returns that are
// only the tail of another instruction (unintended gadgets, as gadget finders count them).
// For a pair of builds A and B:
//
//   - same-address survival: the share of A's gadgets whose bytes are found at the same
//     virtual address in B. An exploit built against A keeps working on B only through these.
//   - anywhere survival: the share of A's gadgets whose bytes occur somewhere in B (at any
//     return). This shows how much of the code content is shared, e.g. after a pure layout
//     shuffle, which an attacker could reuse only after learning the new addresses.
package diversity

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// DefaultWindow is the gadget length in bytes, return included.
const DefaultWindow = 8

// retOpcode is the x86 near return.
const retOpcode = 0xc3

// Binary holds what the analysis needs from an executable.
type Binary struct {
	Path     string
	SHA256   string
	Size     int64
	TextAddr uint64 // virtual address of .text
	Text     []byte // contents of .text
}

// Load reads an ELF executable and its .text section.
func Load(path string) (*Binary, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return nil, err
	}
	ef, err := elf.NewFile(f)
	if err != nil {
		return nil, fmt.Errorf("%s: not an ELF executable: %w", path, err)
	}
	defer ef.Close()
	sec := ef.Section(".text")
	if sec == nil {
		return nil, fmt.Errorf("%s: no .text section", path)
	}
	text, err := sec.Data()
	if err != nil {
		return nil, fmt.Errorf("%s: failed to read .text: %w", path, err)
	}
	return &Binary{Path: path, SHA256: hex.EncodeToString(h.Sum(nil)), Size: size, TextAddr: sec.Addr, Text: text}, nil
}

// GadgetOffsets returns the offsets in Text of every return that has at least window-1 bytes
// before it in .text, i.e. the last byte of each gadget.
func (b *Binary) GadgetOffsets(window int) []int {
	if window < 1 {
		window = DefaultWindow
	}
	var offs []int
	for i := window - 1; i < len(b.Text); i++ {
		if b.Text[i] == retOpcode {
			offs = append(offs, i)
		}
	}
	return offs
}

// bytesAt returns the n bytes at virtual address addr, or nil when they are not all in .text.
func (b *Binary) bytesAt(addr uint64, n int) []byte {
	if addr < b.TextAddr {
		return nil
	}
	off := addr - b.TextAddr
	if off+uint64(n) > uint64(len(b.Text)) {
		return nil
	}
	return b.Text[off : off+uint64(n)]
}

// Survival is the gadget survival of a build A in a build B.
type Survival struct {
	Gadgets     int // gadgets in A
	SameAddress int // found with the same bytes at the same virtual address in B
	Anywhere    int // found with the same bytes at any return of B
}

// SameAddressRate is SameAddress / Gadgets (0 when A has no gadget).
func (s Survival) SameAddressRate() float64 {
	if s.Gadgets == 0 {
		return 0
	}
	return float64(s.SameAddress) / float64(s.Gadgets)
}

// AnywhereRate is Anywhere / Gadgets (0 when A has no gadget).
func (s Survival) AnywhereRate() float64 {
	if s.Gadgets == 0 {
		return 0
	}
	return float64(s.Anywhere) / float64(s.Gadgets)
}

// GadgetSet is the set of gadget byte strings of a binary, for the anywhere comparison.
type GadgetSet map[string]struct{}

// Gadgets returns the gadget set of b.
func (b *Binary) Gadgets(window int) GadgetSet {
	if window < 1 {
		window = DefaultWindow
	}
	set := make(GadgetSet)
	for _, i := range b.GadgetOffsets(window) {
		set[string(b.Text[i-window+1:i+1])] = struct{}{}
	}
	return set
}

// Compare computes the survival of a's gadgets in b. bGadgets may be nil, in which case it is
// computed here; pass b.Gadgets(window) when comparing many binaries against b.
func Compare(a, b *Binary, bGadgets GadgetSet, window int) Survival {
	if window < 1 {
		window = DefaultWindow
	}
	if bGadgets == nil {
		bGadgets = b.Gadgets(window)
	}
	var s Survival
	for _, i := range a.GadgetOffsets(window) {
		g := a.Text[i-window+1 : i+1]
		s.Gadgets++
		start := a.TextAddr + uint64(i-window+1)
		if other := b.bytesAt(start, window); other != nil && string(other) == string(g) {
			s.SameAddress++
		}
		if _, ok := bGadgets[string(g)]; ok {
			s.Anywhere++
		}
	}
	return s
}
