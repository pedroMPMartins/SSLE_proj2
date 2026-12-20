package diversity_test

import (
	"os"
	"simple_soa/internal/diversity"
	"testing"
)

// text builds a .text image: filler bytes with returns (0xc3) at the given offsets.
func text(size int, rets ...int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(0x10 + i%0x80) // never 0xc3
	}
	for _, r := range rets {
		b[r] = 0xc3
	}
	return b
}

func TestGadgetOffsetsNeedAFullWindow(t *testing.T) {
	b := &diversity.Binary{TextAddr: 0x401000, Text: text(64, 3, 20, 63)}
	offs := b.GadgetOffsets(8)
	// The return at offset 3 has only 3 bytes before it: not a full 8-byte gadget.
	if len(offs) != 2 || offs[0] != 20 || offs[1] != 63 {
		t.Errorf("Expected gadgets ending at offsets [20 63], got %v", offs)
	}
	if got := len(b.Gadgets(8)); got != 2 {
		t.Errorf("Expected 2 distinct gadgets, got %d", got)
	}
}

func TestIdenticalBuildsKeepEveryGadget(t *testing.T) {
	a := &diversity.Binary{TextAddr: 0x401000, Text: text(4096, 100, 900, 2000, 4000)}
	b := &diversity.Binary{TextAddr: 0x401000, Text: append([]byte(nil), a.Text...)}
	s := diversity.Compare(a, b, nil, 8)
	if s.Gadgets != 4 || s.SameAddress != 4 || s.Anywhere != 4 {
		t.Errorf("Identical builds: expected 4/4/4 gadgets, got %+v", s)
	}
	if s.SameAddressRate() != 1 || s.AnywhereRate() != 1 {
		t.Errorf("Identical builds: expected survival rates of 1, got %.2f and %.2f", s.SameAddressRate(), s.AnywhereRate())
	}
}

// A pure layout shift keeps the code bytes but moves them: an exploit with hard-coded
// addresses loses every gadget, although the gadgets still exist elsewhere.
func TestShiftedLayoutMovesGadgets(t *testing.T) {
	a := &diversity.Binary{TextAddr: 0x401000, Text: text(4096, 100, 900, 2000, 4000)}
	shifted := append(make([]byte, 16), a.Text[:len(a.Text)-16]...)
	for i := 0; i < 16; i++ {
		shifted[i] = 0x90
	}
	b := &diversity.Binary{TextAddr: 0x401000, Text: shifted}
	s := diversity.Compare(a, b, nil, 8)
	if s.Gadgets != 4 {
		t.Fatalf("Expected 4 gadgets in A, got %+v", s)
	}
	if s.SameAddress != 0 {
		t.Errorf("Shifted layout: expected no gadget at the same address, got %d", s.SameAddress)
	}
	// The gadget at offset 4000 is pushed to 4016, still inside .text; all four still exist.
	if s.Anywhere != 4 {
		t.Errorf("Shifted layout: expected all 4 gadgets to exist elsewhere, got %d", s.Anywhere)
	}
	// The same shift with a different load address cancels out.
	b.TextAddr = 0x401000 - 16
	if s := diversity.Compare(a, b, nil, 8); s.SameAddress != 4 {
		t.Errorf("Shift compensated by the load address: expected 4 gadgets at the same address, got %d", s.SameAddress)
	}
}

func TestChangedCodeRemovesGadgets(t *testing.T) {
	a := &diversity.Binary{TextAddr: 0x401000, Text: text(4096, 100, 900, 2000, 4000)}
	b := &diversity.Binary{TextAddr: 0x401000, Text: append([]byte(nil), a.Text...)}
	b.Text[98] ^= 0xff  // changes the gadget ending at 100
	b.Text[2000] = 0x90 // removes the return at 2000
	s := diversity.Compare(a, b, nil, 8)
	if s.SameAddress != 2 || s.Anywhere != 2 {
		t.Errorf("Expected 2 surviving gadgets out of 4, got %+v", s)
	}
	if empty := diversity.Compare(&diversity.Binary{}, b, nil, 8); empty.SameAddressRate() != 0 || empty.AnywhereRate() != 0 {
		t.Errorf("A binary without gadgets must give rates of 0, got %+v", empty)
	}
}

func TestLoadReadsELFText(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("No executable path: %v", err)
	}
	b, err := diversity.Load(exe)
	if err != nil {
		t.Fatalf("Load(%s) failed: %v", exe, err)
	}
	if len(b.Text) == 0 || b.TextAddr == 0 || b.Size <= int64(len(b.Text)) || len(b.SHA256) != 64 {
		t.Errorf("Unexpected binary summary: text %d bytes at %#x, size %d, sha256 %q", len(b.Text), b.TextAddr, b.Size, b.SHA256)
	}
	s := diversity.Compare(b, b, nil, diversity.DefaultWindow)
	if s.Gadgets == 0 || s.SameAddress != s.Gadgets {
		t.Errorf("A binary compared with itself must keep every gadget, got %+v", s)
	}
	if _, err := diversity.Load(t.TempDir() + "/missing"); err == nil {
		t.Errorf("Expected an error for a missing file")
	}
	notELF := t.TempDir() + "/plain.txt"
	os.WriteFile(notELF, []byte("not an executable"), 0o644)
	if _, err := diversity.Load(notELF); err == nil {
		t.Errorf("Expected an error for a file that is not ELF")
	}
}
