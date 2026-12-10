package telemetry

import (
	"bytes"
	"testing"
)

func TestTCPPrefixOutOfOrderOverlapAndWrap(t *testing.T) {
	p, e := NewTCPPrefix(64)
	if e != nil {
		t.Fatal(e)
	}
	if e = p.Add(0xfffffffc, true, nil); e != nil {
		t.Fatal(e)
	}
	if e = p.Add(2, false, []byte("fg")); e != nil {
		t.Fatal(e)
	}
	if got := p.Contiguous(); len(got) != 0 {
		t.Fatalf("gap: %q", got)
	}
	if e = p.Add(0xfffffffd, false, []byte("abcde")); e != nil {
		t.Fatal(e)
	}
	if got := p.Contiguous(); !bytes.Equal(got, []byte("abcdefg")) {
		t.Fatalf("%q", got)
	}
	if e = p.Add(0xfffffffe, false, []byte("bc")); e != nil {
		t.Fatal(e)
	}
	if e = p.Add(0xfffffffe, false, []byte("zz")); e == nil {
		t.Fatal("conflicting retransmission accepted")
	}
	if e = p.Add(1000, false, []byte("x")); e == nil {
		t.Fatal("unbounded gap accepted")
	}
}
func TestTCPPrefixLateEarlierSegment(t *testing.T) {
	p, _ := NewTCPPrefix(8)
	if e := p.Add(14, false, []byte("ef")); e != nil {
		t.Fatal(e)
	}
	if e := p.Add(10, false, []byte("abcd")); e != nil {
		t.Fatal(e)
	}
	if got := string(p.Contiguous()); got != "abcdef" {
		t.Fatal(got)
	}
	p.Clear()
	if len(p.Contiguous()) != 0 {
		t.Fatal("not cleared")
	}
}
func FuzzTCPPrefix(f *testing.F) {
	f.Add(uint32(2), []byte("abc"))
	f.Fuzz(func(t *testing.T, seq uint32, b []byte) {
		p, _ := NewTCPPrefix(128)
		_ = p.Add(seq, false, b)
		_ = p.Contiguous()
	})
}
