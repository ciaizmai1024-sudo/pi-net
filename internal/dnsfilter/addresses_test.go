package dnsfilter

import (
	"golang.org/x/net/dns/dnsmessage"
	"net/netip"
	"testing"
	"time"
)

func TestAnswerAddressesCNAMEAndUnrelatedRecords(t *testing.T) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	q := dnsmessage.MustNewName("allowed.example.")
	target := dnsmessage.MustNewName("cdn.example.")
	if err := b.Question(dnsmessage.Question{Name: q, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	if err := b.CNAMEResource(dnsmessage.ResourceHeader{Name: q, Class: dnsmessage.ClassINET, TTL: 20}, dnsmessage.CNAMEResource{CNAME: target}); err != nil {
		t.Fatal(err)
	}
	if err := b.AResource(dnsmessage.ResourceHeader{Name: target, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 4}}); err != nil {
		t.Fatal(err)
	}
	if err := b.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("unrelated.example."), Class: dnsmessage.ClassINET, TTL: 90}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 8}}); err != nil {
		t.Fatal(err)
	}
	packet, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	got, err := AnswerAddresses(packet)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Address != netip.MustParseAddr("192.0.2.4") || got[0].TTL != 20*time.Second {
		t.Fatalf("got %+v", got)
	}
}
