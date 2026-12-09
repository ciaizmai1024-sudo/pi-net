package linux

import (
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestCNAMEAnswerConstrainsAssociatedAddressTTL(t *testing.T) {
	name, err := dnsmessage.NewName("www.example.org.")
	if err != nil {
		t.Fatal(err)
	}
	alias, err := dnsmessage.NewName("edge.example.net.")
	if err != nil {
		t.Fatal(err)
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 42, Response: true, RecursionDesired: true})
	if err = builder.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err = builder.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if err = builder.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	if err = builder.CNAMEResource(dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 10}, dnsmessage.CNAMEResource{CNAME: alias}); err != nil {
		t.Fatal(err)
	}
	if err = builder.AResource(dnsmessage.ResourceHeader{Name: alias, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{203, 0, 113, 9}}); err != nil {
		t.Fatal(err)
	}
	payload, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	frame := makeDNSResponseFrame(t, false)
	frame = append(frame[:42], payload...)
	binary.BigEndian.PutUint16(frame[16:18], uint16(20+8+len(payload)))
	binary.BigEndian.PutUint16(frame[38:40], uint16(8+len(payload)))
	msg, ok := ParseDNSMessage(frame, time.Now())
	if !ok || len(msg.ResolvedIPs) != 1 || msg.ResolvedIPs[0].IP != "203.0.113.9" || msg.ResolvedIPs[0].TTL != 10 {
		t.Fatalf("%+v ok=%v", msg, ok)
	}
}
