package dnsfilter

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"pinet/internal/policy"
)

type testPolicy struct {
	current atomic.Pointer[policy.Evaluator]
}

func (p *testPolicy) Snapshot() *policy.Evaluator { return p.current.Load() }

func makeQuery(t *testing.T, name string) []byte {
	t.Helper()
	var b dnsmessage.Builder
	b = dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1234, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func startTestUpstream(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	count := new(atomic.Int32)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			count.Add(1)
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			qs, err := p.AllQuestions()
			if err != nil {
				continue
			}
			reply := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true})
			reply.EnableCompression()
			if reply.StartQuestions() != nil {
				continue
			}
			ok := true
			for _, q := range qs {
				if reply.Question(q) != nil {
					ok = false
					break
				}
			}
			if !ok || reply.StartAnswers() != nil {
				continue
			}
			for _, q := range qs {
				if q.Type == dnsmessage.TypeA {
					if reply.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 4}}) != nil {
						ok = false
						break
					}
				}
			}
			if !ok {
				continue
			}
			out, err := reply.Finish()
			if err == nil {
				_, _ = conn.WriteToUDP(out, peer)
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().String(), count
}

func TestValidateResponseRejectsMismatchedQuestion(t *testing.T) {
	query := makeQuery(t, "expected.example")
	response := makeQuery(t, "other.example")
	response[2] |= 0x80
	if err := validateResponse(query, response); err == nil {
		t.Fatal("accepted response for a different question")
	}
}
func TestValidateResponseAcceptsCaseInsensitiveDNSName(t *testing.T) {
	query := makeQuery(t, "Example.COM")
	response := makeQuery(t, "example.com")
	response[2] |= 0x80
	if err := validateResponse(query, response); err != nil {
		t.Fatalf("rejected case-insensitive DNS name: %v", err)
	}
}

func TestDNSFilterBlocksAndForwardsUsingLivePolicy(t *testing.T) {
	upstream, count := startTestUpstream(t)
	blacklist, _ := policy.NewEvaluator(policy.Policy{DomainMode: policy.DomainBlacklist, DomainRules: []policy.DomainRule{{Domain: "blocked.example"}}})
	provider := &testPolicy{}
	provider.current.Store(blacklist)
	server, err := New(provider, []string{upstream})
	if err != nil {
		t.Fatal(err)
	}
	blocked := server.Process(context.Background(), makeQuery(t, "blocked.example"))
	h, qs, err := parseQuestions(blocked)
	if err != nil || h.RCode != dnsmessage.RCodeNameError || len(qs) != 1 {
		t.Fatalf("blocked reply header=%+v questions=%d err=%v", h, len(qs), err)
	}
	if count.Load() != 0 {
		t.Fatalf("blocked query reached upstream: %d", count.Load())
	}
	allowed := server.Process(context.Background(), makeQuery(t, "open.example"))
	h, _, err = parseQuestions(allowed)
	if err != nil || h.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("allowed reply header=%+v err=%v", h, err)
	}
	if count.Load() != 1 {
		t.Fatalf("upstream queries=%d", count.Load())
	}
	allowlist, _ := policy.NewEvaluator(policy.Policy{DomainMode: policy.DomainAllowList, DomainRules: []policy.DomainRule{{Domain: "allowed.example"}}})
	provider.current.Store(allowlist)
	blocked = server.Process(context.Background(), makeQuery(t, "other.example"))
	h, _, err = parseQuestions(blocked)
	if err != nil || h.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("allowlist miss header=%+v err=%v", h, err)
	}
	allowed = server.Process(context.Background(), makeQuery(t, "allowed.example"))
	h, _, err = parseQuestions(allowed)
	if err != nil || h.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("allowlist hit header=%+v err=%v", h, err)
	}
	blocked = server.Process(context.Background(), makeQuery(t, "sub.allowed.example"))
	h, _, err = parseQuestions(blocked)
	if err != nil || h.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("exact allowlist rule must not allow subdomain: header=%+v err=%v", h, err)
	}
}

func TestDNSFilterListenersUDPAndTCP(t *testing.T) {
	upstream, count := startTestUpstream(t)
	e, _ := policy.NewEvaluator(policy.Policy{})
	provider := &testPolicy{}
	provider.current.Store(e)
	server, err := New(provider, []string{upstream})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.Serve(ctx)
	defer server.Close()
	udpAddr := server.udp.LocalAddr().(*net.UDPAddr)
	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	q := makeQuery(t, "ok.example")
	if _, err = conn.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := parseQuestions(buf[:n])
	if err != nil || !h.Response {
		t.Fatalf("bad UDP response: %+v %v", h, err)
	}
	tcpAddr := server.tcp.Addr().String()
	tcp, err := net.DialTimeout("tcp", tcpAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	_ = tcp.SetDeadline(time.Now().Add(time.Second))
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(q)))
	if _, err = tcp.Write(size[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = tcp.Write(q); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(tcp, size[:]); err != nil {
		t.Fatal(err)
	}
	n = int(binary.BigEndian.Uint16(size[:]))
	resp := make([]byte, n)
	if _, err = io.ReadFull(tcp, resp); err != nil {
		t.Fatal(err)
	}
	h, _, err = parseQuestions(resp)
	if err != nil || !h.Response {
		t.Fatalf("bad TCP response: %+v %v", h, err)
	}
	if count.Load() != 2 {
		t.Fatalf("forward count=%d", count.Load())
	}
}
