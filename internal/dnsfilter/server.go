package dnsfilter

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"pinet/internal/policy"
)

type PolicyProvider interface {
	Snapshot() *policy.Evaluator
}

// AddressAuthorizer installs DNS-derived destinations before a response is sent.
// Implementations must complete the whole update or return an error.
type AddressAuthorizer interface {
	Authorize(context.Context, []ResolvedAddress) error
}

type Server struct {
	policy     PolicyProvider
	upstreams  []string
	udp        net.PacketConn
	tcp        net.Listener
	closeOnce  sync.Once
	sem        chan struct{}
	authorizer AddressAuthorizer
	logger     *slog.Logger
}

func New(policyProvider PolicyProvider, upstreams []string) (*Server, error) {
	if policyProvider == nil {
		return nil, errors.New("DNS filter requires a policy provider")
	}
	if len(upstreams) == 0 {
		return nil, errors.New("DNS filter requires at least one upstream resolver")
	}
	for _, upstream := range upstreams {
		if _, _, err := net.SplitHostPort(upstream); err != nil {
			return nil, fmt.Errorf("invalid DNS upstream %q: %w", upstream, err)
		}
	}
	return &Server{policy: policyProvider, upstreams: append([]string(nil), upstreams...), sem: make(chan struct{}, 256), logger: slog.Default()}, nil
}

// SetAddressAuthorizer configures the destination authorization hook. It must
// be called before Serve; nil leaves DNS-only operation unchanged.
func (s *Server) SetAddressAuthorizer(a AddressAuthorizer) { s.authorizer = a }

// Listen opens UDP and TCP sockets before callers install a DNS redirect rule.
func (s *Server) Listen(address string) error {
	udpAddr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return err
	}
	udp, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("listen for DNS/UDP on %s: %w", address, err)
	}
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		_ = udp.Close()
		return fmt.Errorf("listen for DNS/TCP on %s: %w", address, err)
	}
	s.udp, s.tcp = udp, tcp
	return nil
}

func (s *Server) Serve(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); s.serveUDP(ctx) }()
	go func() { defer wg.Done(); s.serveTCP(ctx) }()
	<-ctx.Done()
	s.Close()
	wg.Wait()
}

func (s *Server) Close() {
	s.closeOnce.Do(func() {
		if s.udp != nil {
			_ = s.udp.Close()
		}
		if s.tcp != nil {
			_ = s.tcp.Close()
		}
	})
}

func (s *Server) serveUDP(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		n, peer, err := s.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		select {
		case s.sem <- struct{}{}:
			go func(peer net.Addr, query []byte) {
				defer func() { <-s.sem }()
				response := s.Process(ctx, query)
				if len(response) > 0 {
					_, _ = s.udp.WriteTo(response, peer)
				}
			}(peer, query)
		default:
			response := errorResponse(query, dnsmessage.RCodeServerFailure)
			if len(response) > 0 {
				_, _ = s.udp.WriteTo(response, peer)
			}
		}
	}
}

func (s *Server) serveTCP(ctx context.Context) {
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			return
		}
		select {
		case s.sem <- struct{}{}:
			go func() {
				defer func() { <-s.sem }()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(size[:]))
				if n == 0 {
					return
				}
				query := make([]byte, n)
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				response := s.Process(ctx, query)
				if len(response) == 0 || len(response) > 65535 {
					return
				}
				binary.BigEndian.PutUint16(size[:], uint16(len(response)))
				if _, err := conn.Write(size[:]); err == nil {
					_, _ = conn.Write(response)
				}
			}()
		default:
			_ = conn.Close()
		}
	}
}

// Process evaluates every question before forwarding the original message.
// Denied names receive NXDOMAIN; allowed messages are forwarded unchanged.
func (s *Server) Process(ctx context.Context, query []byte) []byte {
	header, questions, err := parseQuestions(query)
	if err != nil {
		return errorResponse(query, dnsmessage.RCodeFormatError)
	}
	if header.Response || header.OpCode != 0 || len(questions) == 0 {
		return errorResponse(query, dnsmessage.RCodeFormatError)
	}
	evaluator := s.policy.Snapshot()
	if evaluator == nil {
		return errorResponse(query, dnsmessage.RCodeServerFailure)
	}
	for _, question := range questions {
		decision := evaluator.EvaluateDomain(question.Name.String())
		if decision.Reason == "invalid_domain" {
			return makeResponse(header, questions, dnsmessage.RCodeFormatError)
		}
		if !decision.Allowed {
			s.logger.Info("DNS decision", "domain", decision.Domain, "allowed", false, "reason", decision.Reason, "rcode", "NXDOMAIN")
			return makeResponse(header, questions, dnsmessage.RCodeNameError)
		}
		s.logger.Info("DNS decision", "domain", decision.Domain, "allowed", true, "reason", decision.Reason)
	}
	response, err := s.forward(ctx, query)
	if err != nil {
		return makeResponse(header, questions, dnsmessage.RCodeServerFailure)
	}
	if s.authorizer != nil {
		var parser dnsmessage.Parser
		upstreamHeader, parseErr := parser.Start(response)
		if parseErr != nil {
			return makeResponse(header, questions, dnsmessage.RCodeServerFailure)
		}
		if upstreamHeader.RCode != dnsmessage.RCodeSuccess {
			return response
		}
		addresses, err := AnswerAddresses(response)
		if err != nil {
			return makeResponse(header, questions, dnsmessage.RCodeServerFailure)
		}
		if len(addresses) > 0 {
			if err := s.authorizer.Authorize(ctx, addresses); err != nil {
				return makeResponse(header, questions, dnsmessage.RCodeServerFailure)
			}
		}
	}
	return response
}

func (s *Server) forward(ctx context.Context, query []byte) ([]byte, error) {
	var last error
	for _, upstream := range s.upstreams {
		response, err := exchangeUDP(ctx, upstream, query)
		if err == nil {
			var p dnsmessage.Parser
			h, e := p.Start(response)
			if e != nil {
				err = e
			} else if h.Truncated {
				response, err = exchangeTCP(ctx, upstream, query)
			}
		}
		if err == nil {
			err = validateResponse(query, response)
		}
		if err == nil {
			return response, nil
		}
		last = err
	}
	return nil, fmt.Errorf("DNS upstreams failed: %w", last)
}

func exchangeUDP(ctx context.Context, upstream string, query []byte) ([]byte, error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "udp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:n]...), nil
}
func exchangeTCP(ctx context.Context, upstream string, query []byte) ([]byte, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(query)))
	if _, err = conn.Write(size[:]); err != nil {
		return nil, err
	}
	if _, err = conn.Write(query); err != nil {
		return nil, err
	}
	if _, err = io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n == 0 {
		return nil, errors.New("empty DNS/TCP response")
	}
	response := make([]byte, n)
	if _, err = io.ReadFull(conn, response); err != nil {
		return nil, err
	}
	return response, nil
}

func validateResponse(query, response []byte) error {
	qh, qq, err := parseQuestions(query)
	if err != nil {
		return err
	}
	rh, rq, err := parseQuestions(response)
	if err != nil {
		return err
	}
	if !rh.Response || rh.ID != qh.ID || rh.OpCode != qh.OpCode || len(rq) != len(qq) {
		return errors.New("upstream DNS response does not match query")
	}
	for i := range qq {
		if !strings.EqualFold(qq[i].Name.String(), rq[i].Name.String()) || qq[i].Type != rq[i].Type || qq[i].Class != rq[i].Class {
			return errors.New("upstream DNS question mismatch")
		}
	}
	return nil
}

func parseQuestions(query []byte) (dnsmessage.Header, []dnsmessage.Question, error) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return h, nil, err
	}
	qs, err := p.AllQuestions()
	return h, qs, err
}
func makeResponse(request dnsmessage.Header, questions []dnsmessage.Question, rcode dnsmessage.RCode) []byte {
	h := dnsmessage.Header{ID: request.ID, Response: true, OpCode: request.OpCode, RecursionDesired: request.RecursionDesired, RecursionAvailable: true, CheckingDisabled: request.CheckingDisabled, RCode: rcode}
	b := dnsmessage.NewBuilder(nil, h)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	for _, q := range questions {
		if err := b.Question(q); err != nil {
			return nil
		}
	}
	if err := b.StartAnswers(); err != nil {
		return nil
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}
func errorResponse(query []byte, rcode dnsmessage.RCode) []byte {
	h, qs, err := parseQuestions(query)
	if err != nil || len(qs) == 0 {
		if len(query) < 2 {
			return nil
		}
		return []byte{query[0], query[1], 0x80, byte(rcode), 0, 0, 0, 0, 0, 0, 0, 0}
	}
	return makeResponse(h, qs, rcode)
}
