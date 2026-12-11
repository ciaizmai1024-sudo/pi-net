package telemetry

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestHTTPMetadataRedactsSecretsAndSeparatesURLs(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	req := "GET /song?id=secret-token HTTP/1.1\r\nHost: media.example\r\nRange: bytes=10880-\r\nCookie: session=very-secret\r\nAuthorization: Bearer abc-secret\r\n\r\nbody-secret"
	a, err := ParseHTTPRequestMetadata([]byte(req), key)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(a)
	for _, secret := range []string{"secret-token", "very-secret", "abc-secret", "body-secret", "/song"} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("leaked %s: %s", secret, out)
		}
	}
	if a.Host != "media.example" || a.Range != "bytes=10880-" || len(a.TargetHMAC) != 64 {
		t.Fatalf("%+v", a)
	}
	b, err := ParseHTTPRequestMetadata([]byte(strings.Replace(req, "secret-token", "other-token", 1)), key)
	if err != nil || a.TargetHMAC == b.TargetHMAC {
		t.Fatal("different target must have different HMAC")
	}
	if _, err = ParseHTTPRequestMetadata([]byte(req), []byte("weak")); err == nil {
		t.Fatal("short key accepted")
	}
}
func TestHTTPResponseMetadataRange(t *testing.T) {
	response := "HTTP/1.1 206 Partial Content\r\nContent-Type: audio/mpeg\r\nContent-Length: 9736403\r\nETag: \"6a6b2e32db22ba41199f8b1c7b99fcce\"\r\nCache-Control: max-age=31536000\r\nContent-Range: bytes 0-9736402/9736403\r\nAccept-Ranges: bytes\r\nSet-Cookie: private-secret\r\n\r\naudio-secret"
	m, e := ParseHTTPResponseMetadata([]byte(response))
	if e != nil || m.Status != 206 || m.DeclaredContentLength == nil || *m.DeclaredContentLength != 9736403 || m.ContentType != "audio/mpeg" || m.ContentRange != "bytes 0-9736402/9736403" {
		t.Fatalf("%+v %v", m, e)
	}
	b, _ := json.Marshal(m)
	if strings.Contains(string(b), "private-secret") || strings.Contains(string(b), "audio-secret") {
		t.Fatal("secret leaked")
	}
}
func TestHTTPMetadataReassembledOutOfOrder(t *testing.T) {
	key := []byte(strings.Repeat("a", 32))
	p, _ := NewTCPPrefix(1024)
	message := []byte("GET /song?sig=x HTTP/1.1\r\nHost: media.example\r\nRange: bytes=0-\r\n\r\n")
	if err := p.Add(100, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.Add(121, false, message[20:]); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHTTPRequestMetadata(p.Contiguous(), key); !errors.Is(err, ErrHTTPHeaderIncomplete) {
		t.Fatalf("incomplete %v", err)
	}
	if err := p.Add(101, false, message[:20]); err != nil {
		t.Fatal(err)
	}
	m, err := ParseHTTPRequestMetadata(p.Contiguous(), key)
	if err != nil || m.Range != "bytes=0-" {
		t.Fatalf("%+v %v", m, err)
	}
	if err := p.Add(101, false, message[:20]); err != nil {
		t.Fatal(err)
	}
	conflict := append([]byte(nil), message[:20]...)
	conflict[0] = 'X'
	if err := p.Add(101, false, conflict); err == nil {
		t.Fatal("conflicting overlap accepted")
	}
}
func TestHTTPPathClassIsOnlyAnExtensionHint(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	m, err := ParseHTTPRequestMetadata([]byte("GET /private/song.mp3?token=secret HTTP/1.1\r\nHost: media.example\r\n\r\n"), key)
	if err != nil || m.PathClass != "audio_extension" {
		t.Fatalf("%+v %v", m, err)
	}
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "secret") {
		t.Fatal("path exposed")
	}
}
func TestHTTPResponseDoesNotInventContentLength(t *testing.T) {
	m, err := ParseHTTPResponseMetadata([]byte("HTTP/1.1 204 No Content\r\nDate: Wed, 01 Jan 2020 00:00:00 GMT\r\n\r\n"))
	if err != nil || m.DeclaredContentLength != nil {
		t.Fatalf("%+v %v", m, err)
	}
}
func FuzzHTTPMetadata(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		key := []byte(strings.Repeat("k", 32))
		_, _ = ParseHTTPRequestMetadata(b, key)
		_, _ = ParseHTTPResponseMetadata(b)
	})
}
func TestHTTPMetadataBounds(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	if _, err := ParseHTTPRequestMetadata([]byte(strings.Repeat("a", MaxHTTPHeaderBytes)), key); !errors.Is(err, ErrHTTPHeaderInvalid) {
		t.Fatalf("%v", err)
	}
	if _, err := ParseHTTPRequestMetadata([]byte("GET / HTTP/1.1\r\nHost: x\r\nRange: a\r\nRange: b\r\n\r\n"), key); err == nil {
		t.Fatal("duplicate Range accepted")
	}
}
