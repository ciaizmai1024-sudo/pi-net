package telemetry

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
)

const MaxHTTPHeaderBytes = 16 << 10

var ErrHTTPHeaderIncomplete = errors.New("HTTP header incomplete")
var ErrHTTPHeaderInvalid = errors.New("HTTP header invalid or oversized")

// HTTPRequestMetadata deliberately excludes URL, Cookie, Authorization and
// request payload. The fingerprint is an HMAC over exact authority and target.
type HTTPRequestMetadata struct {
	Method          string `json:"method"`
	Host            string `json:"host"`
	TargetHMAC      string `json:"target_hmac"`
	PathClass       string `json:"path_class"`
	Range           string `json:"range,omitempty"`
	IfRange         string `json:"if_range,omitempty"`
	IfNoneMatch     string `json:"if_none_match,omitempty"`
	IfModifiedSince string `json:"if_modified_since,omitempty"`
}
type HTTPResponseMetadata struct {
	Status                int    `json:"status"`
	ContentType           string `json:"content_type,omitempty"`
	DeclaredContentLength *int64 `json:"declared_content_length,omitempty"`
	ContentRange          string `json:"content_range,omitempty"`
	CacheControl          string `json:"cache_control,omitempty"`
	ETag                  string `json:"etag,omitempty"`
	LastModified          string `json:"last_modified,omitempty"`
	Expires               string `json:"expires,omitempty"`
	Age                   string `json:"age,omitempty"`
	AcceptRanges          string `json:"accept_ranges,omitempty"`
	Vary                  string `json:"vary,omitempty"`
}

// headerPrefix returns only the header, never any body. It does not retain b.
func headerPrefix(b []byte) ([]byte, error) {
	i := bytes.Index(b, []byte("\r\n\r\n"))
	if i < 0 {
		if len(b) >= MaxHTTPHeaderBytes {
			return nil, ErrHTTPHeaderInvalid
		}
		return nil, ErrHTTPHeaderIncomplete
	}
	if i+4 > MaxHTTPHeaderBytes {
		return nil, ErrHTTPHeaderInvalid
	}
	return b[:i+4], nil
}
func safeHeader(h http.Header, name string) (string, error) {
	values := h.Values(name)
	if len(values) == 0 {
		return "", nil
	}
	if len(values) > 1 {
		return "", ErrHTTPHeaderInvalid
	}
	v := values[0]
	if len(v) > 1024 {
		return "", ErrHTTPHeaderInvalid
	}
	for _, c := range v {
		if c < 0x20 || c == 0x7f {
			return "", ErrHTTPHeaderInvalid
		}
	}
	return v, nil
}

// ParseHTTPRequestMetadata consumes a complete bounded header from b. key must
// be a secret with at least 32 bytes, managed by the caller outside logs and
// public storage. Parsing errors are sanitized and never include raw input.
func ParseHTTPRequestMetadata(b, key []byte) (HTTPRequestMetadata, error) {
	var out HTTPRequestMetadata
	if len(key) < 32 {
		return out, ErrHTTPHeaderInvalid
	}
	h, err := headerPrefix(b)
	if err != nil {
		return out, err
	}
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(h)))
	if err != nil {
		return out, ErrHTTPHeaderInvalid
	}
	if r.Body != nil {
		defer r.Body.Close()
	}
	if r.URL.User != nil || len(r.Method) == 0 || len(r.Method) > 16 || len(r.Host) == 0 || len(r.Host) > 253 || len(r.RequestURI) > MaxHTTPHeaderBytes {
		return out, ErrHTTPHeaderInvalid
	}
	out.Method = r.Method
	out.Host = r.Host
	// Suffix classification is only a hint, not proof of resource type.
	switch path.Ext(strings.ToLower(r.URL.Path)) {
	case ".mp3", ".aac", ".m4a", ".flac", ".ogg":
		out.PathClass = "audio_extension"
	case ".jpg", ".jpeg", ".png", ".webp", ".gif":
		out.PathClass = "image_extension"
	case ".mp4", ".m3u8", ".ts", ".webm":
		out.PathClass = "video_extension"
	default:
		out.PathClass = "unknown"
	}
	// Explicit framing prevents ambiguous host/target concatenations. Exact raw
	// target includes signed query parameters but only the HMAC is retained.
	mac := hmac.New(sha256.New, key)
	var length [4]byte
	for _, part := range []string{"pinet-http-target-v1", r.Host, r.RequestURI} {
		binary.BigEndian.PutUint32(length[:], uint32(len(part)))
		_, _ = mac.Write(length[:])
		_, _ = io.WriteString(mac, part)
	}
	out.TargetHMAC = hex.EncodeToString(mac.Sum(nil))
	for _, f := range []struct {
		name string
		dst  *string
	}{{"Range", &out.Range}, {"If-Range", &out.IfRange}, {"If-None-Match", &out.IfNoneMatch}, {"If-Modified-Since", &out.IfModifiedSince}} {
		*f.dst, err = safeHeader(r.Header, f.name)
		if err != nil {
			return HTTPRequestMetadata{}, err
		}
	}
	return out, nil
}
func ParseHTTPResponseMetadata(b []byte) (HTTPResponseMetadata, error) {
	var out HTTPResponseMetadata
	h, err := headerPrefix(b)
	if err != nil {
		return out, err
	}
	r, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(h)), nil)
	if err != nil {
		return out, ErrHTTPHeaderInvalid
	}
	if r.Body != nil {
		defer r.Body.Close()
	}
	out.Status = r.StatusCode
	// A zero implied by status or missing framing is not a declared header.
	if values := r.Header.Values("Content-Length"); len(values) == 1 {
		n, err := strconv.ParseInt(values[0], 10, 64)
		if err != nil || n < 0 {
			return HTTPResponseMetadata{}, ErrHTTPHeaderInvalid
		}
		out.DeclaredContentLength = &n
	}
	for _, f := range []struct {
		name string
		dst  *string
	}{{"Content-Type", &out.ContentType}, {"Content-Range", &out.ContentRange}, {"Cache-Control", &out.CacheControl}, {"ETag", &out.ETag}, {"Last-Modified", &out.LastModified}, {"Expires", &out.Expires}, {"Age", &out.Age}, {"Accept-Ranges", &out.AcceptRanges}, {"Vary", &out.Vary}} {
		*f.dst, err = safeHeader(r.Header, f.name)
		if err != nil {
			return HTTPResponseMetadata{}, err
		}
	}
	return out, nil
}
