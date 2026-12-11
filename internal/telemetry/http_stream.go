package telemetry

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

var ErrHTTPStream = errors.New("unsupported, malformed or out-of-bounds HTTP stream")

// HTTPTransaction contains only parsed metadata. Response payload count is
// captured, ordered TCP bytes including HTTP headers and chunk framing; it is
// not the content length, downloaded file size, or wire-byte count.
type HTTPTransaction struct {
	Request          HTTPRequestMetadata
	Response         *HTTPResponseMetadata
	ResponseTCPBytes uint64
	ETagHMAC         string
	Completion       string
}
type httpDir struct {
	state        string
	header       []byte
	line         []byte
	remaining    uint64
	trailerBytes int
}
type HTTPStream struct {
	key               []byte
	request, response httpDir
	pending           []*HTTPTransaction
	maxPending        int
	emit              func(HTTPTransaction)
}

// NewHTTPStream is an isolated parser primitive, not a capture mechanism. The
// caller owns key lifetime and must Close on FIN, reset, timeout or error.
func NewHTTPStream(key []byte, maxPending int, emit func(HTTPTransaction)) (*HTTPStream, error) {
	if len(key) < 32 || maxPending < 1 || maxPending > 64 || emit == nil {
		return nil, ErrHTTPStream
	}
	return &HTTPStream{key: bytes.Clone(key), maxPending: maxPending, emit: emit}, nil
}
func (d *httpDir) reset() { clear(d.header); clear(d.line); *d = httpDir{} }
func (s *HTTPStream) Close() {
	s.request.reset()
	s.response.reset()
	for _, t := range s.pending {
		t.Completion = "incomplete"
		s.emit(*t)
	}
	s.pending = nil
	clear(s.key)
	s.key = nil
}

// Feed receives contiguous bytes for one direction, after TCP reassembly. It
// never buffers a message body; bounded headers and chunk framing are transient.
// Any error invalidates the entire connection, which the caller must Close.
func (s *HTTPStream) Feed(client bool, b []byte) error {
	if s.key == nil {
		return ErrHTTPStream
	}
	d := &s.response
	if client {
		d = &s.request
	}
	for len(b) > 0 {
		if !client && len(s.pending) == 0 {
			return ErrHTTPStream
		}
		count := func(n int) {
			if !client {
				s.pending[0].ResponseTCPBytes += uint64(n)
			}
		}
		switch d.state {
		case "":
			d.header = append(d.header, b[0])
			b = b[1:]
			count(1)
			if len(d.header) > MaxHTTPHeaderBytes {
				return ErrHTTPStream
			}
			if len(d.header) < 4 || !bytes.Equal(d.header[len(d.header)-4:], []byte("\r\n\r\n")) {
				continue
			}
			if client {
				if len(s.pending) >= s.maxPending {
					return ErrHTTPStream
				}
				metadata, err := ParseHTTPRequestMetadata(d.header, s.key)
				if err != nil {
					return ErrHTTPStream
				}
				req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(d.header)))
				if err != nil {
					return ErrHTTPStream
				}
				length, chunked := req.ContentLength, len(req.TransferEncoding) > 0
				if len(req.TransferEncoding) > 1 || chunked && req.TransferEncoding[0] != "chunked" {
					return ErrHTTPStream
				}
				if req.Body != nil {
					_ = req.Body.Close()
				}
				metadata.IfRange = ""
				metadata.IfNoneMatch = ""
				metadata.IfModifiedSince = ""
				s.pending = append(s.pending, &HTTPTransaction{Request: metadata})
				d.reset()
				if chunked {
					d.state = "chunk_line"
				} else if length > 0 {
					d.state = "body"
					d.remaining = uint64(length)
				} else if length < 0 {
					return ErrHTTPStream
				}
			} else {
				txn := s.pending[0]
				meta, err := ParseHTTPResponseMetadata(d.header)
				if err != nil {
					return ErrHTTPStream
				}
				resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(d.header)), &http.Request{Method: txn.Request.Method})
				if err != nil {
					return ErrHTTPStream
				}
				length, chunked := resp.ContentLength, len(resp.TransferEncoding) > 0
				if len(resp.TransferEncoding) > 1 || chunked && resp.TransferEncoding[0] != "chunked" {
					return ErrHTTPStream
				}
				if resp.Body != nil {
					_ = resp.Body.Close()
				}
				d.reset()
				if meta.Status >= 100 && meta.Status < 200 {
					if meta.Status == 101 {
						return ErrHTTPStream
					}
					continue
				}
				if meta.ETag != "" {
					mac := hmac.New(sha256.New, s.key)
					_, _ = mac.Write([]byte("pinet-http-etag-v1\x00"))
					_, _ = mac.Write([]byte(meta.ETag))
					txn.ETagHMAC = hex.EncodeToString(mac.Sum(nil))
					meta.ETag = ""
				}
				txn.Response = &meta
				// HEAD, 204 and 304 have no response body even when a
				// representation Content-Length is present.
				if txn.Request.Method == "HEAD" || meta.Status == 204 || meta.Status == 304 {
					length = 0
					chunked = false
				}
				if chunked {
					d.state = "chunk_line"
				} else if length > 0 {
					d.state = "body"
					d.remaining = uint64(length)
				} else if length < 0 {
					d.state = "until_close"
				} else {
					s.complete()
				}
			}
		case "body", "chunk_data":
			n := uint64(len(b))
			if n > d.remaining {
				n = d.remaining
			}
			count(int(n))
			b = b[int(n):]
			d.remaining -= n
			if d.remaining == 0 {
				if d.state == "chunk_data" {
					d.state = "chunk_crlf"
					d.line = nil
				} else {
					d.reset()
					if !client {
						s.complete()
					}
				}
			}
		case "until_close":
			count(len(b))
			b = nil
		case "chunk_line", "chunk_crlf", "trailers":
			c := b[0]
			b = b[1:]
			count(1)
			d.line = append(d.line, c)
			if len(d.line) > 1024 {
				return ErrHTTPStream
			}
			if d.state == "trailers" {
				d.trailerBytes++
				if d.trailerBytes > MaxHTTPHeaderBytes {
					return ErrHTTPStream
				}
			}
			if c != '\n' {
				continue
			}
			if len(d.line) < 2 || d.line[len(d.line)-2] != '\r' {
				return ErrHTTPStream
			}
			line := string(d.line[:len(d.line)-2])
			clear(d.line)
			d.line = nil
			switch d.state {
			case "chunk_crlf":
				if line != "" {
					return ErrHTTPStream
				}
				d.state = "chunk_line"
			case "trailers":
				if line == "" {
					d.reset()
					if !client {
						s.complete()
					}
				} else if !strings.Contains(line, ":") {
					return ErrHTTPStream
				}
			case "chunk_line":
				size := strings.SplitN(line, ";", 2)[0]
				if size == "" || len(size) > 16 {
					return ErrHTTPStream
				}
				n, err := strconv.ParseUint(size, 16, 64)
				if err != nil {
					return ErrHTTPStream
				}
				if n == 0 {
					d.state = "trailers"
				} else {
					d.remaining = n
					d.state = "chunk_data"
				}
			}
		default:
			return ErrHTTPStream
		}
	}
	return nil
}
func (s *HTTPStream) complete() {
	t := s.pending[0]
	t.Completion = "complete"
	s.pending = s.pending[1:]
	s.emit(*t)
}
