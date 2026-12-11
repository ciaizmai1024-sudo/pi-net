package telemetry

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// HTTPAuditEvent is metadata only. No raw request target, arbitrary headers,
// TCP data, response body, credentials or secret key may be added here.
// BytesObserved is nil when per-response accounting is unavailable; a non-nil
// value is captured, ordered TCP payload bytes including HTTP headers and
// chunk framing, not a verified downloaded file size or wire-byte count.
type HTTPAuditEvent struct {
	ID                    string    `json:"id"`
	Timestamp             time.Time `json:"timestamp"`
	ClientIP              string    `json:"client_ip"`
	ClientMAC             string    `json:"client_mac,omitempty"`
	DestinationIP         string    `json:"destination_ip"`
	SourcePort            uint16    `json:"source_port"`
	DestinationPort       uint16    `json:"destination_port"`
	Interface             string    `json:"interface"`
	Method                string    `json:"method"`
	Host                  string    `json:"host"`
	TargetHMAC            string    `json:"target_hmac"`
	PathClass             string    `json:"path_class"`
	Range                 string    `json:"range,omitempty"`
	Status                *int      `json:"status"`
	ContentRange          string    `json:"content_range,omitempty"`
	DeclaredContentLength *int64    `json:"declared_content_length"`
	BytesObserved         *uint64   `json:"actual_tcp_payload_bytes_observed"`
	Completion            string    `json:"completion"`
	ContentType           string    `json:"content_type,omitempty"`
	CacheControl          string    `json:"cache_control,omitempty"`
	ETagHMAC              string    `json:"etag_hmac,omitempty"`
	LastModified          string    `json:"last_modified,omitempty"`
	Age                   string    `json:"age,omitempty"`
	// RequestResponseStatus is paired, request_only or incomplete. It never
	// claims that an unmatched response belonged to a particular request.
	RequestResponseStatus string `json:"request_response_status"`
	FlowID                string `json:"flow_id"`
	CaptureSource         string `json:"capture_source"`
}

// HTTPAuditContext carries observed identity, not payload.
type HTTPAuditContext struct {
	ClientIP, ClientMAC, ServerIP string
	ClientPort, ServerPort        uint16
	Interface                     string
	ObservedAt                    time.Time
	FlowID                        string
	CaptureSource                 string
}

// HTTPAuditEventFrom sanitizes a parsed transaction: the request target is kept
// only as the parser's HMAC, and the response ETag only as its HMAC.
func HTTPAuditEventFrom(t HTTPTransaction, c HTTPAuditContext) HTTPAuditEvent {
	e := HTTPAuditEvent{
		ID:                    newEventID(),
		Timestamp:             c.ObservedAt.UTC(),
		ClientIP:              c.ClientIP,
		ClientMAC:             c.ClientMAC,
		DestinationIP:         c.ServerIP,
		SourcePort:            c.ClientPort,
		DestinationPort:       c.ServerPort,
		Interface:             c.Interface,
		Method:                t.Request.Method,
		Host:                  t.Request.Host,
		TargetHMAC:            t.Request.TargetHMAC,
		PathClass:             t.Request.PathClass,
		Range:                 t.Request.Range,
		Completion:            t.Completion,
		FlowID:                c.FlowID,
		CaptureSource:         c.CaptureSource,
		RequestResponseStatus: "request_only",
	}
	if t.Response != nil {
		r := t.Response
		e.Status = &r.Status
		e.ContentRange = r.ContentRange
		e.DeclaredContentLength = r.DeclaredContentLength
		e.ContentType = r.ContentType
		e.CacheControl = r.CacheControl
		e.LastModified = r.LastModified
		e.Age = r.Age
		e.ETagHMAC = t.ETagHMAC
		if t.Completion == "complete" {
			e.RequestResponseStatus = "paired"
		} else {
			e.RequestResponseStatus = "incomplete"
		}
		observed := t.ResponseTCPBytes
		e.BytesObserved = &observed
	}
	return e
}

func newEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}
