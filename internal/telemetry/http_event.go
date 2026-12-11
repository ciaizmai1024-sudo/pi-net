package telemetry

import "time"

// HTTPAuditEvent is metadata only. No raw request target, arbitrary headers,
// TCP data, response body, credentials or secret key may be added here.
// BytesObserved is nil when per-response payload accounting is unavailable;
// a non-nil value is captured TCP payload, not a verified downloaded file size.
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
}
