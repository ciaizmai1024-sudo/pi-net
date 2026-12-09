// Package connections defines observed connection snapshots.
package connections

import "context"

type Connection struct {
	ClientMAC             string `json:"client_mac"`
	ClientIP              string `json:"client_ip"`
	DestinationIP         string `json:"destination_ip"`
	Domain                string `json:"domain,omitempty"`
	DomainSource          string `json:"domain_source,omitempty"`
	Protocol              string `json:"protocol"`
	SourcePort            uint16 `json:"source_port,omitempty"`
	DestinationPort       uint16 `json:"destination_port,omitempty"`
	State                 string `json:"state"`
	UploadBytes           uint64 `json:"upload_bytes"`
	DownloadBytes         uint64 `json:"download_bytes"`
	UploadPackets         uint64 `json:"upload_packets"`
	DownloadPackets       uint64 `json:"download_packets"`
	ByteCountersAvailable bool   `json:"byte_counters_available"`
	NAT                   bool   `json:"nat"`
}

type Provider interface {
	Connections(context.Context) ([]Connection, error)
}
