// Package clients defines client observations from access-network adapters.
package clients

import "context"

type Client struct {
	MAC              string   `json:"mac"`
	IPv4             string   `json:"ipv4,omitempty"`
	IPv6             []string `json:"ipv6,omitempty"`
	IPv6Status       string   `json:"ipv6_status"`
	Hostname         string   `json:"hostname,omitempty"`
	RSSI             *int     `json:"rssi_dbm,omitempty"`
	ConnectedSeconds *uint64  `json:"connected_seconds,omitempty"`
	RXBytes          *uint64  `json:"rx_bytes,omitempty"`
	TXBytes          *uint64  `json:"tx_bytes,omitempty"`
}

type Provider interface {
	Clients(context.Context) ([]Client, error)
}

type IPv6Neighbor struct {
	MAC string
	IP  string
}
type IPv6NeighborProvider interface {
	IPv6Neighbors(context.Context, string) ([]IPv6Neighbor, error)
}
