// Package network defines platform-neutral interface telemetry.
package network

import "context"

type Interface struct {
	Name         string   `json:"name"`
	Index        int      `json:"index"`
	MTU          int      `json:"mtu"`
	Up           bool     `json:"up"`
	Loopback     bool     `json:"loopback"`
	HardwareAddr string   `json:"hardware_address,omitempty"`
	Addresses    []string `json:"addresses,omitempty"`
	RxBytes      uint64   `json:"rx_bytes"`
	TxBytes      uint64   `json:"tx_bytes"`
}

type InterfaceProvider interface {
	Interfaces(context.Context) ([]Interface, error)
}
