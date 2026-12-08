// Package config parses server configuration while keeping exposure opt-in.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

type Config struct {
	Port            int
	DatabasePath    string
	ListenAddresses []string
	AllowedCIDRs    []*net.IPNet
}

type listFlag []string

func (l *listFlag) String() string         { return strings.Join(*l, ",") }
func (l *listFlag) Set(value string) error { *l = append(*l, value); return nil }

func Parse(args []string, output io.Writer) (Config, error) {
	var c Config
	var addresses, cidrs listFlag
	fs := flag.NewFlagSet("pinet", flag.ContinueOnError)
	fs.SetOutput(output)
	fs.IntVar(&c.Port, "port", 8080, "API port (1–65535)")
	fs.StringVar(&c.DatabasePath, "db", "", "optional SQLite settings database path")
	fs.Var(&addresses, "listen-address", "listen on this exact IP (repeatable; default 127.0.0.1)")
	fs.Var(&cidrs, "allow-cidr", "allow client source addresses in this CIDR (repeatable)")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if fs.NArg() != 0 {
		return Config{}, errors.New("unexpected positional arguments")
	}
	if c.Port < 1 || c.Port > 65535 {
		return Config{}, fmt.Errorf("invalid port %d", c.Port)
	}
	if len(addresses) == 0 {
		addresses = []string{"127.0.0.1"}
	}
	nonLoopback := false
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil || ip.IsUnspecified() {
			return Config{}, fmt.Errorf("listen address must be a specific IP: %q", address)
		}
		if !ip.IsLoopback() {
			nonLoopback = true
		}
	}
	if nonLoopback && len(cidrs) == 0 {
		return Config{}, errors.New("non-loopback listeners require explicit -allow-cidr client restrictions")
	}
	for _, raw := range cidrs {
		_, block, err := net.ParseCIDR(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid allow CIDR %q: %w", raw, err)
		}
		c.AllowedCIDRs = append(c.AllowedCIDRs, block)
	}
	c.ListenAddresses = addresses
	return c, nil
}

func (c Config) Addresses() []string {
	result := make([]string, 0, len(c.ListenAddresses))
	for _, address := range c.ListenAddresses {
		result = append(result, net.JoinHostPort(address, strconv.Itoa(c.Port)))
	}
	return result
}
