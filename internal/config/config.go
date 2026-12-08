// Package config parses the local development server configuration.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
)

type Config struct {
	Port         int
	DatabasePath string
}

// Parse deliberately offers no external bind address: authentication and TLS
// are not implemented, so this development server is loopback-only.
func Parse(args []string, output io.Writer) (Config, error) {
	var c Config
	fs := flag.NewFlagSet("pinet", flag.ContinueOnError)
	fs.SetOutput(output)
	fs.IntVar(&c.Port, "port", 8080, "loopback API port (1–65535)")
	fs.StringVar(&c.DatabasePath, "db", "", "optional SQLite settings database path")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if fs.NArg() != 0 {
		return Config{}, errors.New("unexpected positional arguments")
	}
	if c.Port < 1 || c.Port > 65535 {
		return Config{}, fmt.Errorf("invalid port %d", c.Port)
	}
	return c, nil
}

func (c Config) Address() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(c.Port)) }
