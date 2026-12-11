package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"pinet/internal/media"
)

// pinet-media-mark is the operator's button. It marks a phase boundary on the
// running experiment over loopback, so the timeline is recorded by the
// experiment process itself instead of living in a side file that could drift.
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "pinet-media-mark:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("pinet-media-mark", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	api := fs.String("api", "http://127.0.0.1:18092", "experiment API address (loopback only)")
	packetAt := fs.String("packet-at", "", "explicit boundary in the packet clock, RFC3339Nano")
	timeout := fs.Duration("timeout", 5*time.Second, "request timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	phases := fs.Args()
	if len(phases) != 1 {
		return fmt.Errorf("exactly one phase required: %s", strings.Join(media.PhaseOrder, " -> "))
	}
	phase := phases[0]
	if phaseIndex(phase) < 0 {
		return fmt.Errorf("unknown phase %q; the sequence is %s", phase, strings.Join(media.PhaseOrder, " -> "))
	}
	base, err := loopbackBase(*api)
	if err != nil {
		return err
	}
	query := url.Values{"phase": {phase}}
	if *packetAt != "" {
		at, err := time.Parse(time.RFC3339Nano, *packetAt)
		if err != nil {
			return fmt.Errorf("packet-at: %w", err)
		}
		query.Set("packet_at", at.UTC().Format(time.RFC3339Nano))
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/media/mark?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return fmt.Errorf("experiment returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}
	if resp.StatusCode == http.StatusOK && out["accepted"] == true {
		return nil
	}
	if reason, ok := out["error"].(string); ok && reason != "" {
		return errors.New(reason)
	}
	return fmt.Errorf("experiment refused the mark with %s", resp.Status)
}

func phaseIndex(phase string) int {
	for i, name := range media.PhaseOrder {
		if name == phase {
			return i
		}
	}
	return -1
}

// loopbackBase refuses to send marks anywhere but the local experiment process.
// A LAN address would put phase marks on an unauthenticated network.
func loopbackBase(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" {
		return "", fmt.Errorf("experiment API must be plain http on loopback, got %q", raw)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("experiment API %q has no host", raw)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		ips, lookup := net.LookupHost(host)
		if lookup != nil || len(ips) != 1 {
			return "", fmt.Errorf("experiment API host %q must resolve to one loopback address", host)
		}
		if addr, err = netip.ParseAddr(ips[0]); err != nil {
			return "", fmt.Errorf("experiment API host %q is not an IP address", host)
		}
	}
	if !addr.IsLoopback() {
		return "", fmt.Errorf("experiment API %q must be loopback", raw)
	}
	return strings.TrimRight(u.String(), "/"), nil
}
