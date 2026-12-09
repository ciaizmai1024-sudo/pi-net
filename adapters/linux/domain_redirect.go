package linux

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

type firewallCommand func(context.Context, ...string) error

type DNSRedirect struct {
	Interface string
	CIDR      string
	Port      string
	run       firewallCommand
	owned     map[string]bool
}

func NewDNSRedirect(iface, cidr, port string) *DNSRedirect {
	return &DNSRedirect{Interface: iface, CIDR: cidr, Port: port, run: runIPTables}
}

func runIPTables(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/usr/sbin/iptables", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (d *DNSRedirect) rules(proto string) []string {
	return []string{"-i", d.Interface, "-s", d.CIDR, "-p", proto, "--dport", "53", "-m", "comment", "--comment", "pinet-domain-filter-" + proto, "-j", "REDIRECT", "--to-ports", d.Port}
}

func (d *DNSRedirect) Apply(ctx context.Context) error {
	if d.run == nil {
		d.run = runIPTables
	}
	if d.owned == nil {
		d.owned = make(map[string]bool)
	}
	var added []string
	for _, proto := range []string{"udp", "tcp"} {
		rule := d.rules(proto)
		check := append([]string{"-w", "-t", "nat", "-C", "PREROUTING"}, rule...)
		if err := d.run(ctx, check...); err == nil {
			continue
		}
		insert := append([]string{"-w", "-t", "nat", "-I", "PREROUTING", "1"}, rule...)
		if err := d.run(ctx, insert...); err != nil {
			for _, owned := range added {
				if d.remove(context.Background(), owned) == nil {
					delete(d.owned, owned)
				}
			}
			return fmt.Errorf("install DNS redirect for %s: %w", proto, err)
		}
		d.owned[proto] = true
		added = append(added, proto)
	}
	return nil
}

func (d *DNSRedirect) remove(ctx context.Context, proto string) error {
	args := append([]string{"-w", "-t", "nat", "-D", "PREROUTING"}, d.rules(proto)...)
	return d.run(ctx, args...)
}

func (d *DNSRedirect) Close() error {
	var first error
	for _, proto := range []string{"tcp", "udp"} {
		if !d.owned[proto] {
			continue
		}
		if err := d.remove(context.Background(), proto); err != nil {
			if first == nil {
				first = err
			}
		} else {
			delete(d.owned, proto)
		}
	}
	return first
}
