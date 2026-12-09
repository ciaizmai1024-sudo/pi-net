package linux

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"pinet/internal/clients"
	"pinet/internal/policy"
)

type HostapdACLRunner func(context.Context, string, ...string) (string, error)
type HostapdStationSource interface {
	Clients(context.Context) ([]clients.Client, error)
}

// HostapdACLEnforcer applies MAC association policy to hostapd and persists ACL
// files consumed by the AP service on its next start.
type HostapdACLEnforcer struct {
	CLIPath, ControlDir, Interface string
	AcceptFile, DenyFile, ModeFile string
	Stations                       HostapdStationSource
	Run                            HostapdACLRunner
}

func (e *HostapdACLEnforcer) Apply(ctx context.Context, configured policy.Policy) error {
	if e == nil || !filepath.IsAbs(e.CLIPath) || !filepath.IsAbs(e.ControlDir) || !validInterfaceName(e.Interface) || !filepath.IsAbs(e.AcceptFile) || !filepath.IsAbs(e.DenyFile) || !filepath.IsAbs(e.ModeFile) {
		return fmt.Errorf("invalid hostapd ACL enforcer configuration")
	}
	evaluator, err := policy.NewEvaluator(configured)
	if err != nil {
		return err
	}
	configured = evaluator.Policy()
	accept, deny := make([]string, 0), make([]string, 0)
	for _, rule := range configured.Rules {
		if rule.Disabled {
			continue
		}
		decision := evaluator.Evaluate(rule.MAC)
		if decision.AssociationAllowed {
			accept = append(accept, rule.MAC)
		} else {
			deny = append(deny, rule.MAC)
		}
	}
	sort.Strings(accept)
	sort.Strings(deny)
	mode := "0\n"
	if configured.APMode == policy.ModeAllowList {
		mode = "1\n"
	}
	if err := writePrivateList(e.AcceptFile, accept); err != nil {
		return fmt.Errorf("persist hostapd accept ACL: %w", err)
	}
	if err := writePrivateList(e.DenyFile, deny); err != nil {
		return fmt.Errorf("persist hostapd deny ACL: %w", err)
	}
	if err := writePrivateList(e.ModeFile, []string{strings.TrimSpace(mode)}); err != nil {
		return fmt.Errorf("persist hostapd ACL mode: %w", err)
	}

	if err := e.command(ctx, "SET", "macaddr_acl", strings.TrimSpace(mode)); err != nil {
		return err
	}
	for _, acl := range []string{"ACCEPT_ACL", "DENY_ACL"} {
		if err := e.command(ctx, acl, "CLEAR"); err != nil {
			return err
		}
	}
	for _, mac := range accept {
		if err := e.command(ctx, "ACCEPT_ACL", "ADD", mac); err != nil {
			return err
		}
	}
	for _, mac := range deny {
		if err := e.command(ctx, "DENY_ACL", "ADD", mac); err != nil {
			return err
		}
	}

	stations := e.Stations
	if stations == nil {
		stations = HostapdClientProvider{CLIPath: e.CLIPath, ControlDir: e.ControlDir, Interface: e.Interface}
	}
	connected, err := stations.Clients(ctx)
	if err != nil {
		return fmt.Errorf("list stations for ACL enforcement: %w", err)
	}
	for _, station := range connected {
		decision := evaluator.Evaluate(station.MAC)
		if !decision.AssociationAllowed {
			if err := e.command(ctx, "DEAUTHENTICATE", station.MAC); err != nil {
				return fmt.Errorf("deauthenticate station denied by ACL: %w", err)
			}
		}
	}
	return nil
}

func (e *HostapdACLEnforcer) command(ctx context.Context, command ...string) error {
	args := []string{"-p", e.ControlDir, "-i", e.Interface, "raw"}
	args = append(args, command...)
	runner := e.Run
	if runner == nil {
		runner = runHostapdACLCommand
	}
	out, err := runner(ctx, e.CLIPath, args...)
	if err != nil {
		return fmt.Errorf("hostapd %s: %w", strings.Join(command, " "), err)
	}
	response := strings.TrimSpace(out)
	if response != "OK" {
		return fmt.Errorf("hostapd %s returned %q", strings.Join(command, " "), response)
	}
	return nil
}

func runHostapdACLCommand(ctx context.Context, cli string, args ...string) (string, error) {
	commandCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(commandCtx, cli, args...)
	var out boundedBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return "", err
	}
	if out.overflow {
		return "", fmt.Errorf("hostapd response too large")
	}
	return out.buf.String(), nil
}

func writePrivateList(path string, entries []string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("ACL path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data := strings.Join(entries, "\n")
	if len(data) > 0 {
		data += "\n"
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".pinet-hostapd-acl-*.tmp")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err = file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err = file.Write([]byte(data)); err != nil {
		file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}
