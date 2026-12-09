package linux

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pinet/internal/clients"
	"pinet/internal/policy"
)

type fakeHostapdStations []clients.Client

func (s fakeHostapdStations) Clients(context.Context) ([]clients.Client, error) {
	return append([]clients.Client(nil), s...), nil
}

func TestHostapdACLEnforcerAppliesAllowlistAndRemovesUnlistedStations(t *testing.T) {
	dir := t.TempDir()
	calls := make([]string, 0)
	e := &HostapdACLEnforcer{CLIPath: "/usr/sbin/hostapd_cli", ControlDir: "/run/hostapd", Interface: "wlan0", AcceptFile: filepath.Join(dir, "accept"), DenyFile: filepath.Join(dir, "deny"), ModeFile: filepath.Join(dir, "mode"), Stations: fakeHostapdStations{{MAC: "02:11:22:33:44:55"}, {MAC: "02:aa:bb:cc:dd:ee"}, {MAC: "02:00:00:00:00:01"}}, Run: func(_ context.Context, _ string, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		return "OK", nil
	}}
	p := policy.Policy{APMode: policy.ModeAllowList, Rules: []policy.ClientRule{{MAC: "02:11:22:33:44:55", Access: policy.AccessAllow}, {MAC: "02:aa:bb:cc:dd:ee", Access: policy.AccessDeny}}}
	if err := e.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if !containsString(calls, "-p /run/hostapd -i wlan0 raw SET macaddr_acl 1") || !containsString(calls, "-p /run/hostapd -i wlan0 raw ACCEPT_ACL ADD 02:11:22:33:44:55") || !containsString(calls, "-p /run/hostapd -i wlan0 raw DENY_ACL ADD 02:aa:bb:cc:dd:ee") || !containsString(calls, "-p /run/hostapd -i wlan0 raw DEAUTHENTICATE 02:aa:bb:cc:dd:ee") || !containsString(calls, "-p /run/hostapd -i wlan0 raw DEAUTHENTICATE 02:00:00:00:00:01") {
		t.Fatalf("missing hostapd actions: %v", calls)
	}
	for path, want := range map[string]string{e.AcceptFile: "02:11:22:33:44:55\n", e.DenyFile: "02:aa:bb:cc:dd:ee\n", e.ModeFile: "1\n"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("%s=%q err=%v want %q", path, got, err, want)
		}
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0600 {
			t.Fatalf("%s mode=%o", path, info.Mode().Perm())
		}
	}
}
func TestHostapdACLEnforcerOpenModeUsesDenyList(t *testing.T) {
	dir := t.TempDir()
	calls := make([]string, 0)
	e := &HostapdACLEnforcer{CLIPath: "/usr/sbin/hostapd_cli", ControlDir: "/run/hostapd", Interface: "wlan0", AcceptFile: filepath.Join(dir, "accept"), DenyFile: filepath.Join(dir, "deny"), ModeFile: filepath.Join(dir, "mode"), Stations: fakeHostapdStations{{MAC: "02:11:22:33:44:55"}}, Run: func(_ context.Context, _ string, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		return "OK", nil
	}}
	p := policy.Policy{APMode: policy.ModeOpen, Rules: []policy.ClientRule{{MAC: "02:11:22:33:44:55", Access: policy.AccessDeny}}}
	if err := e.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if !containsString(calls, "-p /run/hostapd -i wlan0 raw SET macaddr_acl 0") || !containsString(calls, "-p /run/hostapd -i wlan0 raw DENY_ACL ADD 02:11:22:33:44:55") {
		t.Fatalf("missing deny-list actions: %v", calls)
	}
	got, err := os.ReadFile(e.DenyFile)
	if err != nil || string(got) != "02:11:22:33:44:55\n" {
		t.Fatalf("deny file=%q err=%v", got, err)
	}
}
func TestHostapdACLEnforcerFailsClosedOnHostapdError(t *testing.T) {
	dir := t.TempDir()
	e := &HostapdACLEnforcer{CLIPath: "/usr/sbin/hostapd_cli", ControlDir: "/run/hostapd", Interface: "wlan0", AcceptFile: filepath.Join(dir, "accept"), DenyFile: filepath.Join(dir, "deny"), ModeFile: filepath.Join(dir, "mode"), Run: func(context.Context, string, ...string) (string, error) {
		return "FAIL", errors.New("control socket unavailable")
	}}
	if err := e.Apply(context.Background(), policy.Policy{APMode: policy.ModeAllowList}); err == nil {
		t.Fatal("accepted failed hostapd command")
	}
}
func containsString(rows []string, want string) bool {
	for _, row := range rows {
		if row == want {
			return true
		}
	}
	return false
}
