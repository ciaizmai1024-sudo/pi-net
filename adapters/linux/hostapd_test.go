package linux

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestParseHostapdStations(t *testing.T) {
	raw := `02:11:22:33:44:55
flags=[AUTH][ASSOC][AUTHORIZED]
signal=-48
connected_time=120
rx_bytes=900
tx_bytes=1200
02:aa:bb:cc:dd:ee
signal=-70
connected_time=12
rx_bytes=10
tx_bytes=20`
	got, err := parseHostapdStations(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].MAC != "02:11:22:33:44:55" || got[1].MAC != "02:aa:bb:cc:dd:ee" || got[0].RSSI == nil || *got[0].RSSI != -48 || got[1].ConnectedSeconds == nil || *got[1].ConnectedSeconds != 12 {
		t.Fatalf("%+v", got)
	}
}

func TestParseHostapdTreatsZeroSignalAsUnavailable(t *testing.T) {
	got, err := parseHostapdStations("02:11:22:33:44:55\nsignal=0")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].RSSI != nil {
		t.Fatalf("zero RSSI should be unavailable: %+v", got)
	}
}

func TestParseHostapdEmpty(t *testing.T) {
	got, err := parseHostapdStations("")
	if err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestHostapdProviderFixedArgumentInvocation(t *testing.T) {
	cli := filepath.Join(t.TempDir(), "hostapd_cli")
	script := "#!/bin/sh\n[ \"$1\" = \"-p\" ] && [ \"$2\" = \"/run/pi-ap\" ] && [ \"$3\" = \"-i\" ] && [ \"$4\" = \"wlan0\" ] && [ \"$5\" = \"all_sta\" ] || exit 9\nprintf '02:11:22:33:44:55\\nsignal=-50\\n'\n"
	if err := os.WriteFile(cli, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	provider := HostapdClientProvider{CLIPath: cli, ControlDir: "/run/pi-ap", Interface: "wlan0"}
	got, err := provider.Clients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].MAC != "02:11:22:33:44:55" || got[0].RSSI == nil || *got[0].RSSI != -50 {
		t.Fatalf("%+v", got)
	}
}

func TestHostapdProviderRejectsUnsafeConfiguration(t *testing.T) {
	for _, p := range []HostapdClientProvider{{CLIPath: "hostapd_cli", ControlDir: "/run", Interface: "wlan0"}, {CLIPath: "/bin/true", ControlDir: "/run", Interface: "wlan0;reboot"}} {
		if _, err := p.Clients(context.Background()); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
}
