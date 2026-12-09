package linux

import (
	"context"
	"net/netip"
	"testing"

	"github.com/ti-mo/conntrack"
	"pinet/internal/clients"
)

type testFlowDumper struct {
	flows   []conntrack.Flow
	err     error
	closed  bool
	options *conntrack.DumpOptions
}

func (d *testFlowDumper) Dump(opts *conntrack.DumpOptions) ([]conntrack.Flow, error) {
	d.options = opts
	return d.flows, d.err
}
func (d *testFlowDumper) Close() error { d.closed = true; return nil }

type oneClientProvider []clients.Client

func (p oneClientProvider) Clients(context.Context) ([]clients.Client, error) { return p, nil }

func TestConntrackFiltersToActiveAPClients(t *testing.T) {
	client := clients.Client{MAC: "02:11:22:33:44:55", IPv4: "100.64.66.20", IPv6: []string{"fd00::20"}}
	flows := []conntrack.Flow{
		{TupleOrig: conntrack.Tuple{IP: conntrack.IPTuple{SourceAddress: netip.MustParseAddr("100.64.66.20"), DestinationAddress: netip.MustParseAddr("203.0.113.8")}, Proto: conntrack.ProtoTuple{Protocol: 6, DestinationPort: 443}}, TupleReply: conntrack.Tuple{}, CountersOrig: conntrack.Counter{Bytes: 123, Packets: 2}, CountersReply: conntrack.Counter{Bytes: 456, Packets: 3}, Status: conntrack.StatusSrcNAT, ProtoInfo: conntrack.ProtoInfo{TCP: &conntrack.ProtoInfoTCP{State: 3}}},
		{TupleOrig: conntrack.Tuple{IP: conntrack.IPTuple{SourceAddress: netip.MustParseAddr("172.22.22.5"), DestinationAddress: netip.MustParseAddr("203.0.113.9")}, Proto: conntrack.ProtoTuple{Protocol: 17, DestinationPort: 53}}},
		{TupleOrig: conntrack.Tuple{IP: conntrack.IPTuple{SourceAddress: netip.MustParseAddr("fd00::20"), DestinationAddress: netip.MustParseAddr("2001:db8::53")}, Proto: conntrack.ProtoTuple{Protocol: 58}}},
	}
	dumper := &testFlowDumper{flows: flows}
	p := ConntrackProvider{Clients: oneClientProvider{client}, Open: func() (FlowDumper, error) { return dumper, nil }}
	got, err := p.Connections(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("connections=%+v", got)
	}
	c := got[0]
	if c.ClientMAC != client.MAC || c.Protocol != "TCP" || c.DestinationPort != 443 || c.UploadBytes != 123 || c.DownloadBytes != 456 || c.UploadPackets != 2 || c.DownloadPackets != 3 || !c.ByteCountersAvailable || c.State != "ESTABLISHED" || !c.NAT {
		t.Fatalf("%+v", c)
	}
	if got[1].ClientIP != "fd00::20" || got[1].ClientMAC != client.MAC {
		t.Fatalf("IPv6 flow not attributed: %+v", got[1])
	}
	if !dumper.closed || dumper.options != nil {
		t.Fatalf("dumper closed=%v options=%v", dumper.closed, dumper.options)
	}
}
func TestConntrackSkipsDumpWithoutActiveIPv4Lease(t *testing.T) {
	opened := false
	p := ConntrackProvider{Clients: oneClientProvider{{MAC: "02:11:22:33:44:55"}}, Open: func() (FlowDumper, error) { opened = true; return nil, nil }}
	got, err := p.Connections(context.Background())
	if err != nil || len(got) != 0 || opened {
		t.Fatalf("%+v %v opened=%v", got, err, opened)
	}
}
func TestProtocolNameAndState(t *testing.T) {
	if protocolName(17) != "UDP" || flowState(conntrack.Flow{}) != "TRACKED" {
		t.Fatal("unexpected protocol/state")
	}
}
