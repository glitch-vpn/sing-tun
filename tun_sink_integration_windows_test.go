//go:build sinkintegration

package tun

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWintunSinkWithDocumentationRoutes(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires an elevated Windows CI runner")
	}
	sink, err := OpenSink(SinkOptions{
		Name: "Glitch Sink Integration", TunnelType: "Glitch Sink Integration",
		Inet4Address: netip.MustParsePrefix("192.0.0.8/32"),
		Routes:       []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		Metric:       5000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sink.Close(); err != nil {
			t.Error(err)
		}
	})
	if !sink.Intact() {
		t.Fatal("the sink is missing its documentation route")
	}
	if err := sink.SetRoutes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")}); err != nil {
		t.Fatal(err)
	}
	if !sink.Intact() {
		t.Fatal("the sink is missing the replacement documentation route")
	}
}
