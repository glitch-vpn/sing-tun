package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"github.com/metacubex/sing-tun/internal/winipcfg"
	"golang.org/x/sys/windows"
)

type fakeSinkConfig struct{ calls []string }

func (f *fakeSinkConfig) setIPInterface(family winipcfg.AddressFamily, metric uint32) error {
	f.calls = append(f.calls, fmt.Sprintf("metric %d %d", family, metric))
	return nil
}

func (f *fakeSinkConfig) FlushDNS(family winipcfg.AddressFamily) error {
	f.calls = append(f.calls, fmt.Sprintf("clear DNS %d", family))
	return nil
}

func (f *fakeSinkConfig) DisableDNSRegistration() error {
	f.calls = append(f.calls, "disable DNS registration")
	return nil
}

func (f *fakeSinkConfig) AddIPAddress(addr netip.Prefix) error {
	f.calls = append(f.calls, "address "+addr.String())
	return nil
}

func TestSinkSetupClosesOnFirstFailedRoute(t *testing.T) {
	t.Parallel()
	f := &fakeSinkConfig{}
	options := SinkOptions{Inet4Address: netip.MustParsePrefix("192.0.0.8/32"), Metric: 5000}
	first := netip.MustParsePrefix("192.0.2.0/25")
	second := netip.MustParsePrefix("192.0.2.128/25")
	failed := errors.New("route refused")
	err := prepareSink(func() error { return configureSink(f, options) }, func() error {
		return setSinkRoutes(map[netip.Prefix]struct{}{}, []netip.Prefix{first, second}, func(prefix netip.Prefix) error {
			f.calls = append(f.calls, "add "+prefix.String())
			return failed
		}, nil)
	}, func() error {
		f.calls = append(f.calls, "close")
		return nil
	})
	want := []string{
		"metric 2 5000", "clear DNS 2", "metric 23 5000", "clear DNS 23",
		"disable DNS registration", "address 192.0.0.8/32", "add 192.0.2.0/25", "close",
	}
	if !errors.Is(err, failed) || !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("setup = %v, %v, want %v, %v", f.calls, err, want, failed)
	}
}

func TestOpenSinkRefusesHeldName(t *testing.T) { //nolint:paralleltest // replaces the package-level createAdapter
	previous := createAdapter
	t.Cleanup(func() { createAdapter = previous })
	createAdapter = func(name, tunnelType string, guid *windows.GUID) (adapterHandle, error) {
		if name != "Test Sink" || tunnelType != name || *guid != *generateGUIDByDeviceName(name) {
			t.Fatalf("createAdapter(%q, %q, %v)", name, tunnelType, guid)
		}
		return nil, windows.ERROR_ALREADY_EXISTS
	}
	if _, err := OpenSink(SinkOptions{Name: "Test Sink", TunnelType: "Test Sink"}); !errors.Is(err, ErrAdapterHeld) {
		t.Fatalf("OpenSink = %v, want ErrAdapterHeld", err)
	}
}

func TestSinkAddsBeforeRemovingStaleRoutes(t *testing.T) {
	t.Parallel()
	stale := netip.MustParsePrefix("192.0.2.0/24")
	kept := netip.MustParsePrefix("198.51.100.0/24")
	added := netip.MustParsePrefix("203.0.113.0/24")
	current := map[netip.Prefix]struct{}{stale: {}, kept: {}}
	var calls []string
	err := setSinkRoutes(current, []netip.Prefix{kept, added}, func(prefix netip.Prefix) error {
		calls = append(calls, "add "+prefix.String())
		return nil
	}, func(prefix netip.Prefix) error {
		calls = append(calls, "delete "+prefix.String())
		return nil
	})
	want := []string{"add 203.0.113.0/24", "delete 192.0.2.0/24"}
	if err != nil || !reflect.DeepEqual(calls, want) || len(current) != 2 {
		t.Fatalf("SetRoutes = %v, %v, routes %v", calls, err, current)
	}
}

type fakeSinkPackets struct {
	left     int
	released []byte
}

func (f *fakeSinkPackets) ReceivePacket() ([]byte, error) {
	if f.left == 0 {
		return nil, windows.ERROR_NO_MORE_ITEMS
	}
	f.left--
	return []byte{byte(f.left)}, nil
}

func (f *fakeSinkPackets) ReleaseReceivePacket(packet []byte) {
	f.released = append(f.released, packet[0])
}

func TestSinkDrainsAndReleasesEveryPacket(t *testing.T) {
	t.Parallel()
	f := &fakeSinkPackets{left: 3}
	sink := &Sink{quit: make(chan struct{})}
	if err := sink.drainAvailable(f); !errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
		t.Fatal(err)
	}
	if sink.Dropped() != 3 || !reflect.DeepEqual(f.released, []byte{2, 1, 0}) {
		t.Fatalf("dropped %d, released %v", sink.Dropped(), f.released)
	}
}
