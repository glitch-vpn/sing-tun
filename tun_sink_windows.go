package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/metacubex/sing-tun/internal/winipcfg"
	"github.com/metacubex/sing-tun/internal/wintun"
	"golang.org/x/sys/windows"
)

// SinkOptions configures a Wintun adapter that discards outbound packets.
type SinkOptions struct {
	Name         string
	TunnelType   string
	Inet4Address netip.Prefix
	Routes       []netip.Prefix
	Metric       uint32
}

// Sink holds a Wintun session and its on-link routes until Close.
type Sink struct {
	mu       sync.Mutex
	lease    *adapterLease
	routes   map[netip.Prefix]struct{}
	stop     windows.Handle
	quit     chan struct{}
	done     chan struct{}
	draining atomic.Bool
	dropped  atomic.Uint64
}

// OpenSink creates and configures a sink on its own adapter.
func OpenSink(options SinkOptions) (*Sink, error) {
	adapter, err := createAdapter(options.Name, options.TunnelType, generateGUIDByDeviceName(options.Name))
	if err != nil {
		if adapterExists(err) {
			err = ErrAdapterHeld
		}
		return nil, fmt.Errorf("create sink adapter: %w", err)
	}
	session, err := adapter.StartSession(wintun.RingCapacityMin)
	if err != nil {
		adapter.Close()
		return nil, fmt.Errorf("start sink session: %w", err)
	}
	s := &Sink{
		lease:  &adapterLease{adapter: adapter, session: session, luid: adapter.LUID()},
		routes: make(map[netip.Prefix]struct{}),
	}
	err = prepareSink(func() error {
		return configureSink(sinkInterface{winipcfg.LUID(s.LUID())}, options)
	}, func() error {
		s.stop, err = windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			return err
		}
		s.quit, s.done = make(chan struct{}), make(chan struct{})
		s.draining.Store(true)
		go s.drain(session)
		return s.SetRoutes(options.Routes)
	}, s.Close)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func prepareSink(configure, start, closeSink func() error) error {
	err := configure()
	if err == nil {
		err = start()
	}
	if err != nil {
		return errors.Join(err, closeSink())
	}
	return nil
}

type sinkConfig interface {
	setIPInterface(winipcfg.AddressFamily, uint32) error
	FlushDNS(winipcfg.AddressFamily) error
	DisableDNSRegistration() error
	AddIPAddress(netip.Prefix) error
}

type sinkInterface struct{ winipcfg.LUID }

func (luid sinkInterface) setIPInterface(family winipcfg.AddressFamily, metric uint32) error {
	row, err := luid.IPInterface(family)
	if err != nil {
		return err
	}
	row.ForwardingEnabled = false
	row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	row.DadTransmits = 0
	row.ManagedAddressConfigurationSupported = false
	row.OtherStatefulConfigurationSupported = false
	row.UseAutomaticMetric = false
	row.Metric = metric
	return row.Set()
}

func configureSink(iface sinkConfig, options SinkOptions) error {
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		if err := iface.setIPInterface(family, options.Metric); err != nil {
			return fmt.Errorf("set sink IP interface: %w", err)
		}
		if err := iface.FlushDNS(family); err != nil {
			return fmt.Errorf("clear sink DNS: %w", err)
		}
	}
	if err := iface.DisableDNSRegistration(); err != nil {
		return fmt.Errorf("disable sink DNS registration: %w", err)
	}
	if err := iface.AddIPAddress(options.Inet4Address); err != nil {
		return fmt.Errorf("set sink address: %w", err)
	}
	return nil
}

// LUID returns the interface identifier.
func (s *Sink) LUID() uint64 { return s.lease.luid }

// Dropped returns the number of packets drained from the session.
func (s *Sink) Dropped() uint64 { return s.dropped.Load() }

// SetRoutes adds the new on-link routes before removing stale routes.
func (s *Sink) SetRoutes(routes []netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lease.adapter == nil {
		return ErrAdapterClosed
	}
	luid := winipcfg.LUID(s.LUID())
	return setSinkRoutes(s.routes, routes, func(prefix netip.Prefix) error {
		return luid.AddRoute(prefix, sinkNextHop(prefix), 0)
	}, func(prefix netip.Prefix) error {
		return luid.DeleteRoute(prefix, sinkNextHop(prefix))
	})
}

func setSinkRoutes(current map[netip.Prefix]struct{}, routes []netip.Prefix, add, remove func(netip.Prefix) error) error {
	next := make(map[netip.Prefix]struct{}, len(routes))
	if err := addRoutes(routes, func(prefix netip.Prefix) error {
		next[prefix] = struct{}{}
		if _, present := current[prefix]; present {
			return nil
		}
		if err := add(prefix); err != nil {
			return fmt.Errorf("add sink route %s: %w", prefix, err)
		}
		current[prefix] = struct{}{}
		return nil
	}); err != nil {
		return err
	}
	for prefix := range current {
		if _, keep := next[prefix]; keep {
			continue
		}
		if err := remove(prefix); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return fmt.Errorf("delete sink route %s: %w", prefix, err)
		}
		delete(current, prefix)
	}
	return nil
}

func sinkNextHop(prefix netip.Prefix) netip.Addr {
	if prefix.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

// Intact reports whether the sink is up, draining and holds all its routes.
func (s *Sink) Intact() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.draining.Load() {
		return false
	}
	luid := winipcfg.LUID(s.LUID())
	row, err := luid.Interface()
	if err != nil || row.OperStatus != winipcfg.IfOperStatusUp {
		return false
	}
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return false
	}
	found := 0
	for _, route := range rows {
		if route.InterfaceLUID != luid || !route.NextHop.Addr().IsUnspecified() {
			continue
		}
		if _, ok := s.routes[route.DestinationPrefix.Prefix()]; ok {
			found++
		}
	}
	return found == len(s.routes)
}

type sinkPacketReader interface {
	ReceivePacket() ([]byte, error)
	ReleaseReceivePacket([]byte)
}

func (s *Sink) drain(session wintun.Session) {
	defer close(s.done)
	defer s.draining.Store(false)
	handles := []windows.Handle{s.stop, session.ReadWaitEvent()}
	for {
		err := s.drainAvailable(session)
		if !errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return
		}
		event, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if err != nil || event != windows.WAIT_OBJECT_0+1 {
			return
		}
	}
}

func (s *Sink) drainAvailable(session sinkPacketReader) error {
	for {
		select {
		case <-s.quit:
			return nil
		default:
		}
		packet, err := session.ReceivePacket()
		if err != nil {
			return err
		}
		session.ReleaseReceivePacket(packet)
		s.dropped.Add(1)
	}
}

// Close stops the drain, clears the interface and removes the adapter.
func (s *Sink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lease.adapter == nil {
		return nil
	}
	if s.done != nil {
		close(s.quit)
		_ = windows.SetEvent(s.stop)
		<-s.done
		_ = windows.CloseHandle(s.stop)
	}
	clearAdapter(adapterFlusher(s.LUID()))
	s.lease.session.End()
	err := s.lease.adapter.Close()
	s.lease.adapter = nil
	return err
}
