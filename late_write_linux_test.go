//go:build with_gvisor && linux

package tun

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type answerHandler struct {
	Handler
	writers chan N.PacketWriter
}

func (h answerHandler) NewPacket(_ context.Context, _ netip.AddrPort, b *buf.Buffer, _ M.Metadata, init func(N.PacketConn) N.PacketWriter) {
	b.Release()
	h.writers <- init(nil)
}

// A FIFO takes the same writev path as a TUN. A socket uses sendmmsg.
func fifoTun(t *testing.T) *NativeTun {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tun")
	require.NoError(t, unix.Mkfifo(path, 0600))
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK, 0)
	require.NoError(t, err)
	device, err := New(Options{FileDescriptor: fd, MTU: 1500, DNSMode: DNSModeDisabled})
	require.NoError(t, err)
	return device.(*NativeTun)
}

func checkReusedFD(t *testing.T, fd int, write func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store")
	before := bytes.Repeat([]byte{0xa5}, 4096)
	require.NoError(t, os.WriteFile(path, before, 0600))
	// Reserve the first free number at or above fd without overwriting a live fd.
	f, err := unix.Open(path, unix.O_RDWR, 0)
	require.NoError(t, err)
	defer unix.Close(f)
	if f != fd {
		dup, err := unix.FcntlInt(uintptr(f), unix.F_DUPFD_CLOEXEC, fd)
		require.NoError(t, err)
		defer unix.Close(dup)
		require.Equal(t, fd, dup)
	}
	write()
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.True(t, bytes.Equal(before, after), "late write: % x", after[:51])
}

func TestLateDNSAnswer(t *testing.T) {
	device := fifoTun(t)
	h := answerHandler{writers: make(chan N.PacketWriter, 1)}
	g := &GVisor{ctx: context.Background(), tun: device, handler: h}
	require.NoError(t, g.Start())
	query := ipv4UDPPacket(netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("172.19.0.2"))
	_, err := unix.Write(device.tunFd, query)
	require.NoError(t, err)
	var w N.PacketWriter
	select {
	case w = <-h.writers:
	case <-time.After(5 * time.Second):
		t.Fatal("query never reached the handler")
	}
	require.NoError(t, g.Close())
	require.NoError(t, device.Close())
	checkReusedFD(t, device.tunFd, func() {
		if w.WritePacket(buf.As([]byte("answer")), M.ParseSocksaddr("172.19.0.2:53")) == nil {
			t.Error("late answer succeeded")
		}
	})
}

func TestLateTunWrites(t *testing.T) {
	device := fifoTun(t)
	ep, _, err := device.NewEndpoint()
	require.NoError(t, err)
	require.NoError(t, stopInboundDispatchers(ep))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte("packet"))})
	defer pkt.DecRef()
	var list stack.PacketBufferList
	list.PushBack(pkt)
	require.NoError(t, device.Close())
	checkReusedFD(t, device.tunFd, func() {
		if n, err := ep.WritePackets(list); n != 0 || err == nil {
			t.Error("endpoint accepted packet")
		}
		if n, err := device.WritePacket(pkt); n != 0 || err == nil {
			t.Error("WritePacket accepted packet")
		}
		if _, err := device.Write([]byte("packet")); err == nil {
			t.Error("Write accepted packet")
		}
		if _, err := device.BatchWrite([][]byte{[]byte("packet")}, 0); err == nil {
			t.Error("BatchWrite accepted packet")
		}
	})
}

func TestCloseDuringTunWrites(t *testing.T) {
	device := fifoTun(t)
	ep, _, err := device.NewEndpoint()
	require.NoError(t, err)
	var started, done sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 32; i++ {
		started.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte("packet"))})
			defer pkt.DecRef()
			var list stack.PacketBufferList
			list.PushBack(pkt)
			started.Done()
			for {
				select {
				case <-stop:
					return
				default:
					ep.WritePackets(list)
					device.WritePacket(pkt)
				}
			}
		}()
	}
	started.Wait()
	require.NoError(t, stopInboundDispatchers(ep))
	require.NoError(t, device.Close())
	checkReusedFD(t, device.tunFd, func() { close(stop); done.Wait() })
}
