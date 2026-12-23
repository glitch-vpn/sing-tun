//go:build with_gvisor && (linux || darwin)

package tun

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

type resetTun struct {
	GVisorTun
	link *channel.Endpoint
}

func (d resetTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return &fdEndpoint{LinkEndpoint: d.link, gate: &fdWriteGate{}}, stack.NICOptions{}, nil
}

func TestGVisorCloseResetsOpenTCPConnection(t *testing.T) {
	link := channel.New(8, 1500, "")
	defer link.Close()
	accepted := make(chan net.Conn, 1)
	h := &testHandler{tcp: func(_ context.Context, c net.Conn, _ M.Metadata) error {
		accepted <- c
		return nil
	}}
	g := &GVisor{ctx: context.Background(), tun: resetTun{link: link}, handler: h}
	require.NoError(t, g.Start())
	defer g.Close()

	app := netip.MustParseAddr("198.18.0.1")
	server := netip.MustParseAddr("203.0.113.1")
	send := func(seq, ack uint32, flags header.TCPFlags) {
		p := tcpPacket(app, server, seq, ack, byte(flags), nil)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		defer pkt.DecRef()
		link.InjectInbound(header.IPv4ProtocolNumber, pkt)
	}
	ctx, cancel := context.WithTimeout(g.ctx, 5*time.Second)
	defer cancel()
	send(100, 0, header.TCPFlagSyn)
	synAck := link.ReadContext(ctx)
	require.NotNil(t, synAck, "missing SYN-ACK")
	defer synAck.DecRef()
	tcp := header.TCP(synAck.TransportHeader().Slice())
	require.True(t, tcp.Flags().Contains(header.TCPFlagSyn|header.TCPFlagAck))
	send(101, tcp.SequenceNumber()+1, header.TCPFlagAck)
	select {
	case c := <-accepted:
		defer c.Close()
	case <-ctx.Done():
		t.Fatal("handshake did not complete")
	}

	// Abort sends the reset synchronously after the inbound dispatcher stops.
	require.NoError(t, g.Close())
	reset := link.Read()
	require.NotNil(t, reset, "no reset reached the TUN on stop")
	defer reset.DecRef()
	rst := header.TCP(reset.TransportHeader().Slice())
	require.NotZero(t, rst.Flags()&header.TCPFlagRst)
	require.Equal(t, tcp.SequenceNumber()+1, rst.SequenceNumber())
	require.Equal(t, tcp.DestinationPort(), rst.DestinationPort())
}
