//go:build with_gvisor && (linux || darwin)

package tun

import (
	"sync"

	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
)

type fdEndpoint struct {
	stack.LinkEndpoint
	gate   *fdWriteGate
	serial *sync.Mutex // Darwin serializes all utun writers.
}

func (e *fdEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if e.serial != nil {
		e.serial.Lock()
		defer e.serial.Unlock()
	}
	e.gate.mu.RLock()
	defer e.gate.mu.RUnlock()
	// The stack sends TCP resets after detaching its reader.
	if e.gate.closed {
		return 0, &tcpip.ErrClosedForSend{}
	}
	return e.LinkEndpoint.WritePackets(pkts)
}
