//go:build linux || darwin

package tun

import "sync"

// Raw writes bypass os.File's descriptor lifetime. Never hold this lock
// across a pollable File.Write or while waiting for a dispatcher.
type fdWriteGate struct {
	mu     sync.RWMutex
	closed bool
}

func (g *fdWriteGate) close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}
