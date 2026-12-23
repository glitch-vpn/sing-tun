//go:build with_gvisor && (linux || darwin)

package tun

import (
	"runtime"
	"sync"
	"testing"

	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
)

type testWriter struct {
	stack.LinkEndpoint
	entered chan struct{}
	release chan struct{}
}

func (w *testWriter) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if w.entered != nil {
		w.entered <- struct{}{}
		<-w.release
	}
	return pkts.Len(), nil
}

func TestWriteGate(t *testing.T) {
	const writers = 32
	lower := &testWriter{entered: make(chan struct{}, writers), release: make(chan struct{})}
	ep := &fdEndpoint{LinkEndpoint: lower, gate: &fdWriteGate{}}
	var done sync.WaitGroup
	for i := 0; i < writers; i++ {
		done.Add(1)
		go func() {
			defer done.Done()
			if _, err := ep.WritePackets(stack.PacketBufferList{}); err != nil {
				t.Error(err)
			}
		}()
	}
	for i := 0; i < writers; i++ {
		<-lower.entered
	}
	stopped := make(chan struct{})
	go func() {
		ep.gate.close()
		close(stopped)
	}()
	// Wait until Close has queued behind the active writers.
	for ep.gate.mu.TryRLock() {
		ep.gate.mu.RUnlock()
		select {
		case <-stopped:
			close(lower.release)
			done.Wait()
			t.Fatal("close passed an active writer")
		default:
			runtime.Gosched()
		}
	}
	close(lower.release)
	done.Wait()
	<-stopped
	if _, err := ep.WritePackets(stack.PacketBufferList{}); err == nil || len(lower.entered) != 0 {
		t.Fatal("late write reached endpoint")
	}
}

func BenchmarkFDWrites(b *testing.B) {
	lower := &testWriter{}
	var list stack.PacketBufferList
	list.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{}))
	defer list.DecRef()
	bench := func(ep stack.LinkEndpoint) func(*testing.B) {
		return func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if n, err := ep.WritePackets(list); n != 1 || err != nil {
					b.Fatal(n, err)
				}
			}
		}
	}
	b.Run("before", bench(lower))
	b.Run("after", bench(&fdEndpoint{LinkEndpoint: lower, gate: &fdWriteGate{}}))
}
