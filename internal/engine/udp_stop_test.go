package engine

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/rules"
	"github.com/lardan099/hyroute/internal/socks5"
)

// The packet loop and DNS callbacks may already be processing a datagram
// while Stop shuts down the core. Pause one at its tunnel lookup.
func TestUDPNoNewSessionAfterClose(t *testing.T) {
	const dst = "203.0.113.1:3478"
	h := newHarness(t, rules.Config{DefaultAction: rules.Tunnel}, Options{NoDefaultExclusions: true})
	entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	pause := sync.OnceFunc(func() { close(entered); <-resume })
	h.c.Tunnels = func(string) Tunnel { pause(); return h.tun }
	h.own(17, L, dst, 400)
	go func() { defer close(done); h.sendUDP(L, dst, []byte("in flight")) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(resume)
		t.Fatal("no tunnel lookup")
	}
	h.c.Close()
	close(resume)
	<-done
	h.c.mu.Lock()
	n := len(h.c.sessions)
	h.c.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d UDP sessions created after Close", n)
	}
}

// A slow SOCKS5 handshake must receive cancellation at shutdown, not
// keep the old engine alive until the dial timeout.
type waitingUDPTunnel struct {
	*fakeTunnel
	dial    chan context.Context
	release chan struct{}
}

func (w *waitingUDPTunnel) UDPAssociate(ctx context.Context) (*socks5.UDPAssoc, error) {
	w.dial <- ctx
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-w.release:
		return nil, net.ErrClosed
	}
}

func TestUDPCloseCancelsAssociate(t *testing.T) {
	h := newHarness(t, rules.Config{DefaultAction: rules.Tunnel}, Options{})
	dial := make(chan context.Context, 1)
	release := make(chan struct{})
	defer close(release)
	tun := &waitingUDPTunnel{h.tun, dial, release}
	h.c.Tunnels = func(string) Tunnel { return tun }
	const dst = "203.0.113.1:3478"
	h.own(17, L, dst, 400)
	h.sendUDP(L, dst, []byte("start"))
	select {
	case ctx := <-dial:
		h.c.Close()
		if ctx.Err() != context.Canceled {
			t.Fatalf("pending association after Close: %v", ctx.Err())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no association")
	}
}
