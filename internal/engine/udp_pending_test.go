package engine

import (
	"bytes"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/divert"
	"github.com/lardan099/hyroute/internal/groups"
	"github.com/lardan099/hyroute/internal/rules"
)

// Late DNS callbacks and the packet loop can enter the same UDP flow.
// When the pending workers are busy the synchronous owner lookup must
// still reserve the flow until the first decision is published.
func TestUDPBusyOwnerLookup(t *testing.T) {
	const dst = "192.0.2.9:3478"
	for _, mode := range []string{"full", "owner appeared", "no buffer space", "lookup panic"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t, rules.Config{DefaultAction: rules.Direct}, Options{})
			h.c.Log = slog.New(slog.DiscardHandler)
			if mode == "no buffer space" {
				h.c.pendBytes = pendingMaxBytes
			} else {
				for range cap(h.c.sem) {
					h.c.sem <- struct{}{}
				}
			}
			before := h.c.pendBytes
			entered, release := make(chan struct{}), make(chan struct{})
			var lookups atomic.Int32
			h.c.OwnerFallback = func(uint8, netip.AddrPort, netip.AddrPort) (uint32, bool) {
				if lookups.Add(1) == 1 {
					close(entered)
					<-release
					if mode == "lookup panic" {
						panic("owner lookup interrupted")
					}
				}
				return 200, true
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.sendUDP(L, dst, []byte("1"))
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				close(release)
				t.Fatal("owner lookup did not start")
			}
			if mode == "owner appeared" {
				h.own(17, L, dst, 200)
			}
			h.sendUDP(L, dst, []byte("2"))
			close(release)
			<-done
			if h.c.pendBytes != before || len(h.c.pending) != 0 {
				t.Fatalf("pending after lookup: %d bytes, %d keys", h.c.pendBytes, len(h.c.pending))
			}
			want := "12"
			if mode == "lookup panic" {
				if h.c.Panics.Load() != 1 || len(h.out) != 0 || lookups.Load() != 1 {
					t.Fatal("failed batch replayed")
				}
				h.own(17, L, dst, 200)
				h.sendUDP(L, dst, []byte("3"))
				want = "3"
			}
			if mode == "no buffer space" {
				want = "1"
				if n := h.c.PendingFull.Load(); n != 2 {
					t.Errorf("full queue events %d, want the fallback and one drop", n)
				}
			}
			var got string
			for len(h.out) != 0 {
				p := h.next(t)
				got += string(p.pkt.Payload())
			}
			if got != want || lookups.Load() != 1 {
				t.Errorf("datagrams %q, want %q, owner lookups %d", got, want, lookups.Load())
			}
			if n := len(h.c.Flows.Active(time.Now())); n != 1 {
				t.Errorf("got %d active records for one socket", n)
			}
			h.c.Maintain(time.Now().Add(time.Hour))
			if n := len(h.c.Flows.Active(time.Now())); n != 0 {
				t.Errorf("%d active records after expiry", n)
			}
		})
	}
}

// Exercise the real reassembler and both queues without depending on UDP
// loopback delivery. The worker must pass both datagrams whole, in order.
func TestUDPFragmentedPendingQueue(t *testing.T) {
	g, _ := udpHealthRig(t, "a", groups.Failover, "b")
	g.c.Opt.PendingTimeout = 3 * time.Second
	key := flowKey(L, healthDst)
	g.c.Conns.Close(400<<16 | uint64(key.Src.Port()))
	want := [][]byte{testPayload(3000, 1), testPayload(2000, 2)}
	for i, p := range want {
		g.sendFrags(udpFrags(L, healthDst, p, uint32(i+1)))
	}
	g.own(17, L, healthDst, 400)
	s := waitUDPQueue(t, g, "a")
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) != 2 || !bytes.Equal(s.queue[0].payload, want[0]) || !bytes.Equal(s.queue[1].payload, want[1]) || len(g.frags) != 0 {
		t.Fatalf("fragmented datagrams lost or reordered: queue length %d", len(s.queue))
	}
}

// Wintun can see a different owner before the first send returns. A
// datagram queued meanwhile must not inherit the previous process's rule.
func TestUDPPendingTUNPortReuse(t *testing.T) {
	h := newHarness(t, rules.Config{DefaultAction: rules.Block, Rules: []rules.Rule{
		{Name: "game", App: &rules.AppMatch{Pattern: "game.exe"}, Action: rules.Direct},
	}}, Options{WindowsTUN: true, ReflectDirect: true})
	owner := uint32(400)
	h.own(17, L, healthDst, owner)
	h.c.OwnerFallback = func(uint8, netip.AddrPort, netip.AddrPort) (uint32, bool) { return owner, true }
	inject := h.c.Inject
	h.c.Inject = func(b []byte, a *divert.Address) {
		inject(b, a)
		if owner == 400 {
			owner = 200
			h.own(17, L, healthDst, owner)
			h.sendUDP(L, healthDst, []byte("browser"))
		}
	}
	h.sendUDP(L, healthDst, []byte("game"))
	if first := h.next(t); len(h.out) != 0 || string(first.pkt.Payload()) != "game" {
		t.Fatal("a second program inherited the first owner's direct route")
	}
	if v := lastRecord(t, h.c); v.PID != 200 || v.Route != "block" {
		t.Fatalf("new owner's rule not applied: %+v", v)
	}
}
