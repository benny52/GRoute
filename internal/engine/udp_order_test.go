package engine

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/divert"
	"github.com/lardan099/hyroute/internal/rules"
)

func awaitUDPBarrier(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("gate timed out")
	}
}

// Hold the owner worker after publication, before its first injection.
func TestUDPOwnerQueueOrder(t *testing.T) {
	const dst = "192.0.2.9:3478"
	for _, mode := range []string{"sequential", "mid-drain", "during-replay"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t, rules.Config{DefaultAction: rules.Direct}, Options{NoDefaultExclusions: true, IPHelperAfter: time.Microsecond, PendingTimeout: 3 * time.Second})
			looking, found, ready, resume := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
			finish := sync.OnceFunc(func() { close(resume) })
			resolve := sync.OnceFunc(func() { close(found) })
			defer finish()
			defer resolve()
			h.c.OwnerFallback = func(uint8, netip.AddrPort, netip.AddrPort) (uint32, bool) {
				close(looking)
				<-found
				return 400, true
			}
			var paused atomic.Bool
			inject := h.c.Inject
			var writes atomic.Int32
			h.c.Inject = func(b []byte, a *divert.Address) {
				count := writes.Add(1)
				if (mode == "during-replay" && count == 2 || mode != "during-replay" && count == 1) && paused.CompareAndSwap(false, true) {
					close(ready)
					<-resume
				}
				inject(b, a)
			}
			send := func(id string) { h.sendUDP(L, dst, []byte(id)) }
			send("1")
			awaitUDPBarrier(t, looking)
			send("2")
			resolve()
			awaitUDPBarrier(t, ready)
			if mode != "sequential" {
				send("3")
			}
			finish()
			var order string
			for i := range 3 {
				if mode == "sequential" && i == 2 {
					send("3")
				}
				item := h.next(t)
				order += string(item.pkt.Payload())
			}
			if order != "123" {
				t.Fatalf("packet order %s, expected 123", order)
			}
		})
	}
}
