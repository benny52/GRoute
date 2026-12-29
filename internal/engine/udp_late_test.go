package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/groups"
	"github.com/lardan099/hyroute/internal/socks5"
)

func TestUDPReplyAfterFallback(t *testing.T) {
	for _, mode := range []string{"live", "fallback", "server replaced", "server removed", "new owner", "TUN port reused", "TUN owner unknown", "expired"} {
		t.Run(mode, func(t *testing.T) {
			g, send := udpHealthRig(t, "a", groups.Failover, "b")
			send("first", "a")
			key := flowKey(L, healthDst)
			old := g.c.sessions[sessKey{key.Src, "a"}]
			switch mode {
			case "fallback":
				g.tuns["a"].udp.Store(false)
				send("new", "b")
			case "server replaced", "server removed":
				// Sync replaced the endpoint under the same ID. No outgoing
				// datagram has yet had a chance to replace the association.
				g.c.Tunnels = func(id string) Tunnel {
					if !g.c.mu.TryLock() {
						t.Fatal("looked up the endpoint while holding the core lock")
					}
					g.c.mu.Unlock()
					if mode == "server removed" {
						return nil
					}
					return g.tuns[id]
				}
			case "new owner":
				g.own(17, L, healthDst, 200)
			case "TUN port reused", "TUN owner unknown":
				g.c.Opt.WindowsTUN = true
				g.c.OwnerFallback = func(uint8, netip.AddrPort, netip.AddrPort) (uint32, bool) { return 200, mode == "TUN port reused" }
			case "expired":
				g.c.Maintain(time.Now().Add(time.Hour))
			}
			current := g.c.udp[key]
			var last time.Time
			if current != nil {
				last = current.last
			}
			a := &memoryUDPAssoc{dst: socks5.AddrFromAddrPort(key.Dst), replies: make(chan string, 1)}
			a.replies <- "late"
			a.Close()
			old.read(a)
			if mode == "live" {
				if i := g.next(t); i.addr.Outbound() || string(i.pkt.Payload()) != "late" || current.rec.Recv.Load() != 4 {
					t.Fatal("live reply lost or credited incorrectly")
				}
				return
			}
			if len(g.out) != 0 {
				t.Error("an obsolete reply reached the application")
			}
			if current != nil && (current.rec.Recv.Load() != 0 || current.last != last) {
				t.Error("an obsolete reply refreshed the current flow")
			}
		})
	}
}
