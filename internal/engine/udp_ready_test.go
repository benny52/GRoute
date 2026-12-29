package engine

import (
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/groups"
	"github.com/lardan099/hyroute/internal/rules"
)

// A continuously sending socket has already used up its retry while
// both targets were unavailable. The next datagram after a server comes
// back should move immediately, even inside the normal retry interval.
func TestUDPReadyRetarget(t *testing.T) {
	for _, tc := range []struct {
		name, target, back string
		fallback           []string
	}{
		{"primary", "a", "a", []string{"b"}}, {"fallback", "a", "b", []string{"b"}}, {"group", grp1, "b", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, send := udpHealthRig(t, tc.target, groups.Failover, tc.fallback...)
			for _, srv := range g.tuns {
				srv.udp.Store(false)
			}
			for range 4 {
				g.sendUDP(L, healthDst, []byte("down"))
			}
			if n := g.c.UDPDropped.Load(); n != 4 {
				t.Fatalf("while down: %d drops", n)
			}
			g.tuns[tc.back].udp.Store(true)
			g.c.UDPReady()
			send("back", tc.back)
			if n := g.c.UDPDropped.Load(); n != 4 {
				t.Fatalf("lost first datagram after %s returned: drops %d", tc.back, n)
			}
			if v := lastRecord(t, g.c); v.Profile != tc.back || v.Route != "tunnel" {
				t.Fatalf("wrong target: %+v", v)
			}
		})
	}
}

func TestUDPReadyRetryLimit(t *testing.T) {
	h := newHarness(t, rules.Config{DefaultAction: rules.Direct}, Options{})
	uf := &udpFlow{}
	now := time.Now()
	for i := range 2 {
		if !h.c.retargetDue(uf, now) || h.c.retargetDue(uf, now) {
			t.Fatalf("expected one check at event %d", i)
		}
		if i == 0 {
			h.c.UDPReady()
		}
	}
	if !h.c.retargetDue(uf, now.Add(retargetEvery)) {
		t.Fatal("normal interval did not expire")
	}
}
