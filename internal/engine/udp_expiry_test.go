package engine

import (
	"fmt"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/groups"
)

func TestUDPFallbackPenaltyExpiry(t *testing.T) {
	g, send := udpHealthRig(t, "a", groups.Failover, "b")
	send("initial", "a")
	fail := func(member string) {
		for i := range groups.ChainStreak {
			g.rt.NoteDial(member, fmt.Sprintf("dst:%d", i), errFail)
		}
	}
	fail("b")
	g.advance(20 * time.Second)
	fail("a")
	// B has answered a probe, but its dial penalty still applies.
	g.advance(35 * time.Second)
	g.rt.NoteProbe("b", time.Millisecond, nil)
	if g.rt.ServerHealthy("b") || g.rt.ServerHealthy("a") {
		t.Fatal("expected both penalised")
	}
	send("both", "a")
	// No probe, successful dial or UDPReady between packets.
	g.advance(groups.PenaltyFor - 54*time.Second)
	if !g.rt.ServerHealthy("b") || g.rt.ServerHealthy("a") {
		t.Fatal("only B should be healthy")
	}
	send("expired", "b")
	g.advance(20 * time.Second)
	send("stay", "b")
}
