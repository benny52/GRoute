package engine

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/groups"
	"github.com/lardan099/hyroute/internal/rules"
)

const healthDst = "203.0.113.1:3478"

// Hold the SOCKS5 handshake and observe the actual datagrams queued per
// server. Neither target needs a real socket or a working network.
func udpHealthRig(t *testing.T, target string, strategy groups.Strategy, fallback ...string) (*groupRig, func(string, string)) {
	t.Helper()
	cfg := rules.Config{DefaultAction: rules.Direct, Rules: []rules.Rule{
		{Name: "game", App: &rules.AppMatch{Pattern: "game.exe"}, Protocol: "udp", Action: rules.Tunnel, Profile: target, Fallback: fallback},
	}}
	g := &groupRig{harness: newHarness(t, cfg, Options{NoDefaultExclusions: true, PendingTimeout: 10 * time.Millisecond}), now: time.Unix(1_000_000, 0), tuns: map[string]*fakeTunnel{}}
	g.rt = groups.NewRuntime(nil)
	g.rt.SetClock(func() time.Time { g.mu.Lock(); defer g.mu.Unlock(); return g.now })
	g.rt.SetGroups([]groups.Group{{ID: grp1, Name: "G", Strategy: strategy, Members: []string{"a", "b"}, SwitchAfterErrors: 2}})
	g.c.Groups = g.rt
	tuns := map[string]Tunnel{}
	release := make(chan struct{})
	t.Cleanup(func() { g.c.Close(); close(release) })
	for _, member := range []string{"a", "b"} {
		f := &fakeTunnel{}
		f.up.Store(true)
		f.udp.Store(true)
		g.tuns[member] = f
		tuns[member] = &waitingUDPTunnel{f, make(chan context.Context, 16), release}
		g.rt.NoteState(member, true)
	}
	g.c.Tunnels = func(id string) Tunnel { return tuns[id] }
	g.own(17, L, healthDst, 400)
	return g, func(msg, want string) {
		t.Helper()
		g.sendUDP(L, healthDst, []byte(msg))
		s := waitUDPQueue(t, g, want)
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.queue) == 0 || string(s.queue[len(s.queue)-1].payload) != msg {
			t.Fatalf("%s: not queued on %q", msg, want)
		}
	}
}

func waitUDPQueue(t *testing.T, g *groupRig, want string) *udpSession {
	t.Helper()
	key := flowKey(L, healthDst)
	until := time.Now().Add(time.Second)
	for {
		g.c.mu.Lock()
		pending := g.c.pending[pendKey{17, key}] != nil
		s := g.c.sessions[sessKey{key.Src, want}]
		g.c.mu.Unlock()
		if !pending {
			if v := lastRecord(t, g.c); v.Profile != want || v.Route != "tunnel" || len(g.out) != 0 || s == nil {
				t.Fatalf("expected tunnel %q, got %q via %q", want, v.Route, v.Profile)
			}
			return s
		}
		if time.Now().After(until) {
			t.Fatal("pending owner lookup")
		}
		time.Sleep(time.Millisecond)
	}
}

// A profile can still have its local SOCKS relay while the next hop is down.
func TestUDPHealthFailover(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		fallback     []string
		strategy     groups.Strategy
	}{
		{"rule", "a", []string{"b"}, groups.Failover},
		{"group", grp1, nil, groups.Failover},
		{"round robin", grp1, nil, groups.RoundRobin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, send := udpHealthRig(t, tc.target, tc.strategy, tc.fallback...)
			send("start", "a")
			g.rt.NoteProbe("b", time.Millisecond, nil)
			send("healthy", "a")
			for range groups.ProbeFailLimit {
				g.rt.NoteProbe("a", 0, errFail)
			}
			g.rt.NoteProbe("b", time.Millisecond, nil)
			if !g.c.usable("a", true) || g.rt.ServerHealthy("a") {
				t.Fatal("expected a connected but degraded endpoint")
			}
			send("degraded", "b")
			g.rt.NoteProbe("a", time.Millisecond, nil)
			g.advance(groups.RevertAfter + time.Second)
			send("stay", "b")
		})
	}
}

func TestUDPHealthNoAlternative(t *testing.T) {
	t.Run("both penalised", func(t *testing.T) {
		g, send := udpHealthRig(t, grp1, groups.RoundRobin)
		send("start", "a")
		g.penalise("b")
		g.penalise("a")
		send("both", "a")
		g.rt.NoteDial("b", "x:1", nil)
		send("recovered", "b")
	})
	t.Run("waiting for UDP", func(t *testing.T) {
		g, send := udpHealthRig(t, grp1, groups.RoundRobin)
		send("start", "a")
		g.tuns["b"].udp.Store(false)
		g.penalise("a")
		send("no UDP", "a")
		g.tuns["b"].udp.Store(true)
		g.c.UDPReady()
		send("ready", "b")
	})
	t.Run("owner lookup expired", func(t *testing.T) {
		g, send := udpHealthRig(t, grp1, groups.Failover)
		send("start", "a")
		g.c.Conns.Close(400<<16 | uint64(netip.MustParseAddrPort(L).Port()))
		g.penalise("a")
		send("next", "b")
		if v := lastRecord(t, g.c); v.PID != 400 || v.Process != "game.exe" {
			t.Fatalf("lost process: %+v", v)
		}
	})
	t.Run("different owner", func(t *testing.T) {
		g, send := udpHealthRig(t, grp1, groups.Failover)
		send("start", "a")
		dst := lastRecord(t, g.c).Dst
		g.own(17, L, dst, 200)
		g.penalise("a")
		g.sendUDP(L, dst, []byte("other"))
		if i := g.next(t); !i.addr.Outbound() || lastRecord(t, g.c).PID != 200 {
			t.Fatal("ignored the new owner")
		}
	})
	t.Run("no direct fallback", func(t *testing.T) {
		g, send := udpHealthRig(t, grp1, groups.Failover)
		send("start", "a")
		g.c.Rules.Swap(mustCompile(t, rules.Config{DefaultAction: rules.Direct}))
		g.penalise("a")
		send("keep tunnel", "a")
	})
}

func TestUDPHealthBitTorrent(t *testing.T) {
	g, send := udpHealthRig(t, grp1, groups.Failover)
	g.c.Rules.Swap(mustCompile(t, rules.Config{DefaultAction: rules.Block, Rules: []rules.Rule{
		{Name: "uTP", Protocol: "bittorrent", Action: rules.Tunnel, Profile: grp1},
	}}))
	syn := make([]byte, 20)
	syn[0] = 0x41
	send(string(syn), "a")
	g.penalise("a")
	send("data", "b")
	if !lastRecord(t, g.c).BitTorrent {
		t.Fatal("lost uTP classification on fallback")
	}
}

func TestUDPSessionPortReuse(t *testing.T) {
	g, send := udpHealthRig(t, grp1, groups.Failover)
	g.c.Opt.WindowsTUN = true
	g.c.Rules.Swap(mustCompile(t, rules.Config{DefaultAction: rules.Tunnel, Rules: []rules.Rule{
		{Name: "both", Apps: []rules.AppMatch{{Pattern: "game.exe"}, {Pattern: "chrome.exe"}}, Protocol: "udp", Action: rules.Tunnel, Profile: "a"},
	}}))
	owner := uint32(400)
	g.c.OwnerFallback = func(uint8, netip.AddrPort, netip.AddrPort) (uint32, bool) { return owner, true }
	send("game", "a")
	sk := sessKey{netip.MustParseAddrPort(L), "a"}
	first := g.c.sessions[sk]
	owner = 200
	g.own(17, L, healthDst, owner)
	send("browser", "a")
	if first == g.c.sessions[sk] {
		t.Fatal("a different process reused the old association")
	}
}
