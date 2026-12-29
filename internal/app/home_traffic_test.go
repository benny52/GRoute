package app

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lardan099/hyroute/internal/session"
	"github.com/lardan099/hyroute/internal/tunnels"
)

func TestHomeTrafficRates(t *testing.T) {
	var h trafficHistory
	now := time.Unix(1000, 0)
	server := tunnels.Status{ID: "first", Started: now, Sent: 987654, Recv: 500}
	extra := tunnels.Status{ID: "second", Started: now}
	probe := tunnels.Status{ID: "test", Test: true}
	direct := session.Stats{DirectSent: 300, DirectRecv: 400, DirectMeasured: true}
	sample := func(dt time.Duration) TrafficPoint {
		now = now.Add(dt)
		h.record(now, []tunnels.Status{extra, server, probe}, direct)
		p := h.after(0)
		return p[len(p)-1]
	}
	if p := sample(0); p.VPN != nil || p.Direct != nil {
		t.Fatal("first sample counted old totals")
	}
	server.Sent += 900
	server.Recv += 1500
	extra.Recv += 300
	probe.Recv += 500000
	direct.DirectSent += 1200
	direct.DirectRecv += 150
	p := sample(1500 * time.Millisecond)
	if p.VPN == nil || p.VPN.Up != 600 || p.VPN.Down != 1200 || p.Direct == nil || p.Direct.Up != 800 || p.Direct.Down != 100 {
		t.Fatalf("bad rates: VPN %+v direct %+v", p.VPN, p.Direct)
	}
	if next := sample(time.Second); next.VPN == nil || next.VPN.Down != 0 || next.Direct == nil || next.Direct.Up != 0 {
		t.Fatal("silence is measured zero")
	}
	if got := h.after(p.At); len(got) != 1 || got[0].At <= p.At {
		t.Fatalf("delta repeated %v", got)
	}
	server.Started = now
	if p := sample(time.Second); p.VPN != nil || p.Direct == nil {
		t.Fatal("VPN restart must not discard direct sample")
	}
	server.Sent = 0
	direct.DirectRecv = 1
	if p := sample(time.Second); p.VPN != nil || p.Direct != nil {
		t.Fatal("negative deltas after reset")
	}
	direct.DirectMeasured = false
	if p := sample(time.Second); p.VPN == nil || p.Direct != nil {
		t.Fatal("measurement unavailable")
	}
	direct.DirectMeasured = true
	if p := sample(time.Second); p.Direct != nil {
		t.Fatal("stale direct baseline")
	}
	if p := sample(7 * time.Second); p.VPN != nil || p.Direct != nil {
		t.Fatal("long gap")
	}
}

// Derive the counters from the test clock instead of mutating the session
// while the production ticker polls it from another goroutine.
type timedTrafficSession struct{ NopSession }

func (*timedTrafficSession) Tunnels() []tunnels.Status {
	return []tunnels.Status{{ID: "test-server", Recv: time.Now().Unix() * 512}}
}

func (*timedTrafficSession) Stats() session.Stats {
	return session.Stats{DirectSent: time.Now().Unix() * 4096, DirectMeasured: true}
}

func TestHomeTrafficWithoutOpenWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := new(Controller)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go c.RunHomeTraffic(ctx)
		synctest.Wait()
		c.statLive.Store(&statLive{sess: new(timedTrafficSession)})
		// No calls from a UI throughout this interval. Period reports are off.
		time.Sleep(11*time.Minute + 500*time.Millisecond)
		synctest.Wait()
		history := c.HomeTraffic(0)
		if len(history) != 601 {
			t.Fatalf("ten minutes of one-second samples: got %d", len(history))
		}
		last := history[len(history)-1]
		if last.VPN == nil || last.VPN.Down != 512 || last.Direct == nil || last.Direct.Up != 4096 {
			t.Fatalf("incorrect live sample after reopening: %+v", last)
		}
		cancel()
		synctest.Wait()
		time.Sleep(2 * time.Second)
		if len(c.HomeTraffic(last.At)) != 0 {
			t.Fatal("sampling continued after stop")
		}
	})
}

func TestHomeTrafficWindowAndReconnect(t *testing.T) {
	c, _ := newCtl(t)
	l := &statLive{}
	c.statLive.Store(l)
	now := time.Unix(1000, 0)
	for i := range 720 {
		l.traffic.record(now.Add(time.Duration(i)*time.Second), nil, session.Stats{})
	}
	p := c.HomeTraffic(0)
	if len(p) < 600 || len(p) > 601 || p[len(p)-1].At-p[0].At > 600000 {
		t.Fatalf("window: %d", len(p))
	}
	l.traffic.record(now, nil, session.Stats{})
	if len(c.HomeTraffic(0)) != 1 {
		t.Fatal("clock adjustment kept old samples")
	}
	c.statLive.Store(&statLive{})
	if len(c.HomeTraffic(0)) != 0 {
		t.Fatal("retained samples after reconnect")
	}
	c.statLive.Store(nil)
	if len(c.HomeTraffic(0)) != 0 {
		t.Fatal("retained samples after stop")
	}
}
