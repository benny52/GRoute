package app

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/hysteria"
	"github.com/lardan099/hyroute/internal/socks5"
	"github.com/lardan099/hyroute/internal/store"
	"github.com/lardan099/hyroute/internal/tunnels"
)

// The first poll finds a starting server. Compare absolute deadlines on
// either side of that poll, without waiting out a real 45 s startup.
type wakeRunner struct {
	stubRunner
	first    atomic.Pointer[time.Time]
	deadline chan time.Time
	slow     bool
}

func (r *wakeRunner) Available() bool {
	now := time.Now()
	return !r.first.CompareAndSwap(nil, &now) && !r.slow
}

func (r *wakeRunner) UDPAvailable() bool { return !r.slow }

func (r *wakeRunner) Dial(ctx context.Context, _ socks5.Addr) (net.Conn, error) {
	d, _ := ctx.Deadline()
	r.deadline <- d
	return nil, socks5.ReplyError(1)
}

func (r *wakeRunner) UDPAssociate(ctx context.Context) (*socks5.UDPAssoc, error) {
	d, _ := ctx.Deadline()
	r.deadline <- d
	return nil, socks5.ReplyError(1)
}

func wakeProxy(t *testing.T, slow bool) (*Controller, *tunnels.Manager, *wakeRunner, socks5.Client) {
	t.Helper()
	c, _ := newCtl(t)
	r := &wakeRunner{slow: slow, deadline: make(chan time.Time, 1)}
	m := &tunnels.Manager{Log: c.Log, New: func(hysteria.Profile, tunnels.Hooks) tunnels.Runner { return r }}
	p := hysteria.Profile{ID: "p1", Name: "Slow", Protocol: hysteria.ProtoVLESS}
	m.Sync([]hysteria.Profile{p})
	t.Cleanup(m.StopAll)
	c.mu.Lock()
	c.profiles.List = []hysteria.Profile{p}
	c.sess = endpointSession{fakeSession: &fakeSession{}, ep: m.Get(p.ID)}
	c.mu.Unlock()
	port := freePort(t)
	setProxies(c, store.LocalProxy{ID: "x", Enabled: true, Port: port, Profile: p.ID})
	t.Cleanup(c.stopProxies)
	cl := socks5.Client{Server: "127.0.0.1:" + itoa(port)}
	return c, m, r, cl
}

func TestProxyWakeBeforeDialTimeout(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
	}{{"TCP", 20 * time.Second}, {"UDP", 10 * time.Second}} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, r, cl := wakeProxy(t, false)
			if tc.name == "TCP" {
				if conn, err := cl.Connect(t.Context(), socks5.Addr{Host: "example.org", Port: 443}); err == nil {
					conn.Close()
					t.Fatal("unexpected connection")
				}
			} else if a, err := cl.UDPAssociate(t.Context()); err == nil {
				a.Close()
				t.Fatal("unexpected association")
			}
			select {
			case d := <-r.deadline:
				first := r.first.Load()
				if first == nil || !d.After(first.Add(tc.timeout)) || d.After(time.Now().Add(tc.timeout)) {
					t.Fatalf("dial deadline %v: want %v starting after the wake poll at %v", d, tc.timeout, first)
				}
			default:
				t.Fatal("did not try the tunnel")
			}
		})
	}
}

// Closing a listener while the tunnel starts is not a server refusal.
func TestProxyWakeCancelled(t *testing.T) {
	for _, proto := range []string{"TCP", "UDP"} {
		t.Run(proto, func(t *testing.T) {
			c, m, r, cl := wakeProxy(t, true)
			done := make(chan struct{})
			go func() {
				defer close(done)
				if proto == "TCP" {
					if conn, err := cl.Connect(t.Context(), socks5.Addr{Host: "example.org", Port: 443}); err == nil {
						conn.Close()
					}
				} else if a, err := cl.UDPAssociate(t.Context()); err == nil {
					a.Close()
				}
			}()
			waitUntil(t, "server starting", func() bool { return r.first.Load() != nil })
			c.stopProxies()
			<-done
			if n := m.Statuses()[0].Rejected; n != 0 || len(c.proxyFlows.Closed()) != 0 {
				t.Fatalf("cancelled wake counted %d refusals and %d flows", n, len(c.proxyFlows.Closed()))
			}
		})
	}
}
