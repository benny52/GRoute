package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/engine/nat"
	"github.com/lardan099/hyroute/internal/rules"
	"github.com/lardan099/hyroute/internal/socks5"
)

type pendingTunnel struct{ started chan context.Context }

// Model the DNS handler returning as soon as cancellation wakes it, before
// AbortWhere reaches the socket. A normal Close here would send FIN first.
type dnsCloseRecorder struct {
	net.Conn
	linger int
	closed bool
}

func (c *dnsCloseRecorder) SetLinger(n int) error { c.linger = n; return nil }
func (c *dnsCloseRecorder) Close() error          { c.closed = true; return nil }

func TestDNSCloseOnCancellation(t *testing.T) {
	for _, abort := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		s := &Server{}
		s.ServeDNS = func(context.Context, *nat.Entry, net.Conn, func(context.Context, rules.Result) (net.Conn, error)) {
			if abort {
				cancel()
			}
		}
		c := &dnsCloseRecorder{linger: -1}
		s.serveDNS(ctx, c, &nat.Entry{}, &Result{})
		cancel()
		if !c.closed || (c.linger == 0) != abort {
			t.Fatalf("abort=%v: closed=%v linger=%d", abort, c.closed, c.linger)
		}
	}
}

func (*pendingTunnel) Available() bool { return true }
func (p *pendingTunnel) Dial(ctx context.Context, _ socks5.Addr) (net.Conn, error) {
	p.started <- ctx
	<-ctx.Done()
	return nil, ctx.Err()
}

// A server switch resets only the affected client's connections. Neither
// a pending dial nor DNS processing should keep running behind that reset.
func TestAbortWherePending(t *testing.T) {
	for name, mode := range map[string]nat.Mode{"tunnel": nat.NoSniff, "direct": nat.Direct, "DNS": nat.DNS, "DNS-pass": nat.DNS} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			started := make(chan context.Context, 1)
			f.relay.Tunnel = func(string) Tunnel { return &pendingTunnel{started} }
			f.relay.DialDirect = func(ctx context.Context, _ netip.Addr, _ netip.AddrPort) (net.Conn, error) {
				started <- ctx
				<-ctx.Done()
				return nil, ctx.Err()
			}
			f.relay.ServeDNS = func(ctx context.Context, _ *nat.Entry, _ net.Conn, pass func(context.Context, rules.Result) (net.Conn, error)) {
				if name == "DNS-pass" {
					_, _ = pass(ctx, rules.Result{Action: rules.Tunnel})
					return
				}
				started <- ctx
				<-ctx.Done()
			}
			entry := &nat.Entry{Mode: mode, Profile: "old"}
			client := f.dialEntry(t, entry)
			defer client.Close()
			var ctx context.Context
			select {
			case ctx = <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("handler did not start")
			}
			f.relay.AbortWhere(func(e *nat.Entry) bool { return e != entry })
			if ctx.Err() != nil {
				t.Fatal("unrelated reset canceled the handler")
			}
			f.relay.AbortWhere(func(e *nat.Entry) bool { return e == entry })
			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatalf("work still active after reset: %v", ctx.Err())
			}
			expectReset(t, client)
			select {
			case r := <-f.done:
				if (mode != nat.DNS && r.Route != "aborted") || f.relay.Rejected.Load() != 0 {
					t.Fatalf("reset counted as dial failure: %+v", r)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("handler still blocked")
			}
		})
	}
}

// A dialer may return a connected socket even when cancellation won the
// race. The relay must discard it, not register it after the reset.
func TestAbortWhereLateDial(t *testing.T) {
	f := newFixture(t)
	started := make(chan struct{})
	release := make(chan struct{})
	a, b := net.Pipe()
	defer b.Close()
	f.relay.DialDirect = func(context.Context, netip.Addr, netip.AddrPort) (net.Conn, error) {
		close(started)
		<-release
		return a, nil
	}
	entry := &nat.Entry{Mode: nat.Direct}
	c := f.dialEntry(t, entry)
	defer c.Close()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("no dial")
	}
	f.relay.AbortWhere(func(e *nat.Entry) bool { return e == entry })
	close(release)
	select {
	case r := <-f.done:
		if r.Route != "aborted" || f.relay.Direct.Load() != 0 {
			t.Errorf("late success counted: %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("late dial survived reset")
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("late upstream not closed")
	}
}
