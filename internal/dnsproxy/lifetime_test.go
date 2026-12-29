package dnsproxy

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/lardan099/hyroute/internal/dnspolicy"
)

// A rule change stops one tunnel, then starts it again with the same ID.
// A new query must not share the old tunnel's pending round trip. Even if
// its replies arrive later, they cannot populate the cache or the health
// of the new run.
func TestRetainDuringExchange(t *testing.T) {
	for _, names := range [][]string{{"same", "late"}, {"fail1", "fail2", "fail3"}} {
		t.Run(names[0], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := newRig(t)
				r := g.r
				defer r.Close()
				old := &slowClient{t: t, release: make(chan struct{})}
				fresh := &fakeClient{t: t}
				made := 0
				r.NewClient = func(dnspolicy.Spec, Dialer) Client {
					made++
					if made == 1 {
						return old
					}
					return fresh
				}
				r.Configure(tunSpec, nil)
				ctx := context.Background()
				ask := func(name string) error {
					q := mustQuery(t, query(t, name+".example.", dnsmessage.TypeA, 0, false))
					_, _, err := r.Exchange(ctx, dnspolicy.ViaTunnel, "de", q)
					return err
				}
				for _, name := range names {
					go func() { _ = ask(name) }()
				}
				synctest.Wait()
				if old.calls.Load() != int32(len(names)) {
					close(old.release)
					t.Fatal("old requests not started")
				}
				r.Retain(nil)
				go func() {
					if err := ask("same"); err != nil {
						t.Error(err)
					}
				}()
				synctest.Wait()
				if fresh.calls.Load() != 1 {
					t.Error("new request joined the removed profile's pending lookup")
				}
				close(old.release)
				synctest.Wait()
				if n := r.cache.len(); n != 1 {
					t.Errorf("late answers reached the new cache: got %d entries, want 1", n)
				}
				if down := r.Health(g.now); len(down) != 0 {
					t.Errorf("late failures marked the new client down: %+v", down)
				}
				if err := ask("new"); err != nil {
					t.Errorf("fresh lookup after restart: %v", err)
				}
			})
		})
	}
}

func TestCloseDuringExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := &slowClient{t: t, release: make(chan struct{})}
		r := &Resolver{NewClient: func(dnspolicy.Spec, Dialer) Client { return old }}
		r.Configure(tunSpec, &dirSpec)
		q := mustQuery(t, query(t, "late.example.", dnsmessage.TypeA, 0, false))
		go func() { _, _, _ = r.Exchange(t.Context(), dnspolicy.ViaDirect, "", q) }()
		synctest.Wait()
		r.Close()
		close(old.release)
		synctest.Wait()
		if r.cache.len() != 0 || len(r.health) != 0 {
			t.Error("late response restored state after Close")
		}
	})
}

func TestRetainCachedAnswers(t *testing.T) {
	g := newRig(t)
	r := g.r
	r.Configure(tunSpec, &dirSpec)
	ctx := context.Background()
	q := mustQuery(t, query(t, "cached.example.", dnsmessage.TypeA, 0, false))
	ask := func(profile string, want time.Duration) {
		t.Helper()
		via := dnspolicy.ViaTunnel
		if profile == "" {
			via = dnspolicy.ViaDirect
		}
		_, age, err := r.Exchange(ctx, via, profile, q)
		if err != nil || age != want {
			t.Errorf("profile %q: age %v, want %v, error %v", profile, age, want, err)
		}
	}
	for _, profile := range []string{"", "de", "nl"} {
		ask(profile, 0)
	}
	g.advance(time.Second)
	r.Retain([]string{"nl"})
	ask("", time.Second)
	ask("nl", time.Second)
	ask("de", 0)
	r.Close()
	if _, _, err := r.Exchange(ctx, dnspolicy.ViaDirect, "", q); !errors.Is(err, errClosed) {
		t.Fatalf("after Close: %v", err)
	}
}

// Cancel a stream while the server has the whole query but hasn't replied.
// Interrupting the read with a socket deadline is not an upstream timeout.
func TestStreamCancelHealth(t *testing.T) {
	r := &Resolver{}
	defer r.Close()
	r.Configure(dnspolicy.Spec{Scheme: "tcp", Host: "dns.example", Port: 53}, nil)
	q := mustQuery(t, query(t, "test.example.", dnsmessage.TypeA, 0, false))
	var peer net.Conn
	r.TunnelDial = func(string) Dialer {
		return func(context.Context, string, uint16) (net.Conn, error) {
			client, server := net.Pipe()
			peer = server
			return client, nil
		}
	}
	synctest.Test(t, func(t *testing.T) {
		for range failLimit {
			ctx, cancel := context.WithCancel(t.Context())
			result := make(chan error, 1)
			go func() {
				_, _, err := r.Exchange(ctx, dnspolicy.ViaTunnel, "de", q)
				result <- err
			}()
			synctest.Wait()
			if _, err := peer.Read(make([]byte, 1024)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			cancel()
			if err := <-result; !errors.Is(err, context.Canceled) {
				t.Errorf("canceled stream: %v", err)
			}
			peer.Close()
		}
		if hs := r.Health(time.Now()); len(hs) != 0 {
			t.Errorf("canceled lookups marked the server down: %+v", hs)
		}
	})
}

func TestCancelSharedLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cl := &slowClient{t: t, release: make(chan struct{})}
		r := &Resolver{NewClient: func(dnspolicy.Spec, Dialer) Client { return cl }}
		defer r.Close()
		r.Configure(tunSpec, &dirSpec)
		q := mustQuery(t, query(t, "shared.example.", dnsmessage.TypeA, 0, false))
		ask := func(ctx context.Context) <-chan error {
			result := make(chan error, 1)
			go func() {
				_, _, err := r.Exchange(ctx, dnspolicy.ViaDirect, "", q)
				result <- err
			}()
			synctest.Wait()
			return result
		}
		leader := ask(t.Context())
		ctx, cancel := context.WithCancel(t.Context())
		waiter := ask(ctx)
		cancel()
		synctest.Wait()
		select {
		case err := <-waiter:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("canceled waiter: %v", err)
			}
		default:
			t.Error("waiter still blocked on the other query")
		}
		close(cl.release)
		if err := <-leader; err != nil || cl.calls.Load() != 1 || r.cache.len() != 1 {
			t.Errorf("original query affected: %v, calls %d, cache %d", err, cl.calls.Load(), r.cache.len())
		}
	})
}
