package dnsproxy

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/lardan099/hyroute/internal/dnspolicy"
)

type canceledLeaderClient struct {
	slowClient
	upstreamTimeout chan struct{}
}

func (c *canceledLeaderClient) Exchange(ctx context.Context, msg []byte) ([]byte, error) {
	if c.calls.Add(1) == 1 {
		if c.upstreamTimeout != nil {
			<-c.upstreamTimeout
			return nil, context.DeadlineExceeded
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	<-c.release
	return upAnswer(c.t, msg), nil
}

// A second request (e.g. a DNS retransmission) still has a live context
// when the first requester goes away. It must not inherit that cancellation.
func TestCancelLookupLeader(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline", "close", "reconfigure", "retire", "upstream timeout"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := &canceledLeaderClient{slowClient: slowClient{t: t, release: make(chan struct{})}}
				if mode == "upstream timeout" {
					client.upstreamTimeout = make(chan struct{})
				}
				r := newRig(t).r
				r.NewClient = func(dnspolicy.Spec, Dialer) Client { return client }
				defer r.Close()
				r.Configure(tunSpec, &dirSpec)
				q := mustQuery(t, query(t, "shared.example.", dnsmessage.TypeA, 0, false))
				ask := func(ctx context.Context, result chan error) {
					_, _, err := r.Exchange(ctx, dnspolicy.ViaTunnel, "de", q)
					result <- err
				}
				leader := make(chan error, 1)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				go ask(ctx, leader)
				synctest.Wait()
				const n = 8
				waiters := make(chan error, n)
				for range n {
					go ask(t.Context(), waiters)
				}
				synctest.Wait()
				switch mode {
				case "close":
					r.Close()
				case "reconfigure":
					r.Configure(dnspolicy.Spec{}, &dirSpec)
				case "retire":
					r.Retain(nil)
				case "upstream timeout":
					close(client.upstreamTimeout)
				case "deadline":
					time.Sleep(time.Second)
				}
				wantErr := context.DeadlineExceeded
				if mode != "upstream timeout" {
					cancel()
					wantErr = ctx.Err()
				}
				synctest.Wait()
				close(client.release)
				if err := <-leader; !errors.Is(err, wantErr) {
					t.Fatalf("leader: %v", err)
				}
				want := int32(1)
				switch mode {
				case "cancel", "deadline":
					want, wantErr = 2, nil
				case "close", "reconfigure", "retire":
					wantErr = errClosed
				}
				for range n {
					if err := <-waiters; !errors.Is(err, wantErr) {
						t.Fatalf("live waiter: %v, want %v", err, wantErr)
					}
				}
				if got := client.calls.Load(); got != want {
					t.Fatalf("upstream exchanges %d, want %d", got, want)
				}
			})
		})
	}
}

// A caller can be descheduled after a cache miss and miss the entire
// flight. A replacement leader must not fetch the same answer again or
// reset its TTL.
func TestLateLookupRechecksCache(t *testing.T) {
	synctest.Test(t, testLateLookupRechecksCache)
}

func testLateLookupRechecksCache(t *testing.T) {
	g := newRig(t)
	r := g.r
	defer r.Close()
	dial := r.TunnelDial
	var calls atomic.Int32
	release := make(chan struct{})
	r.TunnelDial = func(p string) Dialer {
		if calls.Add(1) == 1 {
			<-release
		}
		return dial(p)
	}
	r.Configure(tunSpec, &dirSpec)
	q := mustQuery(t, query(t, "shared.example.", dnsmessage.TypeA, 0, false))
	ask := func() (time.Duration, error) {
		_, age, err := r.Exchange(t.Context(), dnspolicy.ViaTunnel, "de", q)
		return age, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if age, err := ask(); err != nil || age != time.Second {
			t.Errorf("late answer age %v, err %v", age, err)
		}
	}()
	synctest.Wait()
	if _, err := ask(); err != nil {
		t.Error(err)
	}
	g.advance(time.Second)
	close(release)
	<-done
	if n := g.all()[0].calls.Load(); n != 1 {
		t.Fatalf("got %d exchanges, want 1", n)
	}
}
