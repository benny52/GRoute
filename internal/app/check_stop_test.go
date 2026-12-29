package app

import (
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lardan099/hyroute/internal/hysteria"
	"github.com/lardan099/hyroute/internal/tunnels"
)

type checkStoppingRunner struct {
	tunnels.Runner
	stopped, observed atomic.Bool
}

func (q *checkStoppingRunner) Start() error { return nil }
func (q *checkStoppingRunner) Stop()        { q.stopped.Store(true) }
func (q *checkStoppingRunner) Status() hysteria.Status {
	q.observed.Store(true)
	if q.stopped.Load() {
		return hysteria.Status{State: hysteria.Stopped}
	}
	return hysteria.Status{State: hysteria.Connecting}
}

type checkWithManager struct {
	NopSession
	mgr *tunnels.Manager
}

func (s *checkWithManager) Acquire(p hysteria.Profile) (*tunnels.Endpoint, func()) {
	return s.mgr.Acquire(p)
}
func (s *checkWithManager) Stop() { s.mgr.StopAll() }

// Before a runner reports Connecting, its zero value is Stopped. It
// must remain possible for this endpoint to become ready.
type startingCheckRunner struct {
	checkStoppingRunner
	ready atomic.Bool
}

func (r *startingCheckRunner) Status() hysteria.Status {
	if r.ready.Load() {
		return hysteria.Status{State: hysteria.Connected}
	}
	return hysteria.Status{State: hysteria.Stopped}
}

func TestCheckInitialStoppedStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &startingCheckRunner{}
		m := &tunnels.Manager{New: func(hysteria.Profile, tunnels.Hooks) tunnels.Runner { return r }}
		ep, release := m.Acquire(hysteria.Profile{ID: "test"})
		defer release()
		time.AfterFunc(150*time.Millisecond, func() { r.ready.Store(true) })
		if _, err := waitConnectedCtx(t.Context(), ep, time.Second); err != nil {
			t.Fatal(err)
		}
		m.StopAll()
		if _, err := waitConnectedCtx(t.Context(), ep, time.Second); err != errCheckStopped {
			t.Fatal("retired endpoint reused")
		}
	})
}

func TestCheckProfileStopOrder(t *testing.T) {
	for _, before := range []bool{true, false} {
		name := "after-acquire"
		if before {
			name = "before-acquire"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, _ := newCtl(t)
				r, err := c.ImportURIs(link)
				if err != nil || len(r.Added) != 1 {
					t.Fatal("profile")
				}
				runner := &checkStoppingRunner{}
				m := &tunnels.Manager{New: func(hysteria.Profile, tunnels.Hooks) tunnels.Runner { return runner }}
				sess := &checkWithManager{mgr: m}
				c.sess = sess
				if before {
					m.StopAll()
				}
				result := make(chan CheckResult, 1)
				go func() {
					v, e := c.CheckProfile(r.Added[0].ID)
					if e != nil {
						t.Error(e)
					}
					result <- v
				}()
				synctest.Wait()
				if before == runner.observed.Load() {
					t.Fatal("unexpected order")
				}
				start := time.Now()
				if !before {
					c.Disconnect()
					if !runner.stopped.Load() || c.Status().State != "disconnected" {
						t.Fatal("session didn't stop")
					}
				}
				v := <-result
				elapsed := time.Since(start)
				if len(v.Steps) != 2 || !v.Steps[1].Skip || v.OK {
					t.Fatal("unexpected steps")
				}
				interrupted := strings.Contains(v.Steps[0].Detail, "прервана")
				if elapsed > time.Second || !interrupted {
					t.Fatalf("after stop waited %v interrupted=%v", elapsed, interrupted)
				}
			})
		})
	}
}
