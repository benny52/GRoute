package app

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/groups"
)

func TestProbeTargetChange(t *testing.T) {
	r := newLiveRig(t)
	c := r.c
	a, b, _ := servers(t, c)
	id := saveGroup(t, c, "Backup", groups.Failover, a, b)
	rt := c.groupsRT
	rt.NoteProbe(a, time.Millisecond, nil)
	rt.NoteProbe(b, 2*time.Millisecond, nil)
	if err := c.SetProbe(groups.Probe{IntervalSec: 90}); err != nil {
		t.Fatal(err)
	}
	if due := rt.DueProbes([]string{a, b}, 90*time.Second); len(due) != 0 {
		t.Fatal("changing only the interval discarded measurements")
	}

	late := rt.BeginProbe(a)
	c.mu.Lock()
	c.scanned = map[string]scanResult{a: {at: time.Now(), ok: false}}
	c.mu.Unlock()
	if err := c.SetProbe(groups.Probe{URL: "http://probe.example/check", IntervalSec: 90}); err != nil {
		t.Fatal(err)
	}
	if due := rt.DueProbes([]string{a, b}, 90*time.Second); len(due) != 2 {
		t.Errorf("%d fresh probes due, want 2", len(due))
	}
	if len(c.scanned) != 0 {
		t.Error("old large-group scan is still used")
	}
	if late(0, errors.New("old URL failed")) {
		t.Error("accepted old URL response")
	}
	rt.NoteProbe(b, time.Millisecond, nil)
	if !rt.ServerHealthy(a) {
		t.Error("failure at previous URL removed server from fallback chain")
	}
	h := rt.Snapshot(id, func(string) bool { return true }).Members[0]
	if h.Latency != 0 || !h.ProbeAt.IsZero() || h.ProbeError != "" {
		t.Errorf("stale measurement %+v", h)
	}
}

// Change the target while a temporary endpoint is still starting or the
// previous target is answering. Neither result belongs to the new URL.
func TestProbeGroupTargetChange(t *testing.T) {
	for _, phase := range []string{"starting", "answering"} {
		t.Run(phase, func(t *testing.T) {
			r := newLiveRig(t)
			c := r.c
			a, b, _ := servers(t, c)
			id := saveGroup(t, c, "Auto", groups.Latency, a, b)
			entered, release := make(chan struct{}, 2), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			if phase == "starting" {
				r.holdTemp, r.tempHeld = release, entered
			} else {
				handler := func() { entered <- struct{}{}; <-release }
				r.onProbe.Store(&handler)
			}
			done := make(chan error, 1)
			go func() { _, err := c.ProbeGroup(id); done <- err }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("check did not start")
			}
			if err := c.SetProbe(groups.Probe{URL: "http://next.example/check"}); err != nil {
				t.Fatal(err)
			}
			unblock()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("old check stuck")
			}
			view, err := c.groupView(id, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range view.Views {
				if m.ProbeAt != 0 || m.ProbeError != "" {
					t.Error("old check changed new target's results")
				}
			}
			r.onProbe.Store(nil)
			v, err := c.ProbeGroup(id)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range v.Views {
				if m.ProbeAt == 0 || m.ProbeError != "" {
					t.Error("new check not recorded")
				}
			}
		})
	}
}
