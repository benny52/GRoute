package groups

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestUDPExpiryAfterExtension(t *testing.T) {
	r := NewRuntime(nil)
	now := time.Unix(100, 0)
	r.SetClock(func() time.Time { return now })
	fail := func(dst string) { r.NoteDial("b", dst, errors.New("timeout")) }
	fail("one")
	fail("two")
	fail("three")
	if r.ServerHealthy("b") {
		t.Fatal("expected penalty")
	}
	now = now.Add(time.Second)
	fail("four")
	now = now.Add(PenaltyFor - time.Second)
	// The original deadline must not make an extended penalty expire.
	version := r.UDPHealthVersion()
	if r.ServerHealthy("b") {
		t.Fatal("early expiry")
	}
	now = now.Add(time.Second)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if r.UDPHealthVersion() != version+1 {
				t.Error("expected one expiry")
			}
		})
	}
	wg.Wait()
	if !r.ServerHealthy("b") || r.UDPHealthVersion() != version+1 {
		t.Fatal("penalty did not expire once")
	}
	fail("five")
	r.ResetSession()
	version = r.UDPHealthVersion()
	now = now.Add(PenaltyFor)
	if r.UDPHealthVersion() != version {
		t.Fatal("retained a previous session deadline")
	}
}
