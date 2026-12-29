package dnsproxy

import (
	"context"
	"errors"
	"sync"
	"time"
)

// flight lets concurrent resolutions of one key share one upstream round
// trip (Windows retransmits a query after a second, and asks every
// adapter's server at once). Its mutex is a leaf.
type flight struct {
	mu    sync.Mutex
	calls map[flightKey]*call
}

// flightKey is a query's cache key and the resolver generation it was sent
// in: after Configure a query never joins a round trip to the old server.
type flightKey struct {
	cacheKey
	gen uint64
}

type call struct {
	done        chan struct{}
	msg         []byte
	age         time.Duration
	err         error
	interrupted bool
}

// do shares one call for k; each caller gets its own copy. When the
// requester leaves, live waiters can elect a replacement. fn rechecks
// the running client, cache and health before starting another exchange.
func (f *flight) do(ctx context.Context, k flightKey, fn func() ([]byte, time.Duration, error)) ([]byte, time.Duration, error) {
	var c *call
	for {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		f.mu.Lock()
		c = f.calls[k]
		if c == nil {
			if f.calls == nil {
				f.calls = map[flightKey]*call{}
			}
			c = &call{done: make(chan struct{}), err: errAnswer} // if fn panics
			f.calls[k] = c
			f.mu.Unlock()
			break
		}
		f.mu.Unlock()
		select {
		case <-c.done:
			if err := ctx.Err(); err != nil {
				return nil, 0, err
			}
			if c.interrupted {
				continue
			}
			return append([]byte(nil), c.msg...), c.age, c.err
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	defer func() {
		f.mu.Lock()
		delete(f.calls, k)
		f.mu.Unlock()
		close(c.done)
	}()
	c.msg, c.age, c.err = fn()
	if cause := ctx.Err(); cause != nil {
		c.interrupted = errors.Is(c.err, cause)
	}
	return append([]byte(nil), c.msg...), c.age, c.err
}
