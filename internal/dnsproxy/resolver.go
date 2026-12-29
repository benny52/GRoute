package dnsproxy

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/lardan099/hyroute/internal/dnspolicy"
)

var (
	// ErrTunnelDown: the profile cannot carry the query (not running, not
	// connected). Never passed direct.
	ErrTunnelDown = errors.New("dns: tunnel unavailable")
	// ErrUpstreamDown: the client failed failLimit times in a row and is
	// not asked until its next trial.
	ErrUpstreamDown = errors.New("dns: upstream marked down")
	// errNoUpstream: no server is configured for that way.
	errNoUpstream = errors.New("dns: no upstream configured")
	// errClosed: the resolver was closed (its session stopped).
	errClosed = errors.New("dns: resolver closed")
)

// Resolver sends queries to «DNS-сервер для VPN» through a profile's
// tunnel, or to the direct upstream from HyRoute itself, with a cache,
// singleflight and per-client health.
type Resolver struct {
	// TunnelDial returns a dialer through a profile's Hysteria, or nil when
	// the profile is not running or not connected. It is asked on every
	// dial, so a client follows the endpoint's restarts.
	TunnelDial func(profile string) Dialer
	// DirectDial dials from HyRoute (excluded from routing by PID); nil =
	// net.Dialer. A custom server's host name is resolved by Windows: it
	// is one of the names the policy always passes.
	DirectDial Dialer
	Log        *slog.Logger
	// Name is a profile's name for logs (nil: its ID).
	Name func(profile string) string
	// Roots verifies the servers' certificates (nil: the system roots;
	// tests set their own).
	Roots *x509.CertPool
	// Now is the clock (nil: time.Now; tests set their own).
	Now func() time.Time
	// NewClient overrides NewClient (tests).
	NewClient func(s dnspolicy.Spec, dial Dialer) Client

	mu      sync.Mutex // guards the specs, clients, health and gen; never held across I/O; before cache.mu
	tunnel  *dnspolicy.Spec
	direct  *dnspolicy.Spec
	clients map[string]*resolverClient // directKey | tunnelKeyOf+profile
	health  map[string]*health
	// gen counts the Configure calls that changed a server. A query records
	// it before its I/O; when it has changed by the time the answer comes,
	// the answer is neither cached nor reported to the (new) health.
	gen uint64
	// closed: Close ran; no client is created after it (a query still
	// under way would leave one nobody closes).
	closed bool
	cache  cache
}

// A client owns its pending queries. A profile restarted with the same ID
// gets a fresh client even if its DNS server configuration did not change.
type resolverClient struct {
	Client
	flight flight
}

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func sameSpec(a, b *dnspolicy.Spec) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Scheme == b.Scheme && a.Host == b.Host && a.Port == b.Port && a.Path == b.Path && slices.Equal(a.Bootstrap, b.Bootstrap)
}

// Configure sets the servers: tunnel with Scheme "" = none (DNS by the
// rules off), direct nil = none. A changed server replaces its clients
// (the old ones are closed), and any change clears the cache and health.
func (r *Resolver) Configure(tunnel dnspolicy.Spec, direct *dnspolicy.Spec) {
	var t *dnspolicy.Spec
	if tunnel.Scheme != "" {
		t = &tunnel
	}
	if direct != nil {
		d := *direct
		direct = &d
	}
	r.mu.Lock()
	var old []Client
	changed := false
	if !sameSpec(r.tunnel, t) {
		for k, c := range r.clients {
			if _, ok := cutTunnel(k); ok {
				old = append(old, c)
				delete(r.clients, k)
			}
		}
		changed = true
	}
	if !sameSpec(r.direct, direct) {
		if c := r.clients[directKey]; c != nil {
			old = append(old, c)
			delete(r.clients, directKey)
		}
		changed = true
	}
	r.tunnel, r.direct = t, direct
	if changed {
		clear(r.health)
		r.gen++
		r.cache.clear()
	}
	r.mu.Unlock()
	for _, c := range old {
		c.Close()
	}
}

// Retain discards the clients, health and cached answers of stopped tunnels.
func (r *Resolver) Retain(profiles []string) {
	r.mu.Lock()
	var old []Client
	for k, c := range r.clients {
		if p, ok := cutTunnel(k); ok && !slices.Contains(profiles, p) {
			old = append(old, c)
			delete(r.clients, k)
			delete(r.health, k)
		}
	}
	if len(old) > 0 {
		r.cache.retainTunnels(profiles)
	}
	r.mu.Unlock()
	for _, c := range old {
		c.Close()
	}
}

// Close closes every client; queries after it fail.
func (r *Resolver) Close() {
	r.mu.Lock()
	old := r.clients
	r.clients = nil
	r.health = nil
	r.closed = true
	r.cache.clear()
	r.mu.Unlock()
	for _, c := range old {
		c.Close()
	}
}

// Sweep drops expired cache entries.
func (r *Resolver) Sweep(now time.Time) { r.cache.sweep(now) }

// Exchange resolves q directly (via ViaDirect, profile "") or through the
// profile's tunnel. It returns the upstream's answer to UpstreamQuery(q)
// (ID 0; Reply makes it the client's) and how long it was cached. An
// answer with another rcode than NOERROR or NXDOMAIN is a failure of that
// query only (errServerRcode): not cached, and not held against the
// client's health.
func (r *Resolver) Exchange(ctx context.Context, via dnspolicy.Via, profile string, q Query) ([]byte, time.Duration, error) {
	if via == dnspolicy.ViaDirect {
		profile = ""
	}
	key := keyOf(via, profile, q)
	if msg, age, ok := r.cache.get(key, r.now()); ok {
		return msg, age, nil
	}
	ck := directKey
	if via == dnspolicy.ViaTunnel {
		ck = tunnelKeyOf + profile
		if r.TunnelDial == nil || r.TunnelDial(profile) == nil {
			return nil, 0, ErrTunnelDown
		}
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, 0, errClosed
	}
	if r.health == nil {
		r.health = map[string]*health{}
	}
	spec := r.direct
	if via == dnspolicy.ViaTunnel {
		spec = r.tunnel
	}
	if spec == nil {
		r.mu.Unlock()
		return nil, 0, errNoUpstream
	}
	gen := r.gen
	cl := r.clientLocked(ck, *spec, via, profile)
	r.mu.Unlock()

	return cl.flight.do(ctx, flightKey{key, gen}, func() ([]byte, time.Duration, error) {
		// A preceding call may have filled the cache or its requester
		// may have left. Only the new leader may claim a trial.
		r.mu.Lock()
		if r.gen != gen || r.clients[ck] != cl {
			r.mu.Unlock()
			return nil, 0, errClosed
		}
		now := r.now()
		if msg, age, ok := r.cache.get(key, now); ok {
			r.mu.Unlock()
			return msg, age, nil
		}
		trial, err := r.gateLocked(ck, now)
		r.mu.Unlock()
		if err != nil {
			return nil, 0, err
		}
		msg, err := cl.Exchange(ctx, UpstreamQuery(q))
		if err == nil {
			if _, _, rerr := Reply(q, msg, ReplyOpts{Max: maxMessage}); rerr != nil {
				err = rerr
			} else if serverError(msg) {
				err = errServerRcode
			}
		}
		r.report(ctx, gen, cl, ck, via, profile, err, trial)
		if err != nil {
			return nil, 0, err
		}
		r.mu.Lock()
		if r.gen == gen && r.clients[ck] == cl {
			r.cache.put(key, msg, r.now())
		}
		r.mu.Unlock()
		return msg, 0, nil
	})
}

// clientLocked returns the client of key, created on first use.
func (r *Resolver) clientLocked(key string, s dnspolicy.Spec, via dnspolicy.Via, profile string) *resolverClient {
	if c := r.clients[key]; c != nil {
		return c
	}
	var dial Dialer
	if via == dnspolicy.ViaTunnel {
		dial = func(ctx context.Context, host string, port uint16) (net.Conn, error) {
			var d Dialer
			if r.TunnelDial != nil {
				d = r.TunnelDial(profile)
			}
			if d == nil {
				return nil, ErrTunnelDown
			}
			return d(ctx, host, port)
		}
	} else if r.DirectDial != nil {
		dial = r.DirectDial
	} else {
		dial = func(ctx context.Context, host string, port uint16) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		}
	}
	var c Client
	if r.NewClient != nil {
		c = r.NewClient(s, dial)
	} else {
		c = NewClient(s, dial, r.Roots)
	}
	if r.clients == nil {
		r.clients = map[string]*resolverClient{}
	}
	cl := &resolverClient{Client: c}
	r.clients[key] = cl
	return cl
}
