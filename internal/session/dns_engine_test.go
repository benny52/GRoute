//go:build darwin || windows

package session

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"testing"

	"github.com/lardan099/hyroute/internal/dnspolicy"
	"github.com/lardan099/hyroute/internal/dnsproxy"
	"github.com/lardan099/hyroute/internal/engine"
	"github.com/lardan099/hyroute/internal/hysteria"
	"github.com/lardan099/hyroute/internal/rules"
	"github.com/lardan099/hyroute/internal/tunnels"
	"golang.org/x/net/dns/dnsmessage"
)

type dnsRunner struct{ tunnels.Runner }

func (*dnsRunner) Start() error { return nil }
func (*dnsRunner) Stop()        {}

// Renaming a profile keeps its endpoint. A change of host replaces it
// even though the profile ID stays the same.
func TestDNSStateOnEndpointReplacement(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	m := &tunnels.Manager{Log: log, New: func(hysteria.Profile, tunnels.Hooks) tunnels.Runner { return &dnsRunner{} }}
	defer m.StopAll()
	res := &dnsproxy.Resolver{Log: log, TunnelDial: func(string) dnsproxy.Dialer {
		return func(context.Context, string, uint16) (net.Conn, error) { return nil, context.DeadlineExceeded }
	}}
	defer res.Close()
	res.Configure(dnspolicy.Spec{Scheme: "tcp", Host: "dns.example", Port: 53}, nil)
	s := &Session{eng: &engine.Engine{Core: &engine.Core{Rules: &rules.Store{}}}, mgr: m, res: res}
	p := hysteria.Profile{ID: "p", Host: "192.0.2.1", Ports: "443"}
	s.SetRules(nil, []hysteria.Profile{p})
	q := dnsproxy.Query{Name: "host.example", Wire: dnsmessage.MustNewName("host.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, RD: true}
	for range 3 {
		_, _, err := res.Exchange(t.Context(), dnspolicy.ViaTunnel, p.ID, q)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	}
	p.Name = "renamed"
	s.SetRules(nil, []hysteria.Profile{p})
	if len(s.DNSHealth()) != 1 {
		t.Fatal("rename lost the prior DNS state")
	}
	p.Host = "192.0.2.2"
	s.SetRules(nil, []hysteria.Profile{p})
	if len(s.DNSHealth()) != 0 {
		t.Fatal("new endpoint inherited DNS backoff from the same profile's previous host")
	}
}
