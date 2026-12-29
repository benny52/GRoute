package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lardan099/hyroute/internal/dnspolicy"
	"github.com/lardan099/hyroute/internal/dnsproxy"
	"github.com/lardan099/hyroute/internal/rules"
	"golang.org/x/net/dns/dnsmessage"
)

type agedResolver struct{ age time.Duration }

func (a *agedResolver) Exchange(_ context.Context, _ dnspolicy.Via, _ string, q dnsproxy.Query) ([]byte, time.Duration, error) {
	var m dnsmessage.Message
	if err := m.Unpack(upAnswer(q, dnsmessage.RCodeSuccess, "192.0.2.42")); err != nil {
		return nil, 0, err
	}
	m.Answers[0].Header.TTL = 120
	b, e := m.Pack()
	return b, a.age, e
}

func TestDNSBindingAge(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		for _, hit := range []bool{false, true} {
			t.Run(fmt.Sprintf("tcp=%v/hit=%v", tcp, hit), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					r := newDNSRig(t, tunnelAll, byRules, Options{})
					a := &agedResolver{}
					r.c.Resolver = a
					ask := func(want uint32) {
						q := polQuery(t, "site.example.", dnsmessage.TypeA, 0)
						var m dnsmessage.Message
						if tcp {
							cl, srv := net.Pipe()
							go func() {
								defer srv.Close()
								r.c.ServeDNS(context.Background(), dnsEntry(dnscach, r.c.Procs.Get(dnscach), google, dnsMain), srv, func(context.Context, rules.Result) (net.Conn, error) { return nil, errors.New("unexpected pass") })
							}()
							var err error
							m, err = (&tcpDNS{client: cl}).ask(t, q)
							cl.Close()
							if err != nil {
								t.Fatal(err)
							}
						} else {
							r.ask(L, router, dnscach, q)
							m = r.answer(t, L, router)
						}
						synctest.Wait()
						if len(m.Answers) != 1 || m.Answers[0].Header.TTL != want {
							t.Fatal("wrong client TTL")
						}
					}
					ip := netip.MustParseAddr("192.0.2.42")
					ask(120)
					time.Sleep(50 * time.Second)
					if hit {
						a.age = 50 * time.Second
						ask(70)
					} else {
						ask(120)
					}
					time.Sleep(69 * time.Second)
					if len(r.c.DNS.Sites(ip)) == 0 {
						t.Fatal("premature expiry")
					}
					time.Sleep(2 * time.Second)
					seen := len(r.c.DNS.Sites(ip)) != 0
					time.Sleep(50 * time.Second)
					if len(r.c.DNS.Sites(ip)) != 0 {
						t.Fatal("still present at 171")
					}
					if seen == hit {
						t.Fatalf("seen=%v at t=121 hit=%v", seen, hit)
					}
				})
			})
		}
	}
}
