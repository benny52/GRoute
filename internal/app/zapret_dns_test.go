package app

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/dnspolicy"
	"github.com/lardan099/hyroute/internal/rules"
	"github.com/lardan099/hyroute/internal/zapret"
	"golang.org/x/net/dns/dnsmessage"
)

// Windows resolves Prober's names through Dnscache. The TCP owner exclusion
// cannot protect that shared service's DNS queries from routing rules.
func TestZapretDNSBypassesVPN(t *testing.T) {
	for _, mode := range []string{"all-traffic", "selected"} {
		for _, entry := range []string{"pick", "heal"} {
			t.Run(mode+"/"+entry, func(t *testing.T) {
				c, _ := zapFixture(t)
				cfg := rules.Config{DefaultAction: rules.Tunnel}
				if mode == "selected" {
					cfg.DefaultAction = rules.Direct
					cfg.Rules = []rules.Rule{{Name: "VPN sites", Action: rules.Tunnel, Domains: []string{"dpi-test.example", "other.example"}}}
				}
				set, err := rules.Compile(cfg)
				if err != nil {
					t.Fatal(err)
				}
				policy, err := dnspolicy.Compile(dnspolicy.Config{ByRules: true}, dnspolicy.Names{})
				if err != nil {
					t.Fatal(err)
				}
				classify := func(host string) dnspolicy.Decision {
					return policy.Classify(dnspolicy.Question{Name: host, Type: dnsmessage.TypeA},
						dnspolicy.Requester{System: true}, dnspolicy.Env{Rules: set, Transient: c.ownNames.Has})
				}
				before := classify("dpi-test.example")
				if before.Kind != dnspolicy.Resolve || before.Via != dnspolicy.ViaTunnel {
					t.Fatalf("fixture must resolve the target through VPN before the check: %+v", before)
				}
				checks := 0
				zapretCheckFunc = func(_ context.Context, slot int, urls []string) zapret.Result {
					checks++
					if entry == "heal" && slot != zapret.Live {
						t.Errorf("self-healing used slot %d", slot)
					}
					for _, raw := range urls {
						u, err := url.Parse(raw)
						if err != nil {
							t.Error(err)
							continue
						}
						if d := classify(u.Hostname()); d.Kind != dnspolicy.Pass {
							t.Errorf("DPI DNS %s intercepted: %+v", u.Hostname(), d)
						}
					}
					return zapret.Result{OK: true}
				}
				autoHeal := false
				if err := c.SaveZapret(ZapretInput{Enabled: true, Targets: []zapret.Target{zapret.Sites}, Sites: []string{"dpi-test.example"}, AutoHeal: &autoHeal}); err != nil {
					t.Fatal(err)
				}
				if entry == "pick" {
					if _, err := c.ZapretPick(); err != nil {
						t.Fatal(err)
					}
				} else {
					c.zapretCfg.Picked = map[string]zapret.Picked{"": {At: time.Now(), Methods: map[zapret.Target]string{zapret.Sites: zapret.None}}}
					c.zapretHealOnce(context.Background())
				}
				if checks == 0 {
					t.Fatal("the controller never ran the DPI check")
				}
				if d := classify("other.example"); d.Kind != dnspolicy.Resolve || d.Via != dnspolicy.ViaTunnel {
					t.Fatalf("unrelated DNS must keep its VPN route: %+v", d)
				}
			})
		}
	}
}
