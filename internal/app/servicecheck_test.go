package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/hysteria"
	"github.com/lardan099/hyroute/internal/socks5"
	"github.com/lardan099/hyroute/internal/tunnels"
)

func TestServiceClassification(t *testing.T) {
	for _, tc := range []struct {
		id                 string
		code               int
		page, want, region string
	}{
		{"youtube", 200, "<title>YouTube</title><script>data={\"GL\":\"DE\"}</script>", "available", "DE"},
		{"youtube", 200, "YouTube is not available in your country", "restricted", ""},
		{"chatgpt", 403, "{\"error\":{\"code\":\"unsupported_country_region_territory\"}}", "restricted", ""},
		{"chatgpt", 403, "Just a moment...", "unknown", ""},
		{"claude", 200, "<html><title>Just a moment...</title>claude.ai</html>", "unknown", ""},
		{"gemini", 429, "Gemini", "unknown", ""},
		{"netflix", 451, "", "restricted", ""},
		{"netflix", 200, "<title>Netflix</title>", "available", ""},
		{"netflix", 200, "<title>Netflix</title><body><script src='x'></script>Not available in <b>your country</b></body>", "restricted", ""},
		{"spotify", 200, "<title>Spotify</title><body><!-- not available in your country --><span title='not available in your region'>Hello</span></body>", "available", ""},
		{"spotify", 200, "<title>Spotify</title><script>not available in your region</script>", "available", ""},
		{"gemini", 200, "<title>Sign in to Gemini</title>", "unknown", ""},
		{"spotify", 502, "Spotify", "failed", ""},
		{"spotify", 200, "<title>WiFi login</title>", "unknown", ""},
		{"tiktok", 200, "<title>TikTok</title>", "available", ""},
		{"disney", 200, "<title>Disney+</title>", "available", ""},
	} {
		got := classifyService(tc.id, tc.code, http.Header{}, tc.page)
		if got.State != tc.want || got.Region != tc.region || got.Detail == "" {
			t.Errorf("%s %d: %+v", tc.id, tc.code, got)
		}
	}
}

func TestServiceRedirectsStayOnTarget(t *testing.T) {
	origin, _ := url.Parse("https://www.netflix.com/")
	for _, dest := range []string{"http://www.netflix.com/", "https://www.netflix.com:9443/", "https://127.0.0.1/", "https://www.netflix.com.other.invalid/", "https://user@www.netflix.com/"} {
		u, _ := url.Parse(dest)
		if err := serviceRedirect(&http.Request{URL: u}, []*http.Request{{URL: origin}}); !errors.Is(err, http.ErrUseLastResponse) {
			t.Errorf("redirect allowed: %s", dest)
		}
	}
}

type serviceStub struct {
	stubRunner
	dials chan socks5.Addr
	stop  atomic.Bool
	block bool
}

func (s *serviceStub) Stop() { s.stop.Store(true) }
func (s *serviceStub) Dial(ctx context.Context, dst socks5.Addr) (net.Conn, error) {
	s.dials <- dst
	if s.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return nil, errors.New("sensitive test detail")
}

func TestServiceChecksThroughChosenProfile(t *testing.T) {
	c, _ := newCtl(t)
	profiles, err := c.ImportURIs(link + "\n" + strings.ReplaceAll(link, "example.com", "second.invalid"))
	if err != nil || len(profiles.Added) != 2 {
		t.Fatalf("test profiles: %v", err)
	}
	chosen := profiles.Added[1].ID
	var checks ServiceChecks
	if len(checks.State(c).Items) != 8 {
		t.Fatal("missing service list")
	}
	if err := checks.Start(context.Background(), c, chosen, "https://outside.invalid/"); err == nil {
		t.Fatal("arbitrary URL accepted")
	}
	for _, one := range []bool{false, true} {
		r := &serviceStub{dials: make(chan socks5.Addr, 24), block: one}
		c.Runners = func(p hysteria.Profile, _ tunnels.Hooks) tunnels.Runner {
			if p.ID != chosen {
				t.Error("wrong profile")
			}
			return r
		}
		c.checkMgr = nil
		id := ""
		if one {
			id = "chatgpt"
		}
		if err := checks.Start(context.Background(), c, chosen, id); err != nil {
			t.Fatal(err)
		}
		if one {
			select {
			case dst := <-r.dials:
				if dst.Host != "chatgpt.com" || dst.Port != 443 {
					t.Fatalf("target: %v", dst)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("missing request")
			}
			if err := checks.Start(context.Background(), c, chosen, ""); err == nil {
				t.Fatal("overlapping runs")
			}
			checks.Stop()
		}
		until := time.Now().Add(4 * time.Second)
		for checks.State(c).Running && time.Now().Before(until) {
			time.Sleep(10 * time.Millisecond)
		}
		state := checks.State(c)
		if state.Running || state.ProfileID != chosen || !r.stop.Load() {
			t.Fatal("did not release selected endpoint")
		}
		if !one && len(r.dials) != 8 {
			t.Fatalf("wrong number of service dials: %d", len(r.dials))
		}
		for _, item := range state.Items {
			want := "failed"
			if one && item.ID == id {
				want = "cancelled"
			}
			if item.State != want || strings.Contains(item.Detail, "sensitive") {
				t.Errorf("unexpected result %+v", item)
			}
		}
	}
	c.mu.Lock()
	c.profiles.Find(chosen).Name = "new name"
	c.mu.Unlock()
	if checks.State(c).Items[0].State != "cancelled" {
		t.Fatal("rename lost current target results")
	}
	c.mu.Lock()
	c.profiles.Find(chosen).Host = "replaced.invalid"
	c.mu.Unlock()
	for _, item := range checks.State(c).Items {
		if item.State != "idle" || item.Detail != "" {
			t.Fatal("kept a result for a changed endpoint")
		}
	}
}
