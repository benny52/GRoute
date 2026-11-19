package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/geodata/geodatatest"
	"github.com/lardan099/hyroute/internal/rules"
)

func TestWizardGeoUsesOnlyActiveEnabledLists(t *testing.T) {
	c, _ := newCtl(t)
	inactive := rules.Config{DefaultAction: rules.Direct, Rules: []rules.Rule{rsRule("IP", "geoip:test", rules.Block, "")}}
	rsCreate(t, c, RulesetInput{Name: "Запасной профиль", Config: &inactive})
	st := c.Settings()
	off := false
	st.Rules = []rules.Rule{
		{Name: "Прямой маршрут", Action: rules.Direct, Domains: []string{"10.0.0.0/8", "GeoIP: private", "one.example"}},
		{Name: "Выключено", Enabled: &off, Action: rules.Block, Domains: []string{"geoip:disabled"}},
	}
	if _, err := c.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	c.geo.up.Download = func(context.Context, string, int) (*http.Response, error) {
		t.Fatal("unexpected network request without geo dependencies")
		return nil, nil
	}
	p, err := c.WizardGeoPlan()
	if err != nil || len(p.Files)+len(p.Used)+len(p.Warnings) != 0 {
		t.Fatalf("empty selection: %+v %v", p, err)
	}
	if err := c.PrepareWizardGeo(context.Background()); err != nil {
		t.Fatal(err)
	}
	geoRules(t, c, "geosite:demo", "geosite:DEMO", "geoip:private")
	p, err = c.WizardGeoPlan()
	if err != nil || !slices.Equal(p.Files, []string{"geosite.dat"}) || !slices.Equal(p.Used, []string{"geosite:demo"}) {
		t.Fatalf("selected lists: %+v %v", p, err)
	}
}

func TestWizardGeoPreparesAndRetriesSelectedFiles(t *testing.T) {
	c, _ := newCtl(t)
	const prefix = "https://test.example/"
	must(t, c.SetGeoPrefs("custom", prefix+"geosite.dat", prefix+"geoip.dat", true, 12))
	dir := t.TempDir()
	must(t, geodatatest.WriteSite(dir, map[string][]string{"demo": {"domain:one.example"}}))
	must(t, geodatatest.WriteIP(dir, map[string][]string{"demo": {"192.0.2.0/24"}}))
	calls := map[string]int{}
	failIP := true
	c.geo.up.Download = func(_ context.Context, raw string, _ int) (*http.Response, error) {
		filename := strings.TrimPrefix(raw, prefix)
		base := strings.TrimSuffix(filename, ".sha256sum")
		calls[base]++
		if base == "geoip.dat" && failIP {
			return nil, fmt.Errorf("artificial failure")
		}
		data, err := os.ReadFile(filepath.Join(dir, base))
		if err != nil {
			return nil, err
		}
		if base != filename {
			data = []byte(fmt.Sprintf("%x", sha256.Sum256(data)))
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
	}
	geoRules(t, c, "geoip:demo", "geosite:demo")
	assertRoutes := func(site, ip bool) {
		t.Helper()
		web := rules.Subject{Proto: 6, Dst: netip.MustParseAddrPort("198.51.100.1:443")}
		host := rules.Subject{Proto: 6, Dst: netip.MustParseAddrPort("192.0.2.1:443")}
		siteResult := c.set.EvaluateDomain(web, "one.example", rules.SrcSNI)
		ipResult := c.set.EvaluateNoDomain(host)
		if (siteResult.Rule == "Списки") != site || (ipResult.Rule == "Списки") != ip {
			t.Fatalf("selected rule: domain=%+v, IP=%+v; want matched=%v,%v", siteResult, ipResult, site, ip)
		}
	}
	assertRoutes(false, false)
	if err := c.PrepareWizardGeo(context.Background()); err == nil {
		t.Fatal("missing partial failure")
	}
	assertRoutes(true, false)
	p, err := c.WizardGeoPlan()
	if err != nil || !slices.Equal(p.Files, []string{"geoip.dat"}) || len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "geoip:demo") {
		t.Fatalf("partial update: %+v %v", p, err)
	}
	failIP = false
	siteCalls := calls["geosite.dat"]
	must(t, c.PrepareWizardGeo(context.Background()))
	assertRoutes(true, true)
	p, err = c.WizardGeoPlan()
	if err != nil || len(p.Files)+len(p.Warnings) != 0 || calls["geosite.dat"] != siteCalls || len(c.GeoInfo().Warnings) != 0 {
		t.Fatalf("retry: %+v, %v, requests=%v", p, err, calls)
	}
	before := calls["geoip.dat"]
	must(t, c.PrepareWizardGeo(context.Background()))
	if calls["geosite.dat"] != siteCalls || calls["geoip.dat"] != before {
		t.Fatal("fresh databases requested again")
	}
	// A previously checked IP file must not inherit today's successful
	// geosite check. A failed refresh still leaves the old lists usable.
	stale := c.geo.up.State()
	stale.IP.Checked = time.Now().Add(-13 * time.Hour)
	geoWriteState(t, c, stale)
	if _, due := c.geoDue(); !due {
		t.Fatal("a selective wizard check postponed an unrelated scheduled IP update")
	}
	failIP = true
	if err := c.PrepareWizardGeo(context.Background()); err == nil {
		t.Fatal("stale IP file not checked")
	}
	p, err = c.WizardGeoPlan()
	if err != nil || !slices.Equal(p.Files, []string{"geoip.dat"}) || len(p.Warnings) != 0 || calls["geosite.dat"] != siteCalls {
		t.Fatalf("stale file and still-working lists: %+v %v", p, err)
	}
	failIP = false
	// An undeclared category in a valid database must not trigger a download loop.
	geoRules(t, c, "geosite:unknown")
	p, err = c.WizardGeoPlan()
	if err != nil || len(p.Files) != 0 || len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "geosite:unknown") {
		t.Fatalf("unavailable category: %+v %v", p, err)
	}
	// The new file has exactly the same size. A valid recent timestamp
	// in geo.json alone must not prevent recovery.
	geoRules(t, c, "geosite:demo")
	path := filepath.Join(c.geo.db.Dir, "geosite.dat")
	old, err := os.ReadFile(path)
	must(t, err)
	old[len(old)-1] ^= 1
	must(t, os.WriteFile(path, old, 0600))
	p, err = c.WizardGeoPlan()
	if err != nil || !slices.Equal(p.Files, []string{"geosite.dat"}) {
		t.Fatalf("damaged file: %+v %v", p, err)
	}
	must(t, c.PrepareWizardGeo(context.Background()))

	st := c.geo.up.State()
	st.Site.URL = "https://old.example/geosite.dat"
	st.Site.HeldFor = prefix + "geosite.dat"
	st.Site.RolledBackFrom = "newer"
	st.Checked = time.Now()
	geoWriteState(t, c, st)
	p, err = c.WizardGeoPlan()
	if err != nil || len(p.Files) != 0 {
		t.Fatalf("rollback lost: %+v %v", p, err)
	}
	must(t, c.SetGeoPrefs("custom", "", "https://fresh.example/geoip.dat", true, 12))
	p, err = c.WizardGeoPlan()
	if err != nil || len(p.Warnings) == 0 || !strings.Contains(strings.Join(p.Warnings, " "), "geosite.dat") {
		t.Fatalf("missing source URL: %+v %v", p, err)
	}
}

func TestWizardGeoWaitsForActiveUpdate(t *testing.T) {
	c, _ := newCtl(t)
	const ip = "https://test.example/geoip.dat"
	must(t, c.SetGeoPrefs("custom", "", ip, true, 12))
	geoRules(t, c, "geoip:demo")
	dir := t.TempDir()
	must(t, geodatatest.WriteIP(dir, map[string][]string{"demo": {"192.0.2.0/24"}}))
	b, err := os.ReadFile(filepath.Join(dir, "geoip.dat"))
	must(t, err)
	started, resume := make(chan struct{}), make(chan struct{})
	var opened bool
	c.geo.up.Download = func(_ context.Context, raw string, _ int) (*http.Response, error) {
		data := b
		switch raw {
		case ip + ".sha256sum":
			data = []byte(fmt.Sprintf("%x", sha256.Sum256(b)))
		case ip:
			if opened {
				t.Error("duplicate file download")
				return nil, fmt.Errorf("duplicate")
			}
			opened = true
			close(started)
			<-resume
		default:
			return nil, fmt.Errorf("unexpected URL")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
	}
	done := make(chan error, 2)
	go func() { _, err := c.UpdateGeo(context.Background(), false); done <- err }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("update ended early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no request")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.PrepareWizardGeo(ctx); err != context.Canceled {
		close(resume)
		t.Fatalf("cancelled waiter: %v", err)
	}
	go func() { done <- c.PrepareWizardGeo(context.Background()) }()
	close(resume)
	for range 2 {
		select {
		case err := <-done:
			must(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("update did not finish")
		}
	}
}
