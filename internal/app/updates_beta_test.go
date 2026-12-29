package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/release"
	"github.com/lardan099/hyroute/internal/update"
)

func TestBetaSwitchInvalidatesOffer(t *testing.T) {
	c, _ := newCtl(t)
	c.Version = "0.1.12"
	c.Updater = &Updater{Repo: update.GRouteRepo, UserStage: true, Dir: t.TempDir()}
	p := c.Prefs()
	if c.channel() != "stable" {
		t.Fatal("beta by default")
	}
	p.UpdateChannel = "beta"
	if err := c.SavePrefs(p); err != nil {
		t.Fatal(err)
	}
	saved, err := c.Store.LoadPrefs()
	if err != nil || saved.UpdateChannel != "beta" {
		t.Fatalf("channel was not saved: %v", err)
	}
	const offer = "0.1.13-beta.1"
	c.Updater.state.App = &update.Available{Version: offer}
	c.Updater.state.AppStage = "ready"
	c.Updater.state.staging = "old"
	launches := 0
	launch := func() error { launches++; return nil }
	if c.LaunchReadyUpdate("other", offer, launch) == nil || c.LaunchReadyUpdate("old", "0.1.13-beta.2", launch) == nil || launches != 0 {
		t.Fatal("started a different package after confirmation")
	}
	if err := c.LaunchReadyUpdate("old", offer, launch); err != nil || launches != 1 {
		t.Fatalf("confirmed handoff failed: %v, %d launches", err, launches)
	}
	p.UpdateChannel = "stable"
	if err := c.SavePrefs(p); err != nil {
		t.Fatal(err)
	}
	if got := c.Updates(); got.App != nil || got.AppStage != "" {
		t.Fatal("beta is still offered after opting out")
	}
	if err := c.DownloadAppVersion("0.1.13-beta.1"); err == nil {
		t.Fatal("stale confirmation accepted")
	}
	if _, _, err := c.ReadyUpdate(); err == nil {
		t.Fatal("stale beta still ready")
	}
	if err := c.LaunchReadyUpdate("old", offer, launch); err == nil || launches != 1 {
		t.Fatal("stale handoff accepted")
	}
	p.UpdateChannel = "dev"
	if err := c.SavePrefs(p); err == nil {
		t.Fatal("accepted invalid channel")
	}
}

func TestBetaReplacementInvalidatesStage(t *testing.T) {
	c, _ := newCtl(t)
	c.Version = "0.1.12"
	var changed atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/releases") {
			digit := "3"
			if changed.Load() {
				digit = "4"
			}
			json.NewEncoder(w).Encode([]release.Release{{Tag: "v0.1.13-beta.1", Prerelease: true, Assets: []release.Asset{{Name: update.GRouteZipName, URL: "http://" + r.Host + "/download", Digest: "sha256:" + strings.Repeat(digit, 64)}}}})
		} else {
			json.NewEncoder(w).Encode(map[string]string{"status": "identical"})
		}
	}))
	defer s.Close()
	c.Updater = &Updater{Repo: update.GRouteRepo, Client: &release.Client{API: s.URL, HTTP: s.Client()}, UserStage: true, Dir: t.TempDir()}
	p := c.Prefs()
	p.UpdateChannel = "beta"
	if err := c.SavePrefs(p); err != nil {
		t.Fatal(err)
	}
	if state := c.CheckUpdates(); state.App == nil {
		t.Fatal(state.AppError)
	}
	c.Updater.state.AppStage = "ready"
	c.Updater.state.staging = "old"
	if st := c.CheckUpdates(); st.AppStage != "ready" {
		t.Fatal("discarded unchanged package")
	}
	changed.Store(true)
	if st := c.CheckUpdates(); st.App == nil || st.AppStage != "" || st.staging != "" {
		t.Fatal("different package still ready")
	}
}

func TestBetaOptOutCancelsDownload(t *testing.T) {
	c, _ := newCtl(t)
	c.Version = "0.1.12"
	started, stop := make(chan struct{}), make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases"):
			json.NewEncoder(w).Encode([]release.Release{{Tag: "v0.1.13-beta.1", Prerelease: true, Assets: []release.Asset{{Name: update.GRouteZipName, URL: "http://" + r.Host + "/download", Digest: "sha256:" + strings.Repeat("3", 64)}}}})
		case strings.Contains(r.URL.Path, "/compare/dev..."):
			json.NewEncoder(w).Encode(map[string]string{"status": "behind"})
		case r.URL.Path == "/download":
			close(started)
			select {
			case <-r.Context().Done():
			case <-stop:
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	defer close(stop)
	c.Updater = &Updater{Repo: update.GRouteRepo, Client: &release.Client{API: s.URL, HTTP: s.Client()}, UserStage: true, Dir: t.TempDir()}
	p := c.Prefs()
	p.UpdateChannel = "beta"
	if err := c.SavePrefs(p); err != nil {
		t.Fatal(err)
	}
	st := c.CheckUpdates()
	if st.App == nil {
		t.Fatalf("no beta: %s", st.AppError)
	}
	done := make(chan error, 1)
	go func() { done <- c.DownloadAppVersion(st.App.Version) }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("no download: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no request")
	}
	p.UpdateChannel = "stable"
	if err := c.SavePrefs(p); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled beta accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("beta download still running")
	}
	if st := c.Updates(); st.App != nil || st.AppStage != "" || st.AppError != "" {
		t.Fatal("stale download state after opt-out")
	}
}

func TestBetaOptOutDuringCheck(t *testing.T) {
	c, _ := newCtl(t)
	c.Version = "0.1.12"
	entered, done := make(chan struct{}), make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/releases") {
			close(entered)
			<-done
			json.NewEncoder(w).Encode([]release.Release{{Tag: "v0.1.13-beta.1", Prerelease: true, Assets: []release.Asset{{Name: update.GRouteZipName, URL: "https://example.invalid/a.zip", Digest: "sha256:" + strings.Repeat("3", 64)}}}})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "behind"})
	}))
	defer s.Close()
	c.Updater = &Updater{Repo: update.GRouteRepo, Client: &release.Client{API: s.URL, HTTP: s.Client()}}
	p := c.Prefs()
	p.UpdateChannel = "beta"
	if err := c.SavePrefs(p); err != nil {
		t.Fatal(err)
	}
	result := make(chan UpdatesState, 1)
	go func() { result <- c.CheckUpdates() }()
	<-entered
	p.UpdateChannel = "stable"
	err := c.SavePrefs(p)
	close(done)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-result; got.App != nil || got.Checking {
		t.Fatal("late beta offer was published")
	}
}
