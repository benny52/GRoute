package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/lardan099/hyroute/internal/app"
	"github.com/lardan099/hyroute/internal/flows"
	"github.com/lardan099/hyroute/internal/session"
	"github.com/lardan099/hyroute/internal/store"
)

func TestResumeConfirmedClientUpdateOnce(t *testing.T) {
	g := &GUI{resumeUpdate: "v0.1.9"}
	if g.ResumeAppUpdate() != "v0.1.9" || g.ResumeAppUpdate() != "" {
		t.Fatal("confirmed update was lost or replayed")
	}
}

func TestPruneClientUpdates(t *testing.T) {
	root := t.TempDir()
	path := func(v string) string { return filepath.Join(root, "updates", v) }
	for _, v := range []string{"0.1.7", "0.1.8", "0.1.9", "0.1.10", "notes"} {
		if err := os.MkdirAll(filepath.Join(path(v), "files"), 0700); err != nil {
			t.Fatal(err)
		}
		if v == "0.1.7" {
			continue
		}
		manifest := fmt.Sprintf(`{"version":%q,"files":{"GRoute.exe":"hash","groute-updater.exe":"hash"}}`, v)
		if err := os.WriteFile(filepath.Join(path(v), "files", "manifest.json"), []byte(manifest), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(path("0.1.8"), "мой файл"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	pruneClientUpdates(root, "0.1.9", false)
	if _, err := os.Stat(path("0.1.9")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("managed stage retained: %v", err)
	}
	for _, v := range []string{"0.1.7", "0.1.8", "0.1.10", "notes"} {
		if _, err := os.Stat(path(v)); err != nil {
			t.Fatalf("removed %s: %v", v, err)
		}
	}
}

func TestBetaPruneMatchesOnlyConfirmedStage(t *testing.T) {
	root := t.TempDir()
	path := func(v string) string { return filepath.Join(root, "updates", v) }
	for dir, version := range map[string]string{
		"0.1.13-beta.1":  "v0.1.13-beta.01", // not the canonical version of this stage
		"0.1.13-beta.2":  "v0.1.13-beta.2",
		"0.1.13-beta.10": "v0.1.13-beta.10",
		"0.1.13":         "v0.1.13",
	} {
		files := filepath.Join(path(dir), "files")
		if err := os.MkdirAll(files, 0700); err != nil {
			t.Fatal(err)
		}
		manifest := fmt.Sprintf(`{"version":%q,"files":{"GRoute.exe":"hash","groute-updater.exe":"hash"}}`, version)
		if err := os.WriteFile(filepath.Join(files, "manifest.json"), []byte(manifest), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pruneClientUpdates(root, "0.1.13-beta.2", false)
	if _, err := os.Stat(path("0.1.13-beta.2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("current beta stage retained")
	}
	for _, v := range []string{"0.1.13-beta.1", "0.1.13-beta.10", "0.1.13"} {
		if _, err := os.Stat(path(v)); err != nil {
			t.Fatalf("removed mismatched or newer stage %s", v)
		}
	}
}

func TestClientUpdateParentHandle(t *testing.T) {
	if out := os.Getenv("GROUTE_TEST_UPDATE_HANDLE"); out != "" {
		// Only the spawned child receives the real, inherited wait handle.
		raw, err := strconv.ParseUint(os.Args[len(os.Args)-1], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		h := windows.Handle(raw)
		defer windows.CloseHandle(h)
		result, err := windows.WaitForSingleObject(h, 0)
		if err != nil || result != uint32(windows.WAIT_TIMEOUT) {
			t.Fatalf("invalid parent handle: %d %v", result, err)
		}
		if err := os.WriteFile(out, []byte("ok"), 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "status")
	t.Setenv("GROUTE_TEST_UPDATE_HANDLE", out)
	old := portableBuild
	portableBuild = "true"
	t.Cleanup(func() { portableBuild = old })
	if err := startUpdateHelper(exe, []string{"-test.run=^TestClientUpdateParentHandle$", "--"}, false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(out); err == nil && string(b) == "ok" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("helper did not receive parent handle")
}

// testSession is a running session with no tunnels: NopSession plus a
// registry of connections.
type testSession struct{ app.NopSession }

func (testSession) Flows() *flows.Registry { return flows.NewRegistry(10) }

func testCtl(t *testing.T, start app.Starter) *app.Controller {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctl := app.New(st, start, session.Config{}, slog.LevelInfo)
	if err := ctl.Load(); err != nil {
		t.Fatal(err)
	}
	return ctl
}

// After an update with --reconnect the updater is told the new version
// works once any connect brings the filters up: when the automatic one
// failed, the user's own counts too (otherwise the updater kills the
// working version after 3 minutes and rolls it back).
func TestManualConnectReportsHealthy(t *testing.T) {
	name := fmt.Sprintf(`Local\HyRouteTest-%d`, os.Getpid())
	p, _ := windows.UTF16PtrFromString(name)
	ev, err := windows.CreateEvent(nil, 1, 0, p)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(ev)
	fail := true
	ctl := testCtl(t, func(session.Config) (app.Session, error) {
		if fail {
			return nil, errors.New("driver busy")
		}
		return testSession{}, nil
	})
	g := &GUI{ctl: ctl, updateEvent: name}
	ctl.OnChange = g.emitStatus
	g.uiUp.Store(true)

	g.reconnectAfterUpdate()
	if r, _ := windows.WaitForSingleObject(ev, 200); r == windows.WAIT_OBJECT_0 {
		t.Fatal("healthy reported after a failed connect")
	}
	fail = false
	if err := g.Connect(); err != nil {
		t.Fatal(err)
	}
	if r, _ := windows.WaitForSingleObject(ev, 10*1000); r != windows.WAIT_OBJECT_0 {
		t.Fatal("the user's connect was not reported to the updater")
	}
}

// "Позже" in the update dialog is kept when the settings page saves its
// older copy of the preferences.
func TestSavePrefsKeepsPostponedVersion(t *testing.T) {
	ctl := testCtl(t, func(session.Config) (app.Session, error) { return testSession{}, nil })
	g := &GUI{ctl: ctl}
	page := g.Prefs()
	if err := g.SkipAppVersion("v9.9.9"); err != nil {
		t.Fatal(err)
	}
	page.AutoConnect = true
	if err := g.SavePrefs(page); err != nil {
		t.Fatal(err)
	}
	if p := g.Prefs(); p.SkipVersion != "v9.9.9" || !p.AutoConnect {
		t.Fatalf("%+v", p)
	}
}
