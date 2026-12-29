package main

import (
	"fmt"
	"os"
	"testing"

	"github.com/lardan099/hyroute/internal/app"
	"github.com/lardan099/hyroute/internal/update"
)

func TestVersionedDownloadDuringInstall(t *testing.T) {
	g := &GUI{ctl: &app.Controller{}}
	g.updating.Store(true)
	for _, download := range []func() error{
		g.DownloadAppUpdate,
		func() error { return g.DownloadAppVersion("0.1.10") },
	} {
		if err := download(); err != errUpdateBusy || !g.updating.Load() {
			t.Fatalf("download was not rejected by the installation lock: %v", err)
		}
	}
}

// Exercise the real GRoute helper under the test process's elevation level.
// A plain user mutex is intentionally ignored by the legacy global updater.
func TestUpdaterRunning(t *testing.T) {
	platform, exe, helper, mutex := update.Platform, update.MainExe, update.UpdaterExe, update.UpdaterMutex
	t.Cleanup(func() {
		update.Platform, update.MainExe, update.UpdaterExe, update.UpdaterMutex = platform, exe, helper, mutex
	})
	update.UseGRoute()
	update.UpdaterMutex += fmt.Sprintf("-test-%d", os.Getpid())
	if updaterRunning() {
		t.Fatal("test mutex already exists")
	}
	release, other, err := update.HoldUpdaterMutex()
	if err != nil || other {
		t.Fatalf("acquire updater mutex: other=%v, err=%v", other, err)
	}
	running := updaterRunning()
	release()
	if !running {
		t.Fatal("the updater's mutex is not seen")
	}
	if updaterRunning() {
		t.Fatal("seen after it was released")
	}
	g := &GUI{}
	g.updating.Store(true)
	if err := g.ApplyAppUpdate(); err == nil {
		t.Fatal("a second update while the first one runs")
	}
}
