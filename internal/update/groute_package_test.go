package update

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGRouteSwapIncludesBrowserAndKeepsData(t *testing.T) {
	oldPlatform, oldMain, oldUpdater, oldMutex := Platform, MainExe, UpdaterExe, UpdaterMutex
	UseGRoute()
	t.Cleanup(func() { Platform, MainExe, UpdaterExe, UpdaterMutex = oldPlatform, oldMain, oldUpdater, oldMutex })
	files := map[string]string{}
	for _, name := range grouteFiles {
		files[name] = "updated " + name
	}
	const nested = "browser/extension/popup.js"
	files[nested] = "updated JS"
	parent := t.TempDir()
	target, stage := filepath.Join(parent, "target"), filepath.Join(parent, "staged")
	save := func(name, stringValue string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(stringValue), 0600); err != nil {
			t.Fatal(err)
		}
	}
	z := filepath.Join(parent, "release.zip")
	if err := os.WriteFile(z, buildZip(t, "v0.1.9", files, nil), 0600); err != nil {
		t.Fatal(err)
	}
	if err := extract(z, stage); err != nil {
		t.Fatal(err)
	}
	save(filepath.Join(target, nested), "original JS")
	save(filepath.Join(target, MainExe), "previous EXE")
	userFile := filepath.Join(target, "Data", "WebView2", "control")
	save(userFile, "private")
	jp := filepath.Join(parent, "journal")
	sw, err := ApplyJournaled(stage, target, "", jp, "0.1.8", "v0.1.9", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(target, nested)); got != "updated JS" {
		t.Fatal(got)
	}
	if _, err := Recover(jp); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(target, nested)) != "original JS" || read(t, filepath.Join(target, MainExe)) != "previous EXE" || read(t, userFile) != "private" {
		t.Fatal("rollback corrupted the installation")
	}
	sw, err = ApplyJournaled(stage, target, "", jp, "0.1.8", "v0.1.9", false)
	if err != nil {
		t.Fatal(err)
	}
	sw.Commit()
	if read(t, filepath.Join(target, UpdaterExe)) != files[UpdaterExe] || read(t, userFile) != "private" {
		t.Fatal("update corrupted user data or skipped helper")
	}
	receipt := filepath.Join(target, grouteInstallReceipt)
	save(receipt, "previous inventory")
	if _, err := ApplyInstalledGRoute(stage, target, jp, "v0.1.8", false); err != nil {
		t.Fatal(err)
	}
	if got := read(t, receipt); got == "previous inventory" || got == "<missing>" {
		t.Fatal("receipt did not follow new program files")
	}
	if _, err := Recover(jp); err != nil {
		t.Fatal(err)
	}
	if read(t, receipt) != "previous inventory" {
		t.Fatal("previous inventory was not restored")
	}
	for _, name := range []string{"Data/settings.json", "browser/../Data/settings.json", "browser/extension/NUL.js", "browser/Extension/popup.js", "browser/extension/file:alternate.js", "arbitrary.exe"} {
		if allowedPackageFile(name) {
			t.Errorf("accepted unexpected file %q", name)
		}
	}
}
