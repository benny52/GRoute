//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/update"
	"golang.org/x/sys/windows"
)

// Use a real child process and a real Windows ready event. The child only
// reports startup (or exits), without loading the desktop GUI or any VPN.
func TestMain(m *testing.M) {
	if state := os.Getenv("GROUTE_UPDATER_TEST_STATE"); state != "" {
		if filepath.Base(os.Args[0]) == "GRoute.exe" {
			switch os.Args[1] {
			case "--previous":
				os.Exit(0)
			case "--update-event":
				if os.Getenv("GROUTE_UPDATER_TEST_FAIL") == "1" {
					os.Exit(12)
				}
				name, _ := windows.UTF16PtrFromString(os.Args[2])
				h, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
				if err != nil {
					os.Exit(13)
				}
				windows.SetEvent(h)
				windows.CloseHandle(h)
			}
			if err := os.WriteFile(state, []byte(strings.Join(os.Args[1:], " ")), 0600); err != nil {
				os.Exit(14)
			}
			os.Exit(0)
		}
		grouteBuild = "true"
		main()
		return
	}
	os.Exit(m.Run())
}

func TestPortableUpdateRestartsOrRollsBack(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires ordinary Windows user for portable swap")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"healthy", "rollback"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			target, stage := filepath.Join(root, "portable"), filepath.Join(root, "updates", "v0.1.9", "files")
			write := func(file string, b []byte) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			data := filepath.Join(target, "Data", "WebView2", "test")
			write(data, []byte("profile is intact"))
			old := filepath.Join(target, "GRoute.exe")
			write(old, binary)
			files := map[string]string{}
			for _, name := range update.GRouteFiles() {
				b := []byte(name)
				if name == "GRoute.exe" {
					b = append(append([]byte(nil), binary...), "updated test version"...)
				}
				write(filepath.Join(stage, name), b)
				hash := sha256.Sum256(b)
				files[name] = hex.EncodeToString(hash[:])
			}
			manifest, _ := json.Marshal(update.Manifest{Version: "v0.1.9", Files: files})
			write(filepath.Join(stage, update.ManifestName), manifest)
			state := filepath.Join(root, "startup.txt")
			env := append(os.Environ(), "GROUTE_UPDATER_TEST_STATE="+state)
			if scenario == "rollback" {
				env = append(env, "GROUTE_UPDATER_TEST_FAIL=1")
			}
			before := exec.Command(old, "--previous")
			before.Env = env
			if err := before.Run(); err != nil {
				t.Fatal(err)
			}
			name := `Local\GRouteTestReady-` + strconv.FormatInt(time.Now().UnixNano(), 10)
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, self, "--pid", strconv.Itoa(before.Process.Pid), "--staging", stage, "--target", target, "--event", name, "--from", "v0.1.8", "--resume-routing-offer")
			cmd.Env = env
			if out, err := cmd.CombinedOutput(); err != nil {
				log, _ := os.ReadFile(filepath.Join(filepath.Dir(stage), "updater.log"))
				t.Fatalf("helper %v: %s %s", err, out, log)
			}
			deadline := time.Now().Add(4 * time.Second)
			var argv []byte
			for time.Now().Before(deadline) {
				argv, _ = os.ReadFile(state)
				if len(argv) > 0 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !strings.Contains(string(argv), "--resume-routing-offer") {
				t.Fatalf("missing relaunch: %q", argv)
			}
			got, _ := update.FileSHA256(old)
			if scenario == "healthy" && (got != files["GRoute.exe"] || !strings.HasPrefix(string(argv), "--update-event")) {
				t.Fatal("new version did not run")
			}
			if scenario == "rollback" && (got == files["GRoute.exe"] || !strings.HasPrefix(string(argv), "--update-failed")) {
				t.Fatal("previous version did not run")
			}
			if b, _ := os.ReadFile(data); string(b) != "profile is intact" {
				t.Fatal("user data changed")
			}
			if _, err := os.Stat(filepath.Join(target, "Data", "Components", update.JournalName)); !os.IsNotExist(err) {
				t.Fatal("left update journal", err)
			}
		})
	}
}
