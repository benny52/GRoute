//go:build windows

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Opt-in: runs installed Edge with a fresh profile inside the Go temporary
// directory. The proxy never dials anything. The second loopback server is a
// trap for direct browser traffic, including after the proxy disappears.
func TestSpeedWindowLocalEdge(t *testing.T) {
	if os.Getenv("GROUTE_TEST_LOCAL_EDGE") != "1" {
		t.Skip("requires an interactive desktop and Microsoft Edge")
	}
	var direct, bootstrap, loaded atomic.Bool
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { direct.Store(true); w.WriteHeader(http.StatusNoContent) }))
	defer trap.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	token, err := speedUserToken()
	if err != nil {
		t.Fatal(err)
	}
	window := &speedEdgeWindow{token: token}
	defer func() {
		if err := window.Close(); err != nil {
			t.Error(err)
		}
		if window.dir != "" {
			if _, err := os.Stat(window.dir); !os.IsNotExist(err) {
				t.Error("profile not removed")
			}
		}
	}()
	if err := window.open(ln.Addr().String(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	pid, err := windows.GetProcessId(window.process)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("isolated Edge pid %d", pid)
	type ownerKey struct{}
	srv := &http.Server{
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, ownerKey{}, window.Owns(c))
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			w.Header().Set("Cache-Control", "no-store")
			if r.Context().Value(ownerKey{}) != true || r.Method != http.MethodGet {
				w.WriteHeader(403)
				return
			}
			switch r.RequestURI {
			case "http://" + ln.Addr().String() + "/start":
				bootstrap.Store(true)
				http.Redirect(w, r, trap.URL+"/through", 302)
			case trap.URL + "/through":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				io.WriteString(w, `<!doctype html><title>GRouteLocalLoaded</title><p>Локальная проверка окна GRoute</p>
<script>
setTimeout(async()=>{
  try { await fetch('/after-stop',{cache:'no-store'}); document.title='GRouteLocalDirect' }
  catch { document.title='GRouteLocalBlocked' }
},1500)
</script>`)
				loaded.Store(true)
			default:
				w.WriteHeader(403)
			}
		}),
	}
	exited := make(chan struct{})
	go func() { defer close(exited); srv.Serve(ln) }()
	defer func() { srv.Close(); <-exited }()
	var matched windows.HWND
	enum := windows.NewCallback(func(hwnd windows.HWND, _ uintptr) uintptr {
		var id uint32
		windows.GetWindowThreadProcessId(hwnd, &id)
		if id == pid && windows.IsWindowVisible(hwnd) && strings.Contains(browserWindowTitle(hwnd), "GRouteLocalBlocked") {
			matched = hwnd
		}
		return 1
	})
	for start := time.Now(); time.Since(start) < 20*time.Second; time.Sleep(50 * time.Millisecond) {
		if direct.Load() {
			t.Fatal("Edge bypassed its proxy")
		}
		if loaded.Load() {
			srv.Close()
			windows.EnumWindows(enum, nil)
			if matched != 0 {
				break
			}
		}
		select {
		case <-window.Done():
			t.Fatalf("window closed early (bootstrap=%v, page=%v)", bootstrap.Load(), loaded.Load())
		default:
		}
	}
	if !bootstrap.Load() || !loaded.Load() || matched == 0 || direct.Load() {
		t.Fatalf("bootstrap=%v page=%v blocked=%v direct=%v", bootstrap.Load(), loaded.Load(), matched != 0, direct.Load())
	}
	const wmClose = 0x0010
	var current uint32
	if _, err := windows.GetWindowThreadProcessId(matched, &current); err != nil || current != pid {
		t.Fatal("test window changed")
	}
	if ok, _, _ := procPostMessageW.Call(uintptr(matched), wmClose, 0, 0); ok == 0 {
		t.Fatal("could not close test window")
	}
	select {
	case <-window.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Edge window close not observed")
	}
}
