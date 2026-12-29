package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/hysteria"
	"github.com/lardan099/hyroute/internal/socks5"
	"github.com/lardan099/hyroute/internal/tunnels"
)

type speedRunner struct {
	stubRunner
	failed, stopped atomic.Bool
	dials           chan socks5.Addr
}

func (r *speedRunner) Stop() { r.stopped.Store(true) }
func (r *speedRunner) Status() hysteria.Status {
	if r.failed.Load() {
		return hysteria.Status{State: hysteria.Failed, Message: "private diagnostic"}
	}
	return hysteria.Status{State: hysteria.Connected}
}
func (r *speedRunner) Dial(ctx context.Context, dst socks5.Addr) (net.Conn, error) {
	r.dials <- dst
	if dst.Host == "down.ooklaserver.net" {
		return nil, errors.New("private diagnostic")
	}
	a, b := net.Pipe()
	go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
	return a, nil
}

type fakeSpeedWindow struct {
	done         chan struct{}
	closed, deny atomic.Bool
	addr         string
}

func (w *fakeSpeedWindow) Owns(net.Conn) bool    { return !w.deny.Load() }
func (w *fakeSpeedWindow) Done() <-chan struct{} { return w.done }
func (w *fakeSpeedWindow) Close() error          { w.closed.Store(true); return nil }

func speedFixture(t *testing.T) (*Controller, string, *speedRunner) {
	t.Helper()
	c, _ := newCtl(t)
	x, err := c.ImportURIs("hy2://test@main.invalid:443\nhy2://test@chosen.invalid:443")
	if err != nil || len(x.Added) != 2 {
		t.Fatal(err)
	}
	id := x.Added[1].ID
	r := &speedRunner{dials: make(chan socks5.Addr, 12)}
	c.Runners = func(p hysteria.Profile, _ tunnels.Hooks) tunnels.Runner {
		if p.ID != id {
			t.Errorf("wrong profile: %q", p.ID)
		}
		return r
	}
	return c, id, r
}

func startSpeed(t *testing.T, life context.Context, c *Controller, id, provider string) (*SpeedTest, *fakeSpeedWindow) {
	t.Helper()
	var s SpeedTest
	opened := make(chan *fakeSpeedWindow, 1)
	err := s.Start(life, c, id, provider, func(addr string) (SpeedWindow, error) {
		w := &fakeSpeedWindow{done: make(chan struct{}), addr: addr}
		opened <- w
		return w, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	select {
	case w := <-opened:
		return &s, w
	case <-time.After(3 * time.Second):
		t.Fatalf("window not opened: %+v", s.State())
		return nil, nil
	}
}

func (w *fakeSpeedWindow) request(t *testing.T, line string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", w.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: %s\r\n\r\n", line, w.addr)
	b := bufio.NewReader(c)
	resp, err := http.ReadResponse(b, nil)
	if err != nil {
		t.Fatalf("%v: %s", err, line)
	}
	return c, b, resp
}

func TestSpeedTestIsolatedTunnel(t *testing.T) {
	c, id, r := speedFixture(t)
	s, w := startSpeed(t, t.Context(), c, id, "speedtest")
	if state := s.State(); !state.Running || state.ProfileID != id || state.Provider != "speedtest" {
		t.Fatal(state)
	}
	if err := s.Start(t.Context(), c, id, "yandex", nil); err == nil {
		t.Fatal("second window accepted")
	}
	for _, line := range []string{"GET /start", "GET http://example.invalid/", "CONNECT www.speedtest.net:443"} {
		_, _, resp := w.request(t, line)
		if resp.StatusCode != 403 {
			t.Fatalf("before proxy verification: %s", resp.Status)
		}
	}
	_, _, resp := w.request(t, "GET http://"+w.addr+"/start")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "https://www.speedtest.net/" {
		t.Fatal(resp.Status, resp.Header)
	}
	for _, addr := range []string{"127.0.0.1:443", "[::1]:443", "speedtest.net.invalid:443", "notspeedtest.net:443", "ya.ru:443", "www.speedtest.net:22"} {
		_, _, resp := w.request(t, "CONNECT "+addr)
		if resp.StatusCode != 403 {
			t.Fatal("arbitrary connection allowed", addr)
		}
	}
	_, _, resp = w.request(t, "CONNECT down.ooklaserver.net:8080")
	if resp.StatusCode != 502 {
		t.Fatal("failed tunnel accepted", resp.Status)
	}
	conn, reader, resp := w.request(t, "CONNECT www.speedtest.net:443")
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	if len(r.dials) != 2 || (<-r.dials).String() != "down.ooklaserver.net:8080" || (<-r.dials).String() != "www.speedtest.net:443" {
		t.Fatal("unexpected destinations")
	}
	io.WriteString(conn, "echo\n")
	if got, err := reader.ReadString('\n'); err != nil || got != "echo\n" {
		t.Fatal(got, err)
	}
	s.Stop()
	if _, err := reader.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("connection not closed", err)
	}
	if !r.stopped.Load() || !w.closed.Load() || s.State().Running || s.State().Error != "" {
		t.Fatal("not stopped", s.State())
	}
	if next, err := net.DialTimeout("tcp4", w.addr, time.Second); err == nil {
		next.Close()
		t.Fatal("listener survived stop")
	}
}

func TestSpeedTestOwnershipAndConcurrentStop(t *testing.T) {
	c, id, r := speedFixture(t)
	life, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, w := startSpeed(t, life, c, id, "yandex")
	w.deny.Store(true)
	client, err := net.DialTimeout("tcp4", w.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(client, "GET http://%s/start HTTP/1.1\r\nHost: %s\r\n\r\n", w.addr, w.addr)
	if _, err := client.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unrelated connection not rejected: %v", err)
	}
	w.deny.Store(false)
	w.request(t, "GET http://"+w.addr+"/start")
	var wg sync.WaitGroup
	wg.Go(s.Stop)
	wg.Go(s.Stop)
	wg.Go(cancel)
	wg.Go(func() { close(w.done) })
	wg.Wait()
	if s.State().Running || !r.stopped.Load() || !w.closed.Load() {
		t.Fatal("cleanup not complete after Stop")
	}
}

func TestSpeedTestEarlyWindowExit(t *testing.T) {
	c, id, r := speedFixture(t)
	s, w := startSpeed(t, t.Context(), c, id, "yandex")
	close(w.done)
	if state := awaitSpeedStop(t, s); state.Error == "" || !r.stopped.Load() {
		t.Fatal("silent startup failure", state)
	}
}

func awaitSpeedStop(t *testing.T, s *SpeedTest) SpeedTestState {
	t.Helper()
	timeout := time.Now().Add(3 * time.Second)
	for s.State().Running && time.Now().Before(timeout) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.State().Running {
		t.Fatal("speed test did not stop")
	}
	return s.State()
}

func TestSpeedTestLifetime(t *testing.T) {
	for _, reason := range []string{"window", "shutdown", "failure", "retired"} {
		t.Run(reason, func(t *testing.T) {
			c, id, r := speedFixture(t)
			life, cancel := context.WithCancel(t.Context())
			defer cancel()
			s, w := startSpeed(t, life, c, id, "yandex")
			_, _, resp := w.request(t, "GET http://"+w.addr+"/start")
			if resp.Header.Get("Location") != "https://yandex.ru/internet/" {
				t.Fatal(resp.Header)
			}
			switch reason {
			case "window":
				close(w.done)
			case "shutdown":
				cancel()
			case "failure":
				r.failed.Store(true)
			case "retired":
				c.checkMgr.StopAll()
			}
			state := awaitSpeedStop(t, s)
			wantError := reason == "failure" || reason == "retired"
			if (state.Error != "") != wantError || strings.Contains(state.Error, "private") || !r.stopped.Load() || !w.closed.Load() {
				t.Fatal(state)
			}
		})
	}
}

func TestSpeedTestRejectsUnknownAndUnavailable(t *testing.T) {
	c, id, r := speedFixture(t)
	var s SpeedTest
	defer s.Stop()
	for _, args := range [][2]string{{"missing", "yandex"}, {id, "https://other.invalid/"}, {id, ""}} {
		if s.Start(t.Context(), c, args[0], args[1], nil) == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	r.failed.Store(true)
	err := s.Start(t.Context(), c, id, "yandex", func(string) (SpeedWindow, error) {
		t.Error("opened on failed server")
		return nil, errors.New("unexpected")
	})
	if err != nil {
		t.Fatal(err)
	}
	state := awaitSpeedStop(t, &s)
	if state.Error == "" || strings.Contains(state.Error, "private") || !r.stopped.Load() {
		t.Fatal(state)
	}
}
