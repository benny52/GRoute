//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/lardan099/hyroute/internal/app"
)

func TestSpeedWindowBridge(t *testing.T) {
	g := &GUI{ctl: &app.Controller{}, life: t.Context()}
	if _, err := g.dispatch("StartSpeedTest", []json.RawMessage{[]byte(`"id"`), []byte(`"https://other.invalid"`)}); err == nil || strings.Contains(err.Error(), "нет такого вызова") {
		t.Fatalf("invalid provider: %v", err)
	}
	if _, err := g.dispatch("StopSpeedTest", nil); err != nil {
		t.Fatal(err)
	}
	state, err := g.dispatch("SpeedTestState", nil)
	if err != nil || state != (app.SpeedTestState{}) {
		t.Fatal(state, err)
	}
}

func TestSpeedWindowArgs(t *testing.T) {
	args := speedEdgeArgs("127.0.0.1:32100", `C:\Temporary data\GRoute-Speed-1`)
	for _, want := range []string{"--app=http://127.0.0.1:32100/start", "--proxy-server=http://127.0.0.1:32100", "--proxy-bypass-list=<-loopback>", `--user-data-dir=C:\Temporary data\GRoute-Speed-1`, "--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--deny-permission-prompts", "--disable-extensions"} {
		if !slices.Contains(args, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, arg := range args {
		if strings.Contains(arg, "direct://") || strings.Contains(arg, "https://") || strings.Contains(arg, "--no-sandbox") {
			t.Errorf("unexpected browser option: %q", arg)
		}
	}
}

// The helper only connects back to the test's own loopback listener. It
// deliberately stays alive until the browser job is closed.
func TestSpeedProcessHelper(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--speed-child" {
		return
	}
	addr := os.Args[len(os.Args)-1]
	if !strings.HasPrefix(addr, "127.0.0.1:") || windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("unexpected helper environment")
	}
	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "OK")
	io.Copy(io.Discard, c)
}

func TestSpeedWindowOwnerAndExit(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(8 * time.Second))
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	token, err := speedUserToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	proc, err := startSpeedProcess(token, exe, []string{"-test.run=^TestSpeedProcessHelper$", "--", "--speed-child", ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if proc != nil {
			proc.Close()
		}
	}()
	child, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	child.SetDeadline(time.Now().Add(3 * time.Second))
	var hello [2]byte
	if _, err := io.ReadFull(child, hello[:]); err != nil || string(hello[:]) != "OK" || !proc.Owns(child) {
		t.Fatalf("browser job not recognized: %v", err)
	}
	unrelated, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer unrelated.Close()
	foreign, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	if proc.Owns(foreign) {
		t.Fatal("unrelated process accepted")
	}
	err = proc.Close()
	proc = nil
	if err != nil {
		t.Fatal(err)
	}
	if _, err = child.Read(hello[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("browser did not stop: %v", err)
	}
}
