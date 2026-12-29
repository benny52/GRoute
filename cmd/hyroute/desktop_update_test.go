//go:build windows || darwin

package main

import (
	"errors"
	"sync"
	"testing"

	"github.com/lardan099/hyroute/internal/app"
)

func TestUpdateExclusiveUntilExit(t *testing.T) {
	g := &GUI{ctl: &app.Controller{}}
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- g.runAppUpdate(true, func() error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started
	check := func() {
		t.Helper()
		if g.ApplyAppUpdate() != errUpdateBusy || g.DownloadAppUpdate() != errUpdateBusy {
			t.Error("overlapping operation entered the installer")
		}
	}
	check()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	check()

	retry := &GUI{}
	failed := errors.New("preparation failed")
	if err := retry.runAppUpdate(true, func() error { return failed }); err != failed || retry.updating.Load() {
		t.Fatal("failed preparation must allow retry")
	}
	if err := retry.runAppUpdate(false, func() error { return nil }); err != nil || retry.updating.Load() {
		t.Fatal("successful download must allow install")
	}
}

func TestConcurrentStartupNotice(t *testing.T) {
	g := &GUI{notice: "updated"}
	var wg sync.WaitGroup
	notices := make(chan string, 16)
	for range cap(notices) {
		wg.Go(func() { notices <- g.StartupNotice() })
	}
	wg.Wait()
	close(notices)
	got := 0
	for msg := range notices {
		if msg != "" {
			got++
		}
	}
	if got != 1 {
		t.Fatalf("notice delivered %d times", got)
	}
}
