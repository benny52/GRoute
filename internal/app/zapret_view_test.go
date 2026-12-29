package app

import (
	"slices"
	"sync"
	"testing"

	"github.com/lardan099/hyroute/internal/zapret"
)

// The next refresh can already hold zapretMu by the time the UI reads
// the settings it just saved. Read while busy to exercise the cached view.
func TestZapretSavedView(t *testing.T) {
	c, _ := zapFixture(t)
	defer c.stopZapret()
	busy := func() ZapretView {
		c.zapretMu.Lock()
		defer c.zapretMu.Unlock()
		return c.ZapretInfo()
	}
	if !c.ZapretInfo().Settings.Heals() {
		t.Fatal("expected the default")
	}
	off := false
	if err := c.SaveZapret(ZapretInput{Targets: []zapret.Target{zapret.Discord}, AutoHeal: &off}); err != nil {
		t.Fatal(err)
	}
	disk, err := c.Store.LoadZapret()
	if err != nil || disk.Heals() {
		t.Fatalf("saved value: heals=%v err=%v", disk.Heals(), err)
	}
	if v := busy(); v.Settings.Heals() || !slices.Contains(v.Settings.Targets, zapret.Discord) {
		t.Errorf("cached page lost the saved settings: heals=%v targets=%v", v.Settings.Heals(), v.Settings.Targets)
	}
	if err := c.SetZapretEnabled(true); err != nil {
		t.Fatal(err)
	}
	if v := busy(); !v.Settings.Enabled || v.Settings.Heals() {
		t.Error("cached page missed the tray change")
	}
	if err := c.SaveTelegram(TelegramInput{Port: 20081}); err != nil {
		t.Fatal(err)
	}
	if v := busy(); v.Telegram.Running || v.Telegram.Port != 20081 {
		t.Error("cached page missed the new port of the disabled proxy")
	}
}

func TestZapretConcurrentFirstRead(t *testing.T) {
	c, _ := newCtl(t)
	c.zapretMu.Lock()
	defer c.zapretMu.Unlock()
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			<-start
			c.ZapretInfo()
		})
	}
	close(start)
	c.zapretRunner() // meanwhile, the holder of zapretMu starts the first apply
	wg.Wait()
}
