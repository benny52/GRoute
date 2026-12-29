package app

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/netmode"
)

func TestNetworkDisconnectReleaseResult(t *testing.T) {
	for _, mode := range []string{"ok", "error", "armed"} {
		t.Run(mode, func(t *testing.T) {
			c, w, _ := netCtl(t)
			ks := &fakeKS{blocks: true}
			if mode != "ok" {
				ks.releaseErr = errors.New("synthetic release failure")
			}
			c.KillSwitch = ks
			c.InitKillSwitch()
			want := "blocking"
			if mode == "armed" {
				setKillSwitch(t, c, true)
				if err := c.Connect(); err != nil {
					t.Fatal(err)
				}
				want = "armed"
			}
			netEnable(t, c, netCfg(netmode.Connect, netRule("Home", knownNet(gHome), netmode.Disconnect)))
			now := time.Now()
			netBase(t, c, w, cafe(), now)
			if c.Status().KillSwitch != want {
				t.Fatalf("want initial state %s", want)
			}
			w.set(home())
			c.netCheck(now.Add(10 * time.Second))
			c.netCheck(now.Add(12 * time.Second))
			n := netNow(c)
			if !n.Off || n.Rule != "Home" {
				t.Fatalf("did not apply: %q", n.Text)
			}
			snapshot := c.Status()
			if snapshot.State != "disconnected" || n.OffBy != "Home" || snapshot.Net == nil || !snapshot.Net.Off || (mode != "ok" && snapshot.KillSwitchError != "synthetic release failure") {
				t.Fatal("unexpected release snapshot")
			}
			blocked := snapshot.KillSwitch == "blocking"
			success := strings.Contains(n.Text, "снял блокировку")
			if mode == "ok" {
				if blocked || !success || n.Error != "" {
					t.Fatal("control")
				}
				return
			}
			ks.releaseErr = nil
			if err := c.ReleaseKillSwitch(); err != nil || c.Status().KillSwitch != "" {
				t.Fatal("manual recovery")
			}
			if !blocked || success || n.Error == "" {
				t.Fatalf("blocking=%t claimsReleased=%t netErrorEmpty=%t", blocked, success, n.Error == "")
			}
		})
	}
}
