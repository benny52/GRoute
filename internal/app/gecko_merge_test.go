package app

import (
	"net/url"
	"testing"

	"github.com/lardan099/hyroute/internal/hysteria"
)

func TestRefreshGeckoSettingsAfterReload(t *testing.T) {
	c, _ := newCtl(t)
	body := "hy2://demo@node.example:443,8443?obfs=gecko&obfs-password=demo&packetSize=512-900&mportHopInt=30#Test"
	sub := addSub(t, c, &body)
	id := c.Profiles()[0].ID
	mask := `{"udp":[{"type":"salamander","settings":{"password":"demo","packetSize":"600-1100"}},{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":"443,8443","interval":"6-10"}}]}`
	body = "hy2://demo@node.example:443?fm=" + url.QueryEscape(mask) + "#Test"
	if _, err := c.UpdateSubscription(sub.ID); err != nil {
		t.Fatal(err)
	}
	reopened, _ := newCtlAt(t, c.Store)
	p, err := reopened.Profile(id)
	if err != nil || len(reopened.Profiles()) != 1 || p.Source != "sub:"+sub.ID || p.Ports != "443,8443" ||
		p.Hop != (hysteria.Hop{MinInterval: "6s", MaxInterval: "10s"}) ||
		p.Obfs != (hysteria.Obfs{Type: "gecko", Password: "demo", MinPacketSize: 600, MaxPacketSize: 1100}) {
		t.Fatal("subscription refresh or reload lost the ID, mask, credential or port range")
	}
}

func TestGeckoSubscriptionIdentity(t *testing.T) {
	c, _ := newCtl(t)
	const link = "hy2://demo@node.example:443?obfs=gecko&obfs-password=demo&packetSize="
	small, large := link+"512-900#A", link+"600-1100#B"
	body := small + "\n" + large + "\n" + link + "512-900#copy"
	sub := addSub(t, c, &body)
	ps := c.Profiles()
	if len(ps) != 2 {
		t.Fatalf("got %d profiles, want two different masks", len(ps))
	}
	body = large + "\n" + small
	if _, err := c.UpdateSubscription(sub.ID); err != nil {
		t.Fatal(err)
	}
	for i, minSize := range []int{512, 600} {
		p, err := c.Profile(ps[i].ID)
		if err != nil || p.Obfs.MinPacketSize != minSize {
			t.Fatal("profile identity changed after reordering")
		}
	}
}

func TestRefreshGeckoSettings(t *testing.T) {
	old := hysteria.Profile{Obfs: hysteria.Obfs{Type: "gecko", MinPacketSize: 550, MaxPacketSize: 1050}, Hop: hysteria.Hop{Interval: "20s"}}
	fresh := hysteria.Profile{Obfs: hysteria.Obfs{Type: "gecko"}}
	if got := keepLocal(fresh, old); got.Obfs != old.Obfs || got.Hop != old.Hop {
		t.Fatal("implicit update lost local settings")
	}
	fresh.Obfs.MinPacketSize, fresh.Obfs.MaxPacketSize = 600, 1100
	fresh.Hop = hysteria.Hop{MinInterval: "5s", MaxInterval: "10s"}
	if got := keepLocal(fresh, old); got.Obfs != fresh.Obfs || got.Hop != fresh.Hop {
		t.Fatal("explicit subscription settings lost")
	}
}
