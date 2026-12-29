package app

import (
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/lardan099/hyroute/internal/vless"
)

func TestSubscriptionVLESSFragmentRoundTrip(t *testing.T) {
	const mask = `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"20-40","interval":"0-2"}}]}`
	const link = "vless://fragment-test@node.example:443?security=tls"
	c, _ := newCtl(t)
	body := link + "&fm=" + url.QueryEscape(mask) + "#Fragment\n" + link + "#Plain"
	sub := addSub(t, c, &body)
	if ps := c.Profiles(); len(ps) != 2 {
		t.Fatalf("profiles differing by fragment were merged: %d", len(ps))
	}
	id := c.Profiles()[0].ID
	body = `[{"remarks":"Fragment","outbounds":[{"protocol":"vless","settings":{"address":"node.example","port":443,"id":"fragment-test"},"streamSettings":{"security":"tls","finalmask":` + mask + `}}]}]`
	if _, err := c.UpdateSubscription(sub.ID); err != nil {
		t.Fatal(err)
	}
	saved, err := c.Store.LoadProfiles()
	if err != nil {
		t.Fatal(err)
	}
	p := saved.Find(id)
	if p == nil || !strings.Contains(p.URI(), "fm=") {
		t.Fatal("refresh from Xray JSON lost the saved fragment or the server ID")
	}
	conf, err := vless.Config(p.VLESS, vless.Run{Host: p.Host, Port: 443, SOCKSListen: "127.0.0.1:12000"})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Outbounds []struct {
			StreamSettings struct{ FinalMask json.RawMessage }
		}
	}
	if err := json.Unmarshal(conf, &out); err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(out.Outbounds[0].StreamSettings.FinalMask, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(mask), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected Xray finalmask: %v", got)
	}
}
