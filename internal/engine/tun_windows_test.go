package engine

import (
	"bytes"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/lardan099/hyroute/internal/engine/nat"
	"github.com/lardan099/hyroute/internal/flows"
	"github.com/lardan099/hyroute/internal/packet"
	"github.com/lardan099/hyroute/internal/rules"
)

func TestTUNPhysicalRoute(t *testing.T) {
	routes := []tunRoute{
		{netip.MustParsePrefix("0.0.0.0/0"), 9, 25},
		{netip.MustParsePrefix("10.21.0.0/16"), 8, 41},
		{netip.MustParsePrefix("10.21.0.0/16"), 7, 40},
		{netip.MustParsePrefix("::/0"), 6, 12},
	}
	for addr, want := range map[string]uint32{"203.0.113.1": 9, "10.21.12.3": 7, "2001:db8::11": 6} {
		got, err := physicalInterface(routes, netip.MustParseAddr(addr))
		if err != nil || got != want {
			t.Errorf("%s got %d (%v), want %d", addr, got, err, want)
		}
	}
	if _, err := physicalInterface(nil, netip.MustParseAddr("203.0.113.1")); err == nil {
		t.Fatal("no route must fail closed")
	}
}

func TestTUNCaptureCompetingVPN(t *testing.T) {
	routes := []tunRoute{
		{netip.MustParsePrefix("0.0.0.0/1"), 8, 41},
		{netip.MustParsePrefix("10.21.0.0/16"), 8, 41},
		{netip.MustParsePrefix("2001:db8:40::/48"), 8, 41},
	}
	want, err := capturePrefixes(routes)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1", "10.21.0.0/17", "10.21.128.0/17", "2001:db8:40::/49", "2001:db8:40:8000::/49", "::/1", "8000::/1"} {
		if !want[netip.MustParsePrefix(prefix)] {
			t.Errorf("no capture route for %s", prefix)
		}
	}
	if err := checkTunAddresses(routes); err != nil {
		t.Fatal(err)
	}
	for _, conflict := range []string{"198.18.0.0/15", "fdfe:dcba::/32"} {
		if err := checkTunAddresses([]tunRoute{{prefix: netip.MustParsePrefix(conflict)}}); err == nil {
			t.Errorf("accepted conflict %s", conflict)
		}
	}
}

func TestTUNUnknownOwner(t *testing.T) {
	h := newHarness(t, rules.Config{DefaultAction: rules.Direct}, Options{WindowsTUN: true, ReflectDirect: true, PendingTimeout: time.Millisecond})
	done := make(chan flows.View, 1)
	h.c.OnDecision = func(v flows.View) { done <- v }
	h.sendTCP(L, R, packet.FlagSYN, "")
	if p := h.next(t); p.addr.Outbound() || p.pkt.TCPFlags()&packet.FlagRST == 0 {
		t.Fatal("unattributed TCP SYN escaped")
	}
	select {
	case v := <-done:
		if v.Route != "block" {
			t.Fatalf("unattributed TCP: %+v", v)
		}
	case <-time.After(time.Second):
		t.Fatal("no decision")
	}
	h.sendUDP(L, R, []byte("unknown"))
	select {
	case v := <-done:
		if v.Route != "block" {
			t.Fatalf("unattributed UDP: %+v", v)
		}
	case <-time.After(time.Second):
		t.Fatal("no decision")
	}
	h.none(t)
}

func TestTUNProcessRules(t *testing.T) {
	for _, def := range []rules.Action{rules.Direct, rules.Tunnel} {
		h := newHarness(t, rules.Config{
			DefaultAction: def,
			Rules: []rules.Rule{
				{Name: "browser", App: &rules.AppMatch{Pattern: "chrome.exe"}, Action: rules.Direct},
				{Name: "tool", App: &rules.AppMatch{Pattern: "curl.exe"}, Action: rules.Tunnel},
			},
		}, Options{WindowsTUN: true, ReflectDirect: true, IPHelperAfter: time.Microsecond})
		h.c.OwnerFallback = func(_ uint8, local, remote netip.AddrPort) (uint32, bool) {
			if remote.String() != R {
				return 0, false
			}
			if local.Port() == 41001 {
				return 100, true
			}
			return 200, true
		}
		done := make(chan flows.View, 1)
		h.c.OnDecision = func(v flows.View) { done <- v }
		for _, proto := range []uint8{packet.ProtoTCP, packet.ProtoUDP} {
			for _, pair := range []struct{ src, route string }{{"198.18.0.1:41000", "direct"}, {"198.18.0.1:41001", "tunnel"}} {
				if proto == packet.ProtoTCP {
					h.sendTCP(pair.src, R, packet.FlagSYN, "")
				} else {
					h.sendUDP(pair.src, R, []byte("test"))
				}
				select {
				case v := <-done:
					if v.Route != pair.route || v.Attrib != "iphelper" {
						t.Fatalf("default %v, protocol %d, src %s: %+v", def, proto, pair.src, v)
					}
				case <-time.After(time.Second):
					t.Fatal("no decision")
				}
				if proto == packet.ProtoTCP {
					p := h.next(t)
					entry := h.c.NAT.LookupFlow(flowKey(pair.src, R))
					if p.addr.Outbound() || p.pkt.DstPort() != relayPort || entry == nil || (entry.Mode == nat.Direct) != (pair.route == "direct") {
						t.Fatal("wrong TCP output")
					}
				} else if pair.route == "direct" {
					if p := h.next(t); !p.addr.Outbound() {
						t.Fatal("direct UDP must use physical forwarder")
					}
				} else {
					h.none(t)
				}
			}
		}
	}
}

func TestTUNUDPPortReuse(t *testing.T) {
	h := newHarness(t, rules.Config{DefaultAction: rules.Block, Rules: []rules.Rule{
		{Name: "browser", App: &rules.AppMatch{Pattern: "chrome.exe"}, Action: rules.Direct},
	}}, Options{WindowsTUN: true, ReflectDirect: true, IPHelperAfter: time.Microsecond})
	var owner atomic.Uint32
	owner.Store(200)
	h.c.OwnerFallback = func(uint8, netip.AddrPort, netip.AddrPort) (uint32, bool) { return owner.Load(), true }
	h.sendUDP(L, R, []byte("browser"))
	h.next(t)
	owner.Store(100)
	h.sendUDP(L, R, []byte("second process"))
	h.none(t)
	v := lastRecord(t, h.c)
	if v.Route != "block" || v.PID != 100 {
		t.Fatalf("reused port: %+v", v)
	}
}

func TestTUNDirectFragmentedUDP(t *testing.T) {
	h := newHarness(t, rules.Config{DefaultAction: rules.Direct}, Options{WindowsTUN: true, ReflectDirect: true})
	h.c.OwnerFallback = func(uint8, netip.AddrPort, netip.AddrPort) (uint32, bool) { return 200, true }
	payload := testPayload(2200, 7)
	for _, dst := range []string{"203.0.113.8:12345", "10.21.1.2:9876"} {
		for _, id := range []uint32{333, 334} {
			fs := udpFrags(L, dst, payload, id)
			h.sendFrags(fs)
			p := h.next(t)
			if !p.addr.Outbound() || !bytes.Equal(p.pkt.Payload(), payload) {
				t.Fatal("DIRECT needs one complete UDP datagram")
			}
		}
	}
}

func TestTUNFallbackUDPReply(t *testing.T) {
	relay := newSocksRelay(t, echoReply)
	h := newHarness(t, rules.Config{DefaultAction: rules.Direct, Rules: []rules.Rule{
		{Name: "VPN", App: &rules.AppMatch{Pattern: "curl.exe"}, Action: rules.Tunnel, Profile: "offline", Fallback: []string{"backup"}},
	}}, Options{WindowsTUN: true, ReflectDirect: true, IPHelperAfter: time.Microsecond})
	h.c.OwnerFallback = func(uint8, netip.AddrPort, netip.AddrPort) (uint32, bool) { return 100, true }
	h.extra["offline"] = &fakeTunnel{}
	h.extra["backup"] = h.tun
	h.tun.client = relay.client()
	deadline := time.After(3 * time.Second)
	for {
		h.sendUDP(L, R, []byte("via backup"))
		select {
		case p := <-h.out:
			if p.addr.Outbound() || p.pkt.Src().String() != R || p.pkt.Dst().String() != L || string(p.pkt.Payload()) != "via backup" || !p.pkt.VerifyChecksums() {
				t.Fatal("reply did not traverse SOCKS5")
			}
			if v := lastRecord(t, h.c); v.Profile != "backup" || v.Route != "tunnel" {
				t.Fatalf("%+v", v)
			}
			return
		case <-time.After(100 * time.Millisecond):
		case <-deadline:
			t.Fatal("no reply from fallback")
		}
	}
}

func TestTUNDNSBootstrapAndUnknownOwner(t *testing.T) {
	r := newDNSRig(t, tunnelAll, byRules, Options{WindowsTUN: true, ReflectDirect: true, PendingTimeout: time.Millisecond})
	r.c.SelfPID = 999
	e := r.dnsSYN(t, "198.18.0.1:41001", router, 999)
	if e == nil || e.Mode != nat.Direct {
		t.Fatalf("bootstrap TCP DNS needs direct relay: %+v", e)
	}
	if p := r.next(t); p.addr.Outbound() || p.pkt.DstPort() != relayPort {
		t.Fatal("own TCP DNS bypassed relay")
	}
	r.ask(cli, router, 0, polQuery(t, "example.test.", dnsmessage.TypeA, 0))
	if m := r.answer(t, cli, router); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal("unknown DNS query used an upstream")
	}
	if len(r.res.take()) != 0 {
		t.Fatal("unexpected DNS exchange for unknown owner")
	}
}

type fakeTunDevice struct{ closed int }

func (d *fakeTunDevice) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (d *fakeTunDevice) Write([]byte) error       { return nil }
func (d *fakeTunDevice) Close()                   { d.closed++ }

func TestTUNOpenedButNeverStarted(t *testing.T) {
	e := New(Config{Options: Options{WindowsTUN: true}})
	d := &fakeTunDevice{}
	e.tun.dev = d
	if err := e.Start(); err == nil {
		t.Fatal("no relay port")
	}
	e.Stop()
	if d.closed != 1 {
		t.Fatalf("device closed %d times", d.closed)
	}
}
