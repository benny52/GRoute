package engine

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/lardan099/hyroute/internal/engine/nat"
	"github.com/lardan099/hyroute/internal/flows"
	"github.com/lardan099/hyroute/internal/packet"
	"github.com/lardan099/hyroute/internal/rules"
)

func directTUNSocket(t *testing.T) (*Engine, fwdKey, *atomic.Uint32) {
	t.Helper()
	e := New(Config{Options: Options{WindowsTUN: true}})
	t.Cleanup(e.Stop)
	f := e.tun.fwd
	f.listen = func(bool, uint32) (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	}
	key := fwdKey{netip.MustParseAddrPort("198.18.0.1:5000"), 7}
	var owner atomic.Uint32
	owner.Store(400)
	e.OwnerFallback = func(proto uint8, local, _ netip.AddrPort) (uint32, bool) {
		if proto != packet.ProtoUDP || local != key.app {
			t.Errorf("unexpected owner lookup for %d %v", proto, local)
		}
		pid := owner.Load()
		return pid, pid != 0
	}
	return e, key, &owner
}

// A routed packet was already checked in udpRoute. An untracked packet
// still needs the OS lookup before it can use a physical socket.
func TestTUNDirectUDPOwnerLookup(t *testing.T) {
	e, key, owner := directTUNSocket(t)
	f := e.tun.fwd
	f.resolve = func(netip.Addr) (uint32, error) { return key.index, nil }
	var lookups, opens int
	e.OwnerFallback = func(uint8, netip.AddrPort, netip.AddrPort) (uint32, bool) {
		lookups++
		return owner.Load(), true
	}
	f.listen = func(bool, uint32) (*net.UDPConn, error) {
		opens++
		return nil, net.ErrClosed // no network access
	}
	e.running.Store(true)
	defer e.running.Store(false)
	dst := netip.MustParseAddrPort("192.0.2.7:3478")
	p, _ := packet.Parse(packet.BuildUDP(key.app, dst, []byte("test")))
	flow := nat.FlowKey{Src: key.app, Dst: dst}
	e.udp[flow] = &udpFlow{route: rules.Direct, rec: &flows.Record{PID: owner.Load()}}
	e.udpRoute(&p, outAddr())
	if opens != 1 || lookups != 1 {
		t.Errorf("routed packet: opens=%d owner lookups=%d", opens, lookups)
	}
	delete(e.udp, flow)
	opens, lookups = 0, 0
	e.injectTun(p.Buf, outAddr())
	if opens != 1 || lookups != 1 {
		t.Errorf("untracked packet: opens=%d owner lookups=%d", opens, lookups)
	}
}

func TestTUNDirectUDPSocketOwner(t *testing.T) {
	e, key, owner := directTUNSocket(t)
	f := e.tun.fwd
	first := f.sock(key, 0)
	if first == nil || f.sock(key, 0) != first {
		t.Fatal("lost direct socket for the same process")
	}
	owner.Store(200)
	if next := f.sock(key, 0); next == nil || next == first {
		t.Error("new process reused the previous forwarder's socket")
	}
	owner.Store(0)
	if f.sock(key, 0) != nil {
		t.Error("unattributed process inherited a direct socket")
	}
}

type replyTunDevice struct {
	fakeTunDevice
	writes int
}

func (d *replyTunDevice) Write([]byte) error {
	d.writes++
	return nil
}

func TestTUNDirectUDPReplyOwner(t *testing.T) {
	for _, mode := range []string{"live", "new owner", "unknown", "reset", "stopped"} {
		t.Run(mode, func(t *testing.T) {
			e, key, owner := directTUNSocket(t)
			dev := &replyTunDevice{}
			e.tun.dev = dev
			f := e.tun.fwd
			s := f.sock(key, 0)
			if s == nil {
				t.Fatal("no direct socket")
			}
			last := s.last.Load()
			resolver := netip.MustParseAddrPort("192.0.2.7:53")
			e.HandleDNS(packet.BuildUDP(key.app, resolver, dnsQuery(t, "service.test.")), true)
			switch mode {
			case "new owner":
				owner.Store(200) // no outgoing packet yet from the new application
			case "unknown":
				owner.Store(0)
			case "reset":
				f.reset()
			case "stopped":
				e.Stop()
			}
			// A reply already read from the wire can outlive its socket.
			f.reply(s, resolver, dnsResponse(t, "service.test.", "203.0.113.1"))
			if mode == "live" {
				if dev.writes != 1 || e.DNS.Len() != 1 || f.Recv.Load() != 1 {
					t.Fatal("legitimate DNS response lost")
				}
				return
			}
			if dev.writes != 0 || e.DNS.Len() != 0 || f.Recv.Load() != 0 || s.last.Load() != last {
				t.Fatalf("obsolete reply: delivered=%d cached=%d received=%d", dev.writes, e.DNS.Len(), f.Recv.Load())
			}
		})
	}
}
