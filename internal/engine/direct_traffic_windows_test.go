package engine

import (
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/lardan099/hyroute/internal/divert"
	"github.com/lardan099/hyroute/internal/engine/nat"
	"github.com/lardan099/hyroute/internal/flows"
	"github.com/lardan099/hyroute/internal/packet"
	"github.com/lardan099/hyroute/internal/rules"
)

func TestDirectTrafficObserverFailure(t *testing.T) {
	e := testEngine()
	e.stop = make(chan struct{})
	e.running.Store(true)
	t.Cleanup(e.Stop)
	e.DirectTraffic.Measured.Store(true)
	key := flowKey(L, R)
	e.udp[key] = &udpFlow{route: rules.Direct, rec: &flows.Record{PID: 200, DirectTraffic: e.DirectTraffic}}
	pkt := packet.BuildUDP(key.Dst, key.Src, []byte("in"))
	read := false
	e.directLoop(func(buf []byte, addrs []divert.Address) (int, int, error) {
		if read {
			return 0, 0, io.ErrClosedPipe
		}
		read = true
		addrs[1].SetOutbound(true)
		return copy(buf, append(pkt, pkt...)), 2, nil
	})
	if e.Failed() || !e.running.Load() || e.DirectTraffic.Measured.Load() {
		t.Fatal("observer failure must disable measurements only")
	}
	checkDirectBytes(t, e.Core, 0, 2)
}

func TestDirectTrafficTUNUDP(t *testing.T) {
	e, key, owner := directTUNSocket(t)
	f := e.tun.fwd
	f.resolve = func(netip.Addr) (uint32, error) { return key.index, nil }
	f.deliver = func([]byte) {}
	e.DirectTraffic.Measured.Store(true)
	// A local test receiver stands in for the already classified remote.
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	remote := receiver.LocalAddr().(*net.UDPAddr).AddrPort()
	k := nat.FlowKey{Src: key.app, Dst: remote}
	uf := &udpFlow{route: rules.Direct, rec: &flows.Record{PID: owner.Load(), DirectTraffic: e.DirectTraffic}}
	e.udp[k] = uf
	p, _ := packet.Parse(packet.BuildUDP(key.app, remote, []byte("direct")))
	e.running.Store(true)
	defer e.running.Store(false)
	e.udpApply(uf, &p, outAddr(), k)
	s := f.sock(key, owner.Load())
	f.reply(s, remote, []byte("reply"))
	f.reply(s, netip.MustParseAddrPort("192.0.2.1:443"), []byte("unknown"))
	checkDirectBytes(t, e.Core, 6, 5)
	// A receiving-only stream can outlive the core's outbound UDP rule
	// cache. Accounting must not retain or renew that routing decision.
	e.mu.Lock()
	delete(e.udp, k)
	e.mu.Unlock()
	f.reply(s, remote, []byte("still receiving"))
	checkDirectBytes(t, e.Core, 6, 20)
	owner.Store(401)
	f.reply(s, remote, []byte("old owner"))
	f.resolve = func(netip.Addr) (uint32, error) { return 0, net.ErrClosed }
	e.udpApply(uf, &p, outAddr(), k)
	checkDirectBytes(t, e.Core, 6, 20)
}
