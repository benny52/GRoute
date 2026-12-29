package engine

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/divert"
	"github.com/lardan099/hyroute/internal/packet"
	"github.com/lardan099/hyroute/internal/procinfo"
	"github.com/lardan099/hyroute/internal/rules"
)

func checkDirectBytes(t *testing.T, c *Core, sent, recv int64) {
	t.Helper()
	if s, r := c.DirectTraffic.Sent.Load(), c.DirectTraffic.Recv.Load(); s != sent || r != recv {
		t.Fatalf("direct bytes: ↑%d ↓%d, want ↑%d ↓%d", s, r, sent, recv)
	}
}

func TestDirectTrafficTCP(t *testing.T) {
	h := newHarness(t, rules.Config{DefaultAction: rules.Direct}, Options{})
	h.c.DirectTraffic.Measured.Store(true)
	h.own(packet.ProtoTCP, L, R, 200)
	local, remote := netip.MustParseAddrPort(L), netip.MustParseAddrPort(R)
	h.sendTCP(L, R, packet.FlagSYN, "")
	h.next(t)
	for _, seq := range []uint32{1001, 1001, 1003} {
		b := packet.BuildTCP(local, remote, packet.FlagACK, seq, 5, []byte("1234"))
		h.c.HandlePacket(b, outAddr())
		if got := h.next(t); !got.addr.Outbound() {
			t.Fatal("accounting changed the direct route")
		}
	}
	// A gap, a retry, an overlapping segment spanning the gap and a
	// retransmission across the 32-bit sequence number boundary.
	for _, seq := range []uint32{0xfffffffc, 4, 4, 0, 0xfffffffe} {
		h.c.observeDirectInbound(packet.BuildTCP(remote, local, packet.FlagACK, seq, 0, []byte("abcd")))
	}
	h.c.observeDirectInbound(packet.BuildTCP(remote, local, packet.FlagACK, 8, 0, nil))
	h.c.observeDirectInbound(packet.BuildUDP(remote, local, []byte("other protocol")))
	checkDirectBytes(t, h.c, 6, 12)
	if v := lastRecord(t, h.c); v.Sent != 12 || v.Recv != -1 {
		t.Fatal("chart counters changed the historical statistics")
	}
	h.c.HandleFlowEvent(divert.EventFlowDeleted, divert.SocketData{Protocol: packet.ProtoTCP,
		LocalAddr: local.Addr(), LocalPort: local.Port(), RemoteAddr: remote.Addr(), RemotePort: remote.Port()})
	h.c.observeDirectInbound(packet.BuildTCP(remote, local, packet.FlagACK, 8, 0, []byte("late")))
	checkDirectBytes(t, h.c, 6, 12)
	// Reuse of the exact 4-tuple starts a fresh sequence space.
	h.sendTCP(L, R, packet.FlagSYN, "")
	h.next(t)
	h.c.observeDirectInbound(packet.BuildTCP(remote, local, packet.FlagACK, 4, 0, []byte("new")))
	checkDirectBytes(t, h.c, 6, 15)
}

func TestDirectTrafficUDP(t *testing.T) {
	h := newHarness(t, rules.Config{DefaultAction: rules.Direct}, Options{})
	h.c.DirectTraffic.Measured.Store(true)
	h.own(packet.ProtoUDP, L6, R6, 200)
	local, remote := netip.MustParseAddrPort(L6), netip.MustParseAddrPort(R6)
	h.sendUDP(L6, R6, []byte("123"))
	h.next(t)
	packetIn := packet.BuildUDP(remote, local, []byte("reply"))
	h.c.observeDirectInbound(packetIn)
	h.c.observeDirectInbound(packet.BuildUDP(netip.MustParseAddrPort("[2001:db8::1]:443"), local, []byte("wrong remote")))
	h.c.observeDirectInbound(packet.BuildUDP(local, remote, []byte("wrong direction")))
	h.c.observeDirectInbound([]byte("bad"))
	checkDirectBytes(t, h.c, 3, 5)
	h.c.Maintain(time.Now().Add(2 * time.Minute))
	h.c.observeDirectInbound(packetIn)
	checkDirectBytes(t, h.c, 3, 5)
}

func TestDirectTrafficConcurrent(t *testing.T) {
	h := newHarness(t, rules.Config{DefaultAction: rules.Direct}, Options{})
	h.c.DirectTraffic.Measured.Store(true)
	h.own(packet.ProtoTCP, L, R, 200)
	h.sendTCP(L, R, packet.FlagSYN, "")
	h.next(t)
	local, remote := netip.MustParseAddrPort(L), netip.MustParseAddrPort(R)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			// The same payloads arrive again while the application sends.
			for seq := uint32(2001); seq < 2033; seq++ {
				h.c.observeDirectInbound(packet.BuildTCP(remote, local, packet.FlagACK, seq, 0, []byte("x")))
			}
		})
	}
	for seq := uint32(1001); seq < 1033; seq++ {
		h.c.HandlePacket(packet.BuildTCP(local, remote, packet.FlagACK, seq, 0, []byte("y")), outAddr())
	}
	wg.Wait()
	checkDirectBytes(t, h.c, 32, 32)
}

func TestDirectTrafficUDPFragments(t *testing.T) {
	h := newHarness(t, rules.Config{DefaultAction: rules.Direct}, Options{})
	h.c.DirectTraffic.Measured.Store(true)
	h.own(packet.ProtoUDP, L, R, 200)
	for _, id := range []uint32{44, 45} {
		// First datagram goes through reassembly. The second uses the
		// fast path which forwards each fragment on its own.
		h.sendFrags(udpFrags(L, R, testPayload(2200, 7), id))
	}
	checkDirectBytes(t, h.c, 4400, 0)
}

func TestDirectTrafficExclusions(t *testing.T) {
	for _, tc := range []struct {
		name, path, dst string
		pid             uint32
		action          rules.Action
	}{
		{"client", "GRoute.exe", R, 100, rules.Direct},
		{"system", "", R, 4, rules.Direct},
		{"Windows DNS", "svchost.exe", "203.0.113.1:53", 300, rules.Direct},
		{"local", "app.exe", "127.0.0.1:21", 200, rules.Direct},
		{"unknown", "", R, 200, rules.Direct},
		{"Hysteria", "hysteria.exe", R, 200, rules.Direct},
		{"Xray", "xray.exe", R, 200, rules.Direct},
		{"AmneziaWG", "groute-awg.exe", R, 200, rules.Direct},
		{"VPN", "app.exe", R, 200, rules.Tunnel},
		{"blocked", "app.exe", R, 200, rules.Block},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, rules.Config{DefaultAction: tc.action}, Options{NoDefaultExclusions: true})
			h.c.DirectTraffic.Measured.Store(true)
			h.c.SelfPID = 100
			h.c.DnscachePID.Store(300)
			h.c.Procs = procinfo.NewCacheWith(procinfo.System{Query: func(uint32) (string, int64, bool) {
				return tc.path, 1, tc.path != ""
			}})
			h.own(packet.ProtoUDP, L, tc.dst, tc.pid)
			h.sendUDP(L, tc.dst, []byte("ignored"))
			h.c.observeDirectInbound(packet.BuildUDP(netip.MustParseAddrPort(tc.dst), netip.MustParseAddrPort(L), []byte("ignored")))
			checkDirectBytes(t, h.c, 0, 0)
		})
	}
}
