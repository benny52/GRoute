package engine

import (
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lardan099/hyroute/internal/flows"
	"github.com/lardan099/hyroute/internal/packet"
)

// udpForwarder sends the Direct UDP of a TUN engine (Options.ReflectDirect)
// to the network: one socket on the physical interface per application
// socket (its address and port in the TUN), so a reply from any remote
// comes back to it (endpoint-independent, as games and STUN expect). The
// replies are written into the TUN device as datagrams from the remote.
type udpForwarder struct {
	// listen opens a socket on the physical interface for an IPv4 or IPv6
	// application socket.
	listen func(v6 bool, index uint32) (*net.UDPConn, error)
	// resolve selects the non-TUN route for this destination (Windows).
	resolve func(netip.Addr) (uint32, error)
	// Wintun has no close event when another process takes over a port.
	owner func(netip.AddrPort) (uint32, bool)
	// deliver writes a packet into the TUN device.
	deliver func(pkt []byte)
	// TUN: account only successful I/O on the current owner's socket.
	traffic func(local, remote netip.AddrPort, owner uint32) *flows.DirectTraffic
	log     *slog.Logger
	idle    time.Duration // default 60s
	dnsIdle time.Duration // a socket that only spoke to port 53; default 10s
	max     int           // sockets; default 4096

	mu     sync.Mutex
	socks  map[fwdKey]*fwdSock
	closed bool

	Sent, Recv, Dropped atomic.Int64
}

type fwdKey struct {
	app   netip.AddrPort
	index uint32
}

type fwdSock struct {
	index   uint32
	owner   uint32
	conn    *net.UDPConn
	app     netip.AddrPort
	last    atomic.Int64 // unix nanos
	onlyDNS atomic.Bool
	// A receiving-only stream may outlive the outbound decision. Keep
	// accounting on this socket, never extend the route lifetime. Under f.mu.
	meters map[netip.AddrPort]*flows.DirectTraffic
}

func (f *udpForwarder) init() {
	if f.idle == 0 {
		f.idle = 60 * time.Second
	}
	if f.dnsIdle == 0 {
		f.dnsIdle = 10 * time.Second
	}
	if f.max == 0 {
		f.max = 4096
	}
	if f.log == nil {
		f.log = slog.Default()
	}
}

// send forwards one datagram of the application (a parsed UDP packet).
func (f *udpForwarder) send(p *packet.Packet) {
	f.sendOwned(p, 0)
}

func (f *udpForwarder) sendOwned(p *packet.Packet, owner uint32) {
	app, dst := p.Src(), p.Dst()
	var index uint32
	if f.resolve != nil {
		var err error
		index, err = f.resolve(dst.Addr())
		if err != nil {
			f.Dropped.Add(1)
			return
		}
	}
	s := f.sock(fwdKey{app, index}, owner)
	if s == nil {
		f.Dropped.Add(1)
		return
	}
	if dst.Port() != 53 {
		s.onlyDNS.Store(false)
	}
	var meter *flows.DirectTraffic
	if f.traffic != nil {
		meter = f.traffic(app, dst, s.owner)
		f.mu.Lock()
		if meter == nil {
			delete(s.meters, dst)
		} else if len(s.meters) < 64 {
			if s.meters == nil {
				s.meters = make(map[netip.AddrPort]*flows.DirectTraffic)
			}
			s.meters[dst] = meter
		}
		f.mu.Unlock()
	}
	if _, err := s.conn.WriteToUDPAddrPort(p.Payload(), dst); err != nil {
		f.Dropped.Add(1)
		return
	}
	f.Sent.Add(1)
	meter.Add(int64(len(p.Payload())), 0)
}

func (f *udpForwarder) sock(key fwdKey, owner uint32) *fwdSock {
	if f.owner != nil && owner == 0 {
		var ok bool
		if owner, ok = f.owner(key.app); !ok || owner == 0 {
			return nil
		}
	}
	var retired *fwdSock
	f.mu.Lock()
	defer func() {
		f.mu.Unlock()
		if retired != nil {
			retired.conn.Close()
		}
	}()
	if f.closed {
		return nil
	}
	if f.socks == nil {
		f.init()
		f.socks = map[fwdKey]*fwdSock{}
	}
	if s := f.socks[key]; s != nil {
		if s.owner == owner {
			// Claim the socket before a concurrent sweep can retire it.
			s.last.Store(time.Now().UnixNano())
			return s
		}
		retired = s
		delete(f.socks, key)
	}
	if len(f.socks) >= f.max {
		return nil
	}
	c, err := f.listen(!key.app.Addr().Is4(), key.index)
	if err != nil {
		f.log.Debug("direct UDP socket not opened", "err", err)
		return nil
	}
	s := &fwdSock{conn: c, app: key.app, index: key.index, owner: owner}
	s.onlyDNS.Store(true)
	s.last.Store(time.Now().UnixNano())
	f.socks[key] = s
	go f.read(s)
	return s
}

func (f *udpForwarder) read(s *fwdSock) {
	buf := make([]byte, 65535)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			f.remove(s)
			return
		}
		f.reply(s, from, buf[:n])
	}
}

func (f *udpForwarder) reply(s *fwdSock, from netip.AddrPort, payload []byte) {
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if from.Addr().Is4() != s.app.Addr().Is4() {
		return
	}
	if f.owner != nil {
		// The old process's socket can still receive before a new owner
		// sends anything. Reject its replies before DNS learning or TUN.
		if pid, ok := f.owner(s.app); !ok || pid != s.owner {
			f.Dropped.Add(1)
			return
		}
	}
	f.mu.Lock()
	if f.closed || f.socks[fwdKey{s.app, s.index}] != s {
		f.mu.Unlock()
		f.Dropped.Add(1)
		return
	}
	s.last.Store(time.Now().UnixNano())
	meter := s.meters[from]
	f.mu.Unlock()
	f.Recv.Add(1)
	if meter == nil && f.traffic != nil {
		// Additional peers on a busy socket still use the live flow table.
		meter = f.traffic(s.app, from, s.owner)
	}
	meter.Add(0, int64(len(payload)))
	f.deliver(packet.BuildUDP(from, s.app, payload))
}

func (f *udpForwarder) remove(s *fwdSock) {
	f.mu.Lock()
	key := fwdKey{s.app, s.index}
	if f.socks[key] == s {
		delete(f.socks, key)
	}
	f.mu.Unlock()
	s.conn.Close()
}

// sweep closes idle sockets.
func (f *udpForwarder) sweep(now time.Time) {
	f.mu.Lock()
	var idle []*fwdSock
	for key, s := range f.socks {
		limit := f.idle
		if s.onlyDNS.Load() {
			limit = f.dnsIdle
		}
		if now.Sub(time.Unix(0, s.last.Load())) > limit {
			// Detach the whole batch before a slow close. A new
			// datagram must never pick a socket queued for close.
			delete(f.socks, key)
			idle = append(idle, s)
		}
	}
	f.mu.Unlock()
	for _, s := range idle {
		s.conn.Close()
	}
}

// reset closes every socket: the network changed, a new one binds to the
// new interface.
func (f *udpForwarder) reset() {
	f.mu.Lock()
	socks := f.socks
	f.socks = nil
	f.mu.Unlock()
	for _, s := range socks {
		s.conn.Close()
	}
}

func (f *udpForwarder) close() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	f.reset()
}

func (f *udpForwarder) len() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.socks)
}
