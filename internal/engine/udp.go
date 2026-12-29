package engine

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/lardan099/hyroute/internal/attrib"
	"github.com/lardan099/hyroute/internal/divert"
	"github.com/lardan099/hyroute/internal/engine/nat"
	"github.com/lardan099/hyroute/internal/flows"
	"github.com/lardan099/hyroute/internal/packet"
	"github.com/lardan099/hyroute/internal/rules"
	"github.com/lardan099/hyroute/internal/socks5"
)

// A udpSession carries the tunneled datagrams of one application socket
// (L:lp) through one SOCKS5 UDP association. Hysteria binds an association
// to its first sender and multiplexes destinations, so every tunneled
// destination of that socket shares it. Replies are rebuilt as packets
// from the remote to L:lp and injected inbound.
type udpSession struct {
	c       *Core
	local   netip.AddrPort
	profile string
	tun     Tunnel
	owner   uint32             // never share a SOCKS5 association after the local port changes hands
	cancel  context.CancelFunc // interrupts a pending SOCKS5 association

	mu       sync.Mutex
	addr     divert.Address // latest outbound address: interface for injection
	assoc    udpAssociation
	state    sessState
	queue    []queuedDatagram
	last     time.Time // latest datagram either way (idle expiry)
	failedAt time.Time
}

// UDP data plane after SOCKS5 authentication and association.
type udpAssociation interface {
	WriteTo([]byte, socks5.Addr) error
	ReadFrom([]byte) (int, socks5.Addr, error)
	Close() error
}

type sessState uint8

const (
	sessConnecting sessState = iota
	sessReady
	sessFailed
	sessClosed
)

type queuedDatagram struct {
	payload []byte
	dst     netip.AddrPort
	rec     *flows.Record
}

// retryAfterFailure throttles association attempts when Hysteria refuses.
const retryAfterFailure = 2 * time.Second

func (c *Core) udpSend(uf *udpFlow, payload []byte, addr *divert.Address, key nat.FlowKey) {
	tun := c.tunnel(uf.profile)
	if tun == nil || !tun.Available() || !tun.UDPAvailable() {
		c.UDPDropped.Add(1)
		return
	}
	// Hysteria carries about 4 KB (socks5.MaxUDPPayload). This check also
	// keeps a SOCKS5 datagram over its buffer from closing the whole
	// association.
	if n := len(payload); n > socks5.UDPPayloadAlways {
		if lim := socks5.MaxUDPPayload(socks5.AddrFromAddrPort(key.Dst)); n > lim {
			c.tooBig(uf.rec, n, lim, key.Dst)
			return
		}
	}
	if key.Dst.Port() == 53 {
		// The answer comes back through the tunnel and is taken only if
		// it answers this query (udpSession.read). The DNS sniff sees the
		// query too, but on another handle: it could come in late.
		c.DNS.AddQuery(false, key.Src, key.Dst, payload)
	}
	now := time.Now()
	sk := sessKey{key.Src, uf.profile}
	c.mu.Lock()
	// A packet loop or DNS callback may still be finishing a decision.
	if c.sessions == nil {
		c.mu.Unlock()
		c.UDPDropped.Add(1)
		return
	}
	s := c.sessions[sk]
	if s == nil || s.replaceable(now) || s.tun != tun || s.owner != uf.rec.PID {
		if s != nil {
			go s.close()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s = &udpSession{c: c, local: key.Src, profile: uf.profile, tun: tun, owner: uf.rec.PID, last: now, cancel: cancel}
		c.sessions[sk] = s
		go s.connect(ctx)
	}
	c.mu.Unlock()
	s.send(payload, key.Dst, addr, uf.rec, now)
}

func (s *udpSession) replaceable(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == sessClosed || (s.state == sessFailed && now.Sub(s.failedAt) > retryAfterFailure)
}

func (s *udpSession) lastUsed() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func (s *udpSession) send(payload []byte, dst netip.AddrPort, addr *divert.Address, rec *flows.Record, now time.Time) {
	s.mu.Lock()
	s.addr = *addr
	s.last = now
	switch s.state {
	case sessConnecting:
		if len(s.queue) < sessionQueueMax {
			s.queue = append(s.queue, queuedDatagram{append([]byte(nil), payload...), dst, rec})
		} else {
			s.c.UDPDropped.Add(1)
		}
		s.mu.Unlock()
		return
	case sessReady:
		a := s.assoc
		s.mu.Unlock()
		s.write(a, payload, dst, rec)
	default:
		s.mu.Unlock()
		s.c.UDPDropped.Add(1)
	}
}

func (s *udpSession) write(a udpAssociation, payload []byte, dst netip.AddrPort, rec *flows.Record) {
	if err := a.WriteTo(payload, socks5.AddrFromAddrPort(dst)); err != nil {
		s.c.UDPDropped.Add(1)
		return
	}
	s.c.UDPTunneled.Add(1)
	rec.Sent.Add(int64(len(payload)))
	if cnt, ok := s.tun.(counting); ok {
		cnt.NoteTraffic(int64(len(payload)), 0)
	}
}

func (s *udpSession) connect(ctx context.Context) {
	a, err := s.tun.UDPAssociate(ctx)
	s.cancel()
	if err != nil {
		s.mu.Lock()
		if s.state == sessClosed {
			s.mu.Unlock()
			return
		}
		s.state, s.failedAt = sessFailed, time.Now()
		dropped := len(s.queue)
		s.queue = nil
		s.mu.Unlock()
		s.c.UDPDropped.Add(int64(dropped))
		s.c.Log.Warn("UDP associate failed", "local", s.local, "err", err)
		return
	}
	s.activate(a)
}

func (s *udpSession) activate(a udpAssociation) {
	s.mu.Lock()
	if s.state == sessClosed {
		s.mu.Unlock()
		a.Close()
		return
	}
	s.assoc = a
	go s.read(a)
	// Keep senders on the bounded startup queue until the last queued
	// write completes. A new packet must not overtake an earlier one.
	// Read replies meanwhile, even when senders keep refilling the queue.
	for len(s.queue) > 0 && s.state == sessConnecting {
		d := s.queue[0]
		s.queue[0] = queuedDatagram{}
		s.queue = s.queue[1:]
		s.mu.Unlock()
		s.write(a, d.payload, d.dst, d.rec)
		s.mu.Lock()
	}
	if s.state == sessConnecting {
		s.state = sessReady
	} else if len(s.queue) > 0 {
		s.c.UDPDropped.Add(int64(len(s.queue)))
	}
	s.queue = nil
	s.mu.Unlock()
}

func (s *udpSession) read(a udpAssociation) {
	buf := make([]byte, 65535)
	for {
		n, from, err := a.ReadFrom(buf)
		if err != nil {
			s.mu.Lock()
			if s.state == sessReady || s.state == sessConnecting {
				// The association ended (Hysteria restarted): the next
				// datagram opens a new one.
				s.state, s.failedAt = sessFailed, time.Time{}
			}
			s.mu.Unlock()
			return
		}
		if from.Host != "" || !from.IP.IsValid() {
			continue
		}
		src := netip.AddrPortFrom(from.IP.Unmap(), from.Port)
		if src.Addr().Is4() != s.local.Addr().Unmap().Is4() {
			continue
		}
		if cnt, ok := s.tun.(counting); ok {
			// Count traffic on the association that actually received it.
			cnt.NoteTraffic(0, int64(n))
		}
		if !s.acceptReply(src, n) {
			s.c.UDPDropped.Add(1)
			continue
		}
		payload := buf[:n]
		if src.Port() == 53 {
			// Tunneled DNS answers never pass the DNS sniff handle (it sits
			// above the handle that injects them), so feed the cache here,
			// before the application gets the answer and connects, but
			// only with the answer to a query this socket sent: the tunnel
			// delivers datagrams from any sender to the association, and a
			// forged "answer" would steer the routing of its names.
			s.c.DNS.AddAnswer(false, s.local, src, payload)
		}
		// One packet even above the MTU (up to ~4.1 KB, Hysteria's bound):
		// the receive path applies no MTU, and WinDivert re-injects
		// reassembled inbound packets the same way. packet.FragmentIP is
		// the fallback should Windows ever refuse them.
		pkt := packet.BuildUDP(src, s.local, payload)
		s.mu.Lock()
		addr := s.addr
		s.last = time.Now() // replies keep the association alive too
		s.mu.Unlock()
		addr.SetOutbound(false)
		addr.SetChecksumsValid()
		s.c.Inject(pkt, &addr)
	}
}

// Verify the owner and association before injecting or learning a DNS answer.
// In TUN mode the local port can change hands without any socket event.
func (s *udpSession) acceptReply(src netip.AddrPort, n int) bool {
	c := s.c
	if c.Opt.WindowsTUN && c.OwnerFallback != nil {
		if pid, known := c.OwnerFallback(packet.ProtoUDP, s.local, src); !known || pid != s.owner {
			return false
		}
	} else if pid, known := c.Conns.Lookup(attrib.Key5{Proto: packet.ProtoUDP, Local: s.local, Remote: src}); known && pid != s.owner {
		return false
	}
	// The profile can be removed or restarted under the same ID before
	// another outbound packet replaces this association. The lookup takes
	// the tunnel manager's lock, so keep it outside the core lock.
	if c.tunnel(s.profile) != s.tun {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	uf := c.udp[nat.FlowKey{Src: s.local, Dst: src}]
	if uf == nil || uf.route != rules.Tunnel || uf.rec.PID != s.owner || uf.profile != s.profile || c.sessions[sessKey{s.local, s.profile}] != s {
		return false
	}
	uf.last = time.Now()
	uf.rec.Recv.Add(int64(n))
	return true
}

func (s *udpSession) close() {
	s.mu.Lock()
	s.state = sessClosed
	a := s.assoc
	s.assoc = nil
	s.queue = nil
	s.mu.Unlock()
	s.cancel()
	if a != nil {
		a.Close()
	}
}
