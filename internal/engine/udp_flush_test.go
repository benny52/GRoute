package engine

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/divert"
	"github.com/lardan099/hyroute/internal/flows"
	"github.com/lardan099/hyroute/internal/rules"
	"github.com/lardan099/hyroute/internal/socks5"
)

// Model only the wire, leaving queueing, read/write accounting and the
// association life cycle in the real session.
type memoryUDPAssoc struct {
	dst        socks5.Addr
	replies    chan string
	writes     string
	afterFirst func()
}

func (a *memoryUDPAssoc) WriteTo(p []byte, dst socks5.Addr) error {
	if dst != a.dst {
		return net.InvalidAddrError("unexpected destination")
	}
	a.writes += string(p)
	if len(a.writes) == 1 && a.afterFirst != nil {
		a.afterFirst()
	}
	return nil
}

func (a *memoryUDPAssoc) ReadFrom(p []byte) (int, socks5.Addr, error) {
	reply, ok := <-a.replies
	if !ok {
		return 0, socks5.Addr{}, net.ErrClosed
	}
	return copy(p, reply), a.dst, nil
}

func (a *memoryUDPAssoc) Close() error {
	close(a.replies)
	return nil
}

func TestUDPAssociateFlush(t *testing.T) {
	for _, mode := range []string{"order", "early reply and close"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t, rules.Config{DefaultAction: rules.Tunnel}, Options{})
			key := flowKey(L, healthDst)
			rec := &flows.Record{PID: 400}
			_, cancel := context.WithCancel(t.Context())
			s := &udpSession{c: h.c, local: key.Src, tun: h.tun, owner: 400, cancel: cancel}
			h.c.sessions[sessKey{key.Src, ""}] = s
			h.c.udp[key] = &udpFlow{route: rules.Tunnel, rec: rec}
			a := &memoryUDPAssoc{dst: socks5.AddrFromAddrPort(key.Dst), replies: make(chan string, 1)}
			send := func(id string) { s.send([]byte(id), key.Dst, new(divert.Address), rec, time.Now()) }
			send("1")
			if mode == "order" {
				send("2")
				a.afterFirst = func() { send("3") }
				s.activate(a)
				send("4")
				if a.writes != "1234" || rec.Sent.Load() != 4 || h.c.UDPDropped.Load() != 0 || h.c.UDPTunneled.Load() != 4 {
					t.Fatalf("wire=%q sent=%d dropped=%d", a.writes, rec.Sent.Load(), h.c.UDPDropped.Load())
				}
				return
			}
			a.afterFirst = func() {
				for range sessionQueueMax + 1 {
					send("2")
				}
				if h.c.UDPDropped.Load() != 1 {
					t.Fatal("startup queue limit not enforced")
				}
				a.replies <- "early"
				if i := h.next(t); i.addr.Outbound() || string(i.pkt.Payload()) != "early" {
					t.Fatal("missing early reply")
				}
				s.close()
			}
			s.activate(a)
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.state != sessClosed || s.queue != nil || rec.Sent.Load() != 1 || a.writes != "1" {
				t.Fatalf("state=%v queue=%d wire=%q", s.state, len(s.queue), a.writes)
			}
		})
	}
}
