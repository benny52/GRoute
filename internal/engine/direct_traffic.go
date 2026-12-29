package engine

import (
	"net/netip"
	"slices"

	"github.com/lardan099/hyroute/internal/engine/nat"
	"github.com/lardan099/hyroute/internal/flows"
	"github.com/lardan099/hyroute/internal/packet"
	"github.com/lardan099/hyroute/internal/rules"
)

// tcpCoverage remembers sequence intervals, never their payloads. Normal
// in-order traffic extends a single interval. Keep a bounded number of
// gaps for reordering; merging the oldest can undercount a very late
// segment, but never charges a retransmission twice.
type tcpCoverage []tcpSpan
type tcpSpan struct{ lo, hi int64 }

func (w *tcpCoverage) add(p *packet.Packet) int64 {
	n := int64(len(p.Payload()))
	if n == 0 {
		return 0
	}
	seq := p.Seq()
	if p.TCPFlags()&packet.FlagSYN != 0 {
		seq++
	}
	spans := *w
	lo := int64(seq)
	if len(spans) > 0 {
		last := &spans[len(spans)-1]
		// Unwrap around the latest observed sequence, even past 4 GiB.
		lo = last.hi + int64(int32(seq-uint32(last.hi)))
		if lo == last.hi {
			last.hi += n
			return n
		}
	}
	hi := lo + n
	i := 0
	for i < len(spans) && spans[i].hi < lo {
		i++
	}
	j := i
	for j < len(spans) && spans[j].lo <= hi {
		s := spans[j]
		n -= min(hi, s.hi) - max(lo, s.lo)
		lo, hi = min(lo, s.lo), max(hi, s.hi)
		j++
	}
	spans = slices.Replace(spans, i, j, tcpSpan{lo, hi})
	if len(spans) > 8 {
		spans[0].hi = spans[1].hi
		spans = slices.Delete(spans, 1, 2)
	}
	*w = spans
	return n
}

// observeDirectInbound handles a read-only WinDivert copy. Only a
// matching current packet-level Direct decision can claim its bytes.
// The observer neither creates flows nor prolongs their lifetime.
func (c *Core) observeDirectInbound(raw []byte) {
	p, err := packet.Parse(raw)
	if err != nil || len(p.Payload()) == 0 || !c.DirectTraffic.Measured.Load() {
		return
	}
	key := nat.FlowKey{Src: p.Dst(), Dst: p.Src()}
	switch p.Proto {
	case packet.ProtoTCP:
		c.mu.Lock()
		defer c.mu.Unlock()
		if tf := c.tcp[key]; tf != nil && tf.rec.DirectTraffic != nil {
			tf.rec.DirectTraffic.Add(0, tf.recv.add(&p))
		}
	case packet.ProtoUDP:
		c.directUDPCounter(key.Src, key.Dst, 0).Add(0, int64(len(p.Payload())))
	}
}

// TUN's forwarder reports successful I/O with the checked owner. An
// inbound WinDivert copy has no PID and relies on the existing flow.
func (c *Core) directUDPCounter(local, remote netip.AddrPort, owner uint32) *flows.DirectTraffic {
	c.mu.Lock()
	defer c.mu.Unlock()
	uf := c.udp[nat.FlowKey{Src: local, Dst: remote}]
	if uf != nil && uf.route == rules.Direct && (owner == 0 || owner == uf.rec.PID) {
		return uf.rec.DirectTraffic
	}
	return nil
}
