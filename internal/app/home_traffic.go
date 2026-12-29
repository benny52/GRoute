package app

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/lardan099/hyroute/internal/session"
	"github.com/lardan099/hyroute/internal/tunnels"
)

// TrafficRate is payload bytes per second. A nil rate denotes a gap, not an idle link.
type TrafficRate struct {
	Up   float64 `json:"up"`
	Down float64 `json:"down"`
}

type TrafficPoint struct {
	At     int64        `json:"at"`
	VPN    *TrafficRate `json:"vpn,omitempty"`
	Direct *TrafficRate `json:"direct,omitempty"`
}

type bytePair struct{ sent, recv int64 }
type tunnelKey struct {
	id      string
	started time.Time
}

// Attached to statLive, so each session has its own in-memory history even
// while the window is closed. No process names, domains or IPs are recorded.
type trafficHistory struct {
	mu       sync.Mutex
	points   []TrafficPoint
	at       time.Time
	vpn      map[tunnelKey]bytePair
	direct   bytePair
	measured bool
}

func (h *trafficHistory) record(now time.Time, list []tunnels.Status, st session.Stats) {
	current := make(map[tunnelKey]bytePair, len(list))
	for _, t := range list {
		if !t.Test {
			current[tunnelKey{t.ID, t.Started}] = bytePair{t.Sent, t.Recv}
		}
	}
	direct := bytePair{st.DirectSent, st.DirectRecv}
	h.mu.Lock()
	defer h.mu.Unlock()
	point := TrafficPoint{At: now.UnixMilli()}
	elapsed := now.Sub(h.at)
	wall := point.At - h.at.UnixMilli()
	if wall <= 0 {
		h.points = nil
	}
	if elapsed > 0 && elapsed <= 5*time.Second && wall > 0 && wall <= 5000 && !h.at.IsZero() {
		dt := elapsed.Seconds()
		if len(current) > 0 && len(current) == len(h.vpn) {
			rate := &TrafficRate{}
			for key, newPair := range current {
				old, ok := h.vpn[key]
				if !ok || newPair.sent < old.sent || newPair.recv < old.recv {
					rate = nil
					break
				}
				rate.Up += float64(newPair.sent-old.sent) / dt
				rate.Down += float64(newPair.recv-old.recv) / dt
			}
			point.VPN = rate
		}
		if h.measured && st.DirectMeasured && direct.sent >= h.direct.sent && direct.recv >= h.direct.recv {
			point.Direct = &TrafficRate{Up: float64(direct.sent-h.direct.sent) / dt, Down: float64(direct.recv-h.direct.recv) / dt}
		}
	}
	h.at, h.vpn, h.direct, h.measured = now, current, direct, st.DirectMeasured
	h.points = append(h.points, point)
	for len(h.points) > 601 || h.points[0].At < point.At-(10*time.Minute).Milliseconds() {
		h.points = h.points[1:]
	}
}

func (h *trafficHistory) after(after int64) []TrafficPoint {
	h.mu.Lock()
	defer h.mu.Unlock()
	i := len(h.points)
	for i > 0 && h.points[i-1].At > after {
		i--
	}
	return slices.Clone(h.points[i:])
}

// Sample independently of the persistent statistics collector, whose disk
// flushes and settings must not delay or reset the live chart.
func (c *Controller) RunHomeTraffic(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s := c.statLive.Load(); s != nil {
				list, st := s.sess.Tunnels(), s.sess.Stats()
				s.traffic.record(time.Now(), list, st)
			}
		}
	}
}

func (c *Controller) HomeTraffic(after int64) []TrafficPoint {
	if s := c.statLive.Load(); s != nil {
		return s.traffic.after(after)
	}
	return nil
}
