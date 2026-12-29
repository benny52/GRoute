package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/lardan099/hyroute/internal/divert"
	"github.com/lardan099/hyroute/internal/packet"
	"github.com/lardan099/hyroute/internal/procinfo"
	"github.com/lardan099/hyroute/internal/wintun"
	"golang.org/x/sys/windows"
)

type windowsTunDevice interface {
	Read([]byte) (int, error)
	Write([]byte) error
	Close()
}

type windowsTUN struct {
	dev      windowsTunDevice
	network  tunNetwork
	fwd      *udpForwarder
	stopOnce sync.Once
}

// Open creates the adapter and its local addresses before the relay binds.
// Start installs capture routes only after the relay is ready.
func (e *Engine) Open() error {
	t := e.tun
	if t == nil || t.dev != nil {
		return nil
	}
	mtu := e.Opt.TUNMTU
	if mtu == 0 {
		mtu = 1500
	}
	if mtu < 1280 || mtu > 65535 {
		return fmt.Errorf("MTU адаптера TUN должен быть от 1280 до 65535")
	}
	routes, err := readPhysicalRoutes(0)
	if err != nil {
		return err
	}
	if err := checkTunAddresses(routes); err != nil {
		return err
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && (p.Contains(windowsTun4) || p.Contains(windowsTun6)) {
			return fmt.Errorf("адрес адаптера GRoute пересекается с сетью %s", p.Masked())
		}
	}
	dev, err := wintun.Open(e.cfg.WintunDLL)
	if err != nil {
		return err
	}
	if err := configureTun(dev.LUID, mtu); err != nil {
		dev.Close()
		return fmt.Errorf("настройка адресов Wintun: %w", err)
	}
	t.network.luid, t.network.installed = dev.LUID, map[netip.Prefix]bool{}
	t.dev = dev
	return nil
}

func (e *Engine) ListenIPs() []netip.Addr {
	return []netip.Addr{windowsTun4, windowsTun6}
}

func (e *Engine) DialDirect(ctx context.Context, _ netip.Addr, dst netip.AddrPort) (net.Conn, error) {
	index, err := e.tun.network.outbound(dst.Addr())
	if err != nil {
		return nil, err
	}
	v6 := dst.Addr().Is6()
	d := net.Dialer{Control: bindTunSocket(index, v6)}
	network := "tcp4"
	if v6 {
		network = "tcp6"
	}
	return d.DialContext(ctx, network, dst.String())
}

func listenTunUDP(v6 bool, index uint32) (*net.UDPConn, error) {
	network, addr := "udp4", "0.0.0.0:0"
	if v6 {
		network, addr = "udp6", "[::]:0"
	}
	ctl := net.ListenConfig{Control: bindTunSocket(index, v6)}
	c, err := ctl.ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
}

func (e *Engine) startTun() error {
	if e.Opt.RelayPort == 0 {
		e.stopTun()
		return errors.New("TUN: ретранслятор не запущен")
	}
	if err := e.Open(); err != nil {
		return err
	}
	if pid, err := procinfo.ServicePID("Dnscache"); err == nil {
		e.DnscachePID.Store(pid)
	}
	e.SysDNS.Refresh()
	if err := e.tun.network.sync(); err != nil {
		e.stopTun()
		return fmt.Errorf("настройка маршрутов Wintun: %w", err)
	}
	e.driverVersion = "Wintun"
	e.stop = make(chan struct{})
	e.running.Store(true)
	e.DirectTraffic.Measured.Store(true)
	e.wg.Add(3)
	go e.tunReadLoop()
	go e.tunMaintain()
	go func() { defer e.wg.Done(); e.Procs.Run(e.stop) }()
	return nil
}

func (e *Engine) tunReadLoop() {
	defer e.wg.Done()
	buf := make([]byte, 65535)
	var addr divert.Address
	addr.SetOutbound(true)
	for e.running.Load() && !e.failed.Load() {
		n, err := e.tun.dev.Read(buf)
		if err != nil {
			e.tunFailed(err)
			return
		}
		raw := buf[:n]
		if p, err := packet.Parse(raw); err == nil && p.DstPort() == 53 {
			e.HandleDNS(raw, true)
		}
		e.HandlePacket(raw, &addr)
	}
}

func (e *Engine) deliverTun(pkt []byte) {
	if p, err := packet.Parse(pkt); err == nil && p.SrcPort() == 53 {
		e.HandleDNS(pkt, false)
	}
	if err := e.tun.dev.Write(pkt); err != nil {
		// A full ring drops this packet (TCP will retransmit).
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) && !errors.Is(err, io.ErrClosedPipe) && e.running.Load() {
			go e.tunFailed(err)
		}
	}
}

func (e *Engine) injectTun(raw []byte, addr *divert.Address) {
	if !addr.Outbound() {
		e.deliverTun(raw)
		return
	}
	// The Core reflects all supported TCP into the local relay. Outbound
	// direct UDP is the only traffic we can send using a physical socket.
	p, err := packet.Parse(raw)
	if err == nil && p.Proto == packet.ProtoUDP {
		e.sendTunUDP(&p, 0)
	}
}

func (e *Engine) sendTunUDP(p *packet.Packet, pid uint32) {
	if e.running.Load() && !e.failed.Load() && !e.Opt.TCPOnly {
		e.tun.fwd.sendOwned(p, pid)
	}
}

func (e *Engine) tunMaintain() {
	defer e.wg.Done()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-e.stop:
			return
		case now := <-tick.C:
			if err := e.tun.network.sync(); err != nil {
				e.tunFailed(err)
				return
			}
			e.Maintain(now)
			e.tun.fwd.sweep(now)
		}
	}
}

func (e *Engine) tunFailed(err error) {
	if !e.running.Load() || !e.failed.CompareAndSwap(false, true) {
		return
	}
	e.log.Error("Wintun остановлен", "err", err)
	e.resetReflected()
	if e.cfg.OnFail != nil {
		e.cfg.OnFail()
	}
	e.tun.fwd.close()
	e.Core.Close()
	// The owner has armed its kill switch before adapter removal.
	e.tun.dev.Close()
}

func (e *Engine) stopTun() {
	e.tun.stopOnce.Do(func() {
		if e.running.Swap(false) {
			close(e.stop)
			e.resetReflected()
		}
		e.tun.fwd.close()
		e.Core.Close()
		if e.tun.dev != nil {
			e.tun.dev.Close()
		}
		e.wg.Wait()
	})
}
