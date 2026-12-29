package engine

import (
	"fmt"
	"math/bits"
	"net/netip"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	windowsTun4  = netip.MustParseAddr("198.18.0.1")
	windowsTun6  = netip.MustParseAddr("fdfe:dcba:9876::1")
	ipHelper     = windows.NewLazySystemDLL("iphlpapi.dll")
	initAddress  = ipHelper.NewProc("InitializeUnicastIpAddressEntry")
	addAddress   = ipHelper.NewProc("CreateUnicastIpAddressEntry")
	setInterface = ipHelper.NewProc("SetIpInterfaceEntry")
	initRoute    = ipHelper.NewProc("InitializeIpForwardEntry")
	addRoute     = ipHelper.NewProc("CreateIpForwardEntry2")
	delRoute     = ipHelper.NewProc("DeleteIpForwardEntry2")
)

type tunRoute struct {
	prefix netip.Prefix
	index  uint32
	metric uint64
}

func physicalInterface(routes []tunRoute, dst netip.Addr) (uint32, error) {
	best := -1
	var index uint32
	var metric uint64
	for _, r := range routes {
		n := r.prefix.Bits()
		if !r.prefix.Contains(dst) || n < best {
			continue
		}
		if n > best || r.metric < metric || r.metric == metric && r.index < index {
			index, best, metric = r.index, n, r.metric
		}
	}
	if index == 0 {
		return 0, fmt.Errorf("нет маршрута Windows до %s вне адаптера GRoute", dst)
	}
	return index, nil
}

func winAddress(addr netip.Addr) (raw windows.RawSockaddrInet) {
	if addr.Is4() {
		v := (*windows.RawSockaddrInet4)(unsafe.Pointer(&raw))
		v.Family, v.Addr = windows.AF_INET, addr.As4()
	} else {
		v := (*windows.RawSockaddrInet6)(unsafe.Pointer(&raw))
		v.Family, v.Addr = windows.AF_INET6, addr.As16()
	}
	return raw
}
func routeAddress(raw *windows.RawSockaddrInet) netip.Addr {
	switch raw.Family {
	case windows.AF_INET:
		return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(raw)).Addr)
	case windows.AF_INET6:
		return netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(raw)).Addr)
	default:
		return netip.Addr{}
	}
}

// readPhysicalRoutes includes active OpenVPN and LAN routes. The Windows route
// and interface metrics are additive after longest-prefix matching.
func readPhysicalRoutes(skip uint64) ([]tunRoute, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	ifaces := make(map[[2]uint64]windows.MibIpInterfaceRow)
	var routes []tunRoute
	for _, row := range table.Rows() {
		if row.InterfaceLuid == skip || row.Loopback != 0 || row.ValidLifetime == 0 {
			continue
		}
		raw := &row.DestinationPrefix.Prefix
		p := netip.PrefixFrom(routeAddress(raw), int(row.DestinationPrefix.PrefixLength))
		if !p.IsValid() {
			continue
		}
		key := [2]uint64{row.InterfaceLuid, uint64(raw.Family)}
		iface, ok := ifaces[key]
		if !ok {
			iface = windows.MibIpInterfaceRow{Family: raw.Family, InterfaceLuid: row.InterfaceLuid}
			if err := windows.GetIpInterfaceEntry(&iface); err != nil {
				return nil, err
			}
			ifaces[key] = iface
		}
		if iface.Connected != 0 {
			routes = append(routes, tunRoute{p.Masked(), row.InterfaceIndex, uint64(iface.Metric) + uint64(row.Metric)})
		}
	}
	return routes, nil
}

func checkTunAddresses(routes []tunRoute) error {
	for _, r := range routes {
		if r.prefix.Bits() > 2 && (r.prefix.Contains(windowsTun4) || r.prefix.Contains(windowsTun6)) {
			return fmt.Errorf("адрес адаптера GRoute уже используется сетью %s", r.prefix)
		}
	}
	return nil
}

// Configure only the newly created adapter. All addresses and routes are
// volatile and tied to its LUID, including during a failed start.
func configureTun(luid uint64, mtu int) error {
	for _, addr := range []netip.Addr{windowsTun4, windowsTun6} {
		raw := winAddress(addr)
		iface := windows.MibIpInterfaceRow{InterfaceLuid: luid, Family: raw.Family}
		if err := windows.GetIpInterfaceEntry(&iface); err != nil {
			return err
		}
		iface.UseAutomaticMetric, iface.Metric = 0, 1
		iface.DadTransmits, iface.NlMtu = 0, uint32(mtu)
		if addr.Is4() {
			iface.SitePrefixLength = 0
		}
		if status, _, _ := setInterface.Call(uintptr(unsafe.Pointer(&iface))); status != 0 {
			return syscall.Errno(status)
		}
		var row windows.MibUnicastIpAddressRow
		initAddress.Call(uintptr(unsafe.Pointer(&row)))
		row.InterfaceLuid = luid
		row.Address = *(*windows.RawSockaddrInet6)(unsafe.Pointer(&raw))
		row.OnLinkPrefixLength = uint8(addr.BitLen())
		row.DadState = windows.IpDadStatePreferred
		if status, _, _ := addAddress.Call(uintptr(unsafe.Pointer(&row))); status != 0 {
			return syscall.Errno(status)
		}
	}
	return nil
}

func capturePrefixes(routes []tunRoute) (map[netip.Prefix]bool, error) {
	want := map[netip.Prefix]bool{}
	// Route both families even if a physical default is currently absent.
	roots := []tunRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0")}, {prefix: netip.MustParsePrefix("::/0")}}
	for _, r := range append(roots, routes...) {
		p := r.prefix
		addr := p.Addr()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() ||
			addr == netip.MustParseAddr("255.255.255.255") {
			continue
		}
		n := p.Bits()
		if n == addr.BitLen() {
			if r.metric <= 1 {
				return nil, fmt.Errorf("маршрут %s имеет приоритет не ниже адаптера GRoute", p)
			}
			want[p] = true
			continue
		}
		// Two halves outrank the existing route without removing it, including
		// a split default or corporate prefix installed by a second VPN.
		left := netip.PrefixFrom(addr, n+1)
		b := addr.As16()
		i := n
		if addr.Is4() {
			i += 96
		}
		b[i/8] |= 1 << (7 - i%8)
		right := netip.AddrFrom16(b)
		if addr.Is4() {
			right = right.Unmap()
		}
		want[left], want[netip.PrefixFrom(right, n+1)] = true, true
	}
	return want, nil
}

func changeTunRoute(luid uint64, p netip.Prefix, add bool) error {
	var row windows.MibIpForwardRow2
	initRoute.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	row.DestinationPrefix = windows.IpAddressPrefix{Prefix: winAddress(p.Addr()), PrefixLength: uint8(p.Bits())}
	row.NextHop = winAddress(netip.PrefixFrom(p.Addr(), 0).Masked().Addr())
	row.Metric = 0
	action := delRoute
	if add {
		action = addRoute
	}
	if status, _, _ := action.Call(uintptr(unsafe.Pointer(&row))); status != 0 {
		return fmt.Errorf("маршрут TUN %s: %w", p, syscall.Errno(status))
	}
	return nil
}

type tunNetwork struct {
	mu        sync.Mutex
	luid      uint64
	physical  []tunRoute
	installed map[netip.Prefix]bool
	updated   time.Time
}

// sync updates only this adapter's routes. Its caller tears the adapter down
// on any error, including after a partial refresh.
func (n *tunNetwork) sync() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	routes, err := readPhysicalRoutes(n.luid)
	if err != nil {
		return err
	}
	if err := checkTunAddresses(routes); err != nil {
		return err
	}
	want, err := capturePrefixes(routes)
	if err != nil {
		return err
	}
	for p := range want {
		if !n.installed[p] {
			if err := changeTunRoute(n.luid, p, true); err != nil {
				return err
			}
			n.installed[p] = true
		}
	}
	for p := range n.installed {
		if !want[p] {
			if err := changeTunRoute(n.luid, p, false); err != nil {
				return err
			}
			delete(n.installed, p)
		}
	}
	n.physical, n.updated = routes, time.Now()
	return nil
}

func (n *tunNetwork) outbound(dst netip.Addr) (uint32, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if time.Since(n.updated) > time.Second {
		routes, err := readPhysicalRoutes(n.luid)
		if err != nil {
			return 0, err
		}
		n.physical, n.updated = routes, time.Now()
	}
	return physicalInterface(n.physical, dst)
}

// IP_UNICAST_IF uses a network-order index on IPv4 and host order on IPv6.
func bindTunSocket(index uint32, v6 bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		level, value := windows.IPPROTO_IP, int(bits.ReverseBytes32(index))
		if v6 {
			level, value = windows.IPPROTO_IPV6, int(index)
		}
		var err error
		if controlErr := raw.Control(func(fd uintptr) { err = windows.SetsockoptInt(windows.Handle(fd), level, 31, value) }); controlErr != nil {
			return controlErr
		}
		return err
	}
}
