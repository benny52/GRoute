package hysteria

import (
	"net/netip"
	"runtime"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestSupervisorConfiguresPortRelay(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("requires UDP owner lookup")
	}
	p := Profile{Host: "192.0.2.1", Ports: "443,8443", Hop: Hop{Interval: "5s"}}
	s, ch, _ := newSupervisor(t, "ok", p)
	var dest string
	s.LogLine = func(line LogLine) {
		if line.Msg == "connected to server" {
			dest = line.Str("addr")
		}
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	waitState(t, ch, Connected)
	s.Stop()
	addr, err := netip.ParseAddrPort(dest)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 || s.Profile.Ports != p.Ports || s.Profile.Hop != p.Hop {
		t.Fatal("the core needs one private local endpoint and the saved profile must keep its ports")
	}
}

func TestPortRelayRechecksReusedPort(t *testing.T) {
	pid := 10
	client := netip.MustParseAddrPort("127.0.0.1:50000")
	wrong := netip.MustParseAddrPort("127.0.0.1:50001")
	r := &portRelay{
		server: netip.MustParseAddr("192.0.2.1"),
		hop:    hopSchedule{ports: []uint16{443, 8443}, lo: 30 * time.Second},
		owns:   func(src netip.AddrPort) bool { return src == client && pid == 10 },
	}
	now := time.Now()
	port := r.uploadTarget(client, now)
	server := netip.AddrPortFrom(r.server, port)
	if port == 0 || r.uploadTarget(wrong, now) != 0 || r.downloadTarget(server, now) != client {
		t.Fatal("foreign process displaced the active client")
	}
	if r.downloadTarget(netip.MustParseAddrPort("192.0.2.2:443"), now).IsValid() ||
		r.downloadTarget(netip.AddrPortFrom(r.server, 53), now).IsValid() {
		t.Fatal("unexpected reply source accepted")
	}
	pid = 11
	now = now.Add(250 * time.Millisecond)
	if r.downloadTarget(server, now).IsValid() {
		t.Error("reply routed to a port reused by another process")
	}
	if r.uploadTarget(client, now) != 0 {
		t.Error("traffic accepted from a port reused by another process")
	}
	pid = 10
	if r.uploadTarget(client, now.Add(time.Second)) == 0 {
		t.Error("temporary owner mismatch disabled the relay permanently")
	}
	pid = 0
	if r.uploadTarget(client, now.Add(2*time.Second)) != 0 {
		t.Error("the previous owner was trusted after the socket closed")
	}
}

func TestHopScheduleRecovery(t *testing.T) {
	now := time.Now()
	h := hopSchedule{ports: []uint16{443, 65535}, lo: 5 * time.Second, hi: 5 * time.Second}
	a := h.destination(now)
	b := h.destination(now.Add(time.Second))
	if a == b || h.destination(now.Add(2*time.Second)) != b {
		t.Fatal("early retry must switch once")
	}
	h.working = b
	if h.destination(now.Add(6*time.Second)) != a {
		t.Fatal("no hop")
	}
	if h.destination(now.Add(7499*time.Millisecond)) != a {
		t.Fatal("premature rollback")
	}
	if h.destination(now.Add(7500*time.Millisecond)) != b {
		t.Fatal("no rollback")
	}
	for i := 1; i < 6; i++ {
		if h.destination(now.Add(7500*time.Millisecond+time.Duration(i)*5*time.Second)) != b {
			t.Fatal("quiet port reused")
		}
	}
	if h.destination(now.Add(37500*time.Millisecond)) != a {
		t.Fatal("quiet port was not retried")
	}
	h.working = a
	if h.destination(now.Add(40*time.Second)) != a {
		t.Fatal("healthy port rolled back")
	}
}

func TestHopValidationAndGecko(t *testing.T) {
	for _, hop := range []Hop{{Interval: "5s", MinInterval: "6s"}, {MinInterval: "15s", MaxInterval: "10s"}} {
		p := Profile{Host: "host.test", Ports: "443,444", Hop: hop}
		if p.Validate() == nil {
			t.Fatalf("invalid interval accepted: %+v", hop)
		}
	}
	for _, sizes := range [][2]int{{-1, 200}, {800, 500}, {512, 2049}, {0, 100}} {
		p := Profile{Host: "host.test", Ports: "443", Obfs: Obfs{Type: "gecko", Password: "test", MinPacketSize: sizes[0], MaxPacketSize: sizes[1]}}
		if p.Validate() == nil {
			t.Fatalf("invalid packet sizes accepted: %v", sizes)
		}
	}
}

func TestPortRelayConfig(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("requires UDP owner lookup")
	}
	for _, host := range []string{"gecko.test", "192.0.2.1"} {
		for _, sni := range []string{"", "preserve.test"} {
			p := Profile{Host: host, Ports: "443,443,65534-65535", TLS: TLS{SNI: sni, PinSHA256: "pin"}, Hop: Hop{Interval: "10s"}}
			opts := RunOptions{ServerIP: "192.0.2.1"}
			r, err := preparePortRelay(&p, &opts)
			if err != nil || r == nil {
				t.Fatalf("create: %v", err)
			}
			defer r.close()
			cfg, err := BuildConfig(&p, opts)
			var client yConfig
			wantSNI := sni
			if wantSNI == "" {
				wantSNI = host
			}
			if err != nil || yaml.Unmarshal(cfg, &client) != nil || client.Server != opts.UDPRelay ||
				client.Transport != nil || client.TLS == nil || client.TLS.SNI != wantSNI || client.TLS.PinSHA256 != "pin" {
				t.Fatal("relay must keep certificate verification on the original target")
			}
			dest, parseErr := netip.ParseAddrPort(opts.UDPRelay)
			if len(r.hop.ports) != 3 || r.hop.ports[2] != 65535 || r.server != netip.MustParseAddr("192.0.2.1") ||
				parseErr != nil || !dest.Addr().IsLoopback() || opts.ServerIP != "192.0.2.1" || p.TLS.SNI != sni || p.TLS.PinSHA256 != "pin" || p.TLS.Insecure || p.Hop != (Hop{}) {
				t.Fatal("routing or TLS configuration changed unexpectedly")
			}
		}
	}
	for _, p := range []Profile{{Host: "192.0.2.1", Ports: "443,443"}, {Host: "host.test", Ports: "443,5000-6000"}} {
		if r, err := preparePortRelay(&p, &RunOptions{}); err != nil || r != nil {
			t.Fatal("unexpected relay")
		}
	}
}
