package app

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/lardan099/hyroute/internal/hysteria"
	"github.com/lardan099/hyroute/internal/socks5"
	"github.com/lardan099/hyroute/internal/tunnels"
)

// A short HTTP body can still look like a valid IP, and a DNS response
// can match the question and ID even when it came from a different port.
func TestProfileCheckReplies(t *testing.T) {
	srv := &socks5.Server{}
	if err := srv.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/short":
			w.Header().Set("Content-Length", "14")
			w.Write([]byte("192.0.2.1"))
		case "/long":
			w.Write([]byte("192.0.2.2" + strings.Repeat(" ", 256) + "unfinished"))
		default:
			w.Write([]byte("203.0.113.77\n"))
		}
	}))
	defer web.Close()
	udp := func() *net.UDPConn {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { u.Close() })
		return u
	}
	dns, other := udp(), udp()
	done := make(chan error, 1)
	go func() {
		var b [2048]byte
		n, src, err := dns.ReadFromUDP(b[:])
		if err != nil {
			done <- err
			return
		}
		var m dnsmessage.Message
		if err := m.Unpack(b[:n]); err != nil {
			done <- err
			return
		}
		m.Response = true
		m.RCode = dnsmessage.RCodeRefused
		first, _ := m.Pack()
		if _, err := other.WriteToUDP(first, src); err != nil {
			done <- err
			return
		}
		m.RCode = dnsmessage.RCodeSuccess
		second, _ := m.Pack()
		_, err = dns.WriteToUDP(second, src)
		done <- err
	}()
	oldIP, oldLat, oldDNS := ipServices, latencyTarget, dnsProbe
	defer func() { ipServices, latencyTarget, dnsProbe = oldIP, oldLat, oldDNS }()
	ipServices = []string{web.URL + "/short", web.URL + "/long", web.URL + "/ok"}
	latencyTarget = socks5.AddrFromAddrPort(web.Listener.Addr().(*net.TCPAddr).AddrPort())
	dnsProbe = socks5.AddrFromAddrPort(dns.LocalAddr().(*net.UDPAddr).AddrPort())
	c, _ := newCtl(t)
	c.Runners = func(hysteria.Profile, tunnels.Hooks) tunnels.Runner {
		return &stubRunner{c: socks5.Client{Server: srv.Addr()}}
	}
	res, _ := c.ImportURIs(link)
	out, err := c.CheckProfile(res.Added[0].ID)
	if err != nil || len(out.Steps) != 5 {
		t.Fatalf("check failed: %+v %v", out, err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DNS query never reached the test server")
	}
	if out.ExternalIP != "203.0.113.77" {
		t.Errorf("used incomplete body %q", out.ExternalIP)
	}
	if !out.OK || !out.Steps[4].OK {
		t.Errorf("wrong DNS reply: %+v", out.Steps[4])
	}
}
