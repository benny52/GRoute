package socks5

import (
	"net"
	"testing"
	"time"
)

// The same association reaches both address families and keeps a stable
// IPv4 endpoint across a trip to IPv6. No external network is needed.
func TestUDPAssociateFamilies(t *testing.T) {
	v4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer v4.Close()
	v6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip("IPv6 loopback unavailable:", err)
	}
	defer v6.Close()
	s := &Server{}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a, err := (&Client{Server: s.Addr()}).UDPAssociate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	var first int
	for i, pc := range []*net.UDPConn{v4, v6, v4} {
		dst := AddrFromAddrPort(pc.LocalAddr().(*net.UDPAddr).AddrPort())
		if err := a.WriteTo([]byte{byte(i)}, dst); err != nil {
			t.Fatal(err)
		}
		var b [128]byte
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, src, err := pc.ReadFromUDP(b[:])
		if err != nil || n != 1 || b[0] != byte(i) {
			t.Fatalf("request %d: %v", i, err)
		}
		if i == 0 {
			first = src.Port
		}
		if i == 2 && src.Port != first {
			t.Fatal("IPv4 source port changed")
		}
		if _, err := pc.WriteToUDP(b[:n], src); err != nil {
			t.Fatal(err)
		}
		a.pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := a.ReadFrom(b[:])
		if err != nil || from != dst || n != 1 || b[0] != byte(i) {
			t.Fatalf("reply %d from %v: %v", i, from, err)
		}
	}
}
