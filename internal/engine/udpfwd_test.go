package engine

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/packet"
)

func TestUDPForwarder(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			echo.WriteToUDPAddrPort(append([]byte("re:"), buf[:n]...), from)
		}
	}()
	got := make(chan []byte, 4)
	f := &udpForwarder{
		listen: func(v6 bool, index uint32) (*net.UDPConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		},
		deliver: func(pkt []byte) { got <- pkt },
		dnsIdle: time.Millisecond,
	}
	defer f.close()
	app := netip.MustParseAddrPort("198.18.0.1:5000")
	dst := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	p, _ := packet.Parse(packet.BuildUDP(app, dst, []byte("hi")))
	// UDP can lose a datagram even on loopback. Resend on a short timeout;
	// two valid replies still have to reach the original application socket.
	deadline := time.After(3 * time.Second)
	for received := 0; received < 2; {
		f.send(&p)
		select {
		case b := <-got:
			r, err := packet.Parse(b)
			if err != nil || r.Src() != dst || r.Dst() != app || string(r.Payload()) != "re:hi" || !r.VerifyChecksums() {
				t.Fatalf("%v %v -> %v %q", err, r.Src(), r.Dst(), r.Payload())
			}
			received++
		case <-time.After(100 * time.Millisecond):
		case <-deadline:
			t.Fatal("no reply")
		}
	}
	if f.len() != 1 || f.Sent.Load() < 2 || f.Recv.Load() < 2 {
		t.Fatalf("socks %d sent %d recv %d", f.len(), f.Sent.Load(), f.Recv.Load())
	}
	// Not DNS only: kept past the DNS idle time, closed past the idle one.
	f.sweep(time.Now().Add(time.Second))
	if f.len() != 1 {
		t.Fatal("swept early")
	}
	f.sweep(time.Now().Add(2 * time.Minute))
	if f.len() != 0 {
		t.Fatal("not swept")
	}
	f.close()
	f.send(&p)
	if f.Dropped.Load() != 1 {
		t.Fatal("sent after close")
	}
}

// While the OS is closing an idle socket, a new datagram must not reuse
// another socket about to be closed in the same sweep.
func TestUDPForwarderDuringSweep(t *testing.T) {
	f := &udpForwarder{listen: func(bool, uint32) (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	}}
	defer f.close()
	apps := []netip.AddrPort{
		netip.MustParseAddrPort("198.18.0.1:5000"),
		netip.MustParseAddrPort("198.18.0.1:5001"),
	}
	// Hold both descriptors so whichever close comes first must wait.
	hold := make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	defer release()
	for _, app := range apps {
		s := f.sock(fwdKey{app, 7}, 0)
		if s == nil {
			t.Fatal("no socket")
		}
		s.last.Store(time.Now().Add(-2 * time.Minute).UnixNano())
		raw, err := s.conn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		ready := make(chan struct{})
		go func() {
			raw.Control(func(uintptr) { close(ready); <-hold })
		}()
		select {
		case <-ready:
		case <-time.After(3 * time.Second):
			t.Fatal("could not hold socket")
		}
	}
	done := make(chan struct{})
	go func() {
		f.sweep(time.Now())
		close(done)
	}()
	until := time.Now().Add(3 * time.Second)
	for f.len() == len(apps) && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if f.len() == len(apps) {
		t.Fatal("sweep did not start")
	}
	for _, app := range apps {
		if f.sock(fwdKey{app, 7}, 0) == nil {
			t.Fatal("no replacement socket")
		}
	}
	release()
	<-done
	if n := f.len(); n != len(apps) {
		t.Fatalf("sweep left %d of %d active sockets", n, len(apps))
	}
}
