package socks5

import (
	"context"
	"errors"
	"net"
	"testing"
)

// Cancel after the last bytes arrived but before Read returns them to
// the handshake. An expired deadline cannot interrupt this read anymore.
type cancelOnReply struct {
	net.Conn
	left   int
	cancel context.CancelFunc
}

func (c *cancelOnReply) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.left -= n
	if c.left == 0 {
		c.cancel()
	}
	return n, err
}

func TestCancelAtHandshakeReply(t *testing.T) {
	s := &Server{}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	dst := AddrFromAddrPort(echoServer(t).Addr().(*net.TCPAddr).AddrPort())
	for _, cmd := range []string{"CONNECT", "UDP ASSOCIATE"} {
		t.Run(cmd, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := &Client{Server: s.Addr(), Dial: func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				conn, err := d.DialContext(ctx, "tcp4", s.Addr())
				if err != nil {
					return nil, err
				}
				// Method selection (2) and the reply with an IPv4 address (10).
				return &cancelOnReply{Conn: conn, left: 2 + 10, cancel: cancel}, nil
			}}
			var err error
			if cmd == "CONNECT" {
				var conn net.Conn
				conn, err = client.Connect(ctx, dst)
				if conn != nil {
					conn.Close()
					t.Error("returned a canceled connection")
				}
			} else {
				var a *UDPAssoc
				a, err = client.UDPAssociate(ctx)
				if a != nil {
					a.Close()
					t.Error("returned a canceled association")
				}
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("want context.Canceled, got %v", err)
			}
		})
	}
}
