package app

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lardan099/hyroute/internal/socks5"
	"github.com/lardan099/hyroute/internal/tunnels"
)

type speedSite struct {
	url     string
	domains []string
}

var speedSites = map[string]speedSite{
	"speedtest": {"https://www.speedtest.net/", []string{"speedtest.net", "ooklaserver.net", "ookla.com", "speedtestcustom.com"}},
	"yandex":    {"https://yandex.ru/internet/", []string{"yandex.ru", "ya.ru", "yandex.net", "yandex.com", "yastatic.net", "yandexcdn.net"}},
}

func (s speedSite) target(authority string) (socks5.Addr, bool) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil || len(host) > 253 || host == "" {
		return socks5.Addr{}, false
	}
	host = strings.ToLower(host)
	for _, part := range strings.Split(host, ".") {
		if len(part) == 0 || len(part) > 63 || strings.Trim(part, "-") != part {
			return socks5.Addr{}, false
		}
		for _, c := range part {
			if c != '-' && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') {
				return socks5.Addr{}, false
			}
		}
	}
	for _, d := range s.domains {
		if host != d && !strings.HasSuffix(host, "."+d) {
			continue
		}
		if port == "443" || (d == "ooklaserver.net" && (port == "8080" || port == "5060")) {
			n, _ := strconv.Atoi(port)
			return socks5.Addr{Host: host, Port: uint16(n)}, true
		}
	}
	return socks5.Addr{}, false
}

type speedProxy struct {
	site  speedSite
	ep    *tunnels.Endpoint
	once  sync.Once
	ready chan struct{}
}

func (p *speedProxy) serve(ctx context.Context, ln net.Listener, w SpeedWindow) {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if !w.Owns(c) {
			c.Close()
			continue
		}
		workers.Go(func() {
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			p.serveConn(ctx, c)
		})
	}
}

// Only an absolute-form request sent through the fixed proxy obtains the
// destination. A browser ignoring the proxy reaches the loopback address in
// origin form and receives no redirect. No other HTTP request is forwarded.
func (p *speedProxy) serveConn(ctx context.Context, c net.Conn) {
	c.SetDeadline(time.Now().Add(20 * time.Second))
	limit := &io.LimitedReader{R: c, N: 16 << 10}
	br := bufio.NewReader(limit)
	req, err := http.ReadRequest(br)
	if err != nil || req.ContentLength != 0 || len(req.TransferEncoding) > 0 {
		return
	}
	if req.Method == http.MethodGet && req.RequestURI == "http://"+c.LocalAddr().String()+"/start" {
		p.once.Do(func() { close(p.ready) })
		fmt.Fprintf(c, "HTTP/1.1 302 Found\r\nLocation: %s\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", p.site.url)
		return
	}
	dst, allowed := p.site.target(req.RequestURI)
	select {
	case <-p.ready:
	default:
		allowed = false
	}
	if req.Method != http.MethodConnect || !allowed {
		io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	// Pass the original hostname to SOCKS. Never resolve or dial it locally.
	dialCtx, cancel := context.WithTimeout(tunnels.Quiet(ctx), 15*time.Second)
	upstream, err := p.ep.Dial(dialCtx, dst)
	cancel()
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stop()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	limit.N = math.MaxInt64 // preserve any TLS bytes already buffered after CONNECT
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(upstream, br)
		upstream.Close()
	}()
	io.Copy(c, upstream)
	c.Close()
	upstream.Close()
	<-done
}
