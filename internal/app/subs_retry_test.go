package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/hysteria"
	"github.com/lardan099/hyroute/internal/socks5"
	"github.com/lardan099/hyroute/internal/tunnels"
)

func TestSubscriptionRetryDelay(t *testing.T) {
	now := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	for header, want := range map[string]time.Duration{
		"": time.Second, "bad": time.Second, "0": 0, "5": 5 * time.Second,
		"6": -1, "18446744073709551616": -1,
		now.Add(3 * time.Second).Format(http.TimeFormat): 3 * time.Second,
		now.Add(-time.Hour).Format(http.TimeFormat):      0,
		now.Add(time.Hour).Format(http.TimeFormat):       -1,
	} {
		if got := subRetryDelay(header, now); got != want {
			t.Errorf("%q: got %v, want %v", header, got, want)
		}
	}
}

type retryEndpoint struct {
	stubRunner
	err   error
	calls atomic.Int32
}

func (r *retryEndpoint) Dial(context.Context, socks5.Addr) (net.Conn, error) {
	r.calls.Add(1)
	return nil, r.err
}

type retrySession struct {
	NopSession
	ep *tunnels.Endpoint
}

func (s retrySession) Endpoint(string) *tunnels.Endpoint { return s.ep }

func TestSubscriptionRetryPath(t *testing.T) {
	for _, tc := range []struct {
		name                string
		direct, vpn         error
		wantDirect, wantVPN int32
	}{
		{"early-close-direct", io.EOF, syscall.ECONNREFUSED, 2, 1},
		{"early-close-vpn", syscall.ECONNREFUSED, io.EOF, 1, 2},
		{"no-retry", syscall.ECONNREFUSED, syscall.ECONNREFUSED, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newCtl(t)
			if _, err := c.ImportURIs(link); err != nil {
				t.Fatal(err)
			}
			r := &retryEndpoint{err: tc.vpn}
			m := &tunnels.Manager{New: func(hysteria.Profile, tunnels.Hooks) tunnels.Runner { return r }}
			ep, release := m.Acquire(hysteria.Profile{ID: "test"})
			defer release()
			c.sess = retrySession{ep: ep}
			orig := directTransport
			defer func() { directTransport = orig }()
			var calls atomic.Int32
			directTransport = &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, tc.direct
			}}
			if _, err := c.httpFetch(t.Context(), "https://panel.example/sub/test"); err == nil {
				t.Fatal("unexpected success")
			}
			if calls.Load() != tc.wantDirect || r.calls.Load() != tc.wantVPN {
				t.Fatalf("attempts direct %d, VPN %d, want %d/%d", calls.Load(), r.calls.Load(), tc.wantDirect, tc.wantVPN)
			}
		})
	}
}

func TestSubscriptionRetryFreshHTTP1(t *testing.T) {
	c, _ := newCtl(t)
	var calls atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			if r.ProtoMajor != 2 {
				t.Error("initial request should negotiate HTTP/2")
			}
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.ProtoMajor != 1 || !r.Close {
			t.Error("compatible retry needs HTTP/1.1 on a fresh connection")
		}
		fmt.Fprintln(w, "hy2://demo@one.example:443")
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	orig := directTransport
	directTransport = s.Client().Transport.(*http.Transport).Clone()
	defer func() { directTransport.CloseIdleConnections(); directTransport = orig }()
	if _, err := c.PreviewSubscription(s.URL); err != nil || calls.Load() != 2 {
		t.Fatalf("preview: %v, calls %d", err, calls.Load())
	}
}

func TestSubscriptionNoRetryPartialBody(t *testing.T) {
	c, _ := newCtl(t)
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Length", "200")
		fmt.Fprintln(w, "hy2://demo@one.example:443")
	}))
	defer s.Close()
	orig := directTransport
	directTransport = s.Client().Transport.(*http.Transport).Clone()
	defer func() { directTransport.CloseIdleConnections(); directTransport = orig }()
	if _, err := c.PreviewSubscription(s.URL); err == nil || calls.Load() != 1 {
		t.Fatal("partial body accepted or retried")
	}
}

func TestSubscriptionRetry503(t *testing.T) {
	c, _ := newCtl(t)
	c.Version = "v1.2.3"
	c.Device = func(string) DeviceInfo { return DeviceInfo{HWID: "device", OS: "Windows"} }
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Header.Get("X-Hwid") != "device" || r.Header.Get("X-Device-Os") != "Windows" ||
			r.URL.Path != "/secret" || r.Header.Get("Accept") != "text/plain, */*" {
			t.Error("request lost device or subscription details")
		}
		if r.UserAgent() == "v2rayN/HyRoute-v1.2.3 HyRoute/v1.2.3" && (n == 2 || n == 4) {
			w.Header().Set("Profile-Title", "Test")
			fmt.Fprintln(w, "hy2://a@one.example:443#ONE")
			return
		}
		w.Header().Set("Retry-After", "0")
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	defer s.Close()
	orig := directTransport
	directTransport = s.Client().Transport.(*http.Transport).Clone()
	defer func() { directTransport.CloseIdleConnections(); directTransport = orig }()

	p, err := c.PreviewSubscription(s.URL + "/secret")
	if err != nil || p.Count != 1 || p.Title != "Test" || calls.Load() != 2 {
		t.Fatalf("preview: %v, calls %d", err, calls.Load())
	}
	sub, err := c.AddSubscription(SubInput{Token: p.Token, Enabled: true, Interval: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	id := c.Profiles()[0].ID
	if _, err := c.UpdateSubscription(sub.ID); err != nil || calls.Load() != 4 {
		t.Fatalf("update: %v, calls %d", err, calls.Load())
	}
	_, err = c.UpdateSubscription(sub.ID)
	if err == nil || !strings.Contains(err.Error(), "503") || strings.Contains(err.Error(), "secret") ||
		calls.Load() != 6 || len(c.Profiles()) != 1 || c.Profiles()[0].ID != id {
		t.Fatalf("persistent 503: %v, calls %d", err, calls.Load())
	}
	reopened, _ := newCtlAt(t, c.Store)
	snapshot, snapErr := reopened.Store.CurrentSnapshot(sub.ID)
	if snapErr != nil || string(snapshot) != "hy2://a@one.example:443#ONE\n" ||
		len(reopened.Profiles()) != 1 || reopened.Profiles()[0].ID != id ||
		len(reopened.Subscriptions()) != 1 || strings.Contains(reopened.Subscriptions()[0].LastError, "secret") {
		t.Fatal("failed refresh changed saved data or disclosed the URL")
	}
}

func TestSubscriptionRetryConnectionClosed(t *testing.T) {
	for _, err := range []error{io.ErrUnexpectedEOF, syscall.ECONNRESET, syscall.Errno(10054), syscall.Errno(10053)} {
		if !subConnectionClosed(&net.OpError{Op: "read", Err: err}) {
			t.Errorf("missed %v", err)
		}
	}
	if subConnectionClosed(context.Canceled) || subConnectionClosed(syscall.ECONNREFUSED) {
		t.Fatal("cancellation and connection refusal are not early closes")
	}
	c, _ := newCtl(t)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "hy2://a@one.example:443#ONE")
	}))
	defer s.Close()
	orig := directTransport
	directTransport = s.Client().Transport.(*http.Transport).Clone()
	defer func() { directTransport.CloseIdleConnections(); directTransport = orig }()
	var calls atomic.Int32
	d := &net.Dialer{}
	directTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			return nil, io.EOF
		}
		return d.DialContext(ctx, network, addr)
	}
	p, err := c.PreviewSubscription(s.URL)
	if err != nil || p.Count != 1 || calls.Load() != 2 {
		t.Fatalf("preview: %v, dials %d", err, calls.Load())
	}
}

func TestSubscriptionMasksEchoedAddress(t *testing.T) {
	c, _ := newCtl(t)
	body := "hy2://demo@node.example:443"
	sub := addSub(t, c, &body)
	body = "Invalid subscription: " + subURL
	check := func(err error) {
		t.Helper()
		if err == nil || strings.Contains(err.Error(), "SECRETTOKEN123") || strings.Contains(err.Error(), "anothersecret99") {
			t.Error("panel reply exposed the subscription address")
		}
	}
	preview, _ := newCtl(t)
	preview.Fetch = c.Fetch
	_, err := preview.PreviewSubscription(subURL)
	check(err)
	_, err = c.UpdateSubscription(sub.ID)
	check(err)
	if strings.Contains(c.Subscriptions()[0].LastError, "SECRETTOKEN123") {
		t.Error("subscription address stored in the visible error message")
	}
}

func TestSubscriptionResponseDoesNotExposeURL(t *testing.T) {
	c, _ := newCtl(t)
	for _, response := range []string{
		"HTTP/1.1 503 /private-token\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 302 Found\r\nLocation: /private-token%zz\r\nContent-Length: 0\r\n\r\n",
	} {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			io.WriteString(conn, response)
		}))
		orig := directTransport
		directTransport = s.Client().Transport.(*http.Transport).Clone()
		_, err := c.httpFetch(t.Context(), s.URL+"/private-token")
		directTransport.CloseIdleConnections()
		directTransport = orig
		s.Close()
		if err == nil || strings.Contains(err.Error(), "private-token") || strings.Contains(err.Error(), s.URL) {
			t.Error("response or redirect exposed subscription URL")
		}
	}
}

func TestSubscriptionNoRetry(t *testing.T) {
	c, _ := newCtl(t)
	for _, tt := range []struct {
		https bool
		code  int
		after string
	}{
		{false, 503, ""}, {true, 403, ""}, {true, 429, ""}, {true, 503, "60"},
	} {
		var calls atomic.Int32
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", tt.after)
			w.WriteHeader(tt.code)
		})
		start := httptest.NewServer
		if tt.https {
			start = httptest.NewTLSServer
		}
		s := start(handler)
		orig := directTransport
		directTransport = s.Client().Transport.(*http.Transport).Clone()
		_, err := c.httpFetch(t.Context(), s.URL)
		directTransport.CloseIdleConnections()
		directTransport = orig
		s.Close()
		if err == nil || calls.Load() != 1 {
			t.Errorf("%+v: %v, calls %d", tt, err, calls.Load())
		}
	}
}
