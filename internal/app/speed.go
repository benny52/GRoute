package app

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/lardan099/hyroute/internal/hysteria"
)

type SpeedTestState struct {
	ProfileID string `json:"profileId"`
	Provider  string `json:"provider"`
	Running   bool   `json:"running"`
	Error     string `json:"error,omitempty"`
}

// SpeedWindow is an isolated browser. Only its own processes may use the
// loopback listener. Close must also stop its children and remove its profile.
type SpeedWindow interface {
	Owns(net.Conn) bool
	Done() <-chan struct{}
	Close() error
}

type SpeedTest struct {
	mu     sync.Mutex
	state  SpeedTestState
	cancel context.CancelFunc
	done   chan struct{}
}

func (s *SpeedTest) State() SpeedTestState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *SpeedTest) Stop() {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

type speedLauncher func(proxyAddress string) (SpeedWindow, error)

func (s *SpeedTest) Start(life context.Context, c *Controller, id, provider string, open speedLauncher) error {
	site, ok := speedSites[provider]
	if !ok {
		return errors.New("неизвестный сервис измерения скорости")
	}
	p, err := c.Profile(id)
	if err != nil {
		return errors.New("выбранный сервер не найден")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Running {
		return errors.New("сначала завершите текущую проверку скорости")
	}
	if err := life.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(life)
	done := make(chan struct{})
	s.cancel, s.done = cancel, done
	s.state = SpeedTestState{ProfileID: id, Provider: provider, Running: true}
	go func() {
		defer cancel()
		err := c.runSpeedTest(ctx, p, site, open)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.state.Running = false
		if err != nil {
			s.state.Error = err.Error()
		}
		s.cancel, s.done = nil, nil
		close(done)
	}()
	return nil
}

func (c *Controller) runSpeedTest(ctx context.Context, p hysteria.Profile, site speedSite, open speedLauncher) (result error) {
	if ctx.Err() != nil {
		return nil
	}
	ep, release := c.acquire(p)
	defer release()
	if _, err := waitConnected(ctx, ep, connectWait(p, probeConnectWait), p.EngineName()); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		// The engine's detailed error may identify the server.
		return errors.New("не удалось подключиться к выбранному серверу через " + p.EngineName())
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return errors.New("не удалось открыть локальный порт для проверки скорости")
	}
	defer listener.Close()
	if ctx.Err() != nil {
		return nil
	}
	w, err := open(listener.Addr().String())
	if err != nil {
		return err
	}
	defer func() {
		// A user's Stop is not a connection failure. A cleanup error must
		// still be visible, especially if Edge left files behind.
		if ctx.Err() != nil {
			result = nil
		}
		result = errors.Join(result, w.Close())
	}()

	proxy := speedProxy{ep: ep, site: site, ready: make(chan struct{})}
	proxyCtx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { defer close(stopped); proxy.serve(proxyCtx, listener, w) }()
	// All connections and ownership checks finish before the job handle is closed.
	defer func() { cancel(); listener.Close(); <-stopped }()
	startup := time.NewTimer(30 * time.Second)
	defer startup.Stop()
	check := time.NewTicker(500 * time.Millisecond)
	defer check.Stop()
	ready := proxy.ready
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ep.Stopping():
			return errors.New("туннель выбранного сервера закрыт")
		case <-check.C:
			if ep.Status().State != hysteria.Connected {
				return errors.New("соединение с выбранным сервером прервано")
			}
			current, err := c.Profile(p.ID)
			if err != nil || !hysteria.SameConnection(p, current) {
				return errors.New("выбранный сервер изменён или удалён")
			}
		case <-ready:
			ready = nil
			startup.Stop()
		case <-startup.C:
			return errors.New("окно измерения не подтвердило подключение через выбранный сервер")
		case <-stopped:
			return errors.New("не удалось продолжить проверку через локальный прокси")
		case <-w.Done():
			select {
			case <-proxy.ready:
				return nil
			default:
				return errors.New("окно Microsoft Edge закрылось до начала проверки скорости")
			}
		}
	}
}
