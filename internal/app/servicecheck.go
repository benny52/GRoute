package app

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/lardan099/hyroute/internal/hysteria"
)

// Only these service IDs cross the window bridge. A web page cannot choose
// the destination of a connection or provide request headers.
type serviceSite struct{ id, name, host string }

var serviceSites = []serviceSite{
	{"chatgpt", "ChatGPT", "chatgpt.com"},
	{"claude", "Claude", "claude.ai"},
	{"gemini", "Gemini", "gemini.google.com"},
	{"youtube", "YouTube", "www.youtube.com"},
	{"netflix", "Netflix", "www.netflix.com"},
	{"disney", "Disney+", "www.disneyplus.com"},
	{"spotify", "Spotify", "www.spotify.com"},
	{"tiktok", "TikTok", "www.tiktok.com"},
}

type ServiceResult struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	Region string `json:"region,omitempty"`
}

type ServiceCheckState struct {
	ProfileID string          `json:"profileId"`
	Running   bool            `json:"running"`
	Items     []ServiceResult `json:"items"`
}

// A run owns one endpoint reference regardless of how many sites are
// checked. Snapshots can be read while individual results arrive.
type ServiceChecks struct {
	mu     sync.Mutex
	state  ServiceCheckState
	target hysteria.Profile // in memory only, never sent to the window
	cancel context.CancelFunc
	done   chan struct{}
}

func serviceItems() []ServiceResult {
	items := make([]ServiceResult, len(serviceSites))
	for i, site := range serviceSites {
		items[i] = ServiceResult{ID: site.id, Name: site.name, State: "idle"}
	}
	return items
}

func (s *ServiceChecks) State(c *Controller) ServiceCheckState {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A subscription refresh can replace the endpoint under the same ID.
	// A rename alone does not invalidate the measurement.
	if id := s.state.ProfileID; id != "" {
		if p, err := c.Profile(id); err != nil || !hysteria.SameConnection(s.target, p) {
			if s.cancel != nil {
				s.cancel()
				return ServiceCheckState{ProfileID: id, Running: true, Items: serviceItems()}
			}
			s.target, s.state = hysteria.Profile{}, ServiceCheckState{}
		}
	}
	state := s.state
	if state.Items == nil {
		state.Items = serviceItems()
	} else {
		state.Items = slices.Clone(state.Items)
	}
	return state
}

func (s *ServiceChecks) Stop() {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (s *ServiceChecks) Start(life context.Context, c *Controller, profileID, serviceID string) error {
	var jobs []int
	for i, site := range serviceSites {
		if serviceID == "" || site.id == serviceID {
			jobs = append(jobs, i)
		}
	}
	if len(jobs) == 0 {
		return errors.New("неизвестный сервис")
	}
	p, err := c.Profile(profileID)
	if err != nil {
		return errors.New("выбранный сервер не найден")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Running {
		return errors.New("проверка сервисов уже идёт")
	}
	if err := life.Err(); err != nil {
		return err
	}
	if s.state.ProfileID != profileID || s.state.Items == nil || !hysteria.SameConnection(s.target, p) {
		s.target = p
		s.state = ServiceCheckState{ProfileID: profileID, Items: serviceItems()}
	}
	for _, i := range jobs {
		site := serviceSites[i]
		s.state.Items[i] = ServiceResult{ID: site.id, Name: site.name, State: "waiting"}
	}
	ctx, cancel := context.WithTimeout(life, 90*time.Second)
	s.state.Running, s.cancel, s.done = true, cancel, make(chan struct{})
	go func() {
		defer cancel()
		s.run(ctx, c, p, jobs)
		s.mu.Lock()
		for _, i := range jobs {
			item := &s.state.Items[i]
			if item.State != "waiting" && item.State != "checking" {
				continue
			}
			switch ctx.Err() {
			case context.Canceled:
				item.State, item.Detail = "cancelled", "Проверка остановлена"
			case context.DeadlineExceeded:
				item.State, item.Detail = "failed", "Истекло время проверки"
			default:
				item.State, item.Detail = "failed", "Не удалось подключиться через "+p.EngineName()
			}
		}
		s.state.Running, s.cancel = false, nil
		close(s.done)
		s.mu.Unlock()
	}()
	return nil
}

func (s *ServiceChecks) run(ctx context.Context, c *Controller, p hysteria.Profile, jobs []int) {
	if ctx.Err() != nil {
		return
	}
	ep, release := c.acquire(p)
	defer release()
	if _, err := waitConnected(ctx, ep, connectWait(p, probeConnectWait), p.EngineName()); err != nil {
		return
	}
	// A test endpoint can remain referenced even when its profile disappears.
	// Stop the batch independently of polling (for example with the UI closed).
	ctx, cancel := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ep.Stopping():
				cancel()
				return
			case <-ticker.C:
				if current, err := c.Profile(p.ID); err != nil || !hysteria.SameConnection(p, current) {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-watched }()
	client := checkHTTPClient(ctx, ep)
	client.CheckRedirect = serviceRedirect
	defer client.CloseIdleConnections()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for _, i := range jobs {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if ctx.Err() != nil {
				return
			}
			s.mu.Lock()
			s.state.Items[i].State = "checking"
			s.mu.Unlock()
			site := serviceSites[i]
			result := probeService(ctx, client, site)
			s.mu.Lock()
			if ctx.Err() == nil {
				result.ID, result.Name = site.id, site.name
				s.state.Items[i] = result
			}
			s.mu.Unlock()
		}()
	}
	wg.Wait()
}
