package main

import "github.com/lardan099/hyroute/internal/app"

func (g *GUI) ServiceCheckState() app.ServiceCheckState { return g.services.State(g.ctl) }
func (g *GUI) StartServiceChecks(profileID, serviceID string) error {
	return g.services.Start(g.life, g.ctl, profileID, serviceID)
}
func (g *GUI) StopServiceChecks() { g.services.Stop() }
