package main

import (
	"path/filepath"

	"github.com/lardan099/hyroute/internal/wininstall"
)

// Repeat the client's checks in the elevated helper, immediately before
// creating or replacing files. The helper never changes permissions.
func checkProtectedUpdate(staging, target, components string) error {
	g, err := wininstall.NewGuard()
	if err != nil {
		return err
	}
	defer g.Close()
	if err := g.Path(filepath.Dir(target)); err != nil {
		return err
	}
	if err := g.Staging(staging, components); err != nil {
		return err
	}
	return g.Package(target)
}
