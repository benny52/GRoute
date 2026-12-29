//go:build windows

package session

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"

	"github.com/lardan099/hyroute/internal/engine"
	"github.com/lardan099/hyroute/internal/fwrule"
)

// prepare lets the reflected connections reach the relay through the
// Windows firewall.
func prepare(cfg Config) {
	if err := fwrule.Ensure(cfg.Exe); err != nil {
		cfg.Log.Warn("firewall rule not ensured; reflected connections may be blocked", "err", err)
	}
}

func configureCapture(eng *engine.Config, cfg Config) {
	if cfg.CaptureDir != "" {
		eng.DLLDir = cfg.CaptureDir
	}
	eng.Options.WindowsTUN = cfg.Settings.TUNEnabled()
	eng.Options.TUNMTU = cfg.Settings.EffectiveTUNMTU()
	if eng.Options.WindowsTUN {
		eng.WintunDLL = filepath.Join(eng.DLLDir, "wintun.dll")
	}
}

func relayHooks(eng *engine.Engine) ([]netip.Addr, func(context.Context, netip.Addr, netip.AddrPort) (net.Conn, error), error) {
	if eng.Opt.WindowsTUN {
		if err := eng.Open(); err != nil {
			return nil, nil, err
		}
		return eng.ListenIPs(), eng.DialDirect, nil
	}
	return nil, nil, nil
}
