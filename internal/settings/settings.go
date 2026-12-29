// Package settings parses the routing settings file (rules plus engine
// options), read once at start (store.LoadSettings). Rule changes apply to
// new flows only; Hysteria is not restarted.
package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/lardan099/hyroute/internal/rules"
)

type Settings struct {
	rules.Config
	// Options default to true when omitted.
	BlockQUIC       *bool `json:"blockQUIC,omitempty"`
	BlockIPv6Tunnel *bool `json:"blockIPv6Tunnel,omitempty"`
	PreferRemoteDNS *bool `json:"preferRemoteDNS,omitempty"`
	// ExactWebDomains: decide web connections by SNI/Host only, the DNS
	// cache is a fallback (see rules.Set.ExactWeb). Applied on reload.
	ExactWebDomains *bool `json:"exactWebDomains,omitempty"`
	SniffTimeoutMs  int   `json:"sniffTimeoutMs,omitempty"`
	// KillSwitch: keep the internet closed when routing stops without a
	// Disconnect (crash, engine failure). Off when omitted.
	KillSwitch *bool `json:"killSwitch,omitempty"`
	WindowsTUN *bool `json:"windowsTUN,omitempty"`
	TUNMTU     int   `json:"tunMTU,omitempty"`
}

// EngineOptions is the non-rules part of Settings, with the same JSON keys.
// The rules part and the engine options are saved separately (app
// SaveRulesIn / SaveEngineOptions), so a page holding an old copy of one
// never writes the other back. A new engine option goes into both structs
// (TestEngineOptionsCoverSettings).
type EngineOptions struct {
	BlockQUIC       *bool `json:"blockQUIC,omitempty"`
	BlockIPv6Tunnel *bool `json:"blockIPv6Tunnel,omitempty"`
	PreferRemoteDNS *bool `json:"preferRemoteDNS,omitempty"`
	ExactWebDomains *bool `json:"exactWebDomains,omitempty"`
	SniffTimeoutMs  int   `json:"sniffTimeoutMs,omitempty"`
	KillSwitch      *bool `json:"killSwitch,omitempty"`
	WindowsTUN      *bool `json:"windowsTUN,omitempty"`
	TUNMTU          int   `json:"tunMTU,omitempty"`
}

// Options returns the engine options of s.
func (s *Settings) Options() EngineOptions {
	return EngineOptions{
		BlockQUIC:       s.BlockQUIC,
		BlockIPv6Tunnel: s.BlockIPv6Tunnel,
		PreferRemoteDNS: s.PreferRemoteDNS,
		ExactWebDomains: s.ExactWebDomains,
		SniffTimeoutMs:  s.SniffTimeoutMs,
		KillSwitch:      s.KillSwitch,
		WindowsTUN:      s.WindowsTUN,
		TUNMTU:          s.TUNMTU,
	}
}

// SetOptions replaces the engine options of s; the rules stay.
func (s *Settings) SetOptions(o EngineOptions) {
	s.BlockQUIC = o.BlockQUIC
	s.BlockIPv6Tunnel = o.BlockIPv6Tunnel
	s.PreferRemoteDNS = o.PreferRemoteDNS
	s.ExactWebDomains = o.ExactWebDomains
	s.SniffTimeoutMs = o.SniffTimeoutMs
	s.KillSwitch = o.KillSwitch
	s.WindowsTUN = o.WindowsTUN
	s.TUNMTU = o.TUNMTU
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func (s *Settings) QUICBlocked() bool       { return boolOr(s.BlockQUIC, true) }
func (s *Settings) IPv6TunnelBlocked() bool { return boolOr(s.BlockIPv6Tunnel, true) }
func (s *Settings) RemoteDNS() bool         { return boolOr(s.PreferRemoteDNS, true) }
func (s *Settings) ExactWeb() bool          { return boolOr(s.ExactWebDomains, true) }
func (s *Settings) KillSwitchOn() bool      { return boolOr(s.KillSwitch, false) }
func (s *Settings) TUNEnabled() bool        { return boolOr(s.WindowsTUN, false) }
func (s *Settings) EffectiveTUNMTU() int {
	if s.TUNMTU == 0 {
		return 1500
	}
	return s.TUNMTU
}

func (s *Settings) SniffTimeout() time.Duration {
	switch {
	case s.SniffTimeoutMs <= 0:
		return 300 * time.Millisecond // relay.DefaultSniffTimeout
	case s.SniffTimeoutMs > 5000:
		// No UI sets it; a restored copy or a hand edit with more would
		// hold every connection whose server speaks first (SSH, mail).
		return 5 * time.Second
	}
	return time.Duration(s.SniffTimeoutMs) * time.Millisecond
}

// Parse decodes and compiles settings.
func Parse(b []byte) (*Settings, *rules.Set, error) {
	var s Settings
	// Windows PowerShell 5.1 writes UTF-8 with a BOM.
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, nil, err
	}
	if s.TUNMTU != 0 && (s.TUNMTU < 1280 || s.TUNMTU > 65535) {
		return nil, nil, errors.New("MTU виртуального адаптера должен быть от 1280 до 65535")
	}
	// A hand-edited file without "rules" (or "rules": null) has no rules:
	// the UI gets [] rather than null.
	if s.Rules == nil {
		s.Rules = []rules.Rule{}
	}
	set, err := rules.Compile(s.Config)
	if err != nil {
		return nil, nil, err
	}
	set.ExactWeb = s.ExactWeb()
	return &s, set, nil
}
