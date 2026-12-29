package app

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lardan099/hyroute/internal/rules"
)

func TestEditorSiteValidation(t *testing.T) {
	c, _ := newCtl(t)
	good := rules.Rule{Name: "sites", Action: rules.Tunnel, Domains: []string{
		".not", ".a", ".domain", "localhost", "*.example.com", "пример.рф", "example.org.", "_dns.local",
		"192.0.2.1", "2001:db8::1", "192.0.2.0/24", "keyword:!", "regexp:^a[!]", "domain:example.com", "full:example.org",
	}}
	cfg := rules.Config{DefaultAction: rules.Direct, Rules: []rules.Rule{good}}
	if _, err := c.SaveRulesIn(EditGuard{}, cfg); err != nil {
		t.Fatal(err)
	}
	rev := c.SettingsRev()
	for _, bad := range []string{"!", ".!", "*.bad!", "a..b", "full:(site)", "domain:.example"} {
		edited := good
		edited.Domains = []string{".not", ".a", ".domain", bad}
		input := rules.Config{DefaultAction: rules.Direct, Rules: []rules.Rule{edited}}
		if _, err := c.SaveRulesIn(EditGuard{}, input); err == nil || !strings.Contains(err.Error(), bad) {
			t.Errorf("accepted %q or missing item: %v", bad, err)
		}
		if c.SettingsRev() != rev || !sameRules(c.Settings().Config, cfg) {
			t.Fatal("failed save changed the active rules")
		}
	}
	if err := c.Load(); err != nil || !sameRules(c.Settings().Config, cfg) {
		t.Fatal("failed save changed the stored rules")
	}
}

func TestEditorInactiveSite(t *testing.T) {
	c, _, _, _ := rsCtl(t)
	_, work := rsTwo(t, c, rules.Config{DefaultAction: rules.Block})
	v, err := c.RulesetSettings(work)
	if err != nil {
		t.Fatal(err)
	}
	g := EditGuard{Ruleset: v.Ruleset, Rev: v.Rev, EditRev: v.EditRev}
	cfg := v.Config
	cfg.Rules = []rules.Rule{rsRule("bad", ".!", rules.Direct, "")}
	before := rsBytes(t, c)
	if _, err := c.SaveRulesIn(g, cfg); err == nil {
		t.Fatal("invalid rule stored in inactive profile")
	}
	if !bytes.Equal(rsBytes(t, c), before) {
		t.Fatal("inactive profile changed")
	}
	cfg.Rules = []rules.Rule{rsRule("fixed", ".example.org", rules.Direct, "")}
	if _, err := c.SaveRulesIn(g, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestEditorLegacySite(t *testing.T) {
	c, _ := newCtl(t)
	old := rules.Rule{Name: "old", Domains: []string{".!"}, Action: rules.Block}
	cfg := rules.Config{DefaultAction: rules.Direct, Rules: []rules.Rule{old}}
	// A profile saved by an earlier version must still load and be editable.
	st := c.Settings()
	st.Config = cfg
	if _, err := c.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	if err := c.Load(); err != nil {
		t.Fatal(err)
	}
	cfg.Rules = append(cfg.Rules, rules.Rule{Name: "new", Domains: []string{".example.com"}, Action: rules.Direct})
	if _, err := c.SaveRulesIn(EditGuard{}, cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Rules = append(cfg.Rules, old)
	if _, err := c.SaveRulesIn(EditGuard{}, cfg); err == nil {
		t.Fatal("another invalid item accepted")
	}
	cfg.Rules = cfg.Rules[1:2]
	if _, err := c.SaveRulesIn(EditGuard{}, cfg); err != nil {
		t.Fatal(err)
	}
}
