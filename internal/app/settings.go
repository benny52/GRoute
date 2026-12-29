package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/lardan099/hyroute/internal/geodata"
	"github.com/lardan099/hyroute/internal/rules"
	"github.com/lardan099/hyroute/internal/settings"
	"github.com/lardan099/hyroute/internal/store"
	"github.com/lardan099/hyroute/internal/tgws"
)

func (c *Controller) Settings() settings.Settings {
	c.mu.Lock()
	defer c.mu.Unlock()
	return *c.settings
}

// SettingsError is why settings.json did not load (nil = loaded): the
// rules in memory are then the defaults, not the user's.
func (c *Controller) SettingsError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settingsBroken
}

// SaveResult is what a settings save returns.
type SaveResult struct {
	// NeedsReconnect: engine options changed; rules already apply.
	NeedsReconnect bool `json:"needsReconnect"`
	// Rev is the settings revision after the call (SettingsRev).
	Rev uint64 `json:"rev"`
	// EditRev: the revision of the rule profiles after an edit of an
	// inactive one (rulesets); 0 otherwise.
	EditRev uint64 `json:"editRev,omitempty"`
}

// EditGuard says what a writer based its change on. The zero value checks
// nothing (internal callers, CLI).
type EditGuard struct {
	// Ruleset is the token of the rules the copy belongs to ("" = any).
	Ruleset string `json:"ruleset"`
	// Rev is the settings revision the copy was read at (0 = no check);
	// checked for the active rules only.
	Rev uint64 `json:"rev"`
	// EditRev is the rule profiles' revision the copy was read at (0 = no
	// check); checked only when editing an inactive profile.
	EditRev uint64 `json:"editRev"`
}

// SettingsView is the settings as a page reads them, with the revision it
// sends back when it saves. Wails only, never stored.
type SettingsView struct {
	settings.Settings
	Ruleset string `json:"ruleset"`
	// Rev is always the settings revision, read together with the copy.
	Rev uint64 `json:"rev"`
	// EditRev and Warnings: editing an inactive rule profile only.
	EditRev  uint64        `json:"editRev,omitempty"`
	Warnings []RuleWarning `json:"warnings,omitempty"`
}

// errRulesChanged refuses a save built on a copy of the rules read before
// the last change of the active rules (guardLocked). A type of its own: the
// text is a sentence for the user.
var errRulesChanged error = staleError("Правила изменились в другом месте (например, из «Соединений»): изменение не сохранено, список обновлён — повторите.")

type staleError string

func (e staleError) Error() string { return string(e) }

// SettingsRev is the settings revision: +1 by every successful settings
// commit, 1 after Load. Pages holding a copy reload when it grows.
func (c *Controller) SettingsRev() uint64 { return c.settingsRev.Load() }

// SettingsView reads the settings and their revision together.
func (c *Controller) SettingsView() SettingsView {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settingsViewLocked()
}

// settingsViewLocked is SettingsView with c.mu held.
func (c *Controller) settingsViewLocked() SettingsView {
	return SettingsView{Settings: *c.settings, Ruleset: c.tokenLocked(), Rev: c.settingsRev.Load()}
}

func (c *Controller) settingsBrokenError() error {
	if err := c.SettingsError(); err != nil {
		return fmt.Errorf("settings.json не загружен, изменения не сохраняются, чтобы не потерять правила: %v", err)
	}
	return nil
}

// sameRules compares two rules parts through their JSON, as settings.json
// holds them. A nil rule list counts as an empty one (commitSettingsLocked
// stores it so); the lists inside a rule are omitempty, so there nil and
// empty already marshal alike.
func sameRules(a, b rules.Config) bool {
	if a.Rules == nil {
		a.Rules = []rules.Rule{}
	}
	if b.Rules == nil {
		b.Rules = []rules.Rule{}
	}
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(ja, jb)
}

// guardLocked checks a save against what its copy was read at (c.mu
// held): guardTargetLocked, then guardRevLocked on the rules to save.
// Returns the inactive rule profile an edit addresses ("" = the active
// rules).
func (c *Controller) guardLocked(g EditGuard, cfg rules.Config) (editID string, err error) {
	if editID, err = c.guardTargetLocked(g); err != nil {
		return "", err
	}
	return editID, c.guardRevLocked(g, editID, cfg)
}

// guardTargetLocked is the part of the guard that does not depend on the
// rules to save: which rules g addresses and whether its copy still
// belongs to them. editRulesIn runs it before fn, so fn never edits rules
// the guard refuses. The rule profile token is checked first (a switch
// gets its own message), and "edit:<id>" addresses inactive profile id.
func (c *Controller) guardTargetLocked(g EditGuard) (editID string, err error) {
	return c.rulesetTargetLocked(g.Ruleset)
}

// guardRevLocked is the revision rule (c.mu held): a copy of the active
// rules read before their last change (g.Rev < rulesAt) may not replace
// them with something else. A copy stale only because of an engine option
// save passes, and so does one whose rules equal the current ones. For an
// inactive profile the same with EditRev and that profile's rsAt.
func (c *Controller) guardRevLocked(g EditGuard, editID string, cfg rules.Config) error {
	if editID == "" && g.Rev != 0 && g.Rev < c.rulesAt && !sameRules(cfg, c.settings.Config) {
		return errRulesChanged
	}
	if editID != "" && c.editRevStaleLocked(g, editID, cfg) {
		return errRulesChanged
	}
	return nil
}

// commitSettingsLocked validates, stores and applies st; c.saveMu must be
// held. At install (under c.mu) it increments the settings revision and,
// when the rules part changed, sets rulesAt to it. post runs the follow-ups
// (log, geo, kill switch, OnChange, OnSettings) and must be called after
// c.saveMu is released. A failed write changes nothing. settings.json is
// written alone or together with rulesets.json (next, a switch; or when
// the rule profiles' protocol needs it, see writeSettingsLocked). Rules
// that do not compile are an invalidSettings error.
func (c *Controller) commitSettingsLocked(st settings.Settings, next *store.Rulesets) (res SaveResult, post func(), err error) {
	if st.Rules == nil {
		st.Rules = []rules.Rule{}
	}
	b, parsed, set, err := validateSettings(&st)
	if err != nil {
		return SaveResult{}, nil, invalidSettings{err}
	}
	wr, err := c.writeSettingsLocked(b, parsed.Config, next)
	if err != nil {
		return SaveResult{}, nil, err
	}
	c.mu.Lock()
	c.installWriteLocked(wr)
	ksChanged := c.settings == nil || c.settings.KillSwitchOn() != st.KillSwitchOn()
	rulesChanged := c.settings == nil || !sameRules(c.settings.Config, st.Config)
	c.settings, c.set = &st, set
	flushDNS := rulesChanged && c.dnsRulesChangedLocked() // dns
	rev := c.settingsRev.Add(1)
	if rulesChanged {
		c.rulesAt = rev
	}
	res.Rev = rev
	_, want, _ := c.routingLocked()
	// A session still starting gets the rules from Connect once it runs,
	// but its engine options are those it started with.
	if c.sess != nil || c.starting {
		c.applyRoutingLocked()
		res.NeedsReconnect = engineOptionsDiffer(c.sessSet, &st)
	}
	c.mu.Unlock()
	post = func() {
		names := make([]string, len(want))
		for i, p := range want {
			names[i] = p.Name
		}
		c.Log.Info("rules saved: new flows use them, existing flows keep their route", "rules", len(st.Rules), "default", st.DefaultAction,
			"tunnelProfiles", strings.Join(names, ", "))
		for _, w := range set.Warnings {
			c.Log.Warn("rules: " + w)
		}
		c.pokeGeo() // a new category may need the databases
		if ksChanged {
			c.applyKillSwitch()
		}
		if flushDNS {
			c.flushDNSAsync("rules") // dns: names the new rules answer otherwise
		}
		c.changed()
		if c.OnSettings != nil {
			c.OnSettings(rev)
		}
	}
	return res, post, nil
}

// SaveSettings validates and stores. Rules apply to new flows at once;
// profiles the new rules need start, unused ones stop.
func (c *Controller) SaveSettings(st settings.Settings) (SaveResult, error) {
	return c.SaveSettingsIn(EditGuard{}, st)
}

// SaveSettingsIn saves the whole settings (rules and engine options) if g
// allows it. Pages save the two parts separately (SaveRulesIn,
// SaveEngineOptions); this is for internal callers and tests.
func (c *Controller) SaveSettingsIn(g EditGuard, st settings.Settings) (SaveResult, error) {
	if st.Rules == nil {
		st.Rules = []rules.Rule{}
	}
	return c.commitWith(func() (settings.Settings, string, bool, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		editID, err := c.guardLocked(g, st.Config)
		return st, editID, true, err
	})
}

// Reject new impossible site names just as the text editor does. Older
// versions saved them; keep loading those profiles and allow unrelated
// edits or removing a bad item without first repairing every other one.
func checkEditedSites(prev, next rules.Config) error {
	var old map[string]int
	for i, rule := range next.Rules {
		for _, site := range rule.AllDomains() {
			problem := rules.SiteProblem(site)
			if problem == "" {
				continue
			}
			if old == nil {
				old = make(map[string]int)
				for _, r := range prev.Rules {
					for _, d := range r.AllDomains() {
						old[d]++
					}
				}
			}
			if old[site] == 0 {
				return fmt.Errorf("Правило №%d: %s", i+1, problem)
			}
			old[site]--
		}
	}
	return nil
}

// SaveRulesIn saves cfg as the rules part if g allows it; the engine
// options stay the current ones, whatever the page had.
func (c *Controller) SaveRulesIn(g EditGuard, cfg rules.Config) (SaveResult, error) {
	if cfg.Rules == nil {
		cfg.Rules = []rules.Rule{}
	}
	return c.commitWith(func() (settings.Settings, string, bool, error) {
		c.mu.Lock()
		editID, err := c.guardLocked(g, cfg)
		if err != nil {
			c.mu.Unlock()
			return settings.Settings{}, "", false, err
		}
		st := *c.settings
		prev, ok := c.configOfLocked(editID)
		c.mu.Unlock()
		if !ok {
			return settings.Settings{}, "", false, errRulesetNotFound
		}
		if err := checkEditedSites(*prev, cfg); err != nil {
			return settings.Settings{}, "", false, err
		}
		st.Config = cfg
		return st, editID, true, nil
	})
}

// SaveEngineOptions saves o as the engine options; the rules part stays
// the current one. No guard: it cannot conflict with a rules change.
func (c *Controller) SaveEngineOptions(o settings.EngineOptions) (SaveResult, error) {
	return c.commitWith(func() (settings.Settings, string, bool, error) {
		st := c.Settings()
		// The capture mode has its own lifecycle transaction. An old options
		// form must not silently switch it back on the next connection.
		o.WindowsTUN = st.WindowsTUN
		st.SetOptions(o)
		return st, "", true, nil
	})
}

// editRulesIn applies fn to a private copy of the current rules and saves
// the result, all under c.saveMu, so no other writer can come between the
// read and the write. fn returns false to save nothing (the result then
// carries the current revision). Order: guardTargetLocked and the copy in
// one c.mu section, so a refusal comes before fn runs (a false or an error
// from fn never hides it); then fn; then guardRevLocked on the edited
// rules, which the revision rule compares with the current ones.
func (c *Controller) editRulesIn(g EditGuard, fn func(cfg *rules.Config) (bool, error)) (SaveResult, error) {
	return c.commitWith(func() (settings.Settings, string, bool, error) {
		c.mu.Lock()
		editID, err := c.guardTargetLocked(g)
		st := *c.settings
		if cfg, ok := c.configOfLocked(editID); err == nil && ok {
			st.Config = *cfg // an inactive profile's rules with an "edit:" token
		}
		c.mu.Unlock()
		if err != nil {
			return settings.Settings{}, "", false, err
		}
		// A deep copy: fn may edit it in place, the live rules stay intact.
		st.Config = st.Config.Clone()
		if ok, err := fn(&st.Config); err != nil || !ok {
			return settings.Settings{}, "", false, err
		}
		if st.Rules == nil {
			st.Rules = []rules.Rule{}
		}
		// c.saveMu is still held: the rules and rulesAt are those fn saw.
		c.mu.Lock()
		defer c.mu.Unlock()
		return st, editID, true, c.guardRevLocked(g, editID, st.Config)
	})
}

// editRules is editRulesIn without a guard.
func (c *Controller) editRules(fn func(cfg *rules.Config) (bool, error)) (SaveResult, error) {
	return c.editRulesIn(EditGuard{}, fn)
}

// commitWith is the one settings write path: under c.saveMu it checks that
// settings.json loaded, builds the settings to save with next (which runs
// the guard; save = false saves nothing) and commits them: the active
// rules, or with editID the rules of that inactive rule profile. The
// follow-ups run after c.saveMu is released.
func (c *Controller) commitWith(next func() (st settings.Settings, editID string, save bool, err error)) (SaveResult, error) {
	c.saveMu.Lock()
	if err := c.settingsBrokenError(); err != nil {
		c.saveMu.Unlock()
		return SaveResult{}, err
	}
	st, editID, save, err := next()
	if err != nil || !save {
		c.saveMu.Unlock()
		return SaveResult{Rev: c.SettingsRev()}, err
	}
	var res SaveResult
	var post func()
	if editID != "" {
		res, post, err = c.commitInactiveLocked(editID, st.Config)
	} else {
		res, post, err = c.commitSettingsLocked(st, nil)
	}
	c.saveMu.Unlock()
	if err != nil {
		return SaveResult{}, err
	}
	post()
	return res, nil
}

func engineOptionsDiffer(a, b *settings.Settings) bool {
	return a.QUICBlocked() != b.QUICBlocked() || a.IPv6TunnelBlocked() != b.IPv6TunnelBlocked() ||
		a.RemoteDNS() != b.RemoteDNS() || a.SniffTimeout() != b.SniffTimeout() ||
		a.TUNEnabled() != b.TUNEnabled() || (b.TUNEnabled() && a.EffectiveTUNMTU() != b.EffectiveTUNMTU())
}

// RuleWarning is a problem with one rule's profile.
type RuleWarning struct {
	Index   int    `json:"index"` // -1 = default route
	Rule    string `json:"rule"`
	Profile string `json:"profile"`
	Kind    string `json:"kind"` // no-main | deleted | missing | empty (a group)
	Text    string `json:"text"`
}

// RuleWarnings reports Tunnel rules whose profile cannot carry traffic:
// such flows are refused, never sent through another profile.
func (c *Controller) RuleWarnings() []RuleWarning {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ruleWarningsLocked()
}

func (c *Controller) ruleWarningsLocked() []RuleWarning { return c.ruleWarningsFor(&c.settings.Config) }

// ruleWarningsFor is RuleWarnings for the rules of any profile (c.mu held).
func (c *Controller) ruleWarningsFor(cfg *rules.Config) []RuleWarning {
	out := []RuleWarning{}
	check := func(i int, name, profile string) {
		if profile == tgws.ProfileID {
			return // «Telegram без VPN»: a route of its own, never a server
		}
		w := RuleWarning{Index: i, Rule: name, Profile: profile}
		if kind, text, group := c.groupCheckLocked(profile, false); group {
			if kind != "" {
				w.Kind, w.Text = kind, text
				out = append(out, w)
			}
			return
		}
		switch p := c.profiles.Find(profile); {
		case profile == "" && c.mainTargetLocked() == "" && !c.Base.Stub:
			w.Kind, w.Text = "no-main", "нет основного профиля: соединения будут отклоняться"
		case profile == "":
			return
		case p == nil:
			w.Kind, w.Text = "deleted", "профиль удалён: соединения будут отклоняться, выберите другой"
		case p.Missing:
			w.Kind, w.Text = "missing", fmt.Sprintf("профиль «%s» больше отсутствует в подписке: выберите замену", p.Name)
		default:
			return
		}
		out = append(out, w)
	}
	// A fallback server that is gone only weakens the fallback.
	checkFallback := func(i int, name string, fb []string) {
		for _, id := range fb {
			if id == "" {
				continue
			}
			if kind, text, group := c.groupCheckLocked(id, true); group {
				if kind != "" {
					out = append(out, RuleWarning{Index: i, Rule: name, Profile: id, Kind: kind, Text: text})
				}
				continue
			}
			switch p := c.profiles.Find(id); {
			case p == nil:
				out = append(out, RuleWarning{Index: i, Rule: name, Profile: id, Kind: "deleted",
					Text: "запасной сервер удалён: уберите его из правила"})
			case p.Missing:
				out = append(out, RuleWarning{Index: i, Rule: name, Profile: id, Kind: "missing",
					Text: fmt.Sprintf("запасной сервер «%s» больше отсутствует в подписке", p.Name)})
			}
		}
	}
	for i, r := range cfg.Rules {
		if r.Action != rules.Tunnel || (r.Enabled != nil && !*r.Enabled) {
			continue
		}
		name := rules.RuleLabel(i, r)
		check(i, name, r.Profile)
		checkFallback(i, name, r.Fallback)
	}
	if cfg.DefaultAction == rules.Tunnel {
		check(-1, "по умолчанию", cfg.DefaultProfile)
		checkFallback(-1, "по умолчанию", cfg.DefaultFallback)
	}
	return out
}

// DuplicateRule is the index in list of a rule that repeats r (the same
// conditions and route, rules.Duplicate), skip aside (the rule being
// edited); -1 when none. For the editors: a rule is not added twice.
func (c *Controller) DuplicateRule(list []rules.Rule, r rules.Rule, skip int) int {
	return rules.Duplicate(rules.Config{Rules: list}, r, skip)
}

// LintRules checks an edited (unsaved) rule list with its engine options.
func (c *Controller) LintRules(st settings.Settings) []rules.Issue {
	return rules.LintWith(st.Config, rules.LintOptions{QUICNameless: rules.QUICNameless(st.ExactWeb(), st.QUICBlocked())})
}

// ExplainQuery is "why does this go there?" from the rule editor.
type ExplainQuery struct {
	App    string `json:"app"`
	Target string `json:"target"` // domain or IP
	Proto  string `json:"proto"`  // tcp | udp
	// Port is the destination port (0 = none: taken from the target when
	// it has one).
	Port int `json:"port,omitempty"`
}

type Explanation struct {
	rules.Explanation
	// ProfileName resolves Winner.Profile.
	ProfileName string `json:"profileName"`
	// groups
	// Group: the winner is a server group; Via is the member a connection
	// would take now (connected, failover or latency groups).
	Group bool   `json:"group,omitempty"`
	Via   string `json:"via,omitempty"`
	// ports
	// Port is the port actually checked (0 = none).
	Port int `json:"port"`
	// dns: how the name resolves with the DNS settings (a domain target, a
	// DNS option on).
	DNS *DNSExplain `json:"dns,omitempty"`
}

// Explain traces a hypothetical connection through the saved rules, or
// through st when it is given (the editor's unsaved state).
func (c *Controller) Explain(q ExplainQuery, st *settings.Settings) Explanation {
	c.mu.Lock()
	src := c.settings
	if st != nil {
		src = st
	}
	cfg := src.Config
	quic := rules.QUICNameless(src.ExactWeb(), src.QUICBlocked())
	main := c.mainTargetLocked()
	sess := c.sess
	c.mu.Unlock()
	rq := rules.Query{App: q.App, Proto: 6, QUICNameless: quic, BlockQUIC: src.QUICBlocked()}
	if strings.EqualFold(q.Proto, "udp") {
		rq.Proto = 17
	}
	target, tport, scheme := splitTarget(q.Target)
	port, notes := explainPort(q.Port, tport, scheme)
	rq.Port = port
	if ip, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
		rq.IP = ip.Unmap()
		if sess != nil {
			rq.Sites = sess.DNSSites(ip.Unmap())
		}
		if len(rq.Sites) == 0 {
			notes = append(notes, "Для IP без имени в DNS-кэше доменные правила не срабатывают; для HTTPS/HTTP GRoute увидит домен в SNI/Host.")
		}
	} else {
		rq.Domain = target
		if target != "" && usesAddresses(cfg) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			ips, err := c.lookupNetIP(ctx, "ip4", target)
			cancel()
			if err == nil && len(ips) > 0 {
				rq.IP = ips[0].Unmap()
				notes = append(notes, "Для правил по IP и geoip взят адрес "+rq.IP.String()+" (из DNS). У сайта может быть несколько адресов.")
			} else {
				notes = append(notes, "IP сайта узнать не удалось: правила по IP и geoip не проверены.")
			}
		}
	}
	ex := Explanation{Explanation: rules.Explain(cfg, main, rq), Port: int(rq.Port)}
	if runtime.GOOS == "windows" && rq.IP.Is4() && rq.IP.IsPrivate() {
		if rq.Port == 53 {
			notes = append(notes, "Для DNS-запроса к локальному адресу дополнительно действует политика DNS.")
		} else if ex.Winner.Index < 0 || !cfg.Rules[ex.Winner.Index].LocalNetworks || ex.Winner.Action != rules.Direct {
			if set, err := rules.Compile(cfg); err == nil && !set.RoutesPrivateIPv4(rq.IP) {
				step := rules.Step{Index: -3, Name: "Маршрут Windows", Action: rules.Direct, Matched: true, Enabled: true, Winner: true,
					Reason: "Адрес входит в частную сеть. Для этой подсети не задан перехват. Интерфейс выбирает Windows по таблице маршрутов."}
				ex.Explanation = rules.Explanation{Winner: step, Steps: []rules.Step{step}, Notes: []string{}}
			}
		}
	}
	ex.Notes = append(ex.Notes, notes...)
	if ex.Winner.Action == rules.Tunnel {
		ex.ProfileName = c.profileName(ex.Winner.Profile)
		if ex.Winner.Profile == "" {
			ex.ProfileName = ""
			if len(ex.Fallback) == 0 {
				ex.Notes = append(ex.Notes, "Основной сервер не выбран. Без запасного новое VPN-соединение будет отклонено.")
			}
		}
		c.explainGroup(&ex, sess)
	}
	ex.DNS = c.explainDNS(rq.Domain, q.App, cfg, main, src.IPv6TunnelBlocked()) // dns
	return ex
}

// usesAddresses reports whether an enabled rule has an IP or geoip item.
func usesAddresses(cfg rules.Config) bool {
	for _, r := range cfg.Rules {
		if r.Enabled != nil && !*r.Enabled {
			continue
		}
		for _, d := range r.AllDomains() {
			if rules.IsAddressItem(d) {
				return true
			}
		}
	}
	return false
}

// cleanTarget accepts what people paste: a URL, host:port, a rule-style
// pattern (.example.com, *.example.com) or an IP.
func cleanTarget(s string) string {
	h, _, _ := splitTarget(s)
	return h
}

// TidyView is «Навести порядок» for an edited (unsaved) rule list: the
// suggestions and, when some were accepted, the rules with them applied.
type TidyView struct {
	rules.TidyResult
	Rules []rules.Rule `json:"rules"`
}

// TidyRules lists the suggestions for st's rules; with accept (their IDs)
// it also applies those. The page saves the result as any edit. The
// extension's rules by route get one suggestion of their own
// (browser_tidy.go), applied after the others.
func (c *Controller) TidyRules(st settings.Settings, accept []string) TidyView {
	c.initGeo()
	o := rules.TidyOptions{
		Managed: isZapretRule,
		Kept:    func(r rules.Rule) bool { return strings.HasPrefix(r.Name, BrowserRulePrefix) },
		Route: func(id string) string {
			if id == "" {
				return "основной сервер"
			}
			return c.profileName(id)
		},
		Categories: c.serviceCategories,
	}
	v := TidyView{TidyResult: rules.TidyRules(st.Config, o)}
	if _, did, changes := c.browserTidy(st.Config, o); len(did) > 0 {
		v.Items = append(v.Items, rules.Tidy{ID: TidyBrowser, Kind: TidyBrowser, Details: did, Rules: []string{}, Changes: changes,
			Title: "Собрать правила «Из браузера» по маршрутам"})
	}
	if len(accept) > 0 {
		offered := map[string]bool{}
		for _, t := range v.Items {
			offered[t.ID] = true
		}
		cfg := rules.ApplyTidy(st.Config, o, slices.DeleteFunc(slices.Clone(accept), func(id string) bool { return id == TidyBrowser }))
		if slices.Contains(accept, TidyBrowser) {
			cfg, _, _ = c.browserTidy(cfg, o)
			cfg = rules.ApplyIdle(cfg, o, offered)
		}
		v.Rules = cfg.Rules
	}
	if v.Rules == nil {
		v.Rules = []rules.Rule{}
	}
	return v
}

// serviceCategories: the geosite categories of names that name a service
// (youtube, discord), not a region, a registry or a broad category-*.
func (c *Controller) serviceCategories(names []string) (map[string][]rules.SiteCategory, error) {
	found, err := c.geo.db.FindSites(names)
	if errors.Is(err, geodata.ErrNoData) {
		return nil, errors.New("база правил не скачана: подсказки из неё появятся, когда она скачается (Настройки → Базы правил)")
	}
	if err != nil {
		return nil, geoErr(err)
	}
	out := map[string][]rules.SiteCategory{}
	for n, hits := range found {
		for _, h := range hits {
			if _, broad := tagPriority("geosite:" + h.Category); broad || strings.HasPrefix(h.Category, "category-") || strings.Contains(h.Category, "@") {
				continue
			}
			out[n] = append(out[n], rules.SiteCategory{Name: h.Category, Size: h.Size, Subdomains: h.Subdomains})
		}
	}
	return out, nil
}
