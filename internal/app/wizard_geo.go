package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lardan099/hyroute/internal/geodata"
)

// WizardGeoPlan lists only dependencies of enabled rules in the active
// profile. Warnings describe what the installed data can match right now.
type WizardGeoPlan struct {
	Files    []string `json:"files"`
	Used     []string `json:"used"`
	Warnings []string `json:"warnings"`
}

func (c *Controller) WizardGeoPlan() (WizardGeoPlan, error) {
	p, _, err := c.wizardGeoPlan()
	return p, err
}

// PrepareWizardGeo recalculates the selection after joining any update
// already in progress. A retry reuses files installed by a partial success.
func (c *Controller) PrepareWizardGeo(ctx context.Context) error {
	_, err := c.withGeoUpdate(ctx, true, func() (geodata.Result, error) {
		p, src, err := c.wizardGeoPlan()
		if err != nil || len(p.Files) == 0 {
			return geodata.Result{}, err
		}
		return c.downloadGeo(ctx, src, false, true)
	})
	return err
}

func (c *Controller) wizardGeoPlan() (WizardGeoPlan, geodata.Source, error) {
	c.initGeo()
	p := WizardGeoPlan{Files: []string{}, Used: []string{}, Warnings: []string{}}
	c.mu.Lock()
	if c.settings == nil || c.settingsBroken != nil {
		c.mu.Unlock()
		return p, geodata.Source{}, errors.New("не удалось прочитать сохранённые правила для подготовки баз")
	}
	p.Used = append(p.Used, geoCategories(c.settings.Config)...)
	broken := c.prefsBroken
	c.mu.Unlock()
	if len(p.Used) == 0 {
		return p, geodata.Source{}, nil
	}
	if broken != nil {
		return p, geodata.Source{}, errors.New("не удалось прочитать настройки источника баз правил")
	}
	prefs := c.Prefs()
	src := geoSourceFor(prefs)
	selected := geodata.Source{ID: src.ID, Name: src.Name, Short: src.Short}
	st := c.geo.up.State()
	interval := time.Duration(prefs.GeoHours()) * time.Hour
	for _, k := range []geodata.Kind{geodata.Site, geodata.IP} {
		prefix, file := "geosite:", st.Site
		if k == geodata.IP {
			prefix, file = "geoip:", st.IP
		}
		var lists []string
		for _, cat := range p.Used {
			name, ok := strings.CutPrefix(cat, prefix)
			if !ok {
				continue
			}
			lists = append(lists, cat)
			var err error
			if k == geodata.Site {
				_, err = c.geo.db.Site(name)
			} else {
				_, err = c.geo.db.IP(name)
			}
			if errors.Is(err, geodata.ErrNoData) {
				p.Warnings = append(p.Warnings, cat+" — база ещё не загружена")
			} else if err != nil {
				p.Warnings = append(p.Warnings, fmt.Sprintf("%s — %v", cat, err))
			}
		}
		if len(lists) == 0 {
			continue
		}
		link := src.URL(k)
		if link == "" || checkGeoURL(link) != nil {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s — для %s в настройках источника нужна ссылка HTTPS", strings.Join(lists, ", "), k.File()))
			continue
		}
		if (st.From(k, link) || st.Held(k, link)) && time.Since(st.CheckedAt(k)) < interval && c.geo.db.MatchesFile(k, file) {
			continue
		}
		p.Files = append(p.Files, k.File())
		if k == geodata.Site {
			selected.Site = link
		} else {
			selected.IP = link
		}
	}
	return p, selected, nil
}
