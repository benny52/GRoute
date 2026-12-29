package update

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lardan099/hyroute/internal/release"
)

func TestGRouteBetaPackageAndInstalledProof(t *testing.T) {
	prev, exe, helper, mutex := Platform, MainExe, UpdaterExe, UpdaterMutex
	UseGRoute()
	defer func() { Platform, MainExe, UpdaterExe, UpdaterMutex = prev, exe, helper, mutex }()
	files := map[string]string{}
	for _, name := range GRouteFiles() {
		files[name] = "test " + name
	}
	const version = "0.1.13-beta.1"
	blob := buildZip(t, "v"+version, files, nil)
	const root = "/repos/" + GRouteRepo + "/"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case root + "releases":
			json.NewEncoder(w).Encode([]release.Release{{Tag: "portable-" + version, Prerelease: true, Assets: []release.Asset{{Name: GRouteZipName, URL: "http://" + r.Host + "/zip", Digest: "sha256:" + sum(blob)}}}})
		case root + "compare/dev...portable-" + version:
			json.NewEncoder(w).Encode(map[string]string{"status": "identical"})
		case "/zip":
			w.Write(blob)
		default:
			t.Errorf("unknown request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	c := &release.Client{API: s.URL, HTTP: s.Client()}
	ctx := context.Background()
	available, ok, err := Check(ctx, c, GRouteRepo, "0.1.12", "beta")
	if err != nil || !ok {
		t.Fatalf("check: %v", err)
	}
	if _, err := Stage(ctx, c, available, t.TempDir(), nil); err != nil {
		t.Fatal(err)
	}
	hashes, err := GRouteInstalledHashes(ctx, c, version, t.TempDir())
	if err != nil || hashes[MainExe] != sum([]byte(files[MainExe])) {
		t.Fatalf("installed beta verification: %v", err)
	}
}

func TestGRouteWrongBetaManifest(t *testing.T) {
	prev, exe, helper, mutex := Platform, MainExe, UpdaterExe, UpdaterMutex
	UseGRoute()
	defer func() { Platform, MainExe, UpdaterExe, UpdaterMutex = prev, exe, helper, mutex }()
	files := map[string]string{}
	for _, name := range GRouteFiles() {
		files[name] = "test " + name
	}
	for _, version := range []string{"v0.1.13-beta-1", "v0.1.13-beta.01"} {
		blob := buildZip(t, version, files, nil)
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(blob) }))
		c := &release.Client{API: s.URL, HTTP: s.Client()}
		a := Available{Version: "0.1.13-beta.1", zipURL: s.URL, sums: []string{sum(blob)}}
		_, err := Stage(t.Context(), c, a, t.TempDir(), nil)
		s.Close()
		if err == nil {
			t.Errorf("accepted beta %s", version)
		}
	}
}

func TestGRouteBetaChannel(t *testing.T) {
	candidate := func(tag string, beta bool) release.Release {
		return release.Release{Tag: tag, Prerelease: beta, Assets: []release.Asset{{Name: GRouteZipName, URL: "https://example.invalid/client.zip", Digest: "sha256:" + sum([]byte("archive"))}}}
	}
	draft := candidate("v0.1.15-beta.1", true)
	draft.Draft = true
	rows := []release.Release{
		draft, candidate("v0.1.16-beta.0", true), candidate("v0.1.16-beta.01", true),
		candidate("v0.1.16-beta.a", true), candidate("v0.1.16-beta.1-hotfix", true),
		candidate("v0.1.16-rc.2", true), candidate("v0.1.16", true),
		candidate("v0.1.16-beta.4", false), candidate("awg-v0.1.99-beta.2", true),
		candidate("v0.1.14-beta.1", true), candidate("v0.1.13-beta.2", true),
		candidate("portable-0.1.13-beta.10", true), candidate("v0.1.12", false),
	}
	cases := map[string]string{
		"main...v0.1.12": "behind", "dev...v0.1.14-beta.1": "diverged",
		"dev...v0.1.13-beta.2": "identical", "dev...portable-0.1.13-beta.10": "behind",
		"main...v0.1.13": "identical",
	}
	const root = "/repos/" + GRouteRepo + "/"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == root+"releases" {
			json.NewEncoder(w).Encode(rows)
			return
		}
		status, ok := cases[strings.TrimPrefix(r.URL.Path, root+"compare/")]
		if !ok {
			t.Errorf("unexpected tag or branch %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": status})
	}))
	defer s.Close()
	c := &release.Client{API: s.URL, HTTP: s.Client()}
	check := func(current, channel, want string) {
		t.Helper()
		offer, ok, err := Check(context.Background(), c, GRouteRepo, current, channel)
		if err != nil || ok != (want != "") || offer.Version != want {
			t.Errorf("%q %q: want %q, got %q (%t, %v)", current, channel, want, offer.Version, ok, err)
		}
	}
	check("0.1.11", "", "0.1.12")
	check("0.1.12", "stable", "")
	check("0.1.12", "unexpected", "")
	check("0.1.12", "beta", "0.1.13-beta.10")
	check("0.1.13-beta.2", "beta", "0.1.13-beta.10")
	check("0.1.13-beta.10", "stable", "")
	rows = append(rows, candidate("v0.1.13", false))
	check("0.1.13-beta.2", "beta", "0.1.13")
	check("0.1.13-beta.2", "stable", "0.1.13")
	check("0.1.13", "beta", "")
}
