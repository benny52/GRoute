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

func TestGRouteStableReleasesFromMain(t *testing.T) {
	const repo = "benny52/GRoute"
	const zip = "GRoute-portable-windows-amd64.zip"
	wantHash := sum([]byte("test archive"))
	asset := release.Asset{Name: zip, URL: "https://example.invalid/client.zip", Digest: "sha256:" + wantHash}
	stable := func(tag string) release.Release { return release.Release{Tag: tag, Assets: []release.Asset{asset}} }
	rc := stable("v3.0.0")
	rc.Prerelease = true
	draft := stable("portable-4.0.0")
	draft.Draft = true
	releases := []release.Release{rc, draft, stable("v2.0.0-rc.1"), stable("portable-0.1.12"), stable("awg-v3.1.0"), stable("portable-0.1.10"), stable("v0.1.8"), {Tag: "v0.1.11"}}
	membership := map[string]string{"portable-0.1.12": "diverged", "portable-0.1.10": "behind", "v0.1.8": "identical"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/"+repo+"/releases":
			json.NewEncoder(w).Encode(releases)
		case strings.HasPrefix(r.URL.Path, "/repos/"+repo+"/compare/main..."):
			tag := strings.TrimPrefix(r.URL.Path, "/repos/"+repo+"/compare/main...")
			status, ok := membership[tag]
			if !ok {
				t.Errorf("queried non-client release %s", tag)
			}
			json.NewEncoder(w).Encode(map[string]string{"status": status})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	c := &release.Client{API: server.URL}
	av, ok, err := Check(context.Background(), c, repo, "0.1.9", "beta")
	if err != nil || !ok || strings.TrimPrefix(av.Version, "v") != "0.1.10" || len(av.sums) != 1 || av.sums[0] != wantHash {
		t.Fatalf("stable release: %+v %v %v", av, ok, err)
	}
	if _, ok, err := Check(context.Background(), c, repo, "0.1.10", "stable"); err != nil || ok {
		t.Fatalf("offered same or unmerged version: %v %v", ok, err)
	}
	releases = []release.Release{stable("v0.1.8")}
	releases[0].Assets[0].Digest = ""
	if _, ok, err := Check(context.Background(), c, repo, "0.1.7", "stable"); err == nil || ok {
		t.Fatal("unverified release offered")
	}
}
