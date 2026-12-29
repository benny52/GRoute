package update

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/lardan099/hyroute/internal/release"
)

func TestGRouteInstalledFileHashesUseExactStableRelease(t *testing.T) {
	platform, exe, helper, mutex := Platform, MainExe, UpdaterExe, UpdaterMutex
	UseGRoute()
	defer func() { Platform, MainExe, UpdaterExe, UpdaterMutex = platform, exe, helper, mutex }()
	content := map[string]string{}
	for _, name := range GRouteFiles() {
		content[name] = "old " + name
	}
	blob := buildZip(t, "v0.1.11", content, nil)
	current := release.Release{Tag: "portable-0.1.11"}
	next := release.Release{Tag: "v0.1.12"}
	status := "behind"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + GRouteRepo + "/releases":
			json.NewEncoder(w).Encode([]release.Release{next, current})
		case "/repos/" + GRouteRepo + "/compare/main...portable-0.1.11":
			json.NewEncoder(w).Encode(map[string]string{"status": status})
		case "/current":
			w.Write(blob)
		default:
			t.Errorf("unexpected request %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	current.Assets = []release.Asset{{Name: GRouteZipName, URL: server.URL + "/current", Digest: "sha256:" + sum(blob)}}
	next.Assets = []release.Asset{{Name: GRouteZipName, URL: server.URL + "/new"}}
	root := t.TempDir()
	get := func() (map[string]string, error) {
		return GRouteInstalledHashes(context.Background(), &release.Client{API: server.URL}, "v0.1.11", root)
	}
	hashes, err := get()
	if err != nil || hashes[MainExe] != sum([]byte(content[MainExe])) || len(hashes[ManifestName]) != 64 {
		t.Fatalf("missing proof: %v", err)
	}
	status = "diverged"
	if _, err := get(); err == nil {
		t.Fatal("unmerged version trusted")
	}
	status = "behind"
	current.Prerelease = true
	if _, err := get(); err == nil {
		t.Fatal("prerelease trusted")
	}
	current.Prerelease = false
	current.Assets[0].Digest = "sha256:" + strings.Repeat("0", 64)
	if _, err := get(); err == nil {
		t.Fatal("invalid digest trusted")
	}
	if files, err := os.ReadDir(root); err != nil || len(files) != 0 {
		t.Fatal("left repair files", files, err)
	}
}
