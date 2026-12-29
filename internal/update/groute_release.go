package update

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lardan099/hyroute/internal/release"
)

const GRouteRepo = "benny52/GRoute"
const GRouteZipName = "GRoute-portable-windows-amd64.zip"

// Portable releases historically use portable-X.Y.Z. Only canonical
// three-part client tags qualify, even if a prerelease was marked stable.
func grouteVersion(tag string) string {
	number, ok := strings.CutPrefix(tag, "portable-")
	if !ok {
		number, ok = strings.CutPrefix(tag, "v")
	}
	v, err := release.Parse(number)
	if !ok || err != nil || number != fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) {
		return ""
	}
	return number
}

func checkGRoute(ctx context.Context, c *release.Client, current string) (Available, bool, error) {
	return findGRoute(ctx, c, func(version string) bool { return release.Compare(version, current) > 0 })
}

// GRouteInstalledHashes verifies the exact installed release. An unprotected
// manifest on disk cannot attest to its own contents.
func GRouteInstalledHashes(ctx context.Context, c *release.Client, current, parent string) (map[string]string, error) {
	want := strings.TrimPrefix(current, "v")
	a, ok, err := findGRoute(ctx, c, func(version string) bool { return version == want })
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("не удалось подтвердить установленный выпуск GRoute %s из main", current)
	}
	root, err := os.MkdirTemp(parent, ".check-current-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(root)
	// Before UAC the directory belongs to the ordinary user. Pin the downloaded
	// ZIP and recheck its digest before reading the release manifest in place.
	path := filepath.Join(root, "release.zip")
	sum, err := c.Download(ctx, a.zipURL, path, 300<<20, nil, a.sums...)
	if err != nil {
		return nil, err
	}
	unpin, err := PinFile(path)
	if err != nil {
		return nil, err
	}
	defer unpin()
	if got, err := FileSHA256(path); err != nil || sum != got {
		return nil, fmt.Errorf("контрольная сумма выпуска %s изменилась", current)
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	manifest, err := z.Open(ManifestName)
	if err != nil {
		return nil, err
	}
	defer manifest.Close()
	raw, err := io.ReadAll(io.LimitReader(manifest, 1<<20))
	var m Manifest
	if err != nil || len(raw) >= 1<<20 || json.Unmarshal(raw, &m) != nil || strings.TrimPrefix(m.Version, "v") != want || len(m.Files["GRoute.exe"]) != 64 {
		return nil, fmt.Errorf("некорректный перечень файлов выпуска %s", current)
	}
	m.Files[ManifestName] = fmt.Sprintf("%x", sha256.Sum256(raw))
	return m.Files, nil
}

func findGRoute(ctx context.Context, c *release.Client, matches func(string) bool) (Available, bool, error) {
	list, err := c.AllReleases(ctx, GRouteRepo)
	if err != nil {
		return Available{}, false, err
	}
	type candidate struct {
		release release.Release
		asset   release.Asset
		version string
	}
	var candidates []candidate
	for _, r := range list {
		version := grouteVersion(r.Tag)
		asset, ok := r.Asset(GRouteZipName)
		if !r.Draft && !r.Prerelease && ok && asset.URL != "" && version != "" && matches(version) {
			candidates = append(candidates, candidate{r, asset, version})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return release.Compare(candidates[i].version, candidates[j].version) > 0
	})
	for _, item := range candidates {
		onMain, err := c.TagOnMain(ctx, GRouteRepo, item.release.Tag)
		if err != nil {
			return Available{}, false, fmt.Errorf("не удалось подтвердить выпуск из main: %w", err)
		}
		if onMain {
			return verifiedOffer(ctx, c, item.release, item.asset, item.version)
		}
	}
	return Available{}, false, nil
}
