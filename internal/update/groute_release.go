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
	"strconv"
	"strings"

	"github.com/lardan099/hyroute/internal/release"
)

const GRouteRepo = "benny52/GRoute"
const GRouteZipName = "GRoute-portable-windows-amd64.zip"

// GRouteBranch maps only canonical client versions (no tag prefix) to a
// trusted branch. Other tags, including core releases, never become paths.
func GRouteBranch(number string) string {
	v, err := release.Parse(number)
	if err != nil {
		return ""
	}
	base := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if number == base {
		return "main"
	}
	suffix, ok := strings.CutPrefix(number, base+"-beta.")
	n, err := strconv.ParseUint(suffix, 10, 16)
	if ok && err == nil && n > 0 && suffix == strconv.FormatUint(n, 10) {
		return "dev"
	}
	return ""
}

func checkGRoute(ctx context.Context, c *release.Client, current string, beta bool) (Available, bool, error) {
	return findGRoute(ctx, c, beta, func(version string) bool { return release.Compare(version, current) > 0 })
}

// GRouteInstalledHashes verifies the exact installed release. An unprotected
// manifest on disk cannot attest to its own contents.
func GRouteInstalledHashes(ctx context.Context, c *release.Client, current, parent string) (map[string]string, error) {
	want := strings.TrimPrefix(current, "v")
	// A user who opted out while on a beta can still repair the installed
	// files before upgrading to a stable version. This is not a new offer.
	a, ok, err := findGRoute(ctx, c, true, func(version string) bool { return version == want })
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("не удалось подтвердить установленный выпуск GRoute %s", current)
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

func findGRoute(ctx context.Context, c *release.Client, beta bool, matches func(string) bool) (Available, bool, error) {
	list, err := c.AllReleases(ctx, GRouteRepo)
	if err != nil {
		return Available{}, false, err
	}
	type candidate struct {
		release release.Release
		asset   release.Asset
		version string
		branch  string
	}
	var candidates []candidate
	for _, r := range list {
		version, ok := strings.CutPrefix(r.Tag, "portable-")
		if !ok {
			version, ok = strings.CutPrefix(r.Tag, "v")
		}
		branch := GRouteBranch(version)
		if !ok || r.Draft || branch == "" || r.Prerelease != (branch == "dev") || (r.Prerelease && !beta) || !matches(version) {
			continue
		}
		asset, ok := r.Asset(GRouteZipName)
		if ok && asset.URL != "" {
			candidates = append(candidates, candidate{r, asset, version, branch})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return release.Compare(candidates[i].version, candidates[j].version) > 0
	})
	for _, item := range candidates {
		onBranch, err := c.TagOnBranch(ctx, GRouteRepo, item.branch, item.release.Tag)
		if err != nil {
			return Available{}, false, fmt.Errorf("не удалось подтвердить выпуск из %s: %w", item.branch, err)
		}
		if onBranch {
			return verifiedOffer(ctx, c, item.release, item.asset, item.version)
		}
	}
	return Available{}, false, nil
}
