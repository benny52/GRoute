package update

import (
	"context"
	"fmt"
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
		if !r.Draft && !r.Prerelease && ok && asset.URL != "" && version != "" && release.Compare(version, current) > 0 {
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
