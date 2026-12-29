// Package update downloads and verifies HyRoute releases and swaps the
// program files with a rollback. The swap runs in hyroute-updater.exe
// after HyRoute has exited; see docs/architecture/updates.md.
package update

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lardan099/hyroute/internal/release"
)

const (
	SumsName     = "SHA256SUMS"
	ManifestName = "manifest.json"
)

var (
	// Required files of a release package.
	MainExe    = "HyRoute.exe"
	UpdaterExe = "hyroute-updater.exe"
	// UpdaterMutex is held by a running hyroute-updater (Windows): one
	// update at a time, and HyRoute knows one is waiting for it to exit.
	UpdaterMutex = `Global\HyRouteUpdater`
)

// Platform is the platform part of the release asset's name: the
// Windows package, or the macOS app (package_darwin.go).
var Platform = "windows-amd64"

// ZipName is the release asset for a version ("v0.5.0").
func ZipName(version string) string {
	return "HyRoute-" + strings.TrimPrefix(version, "v") + "-" + Platform + ".zip"
}

// Manifest lists the package files and their SHA256 (inside the zip,
// whose own hash is in SHA256SUMS).
type Manifest struct {
	Version string            `json:"version"`
	Files   map[string]string `json:"files"`
}

// Available is a newer HyRoute release.
type Available struct {
	Version   string    `json:"version"`
	Notes     string    `json:"notes"`
	Published time.Time `json:"published"`
	Page      string    `json:"page"`
	Size      int64     `json:"size"`
	zipURL    string
	sums      []string
}

// SamePackage identifies a verified artifact even when two tags publish
// the same version. verifiedOffer requires all advertised hashes to agree.
func (a *Available) SamePackage(other *Available) bool {
	return a != nil && other != nil && a.Version == other.Version &&
		len(a.sums) != 0 && len(other.sums) != 0 && strings.EqualFold(a.sums[0], other.sums[0])
}

// A semver sort order is not a package identity. In GRoute the manifest
// may add a single v prefix but must otherwise match the exact release.
func (a Available) MatchesManifest(version string) bool {
	if Platform == PlatformGRoute {
		return GRouteBranch(a.Version) != "" && strings.TrimPrefix(version, "v") == a.Version
	}
	return release.Compare(version, a.Version) == 0
}

// Check looks for a release newer than current. channel "beta" also
// accepts prereleases.
func Check(ctx context.Context, c *release.Client, repo, current, channel string) (Available, bool, error) {
	if repo == GRouteRepo {
		return checkGRoute(ctx, c, current, channel == "beta")
	}
	list, err := c.Releases(ctx, repo)
	if err != nil {
		return Available{}, false, err
	}
	r, ok := release.Latest(list, channel == "beta", func(tag string) bool { return strings.HasPrefix(tag, "v") })
	if !ok || release.Compare(r.Tag, current) <= 0 {
		return Available{}, false, nil
	}
	a, has := r.Asset(ZipName(r.Tag))
	if !has {
		return Available{}, false, fmt.Errorf("в релизе %s нет пакета %s", r.Tag, ZipName(r.Tag))
	}
	return verifiedOffer(ctx, c, r, a, r.Tag)
}

func verifiedOffer(ctx context.Context, c *release.Client, r release.Release, a release.Asset, version string) (Available, bool, error) {
	av := Available{Version: version, Notes: r.Body, Published: r.Published, Page: r.Page, Size: a.Size, zipURL: a.URL}
	if s, has := r.Asset(SumsName); has {
		if b, err := c.Fetch(ctx, s.URL); err == nil {
			if sum := release.SumFor(b, a.Name); sum != "" {
				av.sums = append(av.sums, sum)
			}
		}
	}
	if d := a.SHA256(); d != "" {
		av.sums = append(av.sums, d)
	}
	if len(av.sums) == 0 {
		return av, false, errors.New("у релиза нет контрольных сумм (SHA256SUMS): обновление небезопасно")
	}
	for _, sum := range av.sums {
		if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size || !strings.EqualFold(sum, av.sums[0]) {
			return Available{}, false, errors.New("некорректная или противоречивая контрольная сумма пакета")
		}
	}
	return av, true, nil
}

// Stage downloads the package into root\<version>, verifies it and
// extracts it into root\<version>\files. It returns that directory.
func Stage(ctx context.Context, c *release.Client, a Available, root string, progress func(done, total int64)) (string, error) {
	if Platform == PlatformMac {
		return stageApp(ctx, c, a, root, progress)
	}
	dir := filepath.Join(root, a.Version)
	os.RemoveAll(dir)
	zipPath := filepath.Join(dir, "package.zip")
	if _, err := c.Download(ctx, a.zipURL, zipPath, 300<<20, progress, a.sums...); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	files := filepath.Join(dir, "files")
	if err := extract(zipPath, files); err != nil {
		os.RemoveAll(dir)
		return "", fmt.Errorf("пакет повреждён: %w", err)
	}
	m, err := Verify(files)
	if err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	if !a.MatchesManifest(m.Version) {
		os.RemoveAll(dir)
		return "", fmt.Errorf("пакет версии %s вместо %s", m.Version, a.Version)
	}
	if Platform == PlatformGRoute {
		os.Remove(zipPath)
	}
	return files, nil
}

func extract(zipPath, dst string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	var total uint64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		// The GRoute package also contains managed browser extension files.
		name := f.Name
		if !(Platform == PlatformGRoute && name == ManifestName) && !allowedPackageFile(name) {
			return fmt.Errorf("недопустимое имя в пакете: %q", name)
		}
		if !f.Mode().IsRegular() {
			return fmt.Errorf("%s: ожидался обычный файл", name)
		}
		if f.UncompressedSize64 > 300<<20 || total+f.UncompressedSize64 > 600<<20 {
			return fmt.Errorf("%s: слишком большой", name)
		}
		total += f.UncompressedSize64
		if err := prepareDestination(dst, name); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(filepath.Join(dst, name), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, io.LimitReader(rc, 300<<20))
		rc.Close()
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Verify checks every file of the manifest in dir.
func Verify(dir string) (Manifest, error) {
	if Platform == PlatformMac {
		return VerifyApp(dir)
	}
	var m Manifest
	if err := checkPackagePath(dir, ManifestName); err != nil {
		return m, err
	}
	b, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return m, errors.New("в пакете нет manifest.json")
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("manifest.json: %w", err)
	}
	required := []string{MainExe, UpdaterExe}
	if Platform == PlatformGRoute {
		required = grouteFiles
	}
	for _, need := range required {
		if _, ok := m.Files[need]; !ok {
			return m, fmt.Errorf("в пакете нет %s", need)
		}
	}
	for name, want := range m.Files {
		if !allowedPackageFile(name) || name == ManifestName {
			return m, fmt.Errorf("недопустимое имя %q", name)
		}
		if err := checkPackagePath(dir, name); err != nil {
			return m, err
		}
		got, err := FileSHA256(filepath.Join(dir, name))
		if err != nil {
			return m, fmt.Errorf("%s: %w", name, err)
		}
		if !strings.EqualFold(got, want) {
			return m, fmt.Errorf("%s: контрольная сумма не совпала", name)
		}
	}
	return m, nil
}

func FileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Swap is an applied update that can still be undone.
type Swap struct {
	Target    string
	To        string   // version being installed (ApplyJournaled)
	Replaced  []string // names whose old version is <name>.old
	Added     []string // names that did not exist before
	ExeSHA256 string   // the package's HyRoute.exe: the updater checks the installed file before it starts it (ApplyJournaled)
	journal   string   // removed on Commit and Undo (ApplyJournaled)
}

// Apply copies the manifest files from staging into target. Each replaced
// file is first renamed to <name>.old; identical files are skipped. On any
// error everything done so far is undone.
func Apply(staging, target string) (*Swap, error) {
	m, err := Verify(staging)
	if err != nil {
		return nil, err
	}
	sw := &Swap{Target: target}
	for name, sum := range m.Files {
		dst := filepath.Join(target, name)
		if cur, err := FileSHA256(dst); err == nil && strings.EqualFold(cur, sum) {
			continue
		}
		if err := sw.put(filepath.Join(staging, name), dst, name); err != nil {
			sw.Undo()
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return sw, nil
}

func (sw *Swap) put(src, dst, name string) error {
	if err := prepareDestination(sw.Target, name); err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := copyFile(src, tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		os.Remove(dst + ".old")
		if err := os.Rename(dst, dst+".old"); err != nil {
			os.Remove(tmp)
			return err
		}
		sw.Replaced = append(sw.Replaced, name)
	} else {
		sw.Added = append(sw.Added, name)
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp) // Undo puts the .old back; nothing else removes the .new
		return err
	}
	return nil
}

// Undo restores the previous files. The journal is removed only when
// everything was restored, so a failed undo is retried on the next start.
func (sw *Swap) Undo() error {
	var errs []error
	for _, n := range sw.Added {
		if err := checkPackagePath(sw.Target, n); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := removeOrSetAside(filepath.Join(sw.Target, n)); err != nil {
			errs = append(errs, err)
		}
	}
	for _, n := range sw.Replaced {
		if err := checkPackagePath(sw.Target, n+".old"); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := checkPackagePath(sw.Target, n); err != nil {
			errs = append(errs, err)
			continue
		}
		dst := filepath.Join(sw.Target, n)
		if err := removeOrSetAside(dst); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(dst+".old", dst); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 && sw.journal != "" {
		os.Remove(sw.journal)
	}
	return errors.Join(errs...)
}

// Commit deletes the .old copies and the journal.
func (sw *Swap) Commit() {
	// Once the new client reported healthy, a surviving journal would
	// undo only the subset for which backups have not yet been removed.
	if sw.journal != "" {
		if err := os.Remove(sw.journal); err != nil && !errors.Is(err, os.ErrNotExist) {
			return
		}
	}
	for _, n := range sw.Replaced {
		if checkPackagePath(sw.Target, n+".old") == nil {
			os.Remove(filepath.Join(sw.Target, n+".old"))
		}
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
