package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The journal makes a file swap recoverable: the plan (which files get
// replaced, which get added) is written and flushed before the first file
// is touched and removed only after the new version reported healthy (or
// the swap was undone). If the updater dies in between (power loss, kill),
// the next HyRoute start finds the journal and restores the old files, so
// a half-applied mix of two versions never runs.

// JournalName is the journal's file name in %ProgramData%\HyRoute.
const JournalName = "update-journal.json"

// Journal is the on-disk record of an unfinished swap.
type Journal struct {
	Target string `json:"target"`
	// Exe is HyRoute's executable in Target: MainExe unless the user
	// renamed it (older updaters leave it empty).
	Exe        string    `json:"exe,omitempty"`
	From       string    `json:"from"`
	To         string    `json:"to"`
	Replaced   []string  `json:"replaced"` // have (or will have) <name>.old
	Added      []string  `json:"added"`
	UpdaterPID int       `json:"updaterPID"`
	Started    time.Time `json:"started"`
	// Reconnect: HyRoute was connected before the update, so the version
	// a recovery restores connects again (as after the updater's rollback).
	Reconnect bool `json:"reconnect,omitempty"`
}

func writeJournal(path string, j *Journal) error {
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".update-journal-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadJournal returns the unfinished swap recorded at path, or nil.
func ReadJournal(path string) (*Journal, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j Journal
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("журнал обновления повреждён: %w", err)
	}
	if j.Target == "" || !filepath.IsAbs(j.Target) {
		return nil, errors.New("журнал обновления без папки программы")
	}
	// Recovery runs elevated: the journal may name files in Target only.
	if !plainName(j.ExeName()) || (Platform == PlatformGRoute && j.ExeName() != MainExe) {
		return nil, errors.New("недопустимое имя приложения в журнале")
	}
	for _, n := range j.Replaced {
		if Platform == PlatformGRoute && n == grouteInstallReceipt {
			continue
		}
		if !allowedPackageFile(n) {
			return nil, fmt.Errorf("журнал обновления повреждён: недопустимое имя %q", n)
		}
	}
	for _, n := range j.Added {
		if !allowedPackageFile(n) {
			return nil, fmt.Errorf("журнал обновления повреждён: недопустимое имя %q", n)
		}
	}
	return &j, nil
}

// ExeName is the executable to start after a recovery.
func (j *Journal) ExeName() string {
	if j.Exe == "" {
		return MainExe
	}
	return j.Exe
}

// For reports whether the journal is about the program in dir.
func (j *Journal) For(dir string) bool {
	return strings.EqualFold(filepath.Clean(j.Target), filepath.Clean(dir))
}

// plainName is a file name without any directory part.
func plainName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, `\/:`)
}

// ApplyJournaled is Apply with a journal at journalPath: the plan is on
// disk before any file changes. exe is the name HyRoute's executable has
// in target ("" = MainExe): the package's MainExe replaces that file, so
// a renamed copy is updated in place. reconnect is recorded for a
// recovery (see Journal.Reconnect).
func ApplyJournaled(staging, target, exe, journalPath, from, to string, reconnect bool) (*Swap, error) {
	return applyJournaled(staging, target, exe, journalPath, from, to, reconnect, false)
}

const grouteInstallReceipt = ".groute-installed.json"

// ApplyInstalledGRoute also journals the installed copy's file inventory.
// Generate it from the verified manifest; packages cannot supply a receipt.
func ApplyInstalledGRoute(staging, target, journalPath, from string, reconnect bool) (*Swap, error) {
	if Platform != PlatformGRoute {
		return nil, errors.New("ожидался пакет GRoute")
	}
	return applyJournaled(staging, target, MainExe, journalPath, from, "", reconnect, true)
}

func applyJournaled(staging, target, exe, journalPath, from, to string, reconnect, installed bool) (*Swap, error) {
	m, err := Verify(staging)
	if err != nil {
		return nil, err
	}
	if to == "" {
		to = m.Version
	}
	if exe == "" {
		exe = MainExe
	}
	if !plainName(exe) || (Platform == PlatformGRoute && exe != MainExe) {
		return nil, fmt.Errorf("недопустимое имя программы %q", exe)
	}
	for name := range m.Files {
		if name != MainExe && strings.EqualFold(name, exe) {
			return nil, fmt.Errorf("программа названа как файл пакета %s", name)
		}
	}
	j := &Journal{Target: target, Exe: exe, From: from, To: to, UpdaterPID: os.Getpid(), Started: time.Now(), Reconnect: reconnect}
	type step struct{ src, dst string }
	var todo []step
	for name, sum := range m.Files {
		dstName := name
		if name == MainExe {
			dstName = exe
		}
		dst := filepath.Join(target, dstName)
		if err := prepareDestination(target, dstName); err != nil {
			return nil, err
		}
		if cur, err := FileSHA256(dst); err == nil && strings.EqualFold(cur, sum) {
			continue
		}
		if _, err := os.Stat(dst); err == nil {
			j.Replaced = append(j.Replaced, dstName)
		} else if errors.Is(err, os.ErrNotExist) {
			j.Added = append(j.Added, dstName)
		} else {
			return nil, err
		}
		todo = append(todo, step{filepath.Join(staging, name), dstName})
	}
	if installed {
		if err := checkPackagePath(target, grouteInstallReceipt); err != nil {
			return nil, err
		}
		if _, err := os.Stat(filepath.Join(target, grouteInstallReceipt)); err != nil {
			return nil, fmt.Errorf("не удалось открыть перечень файлов установленной копии: %w", err)
		}
		companion := make(map[string]string, len(m.Files)-1)
		for n, hash := range m.Files {
			if n != MainExe {
				companion[n] = hash
			}
		}
		file, err := os.CreateTemp(filepath.Dir(journalPath), ".groute-receipt-")
		if err != nil {
			return nil, err
		}
		defer os.Remove(file.Name())
		err = json.NewEncoder(file).Encode(companion)
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return nil, err
		}
		j.Replaced = append(j.Replaced, grouteInstallReceipt)
		todo = append(todo, step{file.Name(), grouteInstallReceipt})
	}
	// A <name>.old an earlier update left (a copy of another Windows
	// session ran it at that commit) would pass for this update's backup:
	// Journal.Undo takes any .old for a step done. Such copies go first,
	// moved aside when in use; one that cannot stops the update.
	for _, s := range todo {
		dst := filepath.Join(target, s.dst)
		for _, left := range []string{dst + ".old", dst + ".new"} {
			if err := removeOrSetAside(left); err != nil {
				return nil, fmt.Errorf("%s: прежняя копия занята, обновление не начато: %w", filepath.Base(left), err)
			}
		}
	}
	if err := writeJournal(journalPath, j); err != nil {
		return nil, fmt.Errorf("журнал обновления: %w", err)
	}
	sw := &Swap{Target: target, To: to, ExeSHA256: m.Files[MainExe], journal: journalPath}
	for _, s := range todo {
		if err := sw.put(s.src, filepath.Join(target, s.dst), s.dst); err != nil {
			sw.Undo()
			return nil, fmt.Errorf("%s: %w", s.dst, err)
		}
	}
	return sw, nil
}

// Recover undoes the swap recorded in the journal and removes it.
func Recover(journalPath string) (*Journal, error) {
	j, err := ReadJournal(journalPath)
	if err != nil || j == nil {
		return j, err
	}
	return j, j.Undo(journalPath)
}

// Undo undoes the swap j records (read from journalPath) and removes the
// journal.
func (j *Journal) Undo(journalPath string) error {
	sw := &Swap{Target: j.Target, journal: journalPath}
	// Only what was actually done is undone: a planned replacement
	// without .old was not reached; a planned addition may not exist yet.
	for _, n := range j.Replaced {
		if err := checkPackagePath(j.Target, n+".old"); err != nil {
			return err
		}
		if err := checkPackagePath(j.Target, n); err != nil {
			return err
		}
		if _, err := os.Stat(filepath.Join(j.Target, n+".old")); err == nil {
			sw.Replaced = append(sw.Replaced, n)
		}
		os.Remove(filepath.Join(j.Target, n+".new"))
	}
	for _, n := range j.Added {
		if err := checkPackagePath(j.Target, n); err != nil {
			return err
		}
		sw.Added = append(sw.Added, n)
		os.Remove(filepath.Join(j.Target, n+".new"))
	}
	return sw.Undo()
}

// removeOrSetAside deletes a file; a running executable cannot be deleted
// on Windows but can be renamed, so it is moved aside as <name>.bad
// (CleanAside removes those later).
func removeOrSetAside(p string) error {
	err := os.Remove(p)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	aside := fmt.Sprintf("%s.%d.bad", p, time.Now().UnixNano())
	if rerr := os.Rename(p, aside); rerr != nil {
		return err
	}
	return nil
}

// CleanAside removes files set aside by an undo in dir: only the names
// removeOrSetAside gives them, not anything else ending in .bad (a copy
// of HyRoute may run from the user's Downloads).
func CleanAside(dir string) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Type().IsRegular() && setAside(e.Name()) {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// setAside reports a name of the form <name>.<UnixNano>.bad.
func setAside(n string) bool {
	rest, ok := strings.CutSuffix(n, ".bad")
	i := strings.LastIndexByte(rest, '.')
	if !ok || i <= 0 {
		return false
	}
	ts := rest[i+1:]
	if len(ts) < 18 { // nanoseconds since 1970: 19 digits nowadays
		return false
	}
	for _, c := range ts {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
