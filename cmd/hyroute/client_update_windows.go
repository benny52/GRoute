//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/lardan099/hyroute/internal/core"
	"github.com/lardan099/hyroute/internal/release"
	"github.com/lardan099/hyroute/internal/store"
	"github.com/lardan099/hyroute/internal/update"
	"github.com/lardan099/hyroute/internal/wininstall"
	"golang.org/x/sys/windows"
)

const grouteUpdateEventPrefix = `Local\GRouteUpdate-`

// Remove only stages of versions this copy has already reached. Another
// running client may still be downloading a newer version in ProgramData.
func pruneClientUpdates(components, current string, elevated bool) {
	dir := filepath.Join(components, "updates")
	for _, path := range []string{components, dir} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Sys().(*syscall.Win32FileAttributeData).FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
			(elevated && core.CheckOwner(path) != nil) {
			return
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		v, err := release.Parse(name)
		if !entry.IsDir() || err != nil || fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) != name || release.Compare(name, current) > 0 {
			continue
		}
		manifest := filepath.Join(name, "files", update.ManifestName)
		info, err := root.Lstat(manifest)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			continue
		}
		b, err := root.ReadFile(manifest)
		var m update.Manifest
		if err == nil && json.Unmarshal(b, &m) == nil && release.Compare(m.Version, name) == 0 &&
			m.Files["GRoute.exe"] != "" && m.Files["groute-updater.exe"] != "" {
			members, err := fs.ReadDir(root.FS(), name)
			managed := err == nil
			for _, f := range members {
				switch f.Name() {
				case "files", "run", "package.zip", "updater.log":
				default:
					managed = false
				}
			}
			if managed {
				_ = root.RemoveAll(name)
			}
		}
	}
}

// ApproveAppUpdate requests UAC before fetching an installed update. The new
// process checks the selected release again and uses its own protected staging.
func (g *GUI) ApproveAppUpdate(tag string) (bool, error) {
	return requestUpdateAdmin(g.ctl.Updates().App, tag, canRestartAsAdmin() && runningInstalledGRoute(), func() error {
		return g.restartAsAdmin(true, func(exe string, pid int) error {
			return wininstall.ElevateChecked(exe, func() (map[string]string, error) {
				return update.GRouteInstalledHashes(g.life, g.ctl.Updater.Client, g.ctl.Version, os.TempDir())
			}, func() error { return launchAsAdmin(exe, pid, "update:"+tag) })
		})
	})
}

func requestUpdateAdmin(offer *update.Available, tag string, needed bool, restart func() error) (bool, error) {
	if offer == nil || offer.Version != tag {
		return false, errors.New("предлагаемая версия изменилась. Проверьте обновления снова")
	}
	if !needed {
		return false, nil
	}
	err := restart()
	return err == nil, err
}

func confirmUpdatePermissions() bool {
	title, _ := windows.UTF16PtrFromString("Обновление GRoute")
	body, _ := windows.UTF16PtrFromString("Восстановить защиту файлов GRoute и продолжить обновление?\n\nНекоторые файлы программы можно менять без прав администратора. GRoute загрузит текущий выпуск с GitHub для сверки и исправит права только у совпавших файлов. Настройки сохранятся.")
	answer, err := windows.MessageBox(0, body, title, windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_ICONWARNING|windows.MB_TOPMOST)
	return err == nil && answer == 6 // IDYES
}

// Before stopping routing, check the same paths the privileged updater uses.
func (g *GUI) checkInstalledUpdate(stage string) error {
	guard, err := wininstall.NewGuard()
	if err != nil {
		return err
	}
	defer guard.Close()
	u := g.ctl.Updater
	if err := guard.Staging(stage, core.ProductDir("GRoute")); err != nil {
		return err
	}
	return guard.EnsureInstalled(g.dllDir, confirmUpdatePermissions, func() (map[string]string, error) {
		return update.GRouteInstalledHashes(g.life, u.Client, g.ctl.Version, u.Dir)
	})
}

func (g *GUI) ResumeAppUpdate() string {
	g.resumeMu.Lock()
	defer g.resumeMu.Unlock()
	tag := g.resumeUpdate
	g.resumeUpdate = ""
	return tag
}

func (g *GUI) CanRestoreUpdateVPN() bool { return g.offerRouting.Load() }

func (g *GUI) RestoreUpdateVPN() error {
	if !g.offerRouting.Load() {
		return errors.New("восстановление VPN после обновления не требуется")
	}
	return g.restartAsAdmin(canRestartAsAdmin(), func(exe string, pid int) error { return launchAsAdmin(exe, pid, "connect") })
}

// A portable update in a user-writable directory always replaces files and
// starts its result under the original user's ordinary rights.
func startWithUpdateRights(cmd *exec.Cmd, limited bool) error {
	if !limited {
		return cmd.Start()
	}
	token, err := store.LimitedToken()
	if err != nil || token == 0 {
		return errors.New("для обновления этой папки откройте GRoute с обычными правами")
	}
	defer token.Close()
	if token.IsElevated() {
		return errors.New("для обновления требуется обычная учётная запись Windows")
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Token = syscall.Token(token)
	return cmd.Start()
}

func startUpdateHelper(helper string, args []string, limited bool) error {
	if !isPortableBuild() {
		return exec.Command(helper, args...).Start()
	}
	return startWaitingForSelf(helper, args, "--wait-handle", limited)
}

func startWaitingForSelf(exe string, args []string, waitArg string, limited bool) error {
	// A limited helper cannot necessarily open its elevated parent afterwards.
	// Give it a handle that only lets it wait for its parent to exit.
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, true, uint32(os.Getpid()))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	args = append(args, waitArg, fmt.Sprintf("%d", uintptr(process)))
	cmd := exec.Command(exe, args...)
	cmd.Dir = filepath.Dir(exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(process)}}
	if err := startWithUpdateRights(cmd, limited); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}

func recoverGRouteUpdate(exe string, paths windowsPaths, elevated bool) {
	protected := installedGRoute(exe)
	root := filepath.Join(paths.data, "Components")
	if protected {
		root = core.ProductDir("GRoute")
	}
	jp := filepath.Join(root, update.JournalName)
	if _, err := os.Lstat(jp); errors.Is(err, os.ErrNotExist) {
		return
	}
	if !protected && elevated {
		// Treat any journal in a writable target as untrusted. Only the
		// limited instance may read it and perform the recovery.
		if err := startWaitingForSelf(exe, nil, "--recovery-wait", true); err != nil {
			fatalBox(fmt.Errorf("откройте GRoute с обычными правами для восстановления обновления: %w", err))
		}
		os.Exit(0)
	}
	if protected && !elevated {
		if core.CheckOwner(root) != nil || core.CheckOwner(jp) != nil {
			return
		}
		j, err := update.ReadJournal(jp)
		if err == nil && j != nil && j.For(filepath.Dir(exe)) && !updaterAlive(uint32(j.UpdaterPID), j.Started) {
			if err := launchAsAdmin(exe, os.Getpid(), ""); err != nil {
				fatalBox(fmt.Errorf("для восстановления установленной версии требуются права администратора: %w", err))
			}
			os.Exit(0)
		}
		return
	}
	if protected && !protectedLocation(filepath.Dir(exe)) {
		fatalBox(errors.New("папка установки GRoute доступна для изменения обычным процессам. Восстановите установку из полного архива"))
	}
	if !strings.EqualFold(filepath.Base(exe), "GRoute.exe") {
		return
	}
	recoverInterruptedUpdate(exe, false, jp, protected)
}
