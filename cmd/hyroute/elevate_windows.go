package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

func canRestartAsAdmin() bool {
	return isPortableBuild() && !windows.GetCurrentProcessToken().IsElevated()
}

// RestartAsAdmin takes no path or arguments from the window. Only this
// backend can choose which executable to elevate and which PID it waits for.
func (g *GUI) RestartAsAdmin() error {
	return g.restartAsAdmin(canRestartAsAdmin(), func(exe string, pid int) error {
		return launchAsAdmin(exe, pid, "")
	})
}

// Only the DPI button asks the new window to resume its submitted form.
func (g *GUI) RestartForDPI() error {
	return g.restartAsAdmin(canRestartAsAdmin(), func(exe string, pid int) error {
		return launchAsAdmin(exe, pid, "dpi")
	})
}

func (g *GUI) restartAsAdmin(available bool, launch func(string, int) error) error {
	if !available {
		return errors.New("перезапуск доступен в портативном режиме GRoute при запуске с обычными правами")
	}
	if g.quitting.Load() || !g.restartingAsAdmin.CompareAndSwap(false, true) {
		return errors.New("перезапуск GRoute уже начат")
	}
	exe, err := os.Executable()
	if err == nil {
		err = launch(exe, os.Getpid())
	}
	if err != nil {
		g.restartingAsAdmin.Store(false)
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return errors.New("запуск от имени администратора отменён. GRoute продолжает работать с обычными правами")
		}
		return fmt.Errorf("не удалось запустить GRoute от имени администратора: %w", err)
	}
	g.quit()
	return nil
}

func launchAsAdmin(exe string, pid int, resume string) error {
	// All strings come from Windows or this process (no user input or NUL).
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	cwd, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	options := "--wait-pid=" + strconv.Itoa(pid)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("не удалось определить владельца настроек GRoute: %w", err)
	}
	options += " --resume-user=" + user.User.Sid.String()
	switch resume {
	case "dpi":
		options += " --resume-dpi=" + user.User.Sid.String()
	case "tun":
		options += " --select-tun"
	case "connect":
		options += " --resume-routing"
	default:
		if tag, ok := strings.CutPrefix(resume, "update:"); ok {
			options += " " + windows.EscapeArg("--resume-app-update="+tag)
		}
	}
	args, _ := windows.UTF16PtrFromString(options)
	return windows.ShellExecute(0, verb, file, args, cwd, windows.SW_SHOWNORMAL)
}
