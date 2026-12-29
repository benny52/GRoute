package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const PlatformGRoute = "groute-windows-amd64"

// UseGRoute selects the Windows fork's package and synchronization names
// at process start, before any update checks or staging.
func UseGRoute() {
	Platform = PlatformGRoute
	MainExe, UpdaterExe = "GRoute.exe", "groute-updater.exe"
	UpdaterMutex = grouteMutexName()
}

// Update only the managed distribution files. Data, WebView2, downloaded
// cores, arbitrary user files and the install receipt are outside this list.
var grouteFiles = []string{
	"GRoute.exe", "groute-updater.exe", "groute-awg.exe", "xray.exe", "hysteria.exe",
	"WinDivert.dll", "WinDivert64.sys", "wintun.dll", "LICENSE.txt", "THIRD-PARTY-NOTICES.txt", "WINTUN-LICENSE.txt",
	"browser/groute-browser-host.exe", "browser/com.groute.browser.json", "browser/extension/manifest.json",
	"browser/extension/background.js", "browser/extension/popup.js", "browser/extension/popup.css", "browser/extension/popup.html",
	"browser/extension/icons/icon16.png", "browser/extension/icons/icon32.png", "browser/extension/icons/icon48.png", "browser/extension/icons/icon128.png",
}

// GRouteFiles lists the managed relative paths of the Windows distribution.
func GRouteFiles() []string { return slices.Clone(grouteFiles) }

func allowedPackageFile(name string) bool {
	if Platform == PlatformGRoute {
		return slices.Contains(grouteFiles, name)
	}
	return plainName(name)
}

// Verify the ordinary directories on the way to each managed file. Never
// follow a junction, symlink or device into another part of an installation.
func checkPackagePath(dir, name string) error {
	if Platform != PlatformGRoute {
		return nil
	}
	p := dir
	for _, part := range strings.Split(name, "/") {
		info, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || isReparse(info) {
			return fmt.Errorf("ожидалась обычная папка: %s", p)
		}
		p = filepath.Join(p, part)
	}
	info, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || isReparse(info) {
		return fmt.Errorf("ожидался обычный файл: %s", p)
	}
	return nil
}

func prepareDestination(dir, name string) error {
	if err := checkPackagePath(dir, name); err != nil {
		return err
	}
	return os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0755)
}
