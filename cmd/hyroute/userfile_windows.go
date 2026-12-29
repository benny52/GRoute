//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/lardan099/hyroute/internal/store"
	"golang.org/x/sys/windows"
)

func (g *GUI) defaultBackupFolder(save bool) (string, error) {
	if !isPortableBuild() {
		return "", nil
	}
	return backupFolder(g.ctl.Store.Dir, save)
}

// Only the application's existing data directory is a base for Backup.
// Create its single child with the same user's rights as the exported file.
func backupFolder(data string, save bool) (string, error) {
	path := filepath.Join(data, "Backup")
	prepare := func() error {
		root, err := os.OpenRoot(data)
		if err != nil {
			return err
		}
		defer root.Close()
		if save {
			if err := root.Mkdir("Backup", 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
		}
		info, err := root.Lstat("Backup")
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Sys().(*syscall.Win32FileAttributeData).FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("требуется обычная папка")
		}
		return nil
	}
	token, err := store.LimitedToken()
	if err == nil {
		if token == 0 {
			err = prepare()
		} else {
			defer token.Close()
			err = asUserToken(token, prepare)
		}
	}
	if !save && errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("не удалось открыть папку резервных копий «%s»: %w", path, err)
	}
	return path, nil
}

// fileUser is whose file a dialog picked. On Windows the window is this
// process's own: store's user-file functions check the logged-on user's
// rights themselves (LimitedToken).
type fileUser struct{}

func (h *winHost) dialogUser(string) fileUser { return fileUser{} }

// writeUserFile writes b to path, a file the user picked.
func (g *GUI) writeUserFile(_ fileUser, path string, b []byte) error {
	return store.WriteUserFile(path, b)
}

// readUserFile reads at most max bytes of path, a file the user picked.
func (g *GUI) readUserFile(_ fileUser, path string, max int64) ([]byte, error) {
	return store.ReadUserFile(path, max)
}
