package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/lardan099/hyroute/internal/core"
	"github.com/lardan099/hyroute/internal/store"
	"github.com/lardan099/hyroute/internal/update"
	"golang.org/x/sys/windows"
)

// An administrator updates only an administrator-managed installation.
// Check the existing tree from protected parents down before creating any
// missing browser directories. An unusual ACL or junction requires repair.
func checkProtectedUpdate(staging, target, components string) error {
	user, err := store.LimitedToken()
	if err != nil {
		return err
	}
	if user != 0 {
		defer user.Close()
	}
	seen := map[string]bool{}
	check := func(path string) error {
		if seen[path] {
			return nil
		}
		seen[path] = true
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		attr, err := windows.GetFileAttributes(name)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("ссылка в защищённом пути обновления: %s", path)
		}
		if err := core.CheckOwner(path); err != nil {
			return err
		}
		if user == 0 {
			return nil
		}
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.LABEL_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		rights, err := store.Access(sd, user, windows.MAXIMUM_ALLOWED)
		if err != nil {
			return err
		}
		const fileDeleteChild = 0x40
		if rights&(windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA|windows.FILE_WRITE_ATTRIBUTES|fileDeleteChild|windows.WRITE_DAC|windows.WRITE_OWNER) != 0 {
			return fmt.Errorf("путь доступен для записи без прав администратора: %s", path)
		}
		return nil
	}
	for _, p := range []string{components, filepath.Dir(filepath.Dir(staging)), filepath.Dir(staging), staging, filepath.Dir(target), target} {
		if err := check(p); err != nil {
			return err
		}
	}
	for _, root := range []string{staging, target} {
		for _, name := range append(update.GRouteFiles(), update.ManifestName, ".groute-installed.json") {
			path := filepath.Join(root, filepath.FromSlash(name))
			var tree []string
			for p := path; p != root; p = filepath.Dir(p) {
				tree = append(tree, p)
			}
			for i := len(tree) - 1; i >= 0; i-- {
				if err := check(tree[i]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
