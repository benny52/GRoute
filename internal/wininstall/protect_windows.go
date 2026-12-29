package wininstall

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lardan099/hyroute/internal/core"
	"github.com/lardan099/hyroute/internal/store"
	"github.com/lardan099/hyroute/internal/update"
	"golang.org/x/sys/windows"
)

// Guard checks what an ordinary process can change before privileged code
// accepts a destination or starts an updater. Close releases the token.
type Guard struct{ user windows.Token }

func NewGuard() (*Guard, error) {
	user, err := store.LimitedToken()
	if err != nil {
		return nil, err
	}
	if user == 0 && !windows.GetCurrentProcessToken().IsElevated() {
		var tok windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &tok); err != nil {
			return nil, err
		}
		defer tok.Close()
		if err := windows.DuplicateTokenEx(tok, windows.TOKEN_QUERY, nil, windows.SecurityIdentification, windows.TokenImpersonation, &user); err != nil {
			return nil, err
		}
	}
	return &Guard{user}, nil
}

func (g *Guard) Close() {
	if g.user != 0 {
		g.user.Close()
	}
}

var errNotProtected = errors.New("небезопасные права")

func (g *Guard) Path(path string) error {
	user := g.user
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attr, err := windows.GetFileAttributes(name)
	if err != nil {
		return err
	}
	if attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("ссылка в защищённом пути обновления: %s", path)
	}
	if err := core.CheckOwner(path); err != nil {
		return fmt.Errorf("%w: владелец %s", errNotProtected, path)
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
		return fmt.Errorf("%w: разрешена запись без прав администратора в %s", errNotProtected, path)
	}
	return nil
}

func (g *Guard) Staging(staging, components string) error {
	updates := filepath.Join(components, "updates")
	if filepath.Base(staging) != "files" || !strings.EqualFold(filepath.Dir(filepath.Dir(staging)), updates) {
		return errors.New("неверный путь пакета обновления GRoute")
	}
	for _, p := range []string{components, updates, filepath.Dir(staging)} {
		if err := g.Path(p); err != nil {
			return err
		}
	}
	return g.Package(staging)
}

func (g *Guard) Package(root string) error {
	if err := g.Path(root); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, name := range append(update.GRouteFiles(), update.ManifestName, ".groute-installed.json") {
		var tree []string
		for p := filepath.Join(root, filepath.FromSlash(name)); p != root; p = filepath.Dir(p) {
			tree = append(tree, p)
		}
		for i := len(tree) - 1; i >= 0; i-- {
			if seen[tree[i]] {
				continue
			}
			if err := g.Path(tree[i]); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					break
				}
				return err
			}
			seen[tree[i]] = true
		}
	}
	return nil
}
