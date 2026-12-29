package wininstall

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/lardan099/hyroute/internal/core"
	"github.com/lardan099/hyroute/internal/update"
	"golang.org/x/sys/windows"
)

// ElevateChecked holds the original executable through the Windows prompt.
// A writable executable must match the release before requesting elevation.
func ElevateChecked(exe string, trusted func() (map[string]string, error), launch func() error) error {
	g, err := NewGuard()
	if err != nil {
		return err
	}
	defer g.Close()
	return pinElevation(exe, g.Path, trusted, launch)
}

func pinElevation(exe string, check func(string) error, trusted func() (map[string]string, error), launch func() error) error {
	unpin, err := update.PinPlainFile(exe)
	if err != nil {
		return err
	}
	defer unpin()
	for _, p := range []string{filepath.Dir(filepath.Dir(exe)), filepath.Dir(exe)} {
		if err := check(p); err != nil {
			return err
		}
	}
	if err := check(exe); err != nil {
		if !errors.Is(err, errNotProtected) {
			return err
		}
		hashes, err := trusted()
		if err != nil {
			return err
		}
		sum, err := update.FileSHA256(exe)
		if err != nil || !strings.EqualFold(sum, hashes["GRoute.exe"]) {
			return errors.New("GRoute.exe отличается от официального выпуска. Запрос прав отменён")
		}
	}
	return launch()
}

// EnsureInstalled is called only by the interactive updater. The UI supplies
// neither paths nor digests. Nothing is changed on the ordinary, healthy path.
func (g *Guard) EnsureInstalled(dir string, confirm func() bool, trusted func() (map[string]string, error)) error {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(dir), filepath.Join(pf, "GRoute")) || !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("не удалось подтвердить место установки и права процесса GRoute")
	}
	if err := restoreFiles(dir, g.Path, confirm, trusted, secureFile); err != nil {
		return err
	}
	return g.Package(dir)
}

// Never repair directories, the install receipt, or arbitrary paths from a
// manifest. Validate all candidates and keep the verified handles open until
// the last change. Repeating after an interruption only fixes remaining files.
func restoreFiles(dir string, check func(string) error, confirm func() bool, trusted func() (map[string]string, error), secure func(*os.File) error) error {
	for _, path := range []string{filepath.Dir(dir), dir, filepath.Join(dir, ".groute-installed.json")} {
		if err := check(path); err != nil {
			return fmt.Errorf("не удалось проверить %s: %w", path, err)
		}
	}
	var unsafeFiles []string
	for _, name := range append(update.GRouteFiles(), update.ManifestName) {
		parts := strings.Split(name, "/")
		p := dir
		for i, part := range parts {
			p = filepath.Join(p, part)
			err := check(p)
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			if i == len(parts)-1 && errors.Is(err, errNotProtected) {
				unsafeFiles = append(unsafeFiles, name)
				break
			}
			if err != nil {
				return fmt.Errorf("не удалось проверить %s: %w", p, err)
			}
		}
	}
	if len(unsafeFiles) == 0 {
		return nil
	}
	if !confirm() {
		return errors.New("обновление отменено. Права файлов не изменены")
	}
	hashes, err := trusted()
	if err != nil {
		return fmt.Errorf("не удалось проверить текущий выпуск GRoute: %w", err)
	}
	var pinned []*os.File
	for _, name := range unsafeFiles {
		p := filepath.Join(dir, filepath.FromSlash(name))
		unpin, err := update.PinPlainFile(p)
		if err != nil {
			return err
		}
		defer unpin()
		ptr, err := windows.UTF16PtrFromString(p)
		if err != nil {
			return err
		}
		rights := uint32(windows.GENERIC_READ | windows.WRITE_DAC)
		if core.CheckOwner(p) != nil {
			rights |= windows.WRITE_OWNER
		}
		h, err := windows.CreateFile(ptr, rights, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		f := os.NewFile(uintptr(h), p)
		defer f.Close()
		var fi windows.ByHandleFileInformation
		if e := windows.GetFileInformationByHandle(h, &fi); e != nil || fi.NumberOfLinks != 1 || fi.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
			return fmt.Errorf("для %s требуется обычный файл без ссылок", name)
		}
		hash := sha256.New()
		if _, e := io.Copy(hash, io.LimitReader(f, (300<<20)+1)); e != nil || !strings.EqualFold(fmt.Sprintf("%x", hash.Sum(nil)), hashes[name]) {
			return fmt.Errorf("файл %s отличается от установленного выпуска. Права не изменены", name)
		}
		pinned = append(pinned, f)
	}
	for _, f := range pinned {
		if err := secure(f); err != nil {
			return fmt.Errorf("не удалось восстановить права %s: %w", f.Name(), err)
		}
		if err := check(f.Name()); err != nil {
			return err
		}
	}
	return nil
}

// Match Program Files read/execute permissions for Windows users and app
// packages. Only Administrators and SYSTEM may change the program.
func secureFile(f *os.File) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)(A;;FRFX;;;S-1-15-2-1)(A;;FRFX;;;S-1-15-2-2)")
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return errors.New("неверный владелец файла")
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return errors.New("неверные разрешения файла")
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if core.CheckOwner(f.Name()) != nil {
		info |= windows.OWNER_SECURITY_INFORMATION
	} else {
		owner = nil
	}
	return windows.SetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, info, owner, nil, acl, nil)
}
