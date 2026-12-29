package wininstall

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/lardan099/hyroute/internal/update"
	"golang.org/x/sys/windows"
)

func TestPinElevationVerifiesWritableEXEBeforeLaunch(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "GRoute.exe")
	if err := os.WriteFile(exe, []byte("trusted"), 0600); err != nil {
		t.Fatal(err)
	}
	digest, err := update.FileSHA256(exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []string{"protected", "approved", "changed", "unverified", "unsafe parent"} {
		t.Run(test, func(t *testing.T) {
			query, launch := 0, 0
			err := pinElevation(exe, func(p string) error {
				if test == "unsafe parent" && p == dir {
					return errNotProtected
				}
				if p == exe && test != "protected" {
					return errNotProtected
				}
				return nil
			}, func() (map[string]string, error) {
				query++
				if test == "unverified" {
					return nil, errors.New("network failure")
				}
				if test == "changed" {
					return map[string]string{"GRoute.exe": "another digest"}, nil
				}
				return map[string]string{"GRoute.exe": digest}, nil
			}, func() error {
				launch++
				if err := os.Rename(exe, exe+".moved"); err == nil {
					t.Fatal("not pinned")
				}
				return nil
			})
			approved := test == "approved" || test == "protected"
			if (err == nil) != approved || (launch == 1) != approved || (test == "protected" && query != 0) {
				t.Fatalf("err=%v verification=%d approved=%d", err, query, launch)
			}
		})
	}
}

func TestRepairNeedsConsentAndChecksEverythingBeforeWriting(t *testing.T) {
	for _, tc := range []string{"protected", "decline", "tamper", "hardlink", "untrusted folder", "wrong source", "confirm"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			// A manual copy can grant FullControl. The build directory may
			// only grant Modify, which omits WRITE_OWNER on its new files.
			user, err := windows.GetCurrentProcessToken().GetTokenUser()
			if err != nil {
				t.Fatal(err)
			}
			sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")")
			if err != nil {
				t.Fatal(err)
			}
			acl, _, err := sd.DACL()
			if err != nil || acl == nil {
				t.Fatal("missing test DACL")
			}
			hashes := map[string]string{}
			names := []string{"GRoute.exe", "groute-updater.exe", "browser/extension/popup.js", "manifest.json"}
			for _, name := range names {
				path := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("original "+name), 0600); err != nil {
					t.Fatal(err)
				}
				if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
					t.Fatal(err)
				}
				hashes[name], _ = update.FileSHA256(path)
			}
			if tc == "tamper" {
				if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("edited"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "hardlink" {
				if err := os.Link(filepath.Join(dir, "GRoute.exe"), filepath.Join(dir, "other")); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "untrusted folder" {
				if err := os.Remove(filepath.Join(dir, "browser", "extension", "popup.js")); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, ".groute-installed.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			asked, verified := 0, 0
			changed := map[string]bool{}
			check := func(path string) error {
				info, err := os.Lstat(path)
				if err != nil {
					return err
				}
				if tc == "untrusted folder" && filepath.Base(path) == "browser" {
					return errors.New("unsafe folder")
				}
				if info.IsDir() || filepath.Base(path) == ".groute-installed.json" || tc == "protected" || changed[path] {
					return nil
				}
				return errNotProtected
			}
			err = restoreFiles(dir, check, func() bool { asked++; return tc != "decline" }, func() (map[string]string, error) {
				verified++
				if tc == "wrong source" {
					return nil, errors.New("source error")
				}
				return hashes, nil
			}, func(f *os.File) error { changed[f.Name()] = true; return nil })
			if (tc == "protected" || tc == "confirm") != (err == nil) {
				t.Fatalf("err=%v", err)
			}
			if tc == "confirm" {
				if asked != 1 || verified != 1 || len(changed) != len(names) {
					t.Fatal(asked, verified, changed)
				}
			} else if len(changed) != 0 {
				t.Fatal("unexpected writes", changed)
			}
			if (tc == "protected" || tc == "untrusted folder") && asked != 0 || tc == "decline" && verified != 0 {
				t.Fatal("unnecessary consent or verification")
			}
		})
	}
}
