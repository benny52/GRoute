//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/lardan099/hyroute/internal/app"
)

func (g *GUI) StartSpeedTest(profileID, provider string) error {
	return g.speed.Start(g.life, g.ctl, profileID, provider, openSpeedWindow)
}

func (g *GUI) StopSpeedTest()                     { g.speed.Stop() }
func (g *GUI) SpeedTestState() app.SpeedTestState { return g.speed.State() }

// Edge receives the loopback bootstrap URL, never a site or user-supplied URL.
// HTTP(S) and WebSocket traffic has one fixed proxy, with no DIRECT fallback.
func speedEdgeArgs(addr, profile string) []string {
	return []string{
		"--user-data-dir=" + profile,
		"--app=http://" + addr + "/start",
		"--proxy-server=http://" + addr,
		"--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
		"--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--disable-extensions", "--disable-sync", "--deny-permission-prompts",
		"--disable-background-mode", "--disable-background-networking",
		"--no-first-run", "--no-default-browser-check",
	}
}

// Managed proxy settings can override the command line. A forced data dir
// could cause Edge to forward the URL to the user's existing browser.
func speedEdgePolicy(root registry.Key, path string) error {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		switch strings.ToLower(name) {
		case "proxysettings", "proxymode", "proxyserver", "proxypacurl", "proxybypasslist", "userdatadir", "webrtciphandling":
			return errors.New("принудительные настройки Microsoft Edge")
		}
	}
	return nil
}

type speedEdgeWindow struct {
	*speedProcess
	token windows.Token
	dir   string
}

func openSpeedWindow(addr string) (app.SpeedWindow, error) {
	token, err := speedUserToken()
	if err != nil {
		return nil, errors.New("для измерения скорости необходим обычный пользователь Windows")
	}
	w := &speedEdgeWindow{token: token}
	if err := w.open(addr, localAppData(token)); err != nil {
		return nil, errors.Join(err, w.Close())
	}
	return w, nil
}

func (w *speedEdgeWindow) open(addr, local string) error {
	user, err := w.token.GetTokenUser()
	const policy = `SOFTWARE\Policies\Microsoft\Edge`
	if err != nil || speedEdgePolicy(registry.LOCAL_MACHINE, policy) != nil || speedEdgePolicy(registry.USERS, user.User.Sid.String()+`\`+policy) != nil {
		return errors.New("не удалось подтвердить, что политики Microsoft Edge разрешают отдельный профиль и прокси")
	}
	if local == "" {
		return errors.New("не найдена папка данных пользователя Windows")
	}
	var exe string
	for _, k := range browserKinds {
		if k.id == "edge" {
			exe = findBrowser(k, local)
			break
		}
	}
	if !filepath.IsAbs(exe) {
		return errors.New("для измерения скорости нужен Microsoft Edge")
	}
	// Both creation and removal run as the desktop user, even when the main
	// program was elevated with a different administrator's credentials.
	err = asUserToken(w.token, func() error {
		var createErr error
		w.dir, createErr = os.MkdirTemp(local, "GRoute-Speed-")
		return createErr
	})
	if err != nil {
		return errors.New("не удалось создать временный профиль Microsoft Edge")
	}
	w.speedProcess, err = startSpeedProcess(w.token, exe, speedEdgeArgs(addr, w.dir))
	if err != nil {
		return errors.New("не удалось открыть отдельное окно Microsoft Edge с обычными правами")
	}
	return nil
}

func (w *speedEdgeWindow) Close() error {
	defer w.token.Close()
	var err error
	if w.speedProcess != nil {
		err = w.speedProcess.Close()
	}
	if w.dir != "" {
		removeErr := asUserToken(w.token, func() error {
			// Files can remain locked briefly while processes in the job exit.
			for i := 0; i < 10; i++ {
				if os.RemoveAll(w.dir) == nil {
					return nil
				}
				time.Sleep(100 * time.Millisecond)
			}
			return errors.New("не удалось удалить временный профиль")
		})
		if removeErr != nil {
			return errors.New("не удалось удалить временный профиль Microsoft Edge")
		}
	}
	return err
}
