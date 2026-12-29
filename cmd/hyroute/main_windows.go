//go:build windows

// HyRoute: Windows client for Hysteria 2 with per-application and
// per-domain routing (Tunnel / Direct / Block).
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	buildfiles "github.com/lardan099/hyroute/build"
	"github.com/lardan099/hyroute/internal/app"
	"github.com/lardan099/hyroute/internal/autostart"
	"github.com/lardan099/hyroute/internal/awgcore"
	"github.com/lardan099/hyroute/internal/core"
	"github.com/lardan099/hyroute/internal/fwrule"
	"github.com/lardan099/hyroute/internal/hysteria"
	"github.com/lardan099/hyroute/internal/killswitch"
	"github.com/lardan099/hyroute/internal/logx"
	"github.com/lardan099/hyroute/internal/netwatch"
	"github.com/lardan099/hyroute/internal/procinfo"
	"github.com/lardan099/hyroute/internal/release"
	"github.com/lardan099/hyroute/internal/runtimefiles"
	"github.com/lardan099/hyroute/internal/session"
	"github.com/lardan099/hyroute/internal/store"
	"github.com/lardan099/hyroute/internal/sysdns"
	"github.com/lardan099/hyroute/internal/update"
)

// Stamped by scripts/build.ps1: build is the git commit, version the
// release tag (git describe), updateRepo where releases are published.
var (
	build      = "dev"
	version    = "v0.0.0-dev"
	updateRepo = "lardan099/HyRoute"
)

func main() {
	stub := flag.Bool("stub", false, "use an in-process SOCKS5 stub instead of Hysteria (testing)")
	installFiles := flag.Bool("install-groute-files", false, "install the verified GRoute program files")
	verbose := flag.Bool("v", false, "debug logging")
	updEvent := flag.String("update-event", "", "set by hyroute-updater: signal this event once running")
	updFrom := flag.String("updated-from", "", "set by hyroute-updater: version replaced")
	updFailed := flag.String("update-failed", "", "set by hyroute-updater: the update to this version failed")
	updError := flag.String("update-error", "", "set by hyroute-updater: why")
	waitPID := flag.Uint("wait-pid", 0, "wait for the previous instance to exit before restarting")
	resumeDPI := flag.String("resume-dpi", "", "resume the DPI page for the original Windows user")
	selectTUN := flag.Bool("select-tun", false, "select TUN after the same Windows user's elevation")
	resumeRouting := flag.Bool("resume-routing", false, "reconnect after the same user's approved elevation")
	resumeUpdate := flag.String("resume-app-update", "", "resume the confirmed GRoute release after elevation")
	offerRouting := flag.Bool("resume-routing-offer", false, "offer to reconnect after a portable update")
	checkRecovery := flag.Bool("check-update-recovery", false, "check the portable update journal with ordinary rights")
	recoveryWait := flag.Uint64("recovery-wait", 0, "inherited wait handle for unelevated update recovery")
	resumeUser := flag.String("resume-user", "", "resume the original Windows user's GRoute after elevation")
	movedFrom := flag.String("moved-from", "", "set after a move to Program Files: the old folder")
	reconnect := flag.Bool("reconnect", false, "set by hyroute-updater (then report healthy) and after a move to Program Files: connect again")
	atLogon := flag.Bool("autostart", false, "set by the sign-in task: start minimized")
	ksCheck := flag.Bool("killswitch-check", false, "set by the kill switch sign-in task: start only to show a kill switch block left from before")
	winPipes := flag.String("window", "", "set by HyRoute: be its window process (the pipes it made)")
	winState := flag.String("window-state", "normal", "set by HyRoute: the window process starts normal or minimised")
	winGeom := flag.String("window-geom", "", "set by HyRoute: where the last window was")
	winPanel := flag.Bool("window-panel", false, "set by HyRoute: the window process is the panel by the tray icon")
	winPanelAt := flag.String("window-panel-at", "", "set by HyRoute: where the tray icon was clicked (x,y)")
	flag.Parse()
	if *installFiles {
		if !isPortableBuild() || !windows.GetCurrentProcessToken().IsElevated() {
			os.Exit(1)
		}
		if err := installGRouteProgram(); err != nil {
			messageBox("Установка GRoute", err.Error())
			os.Exit(1)
		}
		return
	}

	// The window process (window_windows.go): nothing below is its part.
	if *winPipes != "" {
		runWindow(*winPipes, *winState, *winGeom, *winPanel, *winPanelAt)
		return
	}

	portable := isPortableBuild()
	elevated := windows.GetCurrentProcessToken().IsElevated()
	exe, err := os.Executable()
	if err != nil {
		fatalBox(err)
	}
	if portable {
		update.UseGRoute()
		killswitch.UseGRouteNames()
		autostart.UseGRouteNames()
	}
	if *resumeUser != "" {
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if !portable || !elevated || *waitPID == 0 || err != nil || user.User.Sid.String() != *resumeUser {
			fatalBox(errors.New("для доступа к настройкам и Kill Switch GRoute нужны права администратора той же учётной записи Windows. Откройте GRoute снова под исходной учётной записью"))
		}
	}
	if *selectTUN && *resumeUser == "" {
		fatalBox(errors.New("выбор TUN требует перезапуска из главного окна GRoute"))
	}
	if (*resumeRouting || *resumeUpdate != "") && *resumeUser == "" {
		fatalBox(errors.New("продолжение требует перезапуска из GRoute от той же учётной записи"))
	}
	if *resumeDPI != "" {
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if !portable || !elevated || *waitPID == 0 || err != nil || user.User.Sid.String() != *resumeDPI {
			fatalBox(errors.New("обход DPI не включён. Для доступа к сохранённым настройкам GRoute нужны права администратора той же учётной записи Windows. Откройте GRoute снова под исходной учётной записью"))
		}
	}
	if !elevated && !portable {
		messageBox("HyRoute", "HyRoute нужны права администратора (драйвер WinDivert). Запустите программу от имени администратора.")
		os.Exit(1)
	}
	// Started at sign-in by the kill switch check: without a block to show
	// HyRoute ends here, before anything with an effect (the instance
	// claim would bring a running copy's window up).
	if portable && (*atLogon || *movedFrom != "" || (*waitPID != 0 && !elevated && !runningInstalledGRoute() && !*checkRecovery) ||
		(*reconnect && (!elevated || (*updEvent == "" && *updFailed == ""))) ||
		(*updEvent != "" && !strings.HasPrefix(*updEvent, grouteUpdateEventPrefix))) {
		return
	}
	if *ksCheck && !killSwitchCheckAllowed(portable, installedGRoute(exe), elevated, protectedLocation(filepath.Dir(exe))) {
		return
	}
	if !signInCheck(*ksCheck, killswitch.Leftover) {
		os.Exit(0)
	}
	// The previous process must release the instance mutex before a move
	// or UAC restart, otherwise this one would only show its predecessor.
	if *waitPID != 0 {
		waitProcess(uint32(*waitPID))
	}
	if *recoveryWait != 0 {
		if !portable || elevated {
			return
		}
		h := windows.Handle(*recoveryWait)
		r, err := windows.WaitForSingleObject(h, windows.INFINITE)
		windows.CloseHandle(h)
		if err != nil || r != windows.WAIT_OBJECT_0 {
			return
		}
	}
	// A second start only brings the running copy's window up: nothing
	// below may run twice. The instance mutex belongs to this thread.
	runtime.LockOSThread()
	paths, err := pathsForBuild(exe, portable, elevated)
	if err != nil {
		fatalBox(err)
	}
	inst, handedOver := claimInstance(paths.instance)
	if handedOver {
		os.Exit(0)
	}
	// cli: hyroutectl sees HyRoute starting from here on.
	if portable {
		if inst == nil {
			fatalBox(errors.New("не удалось занять блокировку GRoute. Закройте ранее открытый GRoute через меню значка в трее и повторите запуск"))
		}
		fwrule.UseGRouteNames()
	}
	cs := initCLI(portable)
	if *atLogon {
		// Before the packet engine and hysteria.exe start: a task from an
		// earlier version starts HyRoute at background priority.
		autostart.AtLogon(exe)
	}
	dir := filepath.Dir(exe)
	if !portable {
		update.CleanAside(dir)
		if *updEvent == "" {
			recoverInterruptedUpdate(exe, *atLogon, core.DefaultDir(update.JournalName), true)
		}
	} else if *updEvent == "" {
		recoverGRouteUpdate(exe, paths, elevated)
	}
	// From a folder programs without administrator rights may write, the
	// file is pinned before anything else runs: this process starts it
	// again (its window, «Перенести в Program Files»), and it must stay the
	// file the user started. Held until exit. In Program Files nothing is
	// pinned: an updater of another Windows session renames a running
	// HyRoute.exe there.
	var pinErr error
	if !protectedLocation(dir) {
		_, pinErr = update.PinFile(exe)
	}
	if portable && elevated && pinErr != nil {
		fatalBox(pinErr)
	}
	dataDir := paths.data
	crashLog(dataDir)
	st, err := store.Open(dataDir)
	if err != nil {
		fatalBox(err)
	}
	// hysteria.exe, xray.exe and WinDivert run from a verified copy in a folder only
	// administrators can write, never from the program folder itself.
	// A file the program folder lacks is downloaded from the URL pinned in
	// deps.json (same hash check).
	sharedRuntime := filepath.Join(paths.components, "runtime")
	runtimeDir := sharedRuntime
	protect := core.ProtectDir
	if portable && !elevated {
		protect = func(dir string) error { return os.MkdirAll(dir, 0o700) }
	}
	var staged runtimefiles.Result
	files, err := runtimefiles.FromDeps(buildfiles.Deps)
	var divertFiles []runtimefiles.File
	if portable {
		var cores []runtimefiles.File
		for _, file := range files {
			if file.Name == "WinDivert.dll" || file.Name == "WinDivert64.sys" {
				divertFiles = append(divertFiles, file)
			} else {
				cores = append(cores, file)
			}
		}
		files = cores
	}
	if err == nil {
		dlCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		get := runtimefiles.HTTPGetter(dlCtx, &http.Client{Timeout: 4 * time.Minute}, "HyRoute/"+version)
		if portable {
			get = nil // the portable archive contains the complete pinned runtime
		}
		runtimeDir, staged, err = stageRuntime(dir, runtimeDir, files, get, protect)
		cancel()
	}
	if err != nil {
		fatalBox(err)
	}
	// WebView2 never runs elevated with HyRoute: its data folder is one the
	// user signed in to the desktop can write to (webviewDataDir, worked
	// out by the window process; here only checked, so that a start that
	// cannot open the window says so at once).
	if _, err := webviewDataDir(); err != nil {
		fatalBox(err)
	}
	if !portable {
		dropOldWebviewDir()
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	// Configs with passwords a run that ended mid-start left behind.
	hysteria.CleanRunDir(filepath.Join(dataDir, "run"), time.Minute)
	ctl := app.New(st, func(cfg session.Config) (app.Session, error) {
		if portable && !elevated {
			return nil, errors.New("для подключения нужны права администратора. Нажмите «Перезапустить от имени администратора» на главной")
		}
		// The staged copies run with admin rights, and HyRoute may run for
		// weeks after Stage checked them: each session checks them again.
		if err := runtimefiles.Verify(runtimeDir, files); err != nil {
			var mm *runtimefiles.MismatchError
			if errors.As(err, &mm) {
				return nil, fmt.Errorf("копия %s изменилась после запуска HyRoute (повреждена или подменена): перезапустите HyRoute, он скопирует её заново", mm.Path)
			}
			return nil, fmt.Errorf("копии hysteria.exe, xray.exe и WinDivert не прочитаны: %w", err)
		}
		capture := divertFiles
		if cfg.Settings.TUNEnabled() {
			var err error
			capture, err = runtimefiles.WintunFromDeps(buildfiles.Deps)
			if err != nil {
				return nil, err
			}
		}
		if len(capture) != 0 {
			driverDir, _, err := stageRuntime(dir, runtimeDir, capture, nil, protect)
			if err != nil {
				return nil, err
			}
			cfg.CaptureDir = driverDir
		}
		s, err := session.Start(cfg)
		if err != nil {
			return nil, err
		}
		return s, nil
	}, session.Config{
		Dir:                   runtimeDir,
		AWG:                   awgExecutable(dir, runtimeDir, bundledAWGSHA256, approvedAWGHash, protect),
		Exe:                   exe,
		RunDir:                filepath.Join(dataDir, "run"),
		Stub:                  *stub,
		PreserveForeignDriver: portable,
	}, level)
	// The engine log also goes to logs\hyroute.log (size-rotated) unless
	// the user keeps logs in memory only. The folder is set once the
	// settings are loaded: before, the setting reads as its default (on),
	// and the first lines would reach the disk of a user who turned it off.
	ctl.Log = slog.New(ctl.NewFileHandler(level, ctl.EngineWriter()))
	// dns: HyRoute's own direct connections register their hosts (before
	// anything fetches), the Windows DNS cache is flushed through dnsapi
	// (Load may flush already), and Explain reads the local namespaces.
	ctl.InstallOwnDial()
	if !portable {
		ctl.FlushDNS = sysdns.FlushCache
	}
	ctl.LocalSuffixes = func() []string {
		i, _ := sysdns.Snapshot()
		return i.Suffixes
	}
	loadErr := ctl.Load()
	ctl.SetLogDir(filepath.Join(dataDir, "logs"))
	ctl.Log.Info("HyRoute starting", "build", build, "dir", dir, "runtime", runtimeDir, "data", dataDir, "stub", *stub)
	if pinErr != nil {
		ctl.Log.Warn("HyRoute.exe not pinned in a folder users may write", "err", pinErr)
	}
	if len(staged.Downloaded) > 0 {
		ctl.Log.Info("files missing next to HyRoute.exe were downloaded and verified", "files", strings.Join(staged.Downloaded, ", "))
	}
	if len(staged.Replaced) > 0 {
		ctl.Log.Warn("files next to HyRoute.exe do not match the ones HyRoute was built with (damaged or replaced); verified copies were downloaded instead",
			"files", strings.Join(staged.Replaced, ", "))
	}
	for _, d := range core.MovedAside() {
		ctl.Log.Warn("a HyRoute folder under ProgramData was not made by HyRoute (another program made it, or takeown gave it to a user): it was renamed and made anew; the renamed folder is not used and can be deleted", "renamed", d)
	}
	if runtimeDir != sharedRuntime {
		ctl.Log.Warn("the shared copies of hysteria.exe and WinDivert are in use by a HyRoute of another version (another Windows user): this one runs its own", "runtime", runtimeDir)
	}
	if !portable && !protectedLocation(dir) {
		ctl.Log.Warn("HyRoute runs from a folder other programs can write to; move it to Program Files", "dir", dir)
	}
	if loadErr != nil {
		ctl.Log.Error("settings not loaded", "err", loadErr)
	}

	ctl.Version = version
	ctl.Device = deviceInfo
	// The unelevated settings window must see the same installed core that
	// the elevated VPN session will actually use after a UAC restart.
	coreRoot := paths.components
	if portable {
		coreRoot = core.ProductDir("GRoute")
	}
	coreMgr := &core.Manager{
		Dir:     filepath.Join(coreRoot, "core"),
		Bundled: filepath.Join(runtimeDir, "hysteria.exe"),
		Client:  &release.Client{UserAgent: "HyRoute/" + version},
		Version: hysteria.ExeVersion,
	}
	ctl.Base.Hysteria = coreMgr.Path
	// Xray, for VLESS servers: the bundled copy or an update, which must
	// take the configs of the user's servers first (TestXray).
	xrayMgr := &core.Manager{
		Kind:    core.Xray,
		Dir:     filepath.Join(coreRoot, "xray"),
		Bundled: filepath.Join(runtimeDir, "xray.exe"),
		Client:  coreMgr.Client,
		Version: hysteria.XrayVersion,
		Test:    ctl.TestXray,
	}
	ctl.Base.Xray = xrayMgr.Path
	ctl.ListRunning = procinfo.ListRunning
	// netmodes: New only allocates; nothing is read until «Сети» is used.
	ctl.NetWatcher = netwatch.New()
	// «Обход DPI»: zapret2's winws2 is not in HyRoute's archive (antivirus
	// programs often flag it); it is downloaded from the release pinned in
	// deps.json and verified when the bypass is first turned on, and runs
	// from the protected runtime folder.
	ctl.ZapretNeedsAdmin = portable && !elevated
	ctl.ZapretResume = *resumeDPI != ""
	if zfiles, err := runtimefiles.ZapretFromDeps(buildfiles.Deps); err == nil && elevated {
		ctl.ZapretLists = filepath.Join(paths.components, "zapret")
		ctl.ZapretPrepare = func(ctx context.Context) (string, error) {
			if err := core.ProtectDir(ctl.ZapretLists); err != nil {
				return "", err
			}
			get := runtimefiles.HTTPGetter(ctx, &http.Client{Timeout: 4 * time.Minute}, "HyRoute/"+version)
			res, err := runtimefiles.Stage(dir, runtimeDir, zfiles, get)
			if err != nil {
				return "", err
			}
			if len(res.Downloaded) > 0 {
				ctl.Log.Info("zapret2 downloaded and verified", "files", len(res.Downloaded))
			}
			if err := runtimefiles.Verify(runtimeDir, zfiles); err != nil {
				return "", err
			}
			return filepath.Join(runtimeDir, runtimefiles.ZapretDir), nil
		}
	}
	ctl.ProxyFirewall = func(tcp, udp []int) error { return fwrule.SetProxyPorts(exe, tcp, udp) }
	ctl.Updater = &app.Updater{Core: coreMgr, Xray: xrayMgr, Client: coreMgr.Client, RequiresAdmin: portable && !elevated}
	if portable {
		ctl.Updater.Repo = update.GRouteRepo
		ctl.Updater.Dir = filepath.Join(paths.components, "updates")
		ctl.Updater.UserStage = !elevated
		if *updEvent == "" && *updFailed == "" && *resumeUpdate == "" && !update.UpdaterRunning() {
			pruneClientUpdates(paths.components, version, elevated)
		}
		// Only run --version on the verified helper. Failure to stage AWG
		// must leave Xray and Hysteria usable.
		bundled, stageErr := ctl.Base.AWG()
		awgMgr := &core.Manager{
			Kind: core.AWG, Dir: filepath.Join(coreRoot, "awg"),
			Bundled: bundled, Version: awgcore.HelperVersion, Client: coreMgr.Client,
		}
		ctl.Updater.AWG = awgMgr
		ctl.Updater.AWGEngineVersion = awgcore.EngineVersion
		ctl.Base.AWG = func() (string, error) {
			path := awgMgr.Path()
			if path == "" {
				return "", stageErr
			}
			return path, nil
		}
	}
	// All supported cores must reconnect while the block is active,
	// including a running core from before an update or rollback.
	ctl.KillSwitch = &killswitch.Switch{Self: exe, ReadOnly: !elevated, Apps: func() []string {
		return killSwitchApps(exe, coreMgr, xrayMgr, ctl.Updater.AWG)
	}}
	ctl.InitKillSwitch()
	if *selectTUN && loadErr == nil {
		if err := ctl.SetWindowsTUN(true); err != nil {
			messageBox("GRoute", err.Error())
		}
	}
	blocked := ctl.Status().KillSwitch == "blocking"
	if *ksCheck {
		ctl.Log.Info("started at sign-in by the kill switch check: a block from before closes the internet")
	}
	if !portable {
		ctl.LegacyProxyUDP = fwrule.LegacyProxyUDP
		ctl.KeepV12ProxyUDP() // before the window can show a proxy
		ctl.Updater.Repo = updateRepo
		ctl.Updater.Dir = filepath.Join(paths.components, "updates")
		cleanUpdates(ctl.Updater.Dir)
	}

	life, endLife := context.WithCancel(context.Background())
	defer endLife()
	gui := &GUI{ctl: ctl, dataDir: dataDir, dllDir: dir, runtimeDir: runtimeDir, core: coreMgr, updateEvent: *updEvent,
		life: life, quitCh: make(chan struct{})}
	gui.resumeUpdate = *resumeUpdate
	gui.offerRouting.Store(*offerRouting && !elevated)
	gui.win = &winHost{g: gui, exe: exe}
	gui.panel = &winHost{g: gui, exe: exe, panel: true}
	gui.cli = cs
	// Set before any goroutine below can report a change.
	ctl.CoreVersion = func() string { return coreMgr.Info().Version }
	ctl.OnChange = gui.emitStatus
	// Pages holding a copy of the settings reload (Status carries the
	// revision too, for a missed event).
	ctl.OnSettings = gui.emitSettings
	// Automatic reconnects after engine failures stopped: without the
	// window a user in the tray would not know.
	ctl.OnGiveUp = gui.showWindow
	// netmodes: the start checks (a kill switch block from before that
	// stays shows the window) wait for both what connects at start and the
	// window.
	gate := &startGate{fn: gui.startChecks}
	ctl.OnStartDecided = gate.markDecided
	schedCtx, stopSched := context.WithCancel(context.Background())
	defer stopSched()
	if !portable {
		ctl.StartZapret()
		go ctl.RunScheduler(schedCtx)
		go ctl.RunGeoUpdates(schedCtx)
	} else if !ctl.ZapretResume {
		ctl.StartSavedZapret()
	}
	go ctl.RunUpdateChecks(schedCtx)
	go gui.syncKillSwitchCheck()
	go ctl.RunStats(schedCtx) // stats
	go ctl.RunHomeTraffic(schedCtx)

	// What connects at start follows the launch reason: an update, a
	// rollback or a move restores the state before it (--reconnect: it was
	// connected), a normal start lets the network rules or «Подключаться
	// при запуске» decide.
	plan := planStart(*updEvent, *updFailed, *movedFrom, *reconnect || *resumeRouting)
	gui.connUp.Store(plan.connUp)
	restore := map[string]func(){"update": gui.reconnectAfterUpdate, "rollback": gui.reconnectAfterRollback, "move": gui.reconnectAfterMove}[plan.restore]
	if restore != nil {
		go func() {
			defer gate.markDecided() // the restore reconnect is the start decision
			restore()
		}()
	}
	if portable {
		gate.markDecided() // portable routing always starts disconnected
	} else {
		go ctl.RunNetModes(schedCtx, plan.mode)
	}
	switch {
	case *movedFrom != "":
		gui.notice = "HyRoute перенесён в " + dir + " и добавлен в меню «Пуск». Старую папку " + *movedFrom + " можно удалить."
		ctl.Log.Info("moved to Program Files", "from", *movedFrom, "to", dir)
	case *updFailed != "":
		gui.notice = "Обновление не установлено: " + *updError + ". Работает прежняя версия " + version + "."
		ctl.Log.Error("update failed, previous version restored", "target", *updFailed, "reason", *updError)
	case *updFrom != "":
		gui.notice = "GRoute обновлён: " + *updFrom + " → " + version + "."
		ctl.Log.Info("updated", "from", *updFrom, "to", version)
	}
	// Started by the sign-in task: in the tray, or minimized without it.
	// The kill switch check starts HyRoute with its window shown: the
	// block is what the user has to see, and so does the autostart task
	// when it finds one.
	// With network rules on, a block from before may be released by the
	// rule of a trusted network: the start gate shows the window once the
	// start decision is made, if the block stays.
	nm := ctl.NetModes(false)
	if nm.Config.Enabled && nm.LoadError == "" {
		blocked = false
	}
	// The window is a process of its own (window_windows.go), started when
	// it opens and gone when it closes: in the tray WebView2 holds no
	// memory. Started at sign-in HyRoute opens no window (or a minimized
	// one, without «Кнопка × сворачивает в трей»).
	startState, startHidden := "normal", false
	if *atLogon && !blocked {
		if ctl.Prefs().CloseToTrayOn() {
			startHidden = true
		} else {
			startState = "minimised"
		}
	}
	if startHidden {
		// No window this run unless asked for: an update's health check
		// does not wait for one (the updater never starts HyRoute so).
		gui.uiUp.Store(true)
	}
	gui.startCLI()
	if !portable {
		go gui.syncBrowserExt()
	}
	gui.startTray()
	// A second start shows the window (opening it if it is closed).
	inst.serve(gui.showWindow)
	gate.markUI()
	if !startHidden {
		gui.win.open(startState)
	}
	<-gui.quitCh
	inst.leaving()
	gui.stopCLI()
	endLife()
	gui.shutdown()
}

// webviewDataDir is where WebView2 keeps the window's data (cache, the
// page's own storage): %LOCALAPPDATA%\HyRoute\webview of the user
// WebView2 runs as.
//
// WebView2 never runs elevated: an elevated host has it start its
// processes through Explorer, with the token of the user signed in to the
// desktop and without admin rights. With plain UAC that is this account's
// limited token; with Windows 11 Administrator protection the signed-in
// user, not the hidden admin account HyRoute runs as; for a standard user
// who elevated with an administrator's password, the standard user. A
// folder only administrators may write to (%ProgramData%\HyRoute\webview
// before) kept the window from opening («Microsoft Edge не может выполнить
// чтение и запись в своем каталоге данных»). WebView2 has no more rights
// than the user's other programs, so the folder is the user's own, and
// WebView2 creates it itself: HyRoute never touches it.
func webviewDataDir() (string, error) {
	product, folder := "HyRoute", "webview"
	if isPortableBuild() {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		if !installedGRoute(exe) {
			return filepath.Join(filepath.Dir(exe), "Data", "WebView2"), nil
		}
		product, folder = "GRoute", "WebView2"
	}
	// Before Explorer starts (sign-in) the limited token is the same user
	// under UAC and Administrator protection.
	for _, open := range []func() (windows.Token, error){shellToken, store.LimitedToken} {
		t, err := open()
		if err != nil || t == 0 {
			continue
		}
		local := localAppData(t)
		t.Close()
		if local != "" {
			return filepath.Join(local, product, folder), nil
		}
	}
	// No split token (UAC off, the built-in Administrator): WebView2 runs
	// as this process.
	local, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, windows.KF_FLAG_DONT_VERIFY)
	if err == nil && !filepath.IsAbs(local) {
		err = errors.New("не полный путь")
	}
	if err != nil {
		return "", fmt.Errorf("папка LocalAppData для данных окна: %w", err)
	}
	return filepath.Join(local, product, folder), nil
}

// shellToken opens the token of the desktop's shell (Explorer), whose
// user WebView2 runs as; 0 while there is no shell.
func shellToken() (windows.Token, error) {
	w := windows.GetShellWindow()
	if w == 0 {
		return 0, nil
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(w, &pid); err != nil {
		return 0, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	var t windows.Token
	// KnownFolderPath impersonates the token.
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE|windows.TOKEN_DUPLICATE, &t); err != nil {
		return 0, err
	}
	return t, nil
}

// localAppData is the %LOCALAPPDATA% of t's user, "" when unknown.
func localAppData(t windows.Token) string {
	if p, err := t.KnownFolderPath(windows.FOLDERID_LocalAppData, windows.KF_FLAG_DONT_VERIFY); err == nil && filepath.IsAbs(p) {
		return p
	}
	if p, err := t.GetUserProfileDirectory(); err == nil && filepath.IsAbs(p) {
		return filepath.Join(p, "AppData", "Local")
	}
	return ""
}

// dropOldWebviewDir removes this user's folder in the WebView2 data folder
// of earlier versions (%ProgramData%\HyRoute\webview\<SID>), and that
// folder once no other user's is left. Only folders HyRoute made are
// touched (as in cleanUpdates): users could not write there, so nothing
// inside can lead elsewhere.
func dropOldWebviewDir() {
	old := core.DefaultDir("webview")
	if core.CheckOwner(old) != nil {
		return
	}
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
		own := filepath.Join(old, u.User.Sid.String())
		if core.CheckOwner(own) == nil {
			os.RemoveAll(own)
		}
	}
	os.Remove(old) // fails while another user's folder is there
}

// cleanUpdates removes old staging directories (the one the updater may
// still run from is busy and stays until the next start). A folder a
// normal process may have made (and could fill with links) is left alone.
func cleanUpdates(dir string) {
	if core.CheckOwner(dir) != nil {
		return
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

// recoverInterruptedUpdate undoes an update the updater did not finish
// (power loss, killed): the journal lists the swapped files. The restored
// HyRoute is started (from the sign-in task: as such) and this process
// exits, since it may be the new executable that was just set aside.
//
// This runs elevated before %ProgramData%\HyRoute is protected, and a
// normal process can create that folder first: a journal another account
// could have written is ignored, and only this program's own folder is
// ever touched or started from.
func recoverInterruptedUpdate(exe string, atLogon bool, jp string, protected bool) {
	if protected && (core.CheckOwner(filepath.Dir(jp)) != nil || core.CheckOwner(jp) != nil) {
		return // no journal, or one another account may have written
	}
	j, err := update.ReadJournal(jp)
	dir := filepath.Dir(exe)
	if err != nil || j == nil || !j.For(dir) {
		return
	}
	if j.UpdaterPID != 0 && updaterAlive(uint32(j.UpdaterPID), j.Started) {
		return // the updater is still working on it
	}
	if err := j.Undo(jp); err != nil {
		messageBox("GRoute", "Обновление до "+j.To+" было прервано, и прежнюю версию не удалось вернуть полностью: "+err.Error())
		os.Exit(1)
	}
	args := []string{"--update-failed", j.To,
		"--update-error", "обновление было прервано (например, выключилось питание), прежняя версия восстановлена"}
	if j.Reconnect {
		// Connected before the update: as after the updater's own rollback.
		if isPortableBuild() && !windows.GetCurrentProcessToken().IsElevated() {
			args = append(args, "--resume-routing-offer")
		} else {
			args = append(args, "--reconnect")
		}
	}
	if atLogon {
		args = append(args, "--autostart")
	}
	if isPortableBuild() {
		args = append(args, "--wait-pid", fmt.Sprint(os.Getpid()), "--check-update-recovery")
	}
	if err := exec.Command(filepath.Join(dir, j.ExeName()), args...).Start(); err != nil {
		messageBox("GRoute", "Предыдущая версия восстановлена. Запустите её вручную: "+err.Error())
	}
	os.Exit(0)
}

// updaterAlive reports whether the updater that began a swap at started
// still runs as pid. A process created after that only took the number of
// one that is gone (after a restart of Windows, any process may have it).
func updaterAlive(pid uint32, started time.Time) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var created, x, k, u windows.Filetime
	if windows.GetProcessTimes(h, &created, &x, &k, &u) == nil && !started.IsZero() &&
		time.Unix(0, created.Nanoseconds()).After(started) {
		return false
	}
	r, _ := windows.WaitForSingleObject(h, 0)
	return r == uint32(windows.WAIT_TIMEOUT)
}

// stageRuntime stages the verified copies of files into runtimeDir (see
// runtimefiles.Stage) and returns the folder they run from. That folder is
// shared by the users of the computer: when a different copy there is in
// use (loaded or started by another user's HyRoute of another version),
// this build's copies go to a folder of their own under it instead of
// HyRoute not starting. protect makes a folder writable by administrators
// only (core.ProtectDir).
func stageRuntime(src, runtimeDir string, files []runtimefiles.File, get runtimefiles.Getter, protect func(string) error) (string, runtimefiles.Result, error) {
	if err := protect(runtimeDir); err != nil {
		return runtimeDir, runtimefiles.Result{}, err
	}
	res, err := runtimefiles.Stage(src, runtimeDir, files, get)
	if err == nil || !(errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)) {
		return runtimeDir, res, err
	}
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%s %s\n", f.Name, f.SHA256)
	}
	own := filepath.Join(runtimeDir, hex.EncodeToString(h.Sum(nil))[:16])
	if perr := protect(own); perr != nil {
		return runtimeDir, res, err
	}
	res2, err2 := runtimefiles.Stage(src, own, files, get)
	if err2 != nil {
		return runtimeDir, res, err
	}
	return own, res2, nil
}

// waitProcess waits for a process to exit (the old copy after a move or UAC).
// Stopping routing may take minutes (local proxies wait for their
// connections) and the old copy exits in any case, so there is no limit:
// starting while it still runs would end with it.
func waitProcess(pid uint32) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return // already gone
	}
	defer windows.CloseHandle(h)
	// The old copy started this one: a process started later only took
	// the number of one that is gone.
	if startedAfter(h, windows.CurrentProcess()) {
		return
	}
	windows.WaitForSingleObject(h, windows.INFINITE)
}

// startedAfter reports whether process a was created after process b
// (false when unknown).
func startedAfter(a, b windows.Handle) bool {
	var ca, cb, x, k, u windows.Filetime
	if windows.GetProcessTimes(a, &ca, &x, &k, &u) != nil || windows.GetProcessTimes(b, &cb, &x, &k, &u) != nil {
		return false
	}
	return ca.Nanoseconds() > cb.Nanoseconds()
}

func messageBox(title, text string) {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	windows.MessageBox(0, m, t, windows.MB_OK|windows.MB_ICONERROR)
}

func fatalBox(err error) {
	messageBox("HyRoute", fmt.Sprint(err))
	os.Exit(1)
}

// crashLog sends the Go runtime's report of a fatal error (an unrecovered
// panic, a deadlock) to logs\crash.log: a windowed program has no console
// to print it to. The folders are guarded first (store.Guard keeps them
// ordinary and non-empty), so the file is never opened through a link.
func crashLog(dataDir string) {
	dir := filepath.Join(dataDir, "logs")
	if store.Guard(dataDir) != nil || store.Guard(dir) != nil {
		return // store.Open and SetLogDir report it
	}
	path := filepath.Join(dir, "crash.log")
	// Every start adds a line: keep the file small.
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && fi.Size() > 1<<20 {
		os.Rename(path, path+".1")
	}
	f, err := logx.OpenAppend(path)
	if err != nil {
		return
	}
	fmt.Fprintf(f, "\n==== HyRoute %s (%s) started %s\n", version, build, time.Now().Format(time.RFC3339))
	debug.SetCrashOutput(f, debug.CrashOptions{})
	f.Close() // SetCrashOutput keeps its own duplicate
}
