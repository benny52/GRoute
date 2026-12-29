//go:build windows

// hyroute-updater replaces HyRoute's files after HyRoute has exited and
// starts the new version. The plan is written to a journal first, so an
// interrupted update (power loss, kill) is undone on the next HyRoute
// start. The new version reports "healthy" once its window is up and, if
// HyRoute was connected before the update, once it has reconnected with
// the filters in place; otherwise (or if it exits) the old files are
// restored and the old version is started again. HyRoute starts this
// program from the staging directory, never from the program directory it
// replaces.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/lardan099/hyroute/internal/core"
	"github.com/lardan099/hyroute/internal/update"
)

// Set at link time only in groute-updater.exe.
var grouteBuild = "false"

func main() {
	if grouteBuild == "true" {
		update.UseGRoute()
	}
	pid := flag.Int("pid", 0, "HyRoute process to wait for")
	waitHandle := flag.Uint64("wait-handle", 0, "inherited SYNCHRONIZE handle for the previous process")
	staging := flag.String("staging", "", "verified package directory")
	target := flag.String("target", "", "program directory")
	exe := flag.String("exe", update.MainExe, "HyRoute's executable in the program directory (the user may have renamed it)")
	event := flag.String("event", "", "event the new HyRoute signals when it is up")
	from := flag.String("from", "", "version being replaced")
	reconnect := flag.Bool("reconnect", false, "HyRoute was connected: the new version reconnects before it reports healthy")
	offer := flag.Bool("resume-routing-offer", false, "offer to reconnect using elevation after a portable update")
	flag.Parse()
	if *pid == 0 || *staging == "" || *target == "" || *event == "" {
		fail("Служебное обновление запускается из приложения")
	}
	journal := core.DefaultDir(update.JournalName)
	if grouteBuild == "true" {
		if !filepath.IsAbs(*target) || !filepath.IsAbs(*staging) || *exe != update.MainExe {
			fail("Проверьте папку программы и имя GRoute.exe")
		}
		var err error
		journal, err = grouteJournal(*target, *staging)
		if err != nil {
			fail(err.Error())
		}
	}
	logf, _ := os.OpenFile(filepath.Join(filepath.Dir(*staging), "updater.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	log := func(format string, a ...any) {
		if logf != nil {
			fmt.Fprintf(logf, time.Now().Format("2006-01-02 15:04:05 ")+format+"\n", a...)
		}
	}
	log("start: pid=%d staging=%s target=%s exe=%s from=%s", *pid, *staging, *target, *exe, *from)
	// One update at a time: a second one would swap files under the first.
	releaseMutex, other, err := update.HoldUpdaterMutex()
	if err != nil {
		fail("Не удалось заблокировать параллельное обновление: " + err.Error())
	}
	if other {
		log("another updater is running")
		fail("Обновление уже устанавливается")
	}
	if releaseMutex != nil {
		defer releaseMutex()
	}
	mainExe := filepath.Join(*target, *exe)
	var oldSum string
	if grouteBuild == "true" {
		unpin, err := update.PinPlainFile(mainExe)
		if err != nil {
			fail(err.Error())
		}
		oldSum, err = update.FileSHA256(mainExe)
		unpin()
		if err != nil {
			fail(err.Error())
		}
	}
	// startMain starts HyRoute.exe in target as it is now: pinned
	// (update.PinFile) until it runs, so no program can swap it in a
	// folder users may write, and with sum checked against it first. The
	// started HyRoute runs with the administrator's rights.
	startMain := func(args []string, sum string) (*exec.Cmd, error) {
		pin := update.PinFile
		if grouteBuild == "true" {
			pin = update.PinPlainFile
		}
		release, err := pin(mainExe)
		if err != nil {
			return nil, fmt.Errorf("проверка пути программы: %w", err)
		} else {
			defer release()
		}
		if sum != "" {
			if got, err := update.FileSHA256(mainExe); err != nil || !strings.EqualFold(got, sum) {
				return nil, errors.New("файл новой версии изменился после замены")
			}
		}
		cmd := exec.Command(mainExe, args...)
		return cmd, cmd.Start()
	}
	// to is the version that failed to install, for --update-failed: the
	// staging directory is updates\<version>\files (update.Stage) until
	// the verified manifest names it.
	to := filepath.Base(filepath.Dir(*staging))
	// restartOld starts the previous version again, connected if it was.
	// If it does not start, nothing runs and with the kill switch on the
	// internet stays closed: the user is told.
	restartOld := func(reason string) {
		args := []string{"--update-failed", to, "--update-error", reason}
		if *reconnect {
			args = append(args, "--reconnect")
		}
		if *offer {
			args = append(args, "--resume-routing-offer")
		}
		if _, err := startMain(args, oldSum); err != nil {
			log("start old: %v", err)
			fail("Обновление не установлено (" + reason + "), и прежняя версия HyRoute не запустилась: " + err.Error() +
				". Запустите HyRoute вручную: если был включён kill switch, интернет закрыт, пока HyRoute не подключится.")
		}
	}

	// HyRoute stops routing before it exits, which may take minutes (local
	// proxies wait for their connections). It exits in any case, so the
	// wait has no limit: giving up would leave no HyRoute running.
	if err := waitParent(uint32(*pid), windows.Handle(*waitHandle)); err != nil {
		log("HyRoute did not exit: %v", err)
		fail("HyRoute не завершился, обновление отменено. Файлы не изменены.")
	}
	var sw *update.Swap
	if grouteBuild == "true" && windows.GetCurrentProcessToken().IsElevated() {
		sw, err = update.ApplyInstalledGRoute(*staging, *target, journal, *from, *reconnect || *offer)
	} else {
		sw, err = update.ApplyJournaled(*staging, *target, *exe, journal, *from, "", *reconnect || *offer)
	}
	if err != nil {
		log("apply failed: %v", err)
		restartOld("не удалось заменить файлы: " + err.Error())
		return
	}
	to = sw.To
	log("files replaced: %v added: %v", sw.Replaced, sw.Added)

	name, _ := windows.UTF16PtrFromString(*event)
	ev, err := windows.CreateEvent(nil, 1, 0, name)
	if err != nil {
		log("event: %v", err)
		sw.Undo()
		restartOld("внутренняя ошибка обновления")
		return
	}
	defer windows.CloseHandle(ev)
	args := []string{"--update-event", *event, "--updated-from", *from}
	if *offer {
		args = append(args, "--resume-routing-offer")
	}
	if *reconnect {
		args = append(args, "--reconnect")
	}
	cmd, err := startMain(args, sw.ExeSHA256)
	if err != nil {
		log("start new: %v", err)
		sw.Undo()
		restartOld("новая версия не запускается: " + err.Error())
		return
	}
	ph, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		log("open new process: %v", err)
	}
	handles := []windows.Handle{ev}
	if ph != 0 {
		handles = append(handles, ph)
		defer windows.CloseHandle(ph)
	}
	// Up to 3 minutes: the window, then (after --reconnect) the driver and
	// the first Hysteria start.
	r, _ := windows.WaitForMultipleObjects(handles, false, 180*1000)
	if r == windows.WAIT_OBJECT_0 {
		log("new version is up; removing backups")
		sw.Commit()
		return
	}
	log("new version did not report healthy (wait=%d); rolling back", r)
	if ph != 0 {
		windows.TerminateProcess(ph, 1)
		windows.WaitForSingleObject(ph, 10*1000)
	}
	if err := sw.Undo(); err != nil {
		log("undo: %v", err)
		fail("Обновление не удалось, и старые файлы не восстановились полностью: " + err.Error() + ". Переустановите HyRoute.")
	}
	restartOld("новая версия не запустилась, возвращена прежняя")
}

func waitExit(pid uint32) error {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		} // already gone
		return err
	}
	defer windows.CloseHandle(h)
	// HyRoute started the updater, so it was created before it: a process
	// created later only took the number of a HyRoute that has exited.
	if startedAfter(h, windows.CurrentProcess()) {
		return nil
	}
	r, err := windows.WaitForSingleObject(h, windows.INFINITE)
	if err != nil {
		return err
	}
	if r != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("wait result %d", r)
	}
	// Give Windows a moment to release the image file.
	time.Sleep(500 * time.Millisecond)
	return nil
}

func waitParent(pid uint32, h windows.Handle) error {
	if h == 0 {
		return waitExit(pid)
	}
	defer windows.CloseHandle(h)
	r, err := windows.WaitForSingleObject(h, windows.INFINITE)
	if err != nil {
		return err
	}
	if r != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("wait result %d", r)
	}
	return nil
}

func grouteJournal(target, staging string) (string, error) {
	dir := filepath.Join(target, "Data", "Components")
	if windows.GetCurrentProcessToken().IsElevated() {
		pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
		if err != nil {
			return "", err
		}
		dir = core.ProductDir("GRoute")
		root := filepath.Join(dir, "updates")
		// In a writable portable installation only the limited-token helper
		// may perform the swap, even when the previous client used elevation.
		if !strings.EqualFold(filepath.Clean(target), filepath.Join(pf, "GRoute")) ||
			!strings.EqualFold(filepath.Dir(filepath.Dir(filepath.Clean(staging))), root) ||
			filepath.Base(staging) != "files" {
			return "", errors.New("для обновления портативной копии нужны права обычного пользователя")
		}
		if err := checkProtectedUpdate(staging, target, dir); err != nil {
			return "", err
		}
	} else {
		for _, path := range []string{target, filepath.Join(target, "Data"), dir} {
			name, err := windows.UTF16PtrFromString(path)
			if err != nil {
				return "", err
			}
			attr, err := windows.GetFileAttributes(name)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return "", err
			}
			if attr&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return "", fmt.Errorf("для журнала обновления нужна обычная папка: %s", path)
			}
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return filepath.Join(dir, update.JournalName), nil
}

// startedAfter reports whether process a was created after process b (as
// cmd/hyroute's).
func startedAfter(a, b windows.Handle) bool {
	var ca, cb, x, k, u windows.Filetime
	if windows.GetProcessTimes(a, &ca, &x, &k, &u) != nil || windows.GetProcessTimes(b, &cb, &x, &k, &u) != nil {
		return false
	}
	return ca.Nanoseconds() > cb.Nanoseconds()
}

func fail(msg string) {
	title := "HyRoute: обновление"
	if grouteBuild == "true" {
		title = "Обновление GRoute"
		msg = strings.ReplaceAll(msg, "HyRoute", "GRoute")
	}
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(msg)
	windows.MessageBox(0, m, t, windows.MB_OK|windows.MB_ICONERROR)
	os.Exit(1)
}
