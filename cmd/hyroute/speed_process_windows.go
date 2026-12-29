//go:build windows

package main

import (
	"errors"
	"net"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lardan099/hyroute/internal/attrib"
)

var (
	speedCreateWithToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateProcessWithTokenW")
	speedIsProcessInJob  = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")
)

// Token.IsElevated alone also returns false on a failed lookup. Never
// interpret that case as permission to inherit the current process's rights.
func speedElevated(t windows.Token) (bool, error) {
	var elevated, n uint32
	if err := windows.GetTokenInformation(t, windows.TokenElevation, (*byte)(unsafe.Pointer(&elevated)), 4, &n); err != nil || n != 4 {
		return false, errors.New("не удалось проверить права пользователя Windows")
	}
	return elevated != 0, nil
}

func speedUserToken() (windows.Token, error) {
	var t windows.Token
	admin, err := speedElevated(windows.GetCurrentProcessToken())
	if err != nil {
		return 0, err
	}
	if admin {
		shell, err := shellToken()
		if err != nil || shell == 0 {
			return 0, errors.New("нет пользователя рабочего стола")
		}
		defer shell.Close()
		rights := uint32(windows.TOKEN_QUERY | windows.TOKEN_DUPLICATE | windows.TOKEN_ASSIGN_PRIMARY)
		if err := windows.DuplicateTokenEx(shell, rights, nil, windows.SecurityImpersonation, windows.TokenPrimary, &t); err != nil {
			return 0, err
		}
	} else if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &t); err != nil {
		return 0, err
	}
	if elevated, err := speedElevated(t); err != nil || elevated {
		t.Close()
		return 0, errors.New("нужны обычные права пользователя")
	}
	return t, nil
}

type speedProcess struct {
	job, process   windows.Handle
	done, stopping chan struct{}
}

// Start suspended and attach to a private, non-inheritable job before Edge
// can spawn a child. Closing the job (including on crash) kills only this tree.
func startSpeedProcess(token windows.Token, exe string, args []string) (*speedProcess, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var pi windows.ProcessInformation
	fail := func(err error) (*speedProcess, error) {
		if pi.Process != 0 {
			windows.TerminateProcess(pi.Process, 1)
			windows.CloseHandle(pi.Process)
		}
		windows.CloseHandle(job)
		return nil, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return fail(err)
	}
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, token, false); err != nil {
		return fail(err)
	}
	defer windows.DestroyEnvironmentBlock(env)
	path, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return fail(err)
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return fail(err)
	}
	cmd, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{exe}, args...)))
	if err != nil {
		return fail(err)
	}
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	const flags = windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW
	admin, err := speedElevated(windows.GetCurrentProcessToken())
	if err != nil {
		return fail(err)
	}
	if admin {
		ok, _, err := speedCreateWithToken.Call(
			uintptr(token), 0, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(cmd)), flags,
			uintptr(unsafe.Pointer(env)), uintptr(unsafe.Pointer(dir)), uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)),
		)
		if ok == 0 {
			return fail(err)
		}
	} else if err := windows.CreateProcess(path, cmd, nil, nil, false, flags, env, dir, &si, &pi); err != nil {
		return fail(err)
	}
	defer windows.CloseHandle(pi.Thread)
	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		return fail(err)
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		return fail(err)
	}
	p := &speedProcess{job: job, process: pi.Process, done: make(chan struct{}), stopping: make(chan struct{})}
	go p.watch(pi.ProcessId)
	return p, nil
}

func (p *speedProcess) Owns(c net.Conn) bool {
	from := c.RemoteAddr().(*net.TCPAddr).AddrPort()
	to := c.LocalAddr().(*net.TCPAddr).AddrPort()
	pid, ok := attrib.LookupTCPOwner(from, to)
	if !ok || pid == 0 {
		return false
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(process)
	var member uint32
	result, _, _ := speedIsProcessInJob.Call(uintptr(process), uintptr(p.job), uintptr(unsafe.Pointer(&member)))
	return result != 0 && member != 0
}

type speedWindowSearch struct {
	pid   uint32
	found bool
}

var speedEnumWindow = windows.NewCallback(func(hwnd windows.HWND, search *speedWindowSearch) uintptr {
	var pid uint32
	if windows.IsWindowVisible(hwnd) {
		windows.GetWindowThreadProcessId(hwnd, &pid)
		if pid == search.pid {
			search.found = true
		}
	}
	return 1
})

// Some Edge installations keep a background process even after the last
// visible window closes. Allow short transitions between startup and app UI.
func (p *speedProcess) watch(pid uint32) {
	defer close(p.done)
	missing := -1
	for {
		select {
		case <-p.stopping:
			return
		default:
		}
		status, err := windows.WaitForSingleObject(p.process, 400)
		if err != nil || status != uint32(windows.WAIT_TIMEOUT) {
			return
		}
		search := speedWindowSearch{pid: pid}
		if windows.EnumWindows(speedEnumWindow, unsafe.Pointer(&search)) != nil {
			continue
		}
		if search.found {
			missing = 0
		} else if missing >= 0 {
			missing++
			if missing >= 3 {
				return
			}
		}
	}
}

func (p *speedProcess) Done() <-chan struct{} { return p.done }

func (p *speedProcess) Close() error {
	defer windows.CloseHandle(p.process)
	close(p.stopping)
	err := windows.CloseHandle(p.job)
	<-p.done
	if err != nil {
		return errors.New("не удалось закрыть окно измерения скорости")
	}
	status, err := windows.WaitForSingleObject(p.process, 3000)
	if err != nil || status != windows.WAIT_OBJECT_0 {
		return errors.New("окно измерения скорости не закрылось")
	}
	return nil
}
