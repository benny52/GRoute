// Package wintun accesses the verified Wintun DLL selected by the Windows launcher.
package wintun

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Device owns one newly created adapter. No existing adapter is opened or removed.
type Device struct {
	dll                                                    *windows.DLL
	adapter, session                                       uintptr
	ready, stop                                            windows.Handle
	LUID                                                   uint64
	mu                                                     sync.RWMutex // no ring buffer may outlive its session
	once                                                   sync.Once
	create, releaseAdapter, getLUID, start, end, readEvent *windows.Proc
	receive, releasePacket, allocate, send                 *windows.Proc
}

func Open(path string) (*Device, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("Wintun: нужен абсолютный путь к проверенной DLL")
	}
	h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, fmt.Errorf("загрузка Wintun: %w", err)
	}
	d := &Device{dll: &windows.DLL{Name: path, Handle: h}}
	ok := false
	defer func() {
		if !ok {
			d.Close()
		}
	}()
	for name, out := range map[string]**windows.Proc{
		"WintunCreateAdapter": &d.create, "WintunCloseAdapter": &d.releaseAdapter,
		"WintunGetAdapterLUID": &d.getLUID, "WintunStartSession": &d.start,
		"WintunEndSession": &d.end, "WintunGetReadWaitEvent": &d.readEvent,
		"WintunReceivePacket": &d.receive, "WintunReleaseReceivePacket": &d.releasePacket,
		"WintunAllocateSendPacket": &d.allocate, "WintunSendPacket": &d.send,
	} {
		if *out, err = d.dll.FindProc(name); err != nil {
			return nil, err
		}
	}
	if d.stop, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		return nil, err
	}
	// Wintun may queue adapter cleanup on a Windows worker after Close.
	// Keep its code loaded for that worker until this process exits.
	path16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var pinned windows.Handle
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_PIN, path16, &pinned); err != nil {
		return nil, err
	}
	// Wintun can rename a foreign interface if it finds the requested alias
	// already in use. A unique alias avoids changing any existing adapter.
	guid, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	name, _ := windows.UTF16PtrFromString("GRoute TUN " + guid.String())
	kind, _ := windows.UTF16PtrFromString("GRoute")
	d.adapter, _, err = d.create.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(kind)), 0)
	if d.adapter == 0 {
		return nil, fmt.Errorf("создание адаптера Wintun (нужны права администратора): %w", err)
	}
	d.getLUID.Call(d.adapter, uintptr(unsafe.Pointer(&d.LUID)))
	d.session, _, err = d.start.Call(d.adapter, 4<<20)
	if d.session == 0 {
		return nil, fmt.Errorf("запуск Wintun: %w", err)
	}
	event, _, err := d.readEvent.Call(d.session)
	if event == 0 {
		return nil, fmt.Errorf("событие чтения Wintun: %w", err)
	}
	d.ready = windows.Handle(event)
	ok = true
	return d, nil
}

// ringBytes views driver memory only until ReleaseReceivePacket or SendPacket.
// The ABI returns a pointer in the result register.
func ringBytes(result uintptr, size int) []byte {
	p := *(**byte)(unsafe.Pointer(&result))
	return unsafe.Slice(p, size)
}

func (d *Device) Read(buf []byte) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.session == 0 {
		return 0, io.ErrClosedPipe
	}
	for {
		var n uint32
		p, _, err := d.receive.Call(d.session, uintptr(unsafe.Pointer(&n)))
		if p != 0 {
			if int(n) > len(buf) {
				d.releasePacket.Call(d.session, p)
				return 0, io.ErrShortBuffer
			}
			copy(buf, ringBytes(p, int(n)))
			d.releasePacket.Call(d.session, p)
			return int(n), nil
		}
		if !errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return 0, err
		}
		event, err := windows.WaitForMultipleObjects([]windows.Handle{d.stop, d.ready}, false, windows.INFINITE)
		if err != nil {
			return 0, err
		}
		if event == windows.WAIT_OBJECT_0 {
			return 0, io.ErrClosedPipe
		}
	}
}

func (d *Device) Write(pkt []byte) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.session == 0 {
		return io.ErrClosedPipe
	}
	if len(pkt) == 0 || len(pkt) > 65535 {
		return errors.New("неверный размер пакета Wintun")
	}
	p, _, err := d.allocate.Call(d.session, uintptr(len(pkt)))
	if p == 0 {
		return err
	}
	copy(ringBytes(p, len(pkt)), pkt)
	d.send.Call(d.session, p)
	return nil
}

func (d *Device) Close() {
	d.once.Do(func() {
		if d.stop != 0 {
			windows.SetEvent(d.stop)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.session != 0 {
			d.end.Call(d.session)
			d.session = 0
		}
		if d.adapter != 0 {
			d.releaseAdapter.Call(d.adapter)
		}
		if d.stop != 0 {
			windows.CloseHandle(d.stop)
		}
		d.dll.Release()
	})
}
