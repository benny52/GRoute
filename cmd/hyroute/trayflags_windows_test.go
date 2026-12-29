package main

import (
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestTrayFlagLabel(t *testing.T) {
	for _, c := range []struct{ label, text, flags string }{
		{"1️⃣🇷🇺🇩🇪[VLESS | TLS]", "1️⃣ [VLESS | TLS]", "RUDE"},
		{"Сервер: 6️⃣🇷🇺🇸🇪[XHTTP]", "Сервер: 6️⃣ [XHTTP]", "RUSE"},
		{"🇯🇵️ Tokyo && Osaka", "Tokyo && Osaka", "JP"},
		{"Группа «🇫🇷Париж»", "Группа «Париж»", "FR"},
		{"DE RUDE && 123", "DE RUDE && 123", ""},
		{"🇦🇦 ABC", "🇦🇦 ABC", ""},
		{"🇩", "🇩", ""},
		{"обычное имя", "обычное имя", ""},
	} {
		text, flags := trayFlagLabel(c.label)
		if text != c.text || flags != c.flags {
			t.Errorf("%q => %q, %q, want %q, %q", c.label, text, flags, c.text, c.flags)
		}
	}
	prefix := strings.Repeat("x", trayTitleMax-1)
	if got := trayMenuText(prefix + "🇷🇺"); got != prefix+"…" {
		t.Errorf("split flag at title boundary: %q", got)
	}
}

// A real Win32 popup without showing it or starting a tray icon.
func TestTrayFlagPopup(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	menu, _, err := user32.NewProc("CreatePopupMenu").Call()
	if menu == 0 {
		t.Fatal(err)
	}
	defer user32.NewProc("DestroyMenu").Call(menu)
	appendItem := func(id, options uintptr, label string) {
		t.Helper()
		s, _ := windows.UTF16PtrFromString(label)
		if ok, _, err := user32.NewProc("AppendMenuW").Call(menu, options, id, uintptr(unsafe.Pointer(s))); ok == 0 {
			t.Fatal(err)
		}
	}
	const label = "1️⃣🇷🇺🇩🇪[VLESS | TLS]"
	appendItem(41, 8, label)       // checked
	appendItem(42, 3, "🇸🇪 Резерв") // disabled
	appendItem(43, 0, "RUDE")
	// GetObjectType can derive the type from a stale handle alone.
	// GetObjectW also checks that the actual DIB still exists.
	width := func(bitmap uintptr) int32 {
		var info struct {
			kind, width, height, stride int32
			planes, bits                uint16
			pixels                      uintptr
		}
		if n, _, _ := trayGDI.NewProc("GetObjectW").Call(bitmap, unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info))); n == 0 {
			return 0
		}
		return info.width
	}
	popups := make(trayFlagPopups)
	defer popups.clear()
	for i := 0; i < 3; i++ {
		popups.open(menu, 16)
		one, text := trayMenuEntry(menu, 0)
		two, second := trayMenuEntry(menu, 1)
		other, third := trayMenuEntry(menu, 2)
		if one.id != 41 || one.state&8 == 0 || width(one.bitmap) != 34 || text != "1️⃣ [VLESS | TLS]\t✓" ||
			two.id != 42 || two.state&3 == 0 || width(two.bitmap) != 16 || second != "Резерв\t" ||
			other.id != 43 || other.bitmap != 0 || third != "RUDE" {
			t.Fatalf("menu changed IDs, state, or labels: %q %+v, %q %+v, %q %+v", text, one, second, two, third, other)
		}
		popups.close(menu)
		done, restored := trayMenuEntry(menu, 0)
		if restored != label || done.bitmap != 0 || done.state&8 == 0 || len(popups) != 0 {
			t.Fatalf("flag stayed on a reusable menu item: %q", restored)
		}
		if width(one.bitmap) != 0 || width(two.bitmap) != 0 {
			t.Fatal("bitmap still allocated after closing the popup")
		}
	}
}

func TestTrayFlagWindowMessages(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	class, _ := windows.UTF16PtrFromString("STATIC")
	hwnd, _, err := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(class)), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	if hwnd == 0 {
		t.Fatal(err)
	}
	defer user32.NewProc("DestroyWindow").Call(hwnd)
	if ok, _, err := traySubclass.Call(hwnd, trayFlagCallback, 1, trayFlagCallback); ok == 0 {
		t.Fatal(err)
	}
	send := user32.NewProc("SendMessageW")
	create := user32.NewProc("CreatePopupMenu")
	root, _, err := create.Call()
	if root == 0 {
		t.Fatal(err)
	}
	defer user32.NewProc("DestroyMenu").Call(root)
	defer trayActivePopups.clear()
	sub, _, err := create.Call()
	if sub == 0 {
		t.Fatal(err)
	}
	// Like systray, add the parent with a command ID before attaching its submenu.
	const parent = "Сервер: 6️⃣🇷🇺🇸🇪[XHTTP]"
	title, _ := windows.UTF16PtrFromString(parent)
	if ok, _, err := user32.NewProc("AppendMenuW").Call(root, 0, 40, uintptr(unsafe.Pointer(title))); ok == 0 {
		t.Fatal(err)
	}
	link := trayItemInfo{mask: 4, submenu: sub}
	link.size = uint32(unsafe.Sizeof(link))
	if ok, _, err := traySetItem.Call(root, 40, 0, uintptr(unsafe.Pointer(&link))); ok == 0 {
		t.Fatal(err)
	}
	child, _ := windows.UTF16PtrFromString("🇩🇪 Резерв")
	if ok, _, err := user32.NewProc("AppendMenuW").Call(sub, 0, 41, uintptr(unsafe.Pointer(child))); ok == 0 {
		t.Fatal(err)
	}
	send.Call(hwnd, 0x117, root, 0)
	send.Call(hwnd, 0x117, sub, 0)
	item, label := trayMenuEntry(root, 0)
	entry, name := trayMenuEntry(sub, 0)
	if item.bitmap == 0 || label != "Сервер: 6️⃣ [XHTTP]\t" || entry.bitmap == 0 || name != "Резерв\t" {
		t.Fatalf("menu during WM_INITMENUPOPUP: %q %+v, %q %+v", label, item, name, entry)
	}
	// A subscription update reuses the visible slot. Keep the new title.
	newTitle, _ := windows.UTF16PtrFromString("🇸🇪 Новый")
	change := trayItemInfo{mask: miString, text: newTitle}
	change.size = uint32(unsafe.Sizeof(change))
	if ok, _, err := traySetItem.Call(sub, 41, 0, uintptr(unsafe.Pointer(&change))); ok == 0 {
		t.Fatal(err)
	}
	send.Call(hwnd, 0x125, sub, 0)
	entry, name = trayMenuEntry(sub, 0)
	if entry.bitmap != 0 || name != "🇸🇪 Новый" || len(trayActivePopups) != 1 {
		t.Fatalf("submenu restore: %q %+v", name, entry)
	}
	// A second update removes only the flag while the popup is open.
	send.Call(hwnd, 0x117, sub, 0)
	change.text, _ = windows.UTF16PtrFromString("Новый")
	if ok, _, err := traySetItem.Call(sub, 41, 0, uintptr(unsafe.Pointer(&change))); ok == 0 {
		t.Fatal(err)
	}
	send.Call(hwnd, 0x125, sub, 0)
	entry, name = trayMenuEntry(sub, 0)
	if entry.bitmap != 0 || name != "Новый" {
		t.Fatalf("removed flag restored over fresh title: %q %+v", name, entry)
	}
	send.Call(hwnd, 0x212, 1, 0)
	item, label = trayMenuEntry(root, 0)
	if item.bitmap != 0 || label != parent || len(trayActivePopups) != 0 {
		t.Fatalf("menu restore: %q %+v", label, item)
	}
}
