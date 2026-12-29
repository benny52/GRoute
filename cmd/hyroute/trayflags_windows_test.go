package main

import (
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestTrayFlagLabel(t *testing.T) {
	for _, c := range []struct{ label, text, order string }{
		{"1️⃣🇷🇺🇩🇪[VLESS | TLS]", "[VLESS | TLS]", "1 RU DE"},
		{"Сервер: 6️⃣🇷🇺🇸🇪[XHTTP]", "Сервер: [XHTTP]", "6 RU SE"},
		{"1⃣2️⃣🇩🇪 Узел", "Узел", "1 2 DE"},
		{"🔟🇫🇷 Резерв", "Резерв", "🔟 FR"},
		{"🇨🇦0️⃣🇺🇸 test", "test", "CA 0 US"},
		{"2️⃣ [сервер 42] :443", "[сервер 42] :443", "2"},
		{"#️⃣*️⃣", "", "# *"},
		{"Порт 443 · 8\ufe0f", "Порт 443 · 8\ufe0f", ""},
		{"0️⃣1️⃣2️⃣3️⃣4️⃣5️⃣6️⃣7️⃣8️⃣9️⃣🔟", "", "0 1 2 3 4 5 6 7 8 9 🔟"},
		{"🇯🇵️ Tokyo && Osaka", "Tokyo && Osaka", "JP"},
		{"Группа «🇫🇷Париж»", "Группа «Париж»", "FR"},
		{"DE RUDE && 123", "DE RUDE && 123", ""},
		{"🇦🇦 ABC", "🇦🇦 ABC", ""},
		{"🇩", "🇩", ""},
		{"обычное имя", "обычное имя", ""},
	} {
		text, icons := trayEmojiLabel(c.label)
		order := strings.Join(icons, " ")
		if text != c.text || order != c.order {
			t.Errorf("%q => %q, %q, want %q, %q", c.label, text, order, c.text, c.order)
		}
	}
	prefix := strings.Repeat("x", trayTitleMax-1)
	for _, end := range []string{"🇷🇺", "1️⃣", "1⃣", "🔟️"} {
		if got := trayMenuText(prefix + end); got != prefix+"…" {
			t.Errorf("split %q at title boundary: %q", end, got)
		}
	}
	fit := strings.Repeat("x", trayTitleMax-3) + "7️⃣"
	if got := trayMenuText(fit + "abc"); got != fit+"…" {
		t.Errorf("dropped complete keycap: %q", got)
	}
	short := strings.Repeat("x", trayTitleMax-2)
	if got := trayMenuText(short + "2️⃣🇫🇷"); got != short+"…" {
		t.Errorf("split keycap before combining mark: %q", got)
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
	appendItem(44, 8, "Обход DPI")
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
		dpi, title := trayMenuEntry(menu, 3)
		if dpi.bitmap != 0 || dpi.state&mfChecked == 0 || title != "Обход DPI" || dpi.kind&mfOwnerDraw != 0 {
			t.Fatal("native DPI check changed")
		}
		if one.id != 41 || one.state&8 == 0 || one.bitmap != 0 || one.kind&mfOwnerDraw == 0 || width(one.data) != 52 || text != label ||
			two.id != 42 || two.state&3 == 0 || two.bitmap != 0 || two.kind&mfOwnerDraw == 0 || width(two.data) != 16 || second != "🇸🇪 Резерв" ||
			other.id != 43 || other.bitmap != 0 || third != "RUDE" {
			t.Fatalf("menu changed IDs, state, or labels: %q %+v, %q %+v, %q %+v", text, one, second, two, third, other)
		}
		popups.close(menu)
		done, restored := trayMenuEntry(menu, 0)
		if restored != label || done.data != 0 || done.kind&mfOwnerDraw != 0 || done.bitmap != 0 || done.state&8 == 0 || len(popups) != 0 {
			t.Fatalf("flag stayed on a reusable menu item: %q", restored)
		}
		if width(one.data) != 0 || width(two.data) != 0 {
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
	if ok, _, err := user32.NewProc("AppendMenuW").Call(root, mfChecked, 40, uintptr(unsafe.Pointer(title))); ok == 0 {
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
	if item.bitmap != 0 || item.state&mfChecked == 0 || item.kind&mfOwnerDraw == 0 || label != parent || entry.bitmap != 0 || entry.kind&mfOwnerDraw == 0 || name != "🇩🇪 Резерв" {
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
	if entry.data != 0 || entry.kind&mfOwnerDraw != 0 || entry.bitmap != 0 || name != "🇸🇪 Новый" || len(trayActivePopups) != 1 {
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
	if entry.data != 0 || entry.kind&mfOwnerDraw != 0 || entry.bitmap != 0 || name != "Новый" {
		t.Fatalf("removed flag restored over fresh title: %q %+v", name, entry)
	}
	send.Call(hwnd, 0x212, 1, 0)
	item, label = trayMenuEntry(root, 0)
	if item.data != 0 || item.kind&mfOwnerDraw != 0 || item.bitmap != 0 || label != parent || len(trayActivePopups) != 0 {
		t.Fatalf("menu restore: %q %+v", label, item)
	}
}
