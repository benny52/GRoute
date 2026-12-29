package main

import (
	"bytes"
	"image"
	"image/png"
	"strings"
	"sync"
	"unicode"
	"unsafe"

	"fyne.io/systray"
	buildfiles "github.com/lardan099/hyroute/build"
	"golang.org/x/sys/windows"
)

// Win32 menus have no WebView font fallback for flags and keycaps. Supply
// Twemoji in the text area. Windows still owns selection, activation,
// accessibility labels and submenu navigation.
const (
	flagWidth   = 48
	flagHeight  = 36
	mfChecked   = 0x08
	miState     = 0x01
	miID        = 0x02
	miString    = 0x40
	miBitmap    = 0x80
	miType      = 0x100
	miData      = 0x20
	mfOwnerDraw = 0x100
)

func traySheet(data []byte, width, height int) func() image.Image {
	return sync.OnceValue(func() image.Image {
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil || img.Bounds() != image.Rect(0, 0, width, height) {
			return nil
		}
		return img
	})
}

var (
	flagSheet   = traySheet(buildfiles.TrayFlags, 26*flagWidth, 26*flagHeight)
	keycapSheet = traySheet(buildfiles.TrayKeycaps, (len(trayKeycapBases)+1)*flagWidth, flagWidth)
)

// A native menu item has just one bitmap. Assemble both kinds of emoji
// in source order. The tokens are two-letter country codes or keycap bases.
func trayEmojiLabel(title string) (string, []string) {
	r := []rune(title)
	text := r[:0]
	var icons []string
	space := false
	for i := 0; i < len(r); i++ {
		if n := trayEmojiLen(r[i:]); n > 0 {
			code := string(r[i])
			if regionalIndicator(r[i]) {
				a, b := r[i]-0x1f1e6, r[i+1]-0x1f1e6
				sheet := flagSheet()
				if sheet == nil {
					return title, nil
				}
				_, _, _, alpha := sheet.At(int(b)*flagWidth+flagWidth/2, int(a)*flagHeight+flagHeight/2).RGBA()
				if alpha == 0 {
					text = append(text, r[i:i+n]...)
					i += n - 1
					continue
				}
				code = string([]byte{byte(a) + 'A', byte(b) + 'A'})
			}
			icons = append(icons, code)
			i += n - 1
			space = true
			continue
		}
		if space && len(text) > 0 {
			last := text[len(text)-1]
			if !unicode.IsSpace(last) && !unicode.IsSpace(r[i]) && !strings.ContainsRune("«([{", last) && !strings.ContainsRune("»)]},.", r[i]) {
				text = append(text, ' ')
			}
		}
		space = false
		text = append(text, r[i])
	}
	if len(icons) == 0 {
		return title, nil
	}
	return strings.TrimSpace(string(text)), icons
}

var (
	trayGDI          = windows.NewLazySystemDLL("gdi32.dll")
	trayNewDIB       = trayGDI.NewProc("CreateDIBSection")
	trayDeleteBitmap = trayGDI.NewProc("DeleteObject")
	trayMenuCount    = user32.NewProc("GetMenuItemCount")
	trayGetItem      = user32.NewProc("GetMenuItemInfoW")
	traySetItem      = user32.NewProc("SetMenuItemInfoW")
	trayMetrics      = user32.NewProc("GetSystemMetrics")
)

func trayEmojiSize(icons []string, size int) (int, int) {
	gap := max(2, size/6)
	w, h := (size+gap)*len(icons)-gap, size*flagHeight/flagWidth
	for _, code := range icons {
		if len(code) != 2 {
			h = size
			break
		}
	}
	return w, h
}

// Top-down, 32-bit premultiplied BGRA, as required by a themed Win32 menu.
// Keep flags at 4:3 and keycaps square, centered along the same line.
func trayEmojiBitmap(icons []string, size int) uintptr {
	if len(icons) == 0 || len(icons) > trayTitleMax+1 {
		return 0
	}
	size = min(flagWidth, max(16, size))
	gap := max(2, size/6)
	w, h := trayEmojiSize(icons, size)
	type bitmapHeader struct {
		size          uint32
		width, height int32
		planes, bits  uint16
		unused        [6]uint32
	}
	header := bitmapHeader{width: int32(w), height: -int32(h), planes: 1, bits: 32}
	header.size = uint32(unsafe.Sizeof(header))
	var pixels *uint32
	bmp, _, _ := trayNewDIB.Call(0, uintptr(unsafe.Pointer(&header)), 0, uintptr(unsafe.Pointer(&pixels)), 0, 0)
	if bmp == 0 {
		return 0
	}
	if pixels == nil {
		trayDeleteBitmap.Call(bmp)
		return 0
	}
	dst := unsafe.Slice(pixels, w*h)
	clear(dst)
	for i, code := range icons {
		var src image.Image
		var left, top, tileHeight int
		if len(code) == 2 {
			src = flagSheet()
			left, top, tileHeight = int(code[1]-'A')*flagWidth, int(code[0]-'A')*flagHeight, flagHeight
		} else {
			src = keycapSheet()
			col := strings.Index(trayKeycapBases, code)
			if code == "🔟" {
				col = len(trayKeycapBases)
			}
			left, tileHeight = col*flagWidth, flagWidth
		}
		if src == nil || left < 0 {
			trayDeleteBitmap.Call(bmp)
			return 0
		}
		height := size * tileHeight / flagWidth
		offset := (h - height) / 2
		for y := 0; y < height; y++ {
			for x := 0; x < size; x++ {
				var r, g, b, a, n uint32
				for sy := y * tileHeight / height; sy < (y+1)*tileHeight/height; sy++ {
					for sx := x * flagWidth / size; sx < (x+1)*flagWidth/size; sx++ {
						red, green, blue, alpha := src.At(left+sx, top+sy).RGBA()
						r += red
						g += green
						b += blue
						a += alpha
						n++
					}
				}
				n *= 257
				dst[(offset+y)*w+i*(size+gap)+x] = (a/n)<<24 | (r/n)<<16 | (g/n)<<8 | (b / n)
			}
		}
	}
	return bmp
}

// MENUITEMINFOW, including pointer alignment on 64-bit Windows.
type trayItemInfo struct {
	size, mask, kind, state, id       uint32
	submenu, checked, unchecked, data uintptr
	text                              *uint16
	count                             uint32
	bitmap                            uintptr
}

func trayMenuEntry(menu, position uintptr) (trayItemInfo, string) {
	var buf [256]uint16
	item := trayItemInfo{mask: miID | miState | miString | miBitmap | miData | miType, text: &buf[0], count: uint32(len(buf))}
	item.size = uint32(unsafe.Sizeof(item))
	ok, _, _ := trayGetItem.Call(menu, position, 1, uintptr(unsafe.Pointer(&item)))
	if ok == 0 || item.count >= uint32(len(buf)-1) {
		return trayItemInfo{}, ""
	}
	item.text = nil
	return item, windows.UTF16ToString(buf[:])
}

// Keep the menu's original title, ID, state and submenu. hbmpItem would
// reserve a wide icon column for every row, including native check marks.
// dwItemData holds a GDI handle, never a Go pointer.
func setTrayFlagItem(menu uintptr, id, kind uint32, data uintptr) bool {
	item := trayItemInfo{mask: miType | miData, kind: kind, data: data}
	item.size = uint32(unsafe.Sizeof(item))
	ok, _, _ := traySetItem.Call(menu, uintptr(id), 0, uintptr(unsafe.Pointer(&item)))
	return ok != 0
}

type trayFlagItem struct {
	before, after       string
	bitmap              uintptr
	width, height, size int
}

// Split the text at the graphics, so «Сервер:» precedes the flags.
func trayFlagParts(label, plain string) (string, string) {
	r := []rune(label)
	for i := range r {
		if trayEmojiLen(r[i:]) == 0 {
			continue
		}
		before := strings.TrimSpace(string(r[:i]))
		if strings.HasPrefix(plain, before) {
			return before, strings.TrimSpace(plain[len(before):])
		}
		break
	}
	return "", plain
}

// All access is on the tray thread. A slot may be renamed or hidden while open.
type trayFlagPopups map[uintptr]map[uint32]trayFlagItem

func (p trayFlagPopups) open(menu uintptr, size int) {
	if p[menu] != nil {
		return
	}
	count, _, _ := trayMenuCount.Call(menu)
	if count > 256 {
		return
	}
	size = min(flagWidth, max(16, size))
	for i := uintptr(0); i < count; i++ {
		item, label := trayMenuEntry(menu, i)
		if item.bitmap != 0 || item.data != 0 || item.kind&mfOwnerDraw != 0 || label == "" {
			continue
		}
		plain, icons := trayEmojiLabel(label)
		if len(icons) == 0 {
			continue
		}
		bmp := trayEmojiBitmap(icons, size)
		if bmp == 0 {
			continue
		}
		if !setTrayFlagItem(menu, item.id, item.kind|mfOwnerDraw, bmp) {
			trayDeleteBitmap.Call(bmp)
			continue
		}
		if p[menu] == nil {
			p[menu] = make(map[uint32]trayFlagItem)
		}
		before, after := trayFlagParts(label, plain)
		w, h := trayEmojiSize(icons, size)
		p[menu][item.id] = trayFlagItem{before, after, bmp, w, h, size}
	}
}

func (p trayFlagPopups) close(menu uintptr) {
	items := p[menu]
	if len(items) == 0 {
		return
	}
	delete(p, menu)
	count, _, _ := trayMenuCount.Call(menu)
	for i := uintptr(0); count <= 256 && i < count; i++ {
		item, _ := trayMenuEntry(menu, i)
		if old, ok := items[item.id]; ok && item.data == old.bitmap {
			setTrayFlagItem(menu, item.id, item.kind&^mfOwnerDraw, 0)
		}
	}
	for _, item := range items {
		trayDeleteBitmap.Call(item.bitmap)
	}
}

func (p trayFlagPopups) clear() {
	for menu := range p {
		p.close(menu)
	}
}

var (
	trayControls         = windows.NewLazySystemDLL("comctl32.dll")
	traySubclass         = trayControls.NewProc("SetWindowSubclass")
	traySubclassNext     = trayControls.NewProc("DefSubclassProc")
	traySubclassRemove   = trayControls.NewProc("RemoveWindowSubclass")
	trayFlagCallback     = windows.NewCallback(trayFlagWindowProc)
	trayActivePopups     = make(trayFlagPopups)
	trayGetMessage       = user32.NewProc("GetMessageW")
	trayTranslateMessage = user32.NewProc("TranslateMessage")
	trayDispatchMessage  = user32.NewProc("DispatchMessageW")
)

func trayFlagWindowProc(hwnd, msg, w, l, id, callback uintptr) uintptr {
	switch msg {
	case 0x002C, 0x002B: // WM_MEASUREITEM, WM_DRAWITEM
		if l != 0 && trayActivePopups.render(hwnd, msg, *(*unsafe.Pointer)(unsafe.Pointer(&l))) {
			return 1
		}
	case 0x0117: // WM_INITMENUPOPUP
		size, _, _ := trayMetrics.Call(50) // SM_CYSMICON
		trayActivePopups.open(w, int(size))
	case 0x0125: // WM_UNINITMENUPOPUP
		trayActivePopups.close(w)
	case 0x0212: // WM_EXITMENULOOP
		trayActivePopups.clear()
	case 0x0082: // WM_NCDESTROY
		trayActivePopups.clear()
		traySubclassRemove.Call(hwnd, callback, id)
	}
	result, _, _ := traySubclassNext.Call(hwnd, msg, w, l)
	return result
}

// SetWindowSubclass must run on the window thread. systray calls onReady on
// another goroutine, so register first and run the Windows loop here on the
// same locked thread. systray still owns the menu, commands and shutdown.
func runTrayWithFlags(thread uint32, ready, exit func()) {
	systray.Register(ready, exit)
	if hwnd := trayWindow(thread); hwnd != 0 {
		traySubclass.Call(hwnd, trayFlagCallback, 1, trayFlagCallback)
	}
	defer trayActivePopups.clear()
	var msg struct {
		hwnd    uintptr
		message uint32
		w, l    uintptr
		time    uint32
		x, y    int32
		private uint32
	}
	for {
		r, _, _ := trayGetMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		trayTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		trayDispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
}
