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

// Win32 menus have no WebView font fallback for regional indicators. Supply
// the same Twemoji glyphs as a native bitmap, leaving text, arrows,
// disabled items and keyboard navigation to Windows.
const (
	flagWidth  = 48
	flagHeight = 36
	mfChecked  = 0x08
	miState    = 0x01
	miID       = 0x02
	miString   = 0x40
	miBitmap   = 0x80
)

var flagSheet = sync.OnceValue(func() image.Image {
	img, err := png.Decode(bytes.NewReader(buildfiles.TrayFlags))
	if err != nil || img.Bounds() != image.Rect(0, 0, 26*flagWidth, 26*flagHeight) {
		return nil
	}
	return img
})

// Only consume complete pairs with a real glyph. Country codes written as
// plain letters (e.g. "RUDE") are ordinary user text.
func trayFlagLabel(title string) (string, string) {
	r := []rune(title)
	text := r[:0]
	var flags strings.Builder
	space := false
	for i := 0; i < len(r); i++ {
		if i+1 < len(r) && regionalIndicator(r[i]) && regionalIndicator(r[i+1]) {
			a, b := r[i]-0x1f1e6, r[i+1]-0x1f1e6
			sheet := flagSheet()
			if sheet == nil {
				return title, ""
			}
			_, _, _, alpha := sheet.At(int(b)*flagWidth+flagWidth/2, int(a)*flagHeight+flagHeight/2).RGBA()
			if alpha != 0 {
				flags.WriteByte(byte(a) + 'A')
				flags.WriteByte(byte(b) + 'A')
				i++
				if i+1 < len(r) && r[i+1] == '\ufe0f' {
					i++
				}
				space = true
				continue
			}
			text = append(text, r[i], r[i+1])
			i++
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
	if flags.Len() == 0 {
		return title, ""
	}
	return strings.TrimSpace(string(text)), flags.String()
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

// Top-down, 32-bit premultiplied BGRA, as required by a themed Win32 menu.
// Sample each flag separately so adjacent countries cannot bleed together.
func trayFlagBitmap(flags string, size int) uintptr {
	size = min(48, max(16, size))
	gap := max(2, size/6)
	w, h := (size+gap)*(len(flags)/2)-gap, size*3/4
	if w <= 0 || len(flags)%2 != 0 || len(flags) > 2*(trayTitleMax+1) {
		return 0
	}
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
	src := flagSheet()
	for i := 0; i < len(flags); i += 2 {
		left, top := int(flags[i+1]-'A')*flagWidth, int(flags[i]-'A')*flagHeight
		for y := 0; y < h; y++ {
			for x := 0; x < size; x++ {
				var r, g, b, a, n uint32
				for sy := y * flagHeight / h; sy < (y+1)*flagHeight/h; sy++ {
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
				dst[y*w+(i/2)*(size+gap)+x] = (a/n)<<24 | (r/n)<<16 | (g/n)<<8 | (b / n)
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
	item := trayItemInfo{mask: miID | miState | miString | miBitmap, text: &buf[0], count: uint32(len(buf))}
	item.size = uint32(unsafe.Sizeof(item))
	ok, _, _ := trayGetItem.Call(menu, position, 1, uintptr(unsafe.Pointer(&item)))
	if ok == 0 || item.count >= uint32(len(buf)-1) {
		return trayItemInfo{}, ""
	}
	item.text = nil
	return item, windows.UTF16ToString(buf[:])
}

func setTrayFlagItem(menu uintptr, id uint32, title string, bitmap uintptr) bool {
	text, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return false
	}
	item := trayItemInfo{mask: miString | miBitmap, text: text, bitmap: bitmap}
	item.size = uint32(unsafe.Sizeof(item))
	ok, _, _ := traySetItem.Call(menu, uintptr(id), 0, uintptr(unsafe.Pointer(&item)))
	return ok != 0
}

type trayFlagItem struct {
	original, plain string
	bitmap          uintptr
}

// Only the tray window's owning thread touches these entries. Each popup
// keeps its own bitmaps while open. A menu item may be renamed, hidden or
// reused by a subscription refresh before the popup closes.
type trayFlagPopups map[uintptr]map[uint32]trayFlagItem

func (p trayFlagPopups) open(menu uintptr, size int) {
	if p[menu] != nil {
		return
	}
	count, _, _ := trayMenuCount.Call(menu)
	if count > 256 {
		return
	}
	for i := uintptr(0); i < count; i++ {
		item, label := trayMenuEntry(menu, i)
		if item.bitmap != 0 || label == "" {
			continue
		}
		plain, flags := trayFlagLabel(label)
		if flags == "" {
			continue
		}
		// With a bitmap Windows can indicate selection only by shading
		// the icon. Add a visible check in the shortcut column, keeping
		// the native checked state for accessibility and keyboard users.
		// Keep the shortcut column even when empty. This also distinguishes
		// the temporary label from a fresh title with just its flag removed.
		plain += "\t"
		if item.state&mfChecked != 0 {
			plain += "✓"
		}
		bitmap := trayFlagBitmap(flags, size)
		if bitmap == 0 {
			continue
		}
		if !setTrayFlagItem(menu, item.id, plain, bitmap) {
			trayDeleteBitmap.Call(bitmap)
			continue
		}
		if p[menu] == nil {
			p[menu] = make(map[uint32]trayFlagItem)
		}
		p[menu][item.id] = trayFlagItem{label, plain, bitmap}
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
		item, title := trayMenuEntry(menu, i)
		old, ok := items[item.id]
		if !ok || old.bitmap != item.bitmap {
			continue
		}
		if title == old.plain {
			title = old.original
		}
		setTrayFlagItem(menu, item.id, title, 0)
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
