package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Win32 passes these structures to the owner of the popup. Menu item IDs
// are stable across renames. The per-popup DIB identifies our contribution.
type trayMeasure struct {
	control, ctlID, id, width, height uint32
	data                              uintptr
}
type trayDraw struct {
	control, ctlID, id, action, state uint32
	menu, dc                          uintptr
	rect                              windows.Rect
	data                              uintptr
}

var (
	trayGetDC      = user32.NewProc("GetDC")
	trayReleaseDC  = user32.NewProc("ReleaseDC")
	trayDrawCheck  = user32.NewProc("DrawFrameControl")
	trayMask       = trayGDI.NewProc("CreateBitmap")
	trayCopy       = trayGDI.NewProc("BitBlt")
	traySetBG      = trayGDI.NewProc("SetBkColor")
	trayFill       = user32.NewProc("FillRect")
	trayColor      = user32.NewProc("GetSysColor")
	trayText       = user32.NewProc("DrawTextW")
	trayParams     = user32.NewProc("SystemParametersInfoW")
	traySelect     = trayGDI.NewProc("SelectObject")
	traySave       = trayGDI.NewProc("SaveDC")
	trayRestore    = trayGDI.NewProc("RestoreDC")
	trayCreateFont = trayGDI.NewProc("CreateFontIndirectW")
	trayCompatible = trayGDI.NewProc("CreateCompatibleDC")
	trayDeleteDC   = trayGDI.NewProc("DeleteDC")
	trayAlpha      = trayGDI.NewProc("GdiAlphaBlend")
	trayTextColor  = trayGDI.NewProc("SetTextColor")
	trayTextMode   = trayGDI.NewProc("SetBkMode")
)

func (p trayFlagPopups) render(hwnd, msg uintptr, ptr unsafe.Pointer) bool {
	const odtMenu = 1
	if len(p) == 0 || *(*uint32)(ptr) != odtMenu {
		return false
	}
	if msg == 0x002C {
		m := (*trayMeasure)(ptr)
		for _, items := range p {
			item, ok := items[m.id]
			if !ok || item.bitmap != m.data {
				continue
			}
			dc, _, _ := trayGetDC.Call(hwnd)
			if dc == 0 {
				return false
			}
			defer trayReleaseDC.Call(hwnd, dc)
			w, h := item.paint(dc, nil, 0)
			m.width, m.height = uint32(w), uint32(h)
			return true
		}
		return false
	}
	d := (*trayDraw)(ptr)
	item, ok := p[d.menu][d.id]
	if !ok || item.bitmap != d.data {
		return false
	}
	item.paint(d.dc, &d.rect, d.state)
	return true
}

// SPI_GETNONCLIENTMETRICS returns the user's actual menu font, including
// the Windows text scale. LOGFONTW is 92 bytes on both Windows ABIs.
func trayMenuFont() uintptr {
	type logFont [23]int32
	var m struct {
		size                                         uint32
		border, scrollX, scrollY, captionX, captionY int32
		caption                                      logFont
		smallX, smallY                               int32
		small                                        logFont
		menuX, menuY                                 int32
		menu, status, message                        logFont
		paddedBorder                                 int32
	}
	m.size = uint32(unsafe.Sizeof(m))
	ok, _, _ := trayParams.Call(0x29, uintptr(m.size), uintptr(unsafe.Pointer(&m)), 0)
	if ok == 0 {
		return 0
	}
	h, _, _ := trayCreateFont.Call(uintptr(unsafe.Pointer(&m.menu)))
	return h
}

func (item trayFlagItem) paint(dc uintptr, rect *windows.Rect, state uint32) (int, int) {
	const (
		selected      = 1
		disabled      = 6
		checked       = 8
		menu          = 4
		menuText      = 7
		highlightText = 14
		grayText      = 17
		menuHighlight = 29
		singleLine    = 0x20
		centerY       = 4
		calcRect      = 0x400
	)
	save, _, _ := traySave.Call(dc)
	if save == 0 {
		return 0, 0
	}
	if font := trayMenuFont(); font != 0 {
		traySelect.Call(dc, font)
		defer trayDeleteBitmap.Call(font)
	}
	defer trayRestore.Call(dc, save)
	gap := max(4, item.size/4)
	checkW, _, _ := trayMetrics.Call(71) // SM_CXMENUCHECK
	checkH, _, _ := trayMetrics.Call(72) // SM_CYMENUCHECK
	gutter := int(checkW) + 4
	height := max(item.height+2, int(checkH)+4)
	x := 0
	var bounds windows.Rect
	if rect != nil {
		bounds = *rect
		x = int(bounds.Left)
		bg, fg := menu, menuText
		if state&selected != 0 {
			bg, fg = menuHighlight, highlightText
		}
		if state&disabled != 0 {
			fg = grayText
		}
		trayFill.Call(dc, uintptr(unsafe.Pointer(rect)), uintptr(bg+1))
		color, _, _ := trayColor.Call(uintptr(fg))
		trayTextColor.Call(dc, color)
		trayTextMode.Call(dc, 1)
		if state&checked != 0 {
			bgColor, _, _ := trayColor.Call(uintptr(bg))
			traySetBG.Call(dc, bgColor)
			drawTrayCheck(dc, bounds, checkW, checkH)
		}
	}
	x += gutter
	text := func(value string) {
		if value == "" {
			return
		}
		v, err := windows.UTF16FromString(value)
		if err != nil {
			return
		}
		r := windows.Rect{}
		trayText.Call(dc, uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)-1), uintptr(unsafe.Pointer(&r)), singleLine|calcRect)
		height = max(height, int(r.Bottom-r.Top)+gap)
		if rect != nil {
			area := bounds
			area.Left = int32(x)
			trayText.Call(dc, uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)-1), uintptr(unsafe.Pointer(&area)), singleLine|centerY)
		}
		x += int(r.Right - r.Left)
	}
	if item.before != "" {
		text(item.before)
		x += gap
	}
	if rect != nil {
		src, _, _ := trayCompatible.Call(dc)
		if src != 0 {
			prev, _, _ := traySelect.Call(src, item.bitmap)
			y := (int(rect.Top) + int(rect.Bottom) - item.height) / 2
			alpha := uintptr(0x01ff0000) // AC_SRC_OVER, 255, AC_SRC_ALPHA
			if state&disabled != 0 {
				alpha = 0x01800000
			}
			trayAlpha.Call(dc, uintptr(x), uintptr(y), uintptr(item.width), uintptr(item.height), src, 0, 0, uintptr(item.width), uintptr(item.height), alpha)
			traySelect.Call(src, prev)
			trayDeleteDC.Call(src)
		}
	}
	x += item.width
	if item.after != "" {
		x += gap
		text(item.after)
	}
	return x + gap, height
}

// Use the same monochrome check mark and menu metrics as Windows. Map
// its two colors to the active text and background, including high contrast.
func drawTrayCheck(dc uintptr, bounds windows.Rect, w, h uintptr) {
	src, _, _ := trayCompatible.Call(dc)
	if src == 0 {
		return
	}
	defer trayDeleteDC.Call(src)
	mask, _, _ := trayMask.Call(w, h, 1, 1, 0)
	if mask == 0 {
		return
	}
	defer trayDeleteBitmap.Call(mask)
	old, _, _ := traySelect.Call(src, mask)
	defer traySelect.Call(src, old)
	box := windows.Rect{Right: int32(w), Bottom: int32(h)}
	trayDrawCheck.Call(src, uintptr(unsafe.Pointer(&box)), 2, 1) // DFC_MENU, DFCS_MENUCHECK
	x := int(bounds.Left) + 2                                    // center the check in the native gutter (check width + 4)
	y := (int(bounds.Top) + int(bounds.Bottom) - int(h)) / 2
	trayCopy.Call(dc, uintptr(x), uintptr(y), w, h, src, 0, 0, 0x00cc0020) // SRCCOPY
}
