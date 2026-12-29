// Package build holds the build inputs HyRoute.exe embeds: the pinned
// runtime dependencies and the app icon. build/windows also has the
// go-winres configs for the exe resources (scripts/build.ps1).
package build

import _ "embed"

// Deps is deps.json: versions and SHA-256 of hysteria.exe, WinDivert,
// Xray (xray.exe, for VLESS servers) and zapret2 (downloaded on demand).
// The copies in the program folder are checked against it before they run
// elevated; scripts/fetch-deps.ps1 downloads by it.
//
//go:embed deps.json
var Deps []byte

// Icon is the app icon (PNG), also the source of the tray icons.
//
//go:embed windows/icon.png
var Icon []byte

// TrayFlags is the 26 × 26 atlas rendered by scripts/render-tray-flags.cjs
// from the bundled Twemoji Country Flags font (see THIRD-PARTY-NOTICES.txt).
//
//go:embed windows/tray-flags.png
var TrayFlags []byte

// TrayKeycaps holds the 12 keycap sequences and the keycap ten emoji
// rendered by scripts/render-tray-flags.cjs (see THIRD-PARTY-NOTICES.txt).
//
//go:embed windows/tray-keycaps.png
var TrayKeycaps []byte
