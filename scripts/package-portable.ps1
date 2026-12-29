# Builds dist\GRoute-portable-windows-amd64.zip from the current frontend/dist.
# Rebuild the UI first (npm --prefix frontend run build). Supply a directory
# with the pinned client binaries, or prepare bin/ with scripts/fetch-deps.ps1.
# Requires PowerShell on Windows x64 and the Go toolchain specified in go.mod.
#Requires -Version 5.1
param(
    [string]$RuntimeDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'bin'),
    [string]$TestOutputDirectory,
    [ValidateRange(0,65535)][int]$BetaNumber = 0
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$runtime = (Resolve-Path -LiteralPath $RuntimeDir).Path
$deps = Get-Content -Raw (Join-Path $root 'build/deps.json') | ConvertFrom-Json
$pins = [ordered]@{}
$pins[$deps.hysteria.dest] = $deps.hysteria.sha256
foreach ($dep in $deps.xray, $deps.windivert, $deps.wintun) {
    foreach ($file in $dep.files.PSObject.Properties) {
        $pins[[IO.Path]::GetFileName($file.Name)] = $file.Value
    }
}
$files = [ordered]@{}
foreach ($name in $pins.Keys) {
    $path = Join-Path $runtime $name
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash -ne $pins[$name]) {
        throw "SHA-256 mismatch: $name (build/deps.json)"
    }
    $files[$name] = $path
}

$work = Join-Path $root '.work'
$stage = Join-Path $work ('package-' + [guid]::NewGuid().ToString('N'))
$exe = Join-Path $stage 'GRoute.exe'
$zipName = 'GRoute-portable-windows-amd64.zip'
$zip = Join-Path $stage $zipName
$dist = Join-Path $root 'dist'
if ($TestOutputDirectory) {
    $dist = [IO.Path]::GetFullPath($TestOutputDirectory)
    if (!$dist.StartsWith($work + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'TestOutputDirectory must be inside .work'
    }
}
$savedEnvironment = @{}
function Set-BuildEnvironment($name, $value) {
    $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name)
    [Environment]::SetEnvironmentVariable($name, $value)
}
New-Item -ItemType Directory -Path $stage -Force | Out-Null
Push-Location $root
try {
    # Serialize the counter and ZIP replacement across simultaneous builds.
    $buildLock = [IO.File]::Open((Join-Path $work 'portable-build.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    $counter = Join-Path $root 'build/portable-build.txt'
    $buildNumber = 1 + [int]::Parse([IO.File]::ReadAllText($counter).Trim())
    if ($buildNumber -lt 1 -or $buildNumber -gt 65535) { throw 'Build number exceeds the Windows version field' }
    $version = "0.1.$buildNumber"
    if ($BetaNumber -gt 0) {
        $version += "-beta.$BetaNumber"
        # A beta has its own output. The same number remains available for
        # the stable release after beta.1, beta.2, ... have been tested.
        if (!$TestOutputDirectory) { $dist = Join-Path $dist $version }
    }
    $go = 'go'
    if (Test-Path -LiteralPath (Join-Path $work 'go/bin/go.exe')) {
        $go = Join-Path $work 'go/bin/go.exe'
        Set-BuildEnvironment 'GOROOT' (Join-Path $work 'go')
        Set-BuildEnvironment 'GOPATH' (Join-Path $work 'gopath')
        Set-BuildEnvironment 'GOCACHE' (Join-Path $work 'gocache')
    }
    Set-BuildEnvironment 'GOOS' 'windows'
    Set-BuildEnvironment 'GOARCH' 'amd64'
    Set-BuildEnvironment 'CGO_ENABLED' '0'
    $helper = Join-Path $stage 'groute-awg.exe'
    & $go build -trimpath -buildvcs=false -o $helper ./cmd/groute-awg
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build groute-awg.exe' }
    $awgHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $helper).Hash
    $pins['groute-awg.exe'] = $awgHash
    $files['groute-awg.exe'] = $helper
    $updater = Join-Path $stage 'groute-updater.exe'
    & $go build -trimpath -buildvcs=false -ldflags '-H windowsgui -X main.grouteBuild=true' -o $updater ./cmd/hyroute-updater
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build groute-updater.exe' }
    $files['groute-updater.exe'] = $updater
    $browserHost = Join-Path $stage 'groute-browser-host.exe'
    & $go build -trimpath -buildvcs=false -ldflags '-X main.browserOnly=true' -o $browserHost ./cmd/hyroutectl
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build groute-browser-host.exe' }
    & $go run "github.com/tc-hib/go-winres@$($deps.tools.goWinres)" patch --delete --no-backup --in browser/windows-host-resources.json --file-version $version --product-version $version $browserHost
    if ($LASTEXITCODE -ne 0) { throw 'Failed to embed GRoute browser host resources' }
    $files['browser/groute-browser-host.exe'] = $browserHost
    $browserRoot = Join-Path $root 'browser'
    $files['browser/com.groute.browser.json'] = Join-Path $browserRoot 'com.groute.browser.json'
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $browserRoot 'extension') -Recurse -File) {
        $entryName = 'browser/' + $file.FullName.Substring($browserRoot.Length + 1).Replace('\', '/')
        $files[$entryName] = $file.FullName
    }
    $files['LICENSE.txt'] = Join-Path $root 'LICENSE'
    $files['THIRD-PARTY-NOTICES.txt'] = Join-Path $root 'THIRD-PARTY-NOTICES.txt'
    $files['WINTUN-LICENSE.txt'] = Join-Path $root 'build/windows/WINTUN-LICENSE.txt'
    foreach ($name in $files.Keys) {
        if (!$pins.Contains($name)) { $pins[$name] = (Get-FileHash -Algorithm SHA256 -LiteralPath $files[$name]).Hash }
    }
    $manifest = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($pins | ConvertTo-Json -Compress)))
    $ldflags = "-H windowsgui -X main.portableBuild=true -X main.version=$version -X main.build=$buildNumber -X main.updateRepo= -X main.bundledAWGSHA256=$awgHash -X main.installManifest=$manifest"
    & $go build -trimpath -buildvcs=false -tags desktop,production -ldflags $ldflags -o $exe ./cmd/hyroute
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build GRoute.exe' }
    # Apply resources only to the staged executable. Existing .syso resources
    # used by the upstream builder may request elevation at startup.
    & $go run "github.com/tc-hib/go-winres@$($deps.tools.goWinres)" patch --delete --no-backup --in build/windows/groute-portable.json --file-version $version --product-version $version $exe
    if ($LASTEXITCODE -ne 0) { throw 'Failed to embed GRoute resources' }
    $files['GRoute.exe'] = $exe
    $pins['GRoute.exe'] = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash
    $manifestPath = Join-Path $stage 'manifest.json'
    $packageManifest = @{version = "v$version"; files = $pins}
    [IO.File]::WriteAllText($manifestPath, ($packageManifest | ConvertTo-Json -Depth 3), [Text.UTF8Encoding]::new($false))
    $files['manifest.json'] = $manifestPath

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::Open($zip, 'Create')
    try {
        foreach ($name in $files.Keys) {
            $entry = $archive.CreateEntry($name, 'Optimal')
            # Explorer can reuse a cached file icon when a replacement at
            # the same path has the same modification time as its predecessor.
            $entry.LastWriteTime = if ($name -eq 'GRoute.exe') {
                [DateTimeOffset](Get-Item -LiteralPath $exe).LastWriteTime
            } else {
                [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
            }
            $stream = $entry.Open()
            try {
                $inputFile = [IO.File]::OpenRead($files[$name])
                try { $inputFile.CopyTo($stream) } finally { $inputFile.Dispose() }
            } finally { $stream.Dispose() }
        }
    } finally { $archive.Dispose() }
    # Check the bytes in the finished archive, including externally sourced
    # files which could have changed between the initial check and compression.
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        foreach ($name in $files.Keys) {
            $stream = $archive.GetEntry($name).Open()
            try { $hash = (Get-FileHash -Algorithm SHA256 -InputStream $stream).Hash }
            finally { $stream.Dispose() }
            $want = $pins[$name]
            if (!$want) { $want = (Get-FileHash -Algorithm SHA256 -LiteralPath $files[$name]).Hash }
            if ($hash -ne $want) { throw "ZIP verification failed: $name" }
        }
    } finally { $archive.Dispose() }
    New-Item -ItemType Directory -Path $dist -Force | Out-Null
    $target = Join-Path $dist $zipName
    $versionInfo = (Get-Item -LiteralPath $exe).VersionInfo
    if ($versionInfo.FileVersion -ne $version -or $versionInfo.ProductVersion -ne $version) { throw 'GRoute.exe has an unexpected version' }
    # Reserve the verified number before exposing its archive. A failure to
    # replace a locked ZIP can skip a number, but cannot reuse one.
    if (!$TestOutputDirectory -and $BetaNumber -eq 0) {
        $nextCounter = Join-Path $stage 'next-build.txt'
        [IO.File]::WriteAllText($nextCounter, "$buildNumber" + [Environment]::NewLine)
        [IO.File]::Replace($nextCounter, $counter, [NullString]::Value)
    }
    if ([IO.File]::Exists($target)) {
        [IO.File]::Replace($zip, $target, [NullString]::Value)
    } else {
        [IO.File]::Move($zip, $target)
    }
    $zipDigest = Get-FileHash -Algorithm SHA256 -LiteralPath $target
    $sums = Join-Path $dist 'SHA256SUMS'
    $stagedSums = Join-Path $stage 'SHA256SUMS'
    [IO.File]::WriteAllText($stagedSums, $zipDigest.Hash.ToLowerInvariant() + "  " + $zipName + [Environment]::NewLine, [Text.Encoding]::ASCII)
    if ([IO.File]::Exists($sums)) {
        [IO.File]::Replace($stagedSums, $sums, [NullString]::Value)
    } else {
        [IO.File]::Move($stagedSums, $sums)
    }
    $zipDigest
} finally {
    if ($buildLock) { $buildLock.Dispose() }
    Pop-Location
    foreach ($name in $savedEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name])
    }
    if ((Split-Path -Parent (Resolve-Path -LiteralPath $stage).Path) -eq $work) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
