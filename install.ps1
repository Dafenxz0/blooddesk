<#
.SYNOPSIS
    Installs BloodDesk CLI (ultra-light 1.25 MiB Windows binary) in one command.
.EXAMPLE
    irm https://raw.githubusercontent.com/Dafenxz0/blooddesk/main/install.ps1 | iex
.EXAMPLE
    $env:BLOODDESK_EDITION="full"; irm https://raw.githubusercontent.com/Dafenxz0/blooddesk/main/install.ps1 | iex
#>
param(
    [string]$Version = $env:BLOODDESK_VERSION,
    [string]$Channel = $env:BLOODDESK_CHANNEL,
    [string]$InstallDir = $env:BLOODDESK_DIR,
    [switch]$Full,
    [switch]$NoPath,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

if (-not $InstallDir) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\BloodDesk\bin"
}
$useFull = $Full -or ($env:BLOODDESK_EDITION -eq "full")

if ($Uninstall) {
    foreach ($name in @("blooddesk.exe", "blooddesk-cli.exe")) {
        $p = Join-Path $InstallDir $name
        if (Test-Path $p) { Remove-Item -Force $p }
    }
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($userPath) {
        $filtered = ($userPath -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ine $InstallDir.TrimEnd('\')) }) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $filtered, "User")
    }
    Write-Host "[blooddesk] Uninstalled from $InstallDir" -ForegroundColor DarkGray
    return
}

$arch = $env:PROCESSOR_ARCHITECTURE
if ($arch -and $arch -ne "AMD64" -and $arch -ne "x86_64") {
    throw "BloodDesk prebuilt Windows binaries currently target x86_64 (detected: $arch)."
}

if (-not $Channel) { $Channel = "stable" }
$Channel = $Channel.ToLowerInvariant()
if ($Channel -ne "stable" -and $Channel -ne "nightly") {
    throw "Invalid channel '$Channel' (expected 'stable' or 'nightly')."
}

$asset = if ($useFull) { "blooddesk-windows-x86_64.exe" } else { "blooddesk-cli-windows-x86_64.exe" }
$repo = "https://github.com/Dafenxz0/blooddesk"
$apiRepo = "https://api.github.com/repos/Dafenxz0/blooddesk"
if ($Version) {
    if ($Version -notmatch '^v?[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$') {
        throw "Invalid version '$Version' (expected semver like v1.2.3)."
    }
    $tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    $url = "$repo/releases/download/$tag/$asset"
    $sumsUrl = "$repo/releases/download/$tag/SHA256SUMS"
} elseif ($Channel -eq "nightly") {
    $rel = Invoke-RestMethod -UseBasicParsing -Uri "$apiRepo/releases?per_page=1" -Headers @{ "User-Agent" = "BloodDesk-Installer" }
    $tag = if ($rel -is [array]) { $rel[0].tag_name } else { $rel.tag_name }
    if (-not $tag -or $tag -notmatch '^v?[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$') {
        throw "Failed to resolve newest nightly release tag."
    }
    $url = "$repo/releases/download/$tag/$asset"
    $sumsUrl = "$repo/releases/download/$tag/SHA256SUMS"
} else {
    $url = "$repo/releases/latest/download/$asset"
    $sumsUrl = "$repo/releases/latest/download/SHA256SUMS"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$tmpFile = Join-Path $InstallDir ("." + $asset + ".tmp." + [Guid]::NewGuid().ToString("N"))
$sumsFile = Join-Path $InstallDir (".SHA256SUMS.tmp." + [Guid]::NewGuid().ToString("N"))

try {
    Write-Host "  Downloading BloodDesk ($asset, channel=$Channel)..." -ForegroundColor Red
    $dlOk = $false
    for ($try = 1; $try -le 3; $try++) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tmpFile
            $dlOk = $true
            break
        } catch {
            if ($try -eq 3) { throw }
            Start-Sleep -Seconds 2
        }
    }
    if (-not $dlOk) { throw "Download failed." }

    Write-Host "  Verifying SHA256SUMS..." -ForegroundColor DarkGray
    $sumsOk = $false
    for ($try = 1; $try -le 3; $try++) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $sumsUrl -OutFile $sumsFile
            $sumsOk = $true
            break
        } catch {
            if ($try -eq 3) { throw "Failed to download SHA256SUMS from $sumsUrl — aborting install." }
            Start-Sleep -Seconds 2
        }
    }
    if (-not $sumsOk) { throw "Failed to download SHA256SUMS — aborting install." }
    $expectedHash = $null
    foreach ($rawLine in (Get-Content -LiteralPath $sumsFile)) {
        $line = $rawLine.TrimEnd("`r").Trim()
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            if ($Matches[2].Trim() -eq $asset) {
                $expectedHash = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $expectedHash) {
        throw "No valid SHA-256 entry for '$asset' in SHA256SUMS — aborting install."
    }
    $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $tmpFile).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 mismatch for $asset (expected $expectedHash, got $actualHash) — aborting install."
    }
    Remove-Item -Force -LiteralPath $sumsFile -ErrorAction SilentlyContinue

    $fi = Get-Item $tmpFile
    if ($fi.Length -lt 102400) {
        throw "Downloaded file is unexpectedly small ($($fi.Length) bytes) — aborting."
    }
    $hdr = New-Object byte[] 2
    $fs = [System.IO.File]::OpenRead($tmpFile)
    try { $null = $fs.Read($hdr, 0, 2) } finally { $fs.Dispose() }
    if ($hdr[0] -ne 0x4D -or $hdr[1] -ne 0x5A) {
        throw "Downloaded file is not a valid Windows PE executable."
    }

    $primaryName = if ($useFull) { "blooddesk.exe" } else { "blooddesk-cli.exe" }
    $aliasName   = if ($useFull) { "blooddesk-cli.exe" } else { "blooddesk.exe" }
    $primaryPath = Join-Path $InstallDir $primaryName
    $aliasPath   = Join-Path $InstallDir $aliasName

    Move-Item -Force -Path $tmpFile -Destination $primaryPath
    if (Test-Path $aliasPath) { Remove-Item -Force $aliasPath }
    try {
        New-Item -ItemType HardLink -Path $aliasPath -Target $primaryPath -ErrorAction Stop | Out-Null
    } catch {
        Copy-Item -Force -Path $primaryPath -Destination $aliasPath
    }

    if (-not $NoPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @()
        if ($userPath) { $entries = $userPath -split ';' | Where-Object { $_ } }
        $already = $false
        foreach ($e in $entries) {
            if ($e.TrimEnd('\') -ieq $InstallDir.TrimEnd('\')) { $already = $true; break }
        }
        if (-not $already) {
            $newUserPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
            [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
        }
        if (($env:PATH -split ';' | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') }).Count -eq 0) {
            $env:PATH = "$InstallDir;$env:PATH"
        }
    }

    $mb = "{0:N2}" -f ($fi.Length / 1048576)
    Write-Host "  Installed -> $primaryPath ($mb MiB) + alias $aliasName" -ForegroundColor Green
    if (-not $useFull) {
        & $primaryPath
    } else {
        & $primaryPath info
    }
} finally {
    if (Test-Path $tmpFile) { Remove-Item -Force $tmpFile -ErrorAction SilentlyContinue }
    if (Test-Path $sumsFile) { Remove-Item -Force $sumsFile -ErrorAction SilentlyContinue }
}
