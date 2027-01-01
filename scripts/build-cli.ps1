# Builds the ultra-lightweight standalone BloodDesk CLI edition (no Win32 GUI or desktop viewer).
param(
    [string]$Out = "blooddesk-cli-windows-x86_64.exe"
)
$ErrorActionPreference = "Stop"

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$outAbs = if ([System.IO.Path]::IsPathRooted($Out)) { $Out } else { Join-Path $repo $Out }
$stage = Join-Path $env:TEMP ("blooddesk-cli-stage-" + [Guid]::NewGuid().ToString("N"))

try {
    New-Item -ItemType Directory -Force $stage | Out-Null
    Copy-Item (Join-Path $repo "src") (Join-Path $stage "src") -Recurse -Force
    Copy-Item (Join-Path $repo "native") (Join-Path $stage "native") -Recurse -Force
    New-Item -ItemType Directory -Force (Join-Path $stage "assets") | Out-Null
    Copy-Item (Join-Path $repo "assets\blooddesk.ico") (Join-Path $stage "assets\blooddesk.ico") -Force
    if (Test-Path (Join-Path $repo "package.lock")) {
        Copy-Item (Join-Path $repo "package.lock") (Join-Path $stage "package.lock") -Force
    }

    $pkg = Get-Content (Join-Path $repo "package.blood") -Raw
    $pkg = $pkg -replace '"native/gui_win32\.c",\s*"native/viewer_win32\.c"', '"native/cli_stubs.c"'
    $pkg = $pkg -replace '"dwmapi",\s*"shell32",\s*', ''
    $pkg = $pkg -replace ',\s*"winhttp"', ''
    $pkg = $pkg -replace '(?m)^\s*ld_flags:\s*\["-Wl,/SUBSYSTEM:WINDOWS"\]\s*$\r?\n', ''
    $pkg = $pkg -replace 'product: "BloodDesk"', 'product: "BloodDesk CLI"'
    Set-Content -Path (Join-Path $stage "package.blood") -Value $pkg -Encoding UTF8

    Push-Location $stage
    try {
        blood build --release --opt z --lto full -o $outAbs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }

    $sz = (Get-Item $outAbs).Length
    Write-Host ("OK: Built standalone BloodDesk CLI -> {0} ({1:N0} bytes / {2:N2} MiB)" -f $outAbs, $sz, ($sz / 1048576))
} finally {
    if (Test-Path $stage) {
        Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
    }
}
