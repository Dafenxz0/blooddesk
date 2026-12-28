# Builds a signed, zipaligned, ultra-lightweight native BloodDesk Android APK (~160 KB with built-in QR scanner)
# Zero Gradle / AndroidX / Compose bloat — uses Android SDK build-tools + JDK 17 + QR-only ZXing classes directly.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }
$jdk = if ($env:JAVA_HOME -and (Test-Path "$env:JAVA_HOME\bin\javac.exe")) { $env:JAVA_HOME } else { "$env:LOCALAPPDATA\Android\jdk-17" }
$bt = Get-ChildItem "$sdk\build-tools" -Directory | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
$platformJar = Get-ChildItem "$sdk\platforms\*\android.jar" | Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
$zxingJar = Join-Path $root "libs\zxing-core-3.5.3.jar"

if (-not (Test-Path "$jdk\bin\javac.exe")) { throw "JDK javac.exe not found at $jdk" }
if (-not $bt -or -not $platformJar) { throw "Android SDK build-tools/platform not found under $sdk" }
if (-not (Test-Path $zxingJar)) { throw "Missing ZXing Core jar at $zxingJar" }

$env:JAVA_HOME = $jdk
$env:PATH = "$jdk\bin;$bt;$env:PATH"

$build = Join-Path $root "build"
$gen = Join-Path $build "gen"
$obj = Join-Path $build "obj"
$zxDir = Join-Path $build "zxing-qr"
$dex = Join-Path $build "dex"
Remove-Item $build -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $gen, $obj, $zxDir, $dex | Out-Null

# 1. Strip zxing-core-3.5.3.jar down to ONLY QR decode classes (keeps APK ultra-lightweight ~160 KB!)
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($zxingJar)
try {
    foreach ($entry in $zip.Entries) {
        $n = $entry.FullName
        if ($n -match '^com/google/zxing/([^/]+\.class|common/.*\.class|qrcode/(QRCodeReader.*\.class|decoder/.*\.class|detector/.*\.class))$') {
            $dest = Join-Path $zxDir ($n -replace '/', '\')
            New-Item -ItemType Directory -Force -Path (Split-Path $dest) | Out-Null
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $dest, $true)
        }
    }
} finally {
    $zip.Dispose()
}

# 2. Compile Android XML resources with aapt2
& "$bt\aapt2.exe" compile --dir (Join-Path $root "res") -o (Join-Path $build "res.zip")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 3. Link resources + AndroidManifest.xml -> unaligned APK + R.java
$unaligned = Join-Path $build "blooddesk-unaligned.apk"
& "$bt\aapt2.exe" link `
    -o $unaligned `
    -I $platformJar `
    --manifest (Join-Path $root "AndroidManifest.xml") `
    --java $gen `
    --min-sdk-version 24 `
    --target-sdk-version 34 `
    --auto-add-overlay `
    (Join-Path $build "res.zip")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 4. Compile pure-Java Android sources (including built-in Camera2 QrScanActivity)
$srcFiles = @(
    (Join-Path $root "src\com\blooddesk\app\I18n.java"),
    (Join-Path $root "src\com\blooddesk\app\UiPrefs.java"),
    (Join-Path $root "src\com\blooddesk\app\PairingCodec.java"),
    (Join-Path $root "src\com\blooddesk\app\DeviceStore.java"),
    (Join-Path $root "src\com\blooddesk\app\BdkCrypto.java"),
    (Join-Path $root "src\com\blooddesk\app\BdkFec.java"),
    (Join-Path $root "src\com\blooddesk\app\BdkClient.java"),
    (Join-Path $root "src\com\blooddesk\app\RemoteSurfaceView.java"),
    (Join-Path $root "src\com\blooddesk\app\RadialMenuView.java"),
    (Join-Path $root "src\com\blooddesk\app\GamePadOverlayView.java"),
    (Join-Path $root "src\com\blooddesk\app\QrScanActivity.java"),
    (Join-Path $root "src\com\blooddesk\app\MainActivity.java"),
    (Join-Path $gen "com\blooddesk\app\R.java")
)
$cp = "$platformJar;$zxDir"
& "$jdk\bin\javac.exe" -encoding UTF-8 --release 11 -classpath $cp -d $obj @srcFiles
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 5. Pack app + QR-only ZXing classes into one jar and dex with d8 (min-api 24)
$allJar = Join-Path $build "all-classes.jar"
& "$jdk\bin\jar.exe" cf $allJar -C $obj . -C $zxDir .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& "$bt\d8.bat" --min-api 24 --lib $platformJar --output $dex $allJar
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 6. Pack classes.dex into APK
Push-Location $dex
& "$jdk\bin\jar.exe" uf $unaligned "classes.dex"
Pop-Location
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 7. Zipalign on 4-byte boundaries
$aligned = Join-Path $build "blooddesk-aligned.apk"
& "$bt\zipalign.exe" -f 4 $unaligned $aligned
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 8. Sign with deterministic local debug keystore (auto-generated outside git)
$ksDir = "$env:USERPROFILE\.android"
New-Item -ItemType Directory -Force -Path $ksDir | Out-Null
$ks = Join-Path $ksDir "blooddesk-debug.keystore"
if (-not (Test-Path $ks)) {
    & "$jdk\bin\keytool.exe" -genkeypair -v -keystore $ks -storepass android -alias blooddesk -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=BloodDesk,O=BloodDesk,C=US"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$outApk = Join-Path $build "blooddesk-android.apk"
& "$bt\apksigner.bat" sign --ks $ks --ks-pass pass:android --ks-key-alias blooddesk --key-pass pass:android --out $outApk $aligned
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& "$bt\apksigner.bat" verify --verbose $outApk
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$fi = Get-Item $outApk
Write-Output ("OK: Built signed native APK -> {0} ({1:N0} bytes / {2:N1} KB)" -f $fi.FullName, $fi.Length, ($fi.Length / 1024))
