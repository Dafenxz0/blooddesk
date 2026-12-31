# Reproducible BloodDesk v1.3.0 Lossy 240 ms Intercontinental WAN + RAM Benchmark
# Runs live `blooddesk.exe host --fps 60` + real `BdkClient` (UDP + Cauchy GF(256) RS-FEC + X25519/AES-256-GCM E2EE)
# through a genuine 240 ms RTT + Gaussian jitter + real UDP datagram packet-loss proxy,
# and records real Windows Working Set (RSS) & Private bytes at Idle, Active Streaming, Post-Disconnect, and Native GUI Idle.

param(
    [int]$RttMs = 240,
    [int]$JitterMs = 10,
    [double]$LossPct = 1.5,
    [int]$DurationSec = 15,
    [int]$TargetFps = 60,
    [string]$Mode = "udp",
    [int]$Port = 21197
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "blooddesk.exe"
if (!(Test-Path $exe)) { throw "Missing $exe - build with 'blood build --release --opt z --lto thin -o blooddesk.exe' first." }

$javac = "C:\Users\Usuario\AppData\Local\Android\jdk-17\bin\javac.exe"
$java  = "C:\Users\Usuario\AppData\Local\Android\jdk-17\bin\java.exe"
if (!(Test-Path $javac)) { $javac = (Get-Command javac).Source; $java = (Get-Command java).Source }

$clsDir = Join-Path $root "android\build\selftest-wan"
New-Item -ItemType Directory -Force -Path $clsDir | Out-Null
$srcRoot = Join-Path $root "android\src\com\blooddesk\app"
& $javac -encoding UTF-8 --release 11 -d $clsDir "$srcRoot\BdkCrypto.java" "$srcRoot\BdkFec.java" "$srcRoot\BdkClient.java" "$srcRoot\PairingCodec.java" "$srcRoot\I18n.java" "$srcRoot\BdkSelfTest.java"
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

# IDs of a process started by this script and of everything it started, so other sessions and tunnels are left alone.
# Windows reuses IDs, so a child must not be older than the script's own process. Works after that process has ended too.
function Get-ProcessTree($Proc) {
    $since = $Proc.StartTime.AddSeconds(-1)
    $all = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, CreationDate | Where-Object { $_.CreationDate -ge $since })
    $ids = @([int]$Proc.Id)
    for ($i = 0; $i -lt $ids.Count; $i++) {
        $ids += @($all | Where-Object { $_.ParentProcessId -eq $ids[$i] -and $ids -notcontains $_.ProcessId } | ForEach-Object { [int]$_.ProcessId })
    }
    $ids
}

if (Get-Process blooddesk -ErrorAction SilentlyContinue) {
    throw "BloodDesk is already running. Close it first: this benchmark measures its own copy and does not stop yours."
}

$pin = "749281"
$env:BDK_PIN = $pin
$inv = [System.Globalization.CultureInfo]::InvariantCulture
$lossStr = $LossPct.ToString("0.0", $inv)
$hostProc = Start-Process -FilePath $exe -ArgumentList "host --port $Port --fps $TargetFps" -PassThru -WindowStyle Hidden
try {
    Start-Sleep -Milliseconds 1200
    $pIdle = Get-Process -Id $hostProc.Id
    $idleRssMb = [Math]::Round($pIdle.WorkingSet64 / 1MB, 2)
    $idlePrivMb = [Math]::Round($pIdle.PrivateMemorySize64 / 1MB, 2)

    $benchOut = Join-Path $clsDir "wan_out.txt"
    $benchErr = Join-Path $clsDir "wan_err.txt"
    $javaProc = Start-Process -FilePath $java -ArgumentList "-cp `"$clsDir`" com.blooddesk.app.BdkSelfTest --wan-bench 127.0.0.1 $Port $pin $RttMs $DurationSec $JitterMs $lossStr $Mode" -PassThru -WindowStyle Hidden -RedirectStandardOutput $benchOut -RedirectStandardError $benchErr
    $null = $javaProc.Handle

    Start-Sleep -Seconds 6
    $pActive = Get-Process -Id $hostProc.Id
    $activeRssMb = [Math]::Round($pActive.WorkingSet64 / 1MB, 2)
    $activePrivMb = [Math]::Round($pActive.PrivateMemorySize64 / 1MB, 2)

    $javaProc.WaitForExit()
    $outText = Get-Content $benchOut -Raw -ErrorAction SilentlyContinue
    $errText = Get-Content $benchErr -Raw -ErrorAction SilentlyContinue
    if ($javaProc.ExitCode -ne 0) {
        Write-Host $outText
        Write-Error "WAN bench failed (exit=$($javaProc.ExitCode)): $errText"
    }

    Start-Sleep -Milliseconds 2000
    $pAfter = Get-Process -Id $hostProc.Id
    $postRssMb = [Math]::Round($pAfter.WorkingSet64 / 1MB, 2)
    $postPrivMb = [Math]::Round($pAfter.PrivateMemorySize64 / 1MB, 2)

    Write-Host "=== BLOODDESK v1.3.0 REAL LOSSY WAN (${RttMs}ms RTT, +/-${JitterMs}ms jitter, ${lossStr}% loss) ==="
    Write-Host ($outText.Trim())
    Write-Host ([string]::Format($inv, "RAM_CLI|idle_rss_mb={0:F2}|idle_priv_mb={1:F2}|active_rss_mb={2:F2}|active_priv_mb={3:F2}|post_disconnect_rss_mb={4:F2}|post_disconnect_priv_mb={5:F2}", $idleRssMb, $idlePrivMb, $activeRssMb, $activePrivMb, $postRssMb, $postPrivMb))
} finally {
    if ($hostProc -and !$hostProc.HasExited) { Stop-Process -Id $hostProc.Id -Force -ErrorAction SilentlyContinue }
}

$guiProc = Start-Process -FilePath $exe -ArgumentList "ui" -PassThru
$null = $guiProc.Handle # keeps the ID from being reused
try {
    Start-Sleep -Seconds 3
    $guiAll = Get-Process -Id (Get-ProcessTree $guiProc) -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -eq "blooddesk" }
    foreach ($gp in $guiAll) {
        $role = if ($gp.Id -eq $guiProc.Id) { "gui" } else { "host_child" }
        Write-Host ([string]::Format($inv, "RAM_UI|role={0}|rss_mb={1:F2}|priv_mb={2:F2}", $role, ($gp.WorkingSet64 / 1MB), ($gp.PrivateMemorySize64 / 1MB)))
    }
} finally {
    Get-ProcessTree $guiProc | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }
}
