# Capture a diagnostic image. -Flash verifies and flashes the packaged UF2 first.
param(
  [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{16}$')][string]$ChipId,
  [ValidatePattern('^COM[0-9]+$')][string]$Port,
  [string]$Reader = 'Pico2 JCVM CCID 0',
  [switch]$Flash
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$provenance = Get-Content (Join-Path $root 'BUILD-PROVENANCE.txt') -Raw
if ($provenance -notmatch '(?m)^empty_card_uf2_sha256=([0-9a-f]{64})\r?$') {
  throw 'Missing empty-card UF2 checksum'
}
$hash = $Matches[1]
$image = Join-Path $root 'firmware\select-trace-empty-card.uf2'
if ((Get-FileHash $image -Algorithm SHA256).Hash -ne $hash) { throw 'UF2 checksum mismatch' }
if ($Flash) {
  [void](Read-Host 'Unplug the Pico, reconnect it while holding BOOTSEL, then press Enter. Flashing clears card data')
  $volumes = @(Get-Volume | Where-Object FileSystemLabel -eq 'rp2350')
  if ($volumes.Count -ne 1 -or -not $volumes[0].DriveLetter) {
    throw 'Connect exactly one Pico 2 with a mounted RP2350 BOOTSEL drive'
  }
  Copy-Item -LiteralPath $image -Destination ($volumes[0].DriveLetter + ':\')
  Write-Host "Copied diagnostic UF2 SHA-256 $hash"
}
$deadline = (Get-Date).AddSeconds(60)
do {
  $pnp = @(Get-CimInstance Win32_PnPEntity | Where-Object {
    $_.PNPDeviceID -match '^USB\\VID_2E8A&PID_0009(?:\\|&)'
  })
  $devices = @($pnp | Where-Object { $_.PNPDeviceID -match '^USB\\VID_2E8A&PID_0009\\[0-9A-F]{16}$' })
  if ($devices.Count -gt 1 -or ($devices.Count -eq 1 -and $devices[0].PNPDeviceID -notlike "*\$ChipId")) {
    throw "Attach only the intended Pico 2 ($ChipId)"
  }
  $ports = @($pnp | ForEach-Object {
    if ($_.Name -match '\((COM[0-9]+)\)$') { $Matches[1] }
  } | Select-Object -Unique)
  if ($devices.Count -eq 1 -and $ports.Count -eq 1) { break }
  Start-Sleep -Milliseconds 500
} while ($Flash -and (Get-Date) -lt $deadline)
if ($devices.Count -ne 1 -or $ports.Count -ne 1) { throw "Pico $ChipId or its unique COM port did not enumerate" }
if ($Port -and $Port -ne $ports[0]) { throw "Pico COM port is $($ports[0]), not $Port" }
$Port = $ports[0]

$run = Join-Path $root ('results\select-trace_' + $ChipId + '_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
New-Item -ItemType Directory -Path $run -Force | Out-Null
$identity = Join-Path $run 'run-identity.txt'
@("chip_id=$ChipId", "serial_port=$Port", "reader=$Reader", "firmware_sha256=$hash") | Set-Content $identity

$serial = [System.IO.Ports.SerialPort]::new($Port, 115200)
$serial.DtrEnable = $true
$log = $null
try {
  $log = [System.IO.StreamWriter]::new((Join-Path $run 'serial.log'), $false)
  $log.AutoFlush = $true
  $serial.Open()

  function Drain-Serial {
    $log.Write($serial.ReadExisting())
  }

  function Invoke-Setup([string]$Name, [string]$Arguments) {
    $gp = Join-Path $root 'tools\gp.jar'
    $process = Start-Process -FilePath 'java' -ArgumentList "-jar `"$gp`" --reader `"$Reader`" --debug $Arguments" -NoNewWindow -PassThru -RedirectStandardOutput (Join-Path $run "$Name.txt") -RedirectStandardError (Join-Path $run "$Name.err.txt")
    $null = $process.Handle
    $deadline = [DateTime]::UtcNow.AddSeconds(90)
    try {
      while (-not $process.WaitForExit(50)) {
        Drain-Serial
        if ([DateTime]::UtcNow -ge $deadline) { throw "$Name timed out" }
      }
      Drain-Serial
      if ($process.ExitCode -ne 0) { throw "$Name exited $($process.ExitCode)" }
    } finally {
      if (-not $process.HasExited) { Stop-Process -Id $process.Id -ErrorAction SilentlyContinue }
      $process.Dispose()
    }
  }

  Invoke-Setup 'gp-trace-check' '--apdu 00A4040008A000000151000000'
  $serialLog = Join-Path $run 'serial.log'
  $selectPattern = '^CHOUPI:SELECT_TRACE apdu=.* sw=9000 .* aid=A000000151000000$'
  $traceDeadline = (Get-Date).AddSeconds(3)
  do {
    Start-Sleep -Milliseconds 100
    Drain-Serial
    $hasTrace = Select-String -Path $serialLog -Pattern $selectPattern -Quiet
  } until ($hasTrace -or (Get-Date) -ge $traceDeadline)
  if (-not $hasTrace) { throw 'No diagnostic ISD SELECT trace. Verify the diagnostic image booted' }

  $cap = Join-Path $root 'applet-jc32.cap'
  Invoke-Setup 'gp-list-before' '--list'
  Invoke-Setup 'gp-install' "--install `"$cap`""
  Invoke-Setup 'gp-list-after' '--list'
  if (-not (Select-String -Path (Join-Path $run 'gp-list-after.txt') -Pattern '^APP: 4A43416C675465737431 \(SELECTABLE\)' -Quiet)) {
    throw 'The pinned JCAlgTest applet is missing or not selectable'
  }
  Invoke-Setup 'gp-health' '--apdu 00A4040008A000000151000000 --apdu 80CA9F7F00 --apdu 80CADF7E00'
  Start-Sleep -Milliseconds 500
  Drain-Serial
  if (Select-String -Path $serialLog -Pattern '^(CHOUPI:SELECT_TRACE dropped=|TEST:FAIL|FAULT)' -Quiet) {
    throw 'The serial trace contains dropped records or a firmware failure'
  }
  if (-not (Select-String -Path (Join-Path $run 'gp-health.txt') -Pattern 'DF7E26[0-9A-F]{76} 9000' -Quiet)) {
    throw 'No DF7E health reply was captured'
  }
  'capture=complete' | Add-Content $identity
} catch {
  "capture=failed error=$_" | Add-Content $identity
  throw
} finally {
  $serial.Dispose()
  if ($log) { $log.Dispose() }
  Compress-Archive -Path $run -DestinationPath ($run + '.zip')
  Write-Host "Return $run.zip"
}
