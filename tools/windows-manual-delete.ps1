# Place this file in the extracted 6ca9856b final-test folder.
param(
  [string]$Reader = 'Pico2 JCVM CCID 0',
  [ValidatePattern('^[0-9A-Fa-f]{16}$')][string]$ChipId = '4CDA5BC1B136E46A'
)
$ErrorActionPreference = 'Stop'
$gp = Join-Path $PSScriptRoot 'tools\gp.jar'
$cap = Join-Path $PSScriptRoot 'applet.cap'
$provenance = Get-Content (Join-Path $PSScriptRoot 'BUILD-PROVENANCE.txt') -Raw
if ($Reader.Contains('"')) { throw 'Reader name contains a quote' }
foreach ($fixture in @(@{Path=$gp; Key='gppro_sha256'}, @{Path=$cap; Key='jcalgtest_cap_sha256'})) {
  if ($provenance -notmatch "(?m)^$($fixture.Key)=([0-9a-f]{64})\r?$" -or
      (Get-FileHash -LiteralPath $fixture.Path -Algorithm SHA256).Hash -ne $Matches[1]) {
    throw "Missing or mismatched packaged input: $($fixture.Path)"
  }
}
$devices = @(Get-CimInstance Win32_PnPEntity | Where-Object {
  $_.PNPDeviceID -match '^USB\\VID_2E8A&PID_0009\\[0-9A-F]{16}$'
})
if ($devices.Count -ne 1 -or $devices[0].PNPDeviceID -notlike "*\$ChipId") {
  throw "Attach only the intended Pico 2 ($ChipId)"
}
$active = Get-CimInstance Win32_Process | Where-Object {
  ($_.Name -eq 'java.exe' -and $_.CommandLine -match 'AlgTestJClient') -or
  ($_.Name -in @('powershell.exe','pwsh.exe') -and $_.CommandLine -match '\brun-test\.ps1\b')
}
if ($active) { throw 'Wait for the JCAlgTest client and campaign runner to exit before using the reader' }

$java = (Get-Command java -CommandType Application | Select-Object -First 1).Source
$run = Join-Path $PSScriptRoot ('results\manual-delete_' + (Get-Date -Format 'yyyyMMdd_HHmmssfff'))
New-Item -ItemType Directory -Path $run | Out-Null
$result = Join-Path $run 'delete-result.txt'
@("chip_id=$ChipId", "reader=$Reader") | Set-Content $result

function Invoke-Gp([string]$Name, [string]$Arguments) {
  $stdout = Join-Path $run "$Name.txt"
  $stderr = Join-Path $run "$Name.err.txt"
  $process = Start-Process -FilePath $java -ArgumentList "-jar `"$gp`" --reader `"$Reader`" $Arguments" -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  try {
    $null = $process.Handle
    if (-not $process.WaitForExit(20000)) {
      Stop-Process -Id $process.Id -ErrorAction SilentlyContinue
      $null = $process.WaitForExit(2000)
      return 124
    }
    return $process.ExitCode
  } finally {
    $process.Dispose()
  }
}

function Read-Health([string]$Name) {
  if ((Invoke-Gp $Name '--debug --apdu 00A4040008A000000151000000 --apdu 80CA9F7F00 --apdu 80CADF7E00') -ne 0) {
    throw "Could not read CPLC and DF7E. See $Name logs"
  }
  $log = Get-Content -LiteralPath (Join-Path $run "$Name.txt") -Raw
  if ($log -notmatch '9F7F2A[0-9A-F]{60}9EB6E75C096E63116CA9856B 9000') {
    throw 'Card CPLC does not identify the expected 6ca9856b firmware'
  }
  if ($log -notmatch 'DF7E26(02[0-9A-F]{74}) 9000') { throw 'Missing DF7E v2 response' }
  $v = $Matches[1]
  [pscustomobject]@{
    Boot = [Convert]::ToUInt32($v.Substring(4, 8), 16)
    Errors = [Convert]::ToUInt32($v.Substring(52, 8), 16)
  }
}

try {
  $before = Read-Health 'health-before'
  "before_boot=$($before.Boot) before_errors=$($before.Errors)" | Add-Content $result
  if ($before.Boot -ne 1 -or $before.Errors -ne 14) {
    throw 'DF7E differs from the interrupted campaign baseline (boot 1, errors 14)'
  }
  if ((Invoke-Gp 'registry-before' '--list') -ne 0) { throw 'Could not list registry before DELETE' }
  $registry = Get-Content -LiteralPath (Join-Path $run 'registry-before.txt')
  if (-not ($registry -match '^APP: 4A43416C675465737431 \(SELECTABLE\)') -or
      -not ($registry -match '^PKG: 4A43416C6754657374(?:\s|$)')) {
    throw 'Expected JCAlgTest package and selectable applet are absent'
  }

  $clock = [Diagnostics.Stopwatch]::StartNew()
  $rc = Invoke-Gp 'uninstall' "--debug --uninstall `"$cap`""
  $clock.Stop()
  $seconds = $clock.Elapsed.TotalSeconds.ToString('F3', [Globalization.CultureInfo]::InvariantCulture)
  "uninstall_exit_code=$rc", "uninstall_seconds=$seconds" | Add-Content $result

  $registryRc = Invoke-Gp 'registry-after' '--list'
  $after = Read-Health 'health-after'
  "after_boot=$($after.Boot) after_errors=$($after.Errors)" | Add-Content $result
  $registry = Get-Content -LiteralPath (Join-Path $run 'registry-after.txt')
  $delete = Get-Content -LiteralPath (Join-Path $run 'uninstall.txt') -Raw
  if ($rc -ne 0 -or $clock.Elapsed.TotalSeconds -ge 10 -or
      $delete -notmatch '(?m)^A>>.*84E4[^\r\n]*\r?\nA<<[^\r\n]* 9000\r?$') {
    throw 'DELETE did not return 9000 within the 10-second limit'
  }
  if ($registryRc -ne 0 -or -not ($registry -match '^ISD: A000000151000000') -or
      ($registry -match '^(APP|PKG):')) { throw 'Registry is not ISD-only after DELETE' }
  if ($after.Boot -ne $before.Boot -or $after.Errors -ne $before.Errors) {
    throw 'DF7E differs from the interrupted campaign baseline (boot 1, errors 14)'
  }
  'result=PASS' | Add-Content $result
  Write-Host "DELETE PASS in $seconds seconds"
} catch {
  "result=FAIL error=$_" | Add-Content $result
  throw
} finally {
  Compress-Archive -LiteralPath $run -DestinationPath "$run.zip"
  Write-Host "Return $run.zip with the partial campaign results."
}
