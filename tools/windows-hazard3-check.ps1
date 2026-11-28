param(
  [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{16}$')][string]$ChipId,
  [Parameter(Mandatory = $true)][ValidatePattern('^COM[0-9]+$')][string]$Port,
  [Parameter(Mandatory = $true)][string]$Reader,
  [switch]$EmptyCard
)

$ErrorActionPreference = 'Stop'
$provenance = Get-Content (Join-Path $PSScriptRoot 'BUILD-PROVENANCE.txt') -Raw
if ($provenance -notmatch '(?m)^cplc_source_id=0x([0-9A-F]{16})\r?$') { throw 'Missing CPLC source ID' }
$cplc = $Matches[1]
$hashKey = if ($EmptyCard) { 'empty_card_uf2_sha256' } else { 'firmware_build_uf2_sha256' }
if ($provenance -notmatch "(?m)^$hashKey=([0-9a-f]{64})\r?$") { throw 'Missing firmware checksum' }
$expectedHash = $Matches[1]
$imageName = if ($EmptyCard) { '*-empty-card.uf2' } else { 'pico2_choupi.uf2' }
$images = @(Get-ChildItem (Join-Path $PSScriptRoot 'firmware') -File -Filter $imageName)
if ($images.Count -ne 1) { throw 'Expected exactly one matching firmware file' }
$hash = (Get-FileHash $images[0].FullName -Algorithm SHA256).Hash
if ($hash -ne $expectedHash) { throw 'Firmware checksum mismatch' }
$gp = Join-Path $PSScriptRoot 'tools\gp.jar'
$run = Join-Path $PSScriptRoot ('results\hazard3_' + $ChipId + '_' + (Get-Date -Format 'yyyyMMdd_HHmmssfff'))
New-Item -ItemType Directory -Path $run -Force | Out-Null
$identity = Join-Path $run 'run-identity.txt'
@("chip_id=$ChipId", "serial_port=$Port", "reader=$Reader", "firmware_sha256=$hash", "cplc_source_id=$cplc") | Set-Content $identity

try {
  $serialLog = Join-Path $run 'serial.log'
  $serial = [System.IO.Ports.SerialPort]::new($Port, 115200)
  $serial.DtrEnable = $true
  try {
    $serial.Open()
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    while ([DateTime]::UtcNow -lt $deadline) {
      $serial.ReadExisting() | Out-File -FilePath $serialLog -Append -NoNewline -Encoding ascii
      Start-Sleep -Milliseconds 100
    }
  } finally {
    $serial.Dispose()
  }
  $output = Join-Path $run 'gp-apdu.txt'
  $errors = Join-Path $run 'gp-apdu.err.txt'
  $arguments = "-jar `"$gp`" --reader `"$Reader`" --apdu 00A4040008A00000015100000000 --apdu 80CA9F7F00 --debug"
  $process = Start-Process -FilePath 'java' -ArgumentList $arguments -NoNewWindow -PassThru -RedirectStandardOutput $output -RedirectStandardError $errors
  $null = $process.Handle
  if (-not $process.WaitForExit(20000)) {
    Stop-Process -Id $process.Id -ErrorAction SilentlyContinue
    throw 'GPPro timed out after 20 seconds'
  }
  if ($process.ExitCode -ne 0) { throw "GPPro exited with status $($process.ExitCode)" }

  $log = (Get-Content $output, $errors) -join "`n"
  $selectPattern = '(?m)^A>>.*00A40400 08 A000000151000000 00\nA<<.*6F0A8408A000000151000000 9000$'
  $cplcTail = $cplc.Substring(8) + '096E6311' + $cplc.Substring(0, 8)
  $cplcPattern = "(?m)^A<<.*9F7F2A[0-9A-F]{60}$cplcTail 9000$"
  if ($log -notmatch $selectPattern -or $log -notmatch $cplcPattern) { throw 'ISD SELECT or CPLC check failed' }
  $boot = Get-Content $serialLog
  if ($boot -notcontains 'TEST:PASS choupi_runtime' -or $boot -notcontains 'TEST:SUMMARY pass=1 fail=0' -or $boot -match '^(TEST:FAIL|FAULT)') {
    throw 'Serial runtime check failed'
  }
  'result=PASS' | Add-Content $identity
} catch {
  "result=FAIL error=$_" | Add-Content $identity
  throw
} finally {
  Compress-Archive -Path $run -DestinationPath ($run + '.zip')
  Write-Host "Return $run.zip"
}
