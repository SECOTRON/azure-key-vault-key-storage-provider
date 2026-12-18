<#
  Runs on the VM via 'az vm run-command'. Downloads the test package from blob storage with
  the VM's managed identity (no keys or SAS tokens), runs integration.ps1, uploads the full
  log, and prints a short summary. run-command truncates output to ~4 KB, hence the log blob.
#>
param(
  [Parameter(Mandatory)][string]$StorageAccount,
  [Parameter(Mandatory)][string]$Container,
  [Parameter(Mandatory)][string]$Blob,
  [Parameter(Mandatory)][string]$ResultBlob,
  [string]$ProgressBlob = '',
  [string]$CaKey = 'StdRsa',
  [string]$SkipCa = '0',
  [string]$ResetCa = '0',
  [string]$Suite = 'integration',   # or 'docs' (README / TROUBLESHOOTING commands, docs-test.ps1)
  [string]$VaultName = '',
  [string]$KeyVersion = '',
  [string]$TenantId = '',
  [string]$ClientId = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$work = 'C:\akvksp'
New-Item -ItemType Directory -Force $work, "$work\logs" | Out-Null

$tokenUri = 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F'
$token = (Invoke-RestMethod -Headers @{ Metadata = 'true' } -Uri $tokenUri).access_token
$headers = @{ Authorization = "Bearer $token"; 'x-ms-version' = '2022-11-02' }
$base = "https://$StorageAccount.blob.core.windows.net/$Container"

# Live progress: an append blob the workstation tails. Best effort, never fatal.
function Say([string]$Message) {
  Write-Output $Message
  if (-not $ProgressBlob) { return }
  try {
    $line = '{0} {1}{2}' -f (Get-Date -Format 'HH:mm:ss'), $Message, "`n"
    [void](Invoke-RestMethod -Method Put -Headers $headers -Uri "$base/${ProgressBlob}?comp=appendblock" -Body ([Text.Encoding]::UTF8.GetBytes($line)) -TimeoutSec 15)
  } catch { }
}
if ($ProgressBlob) {
  try {
    $create = $headers + @{ 'x-ms-blob-type' = 'AppendBlob' }
    [void](Invoke-RestMethod -Method Put -Headers $create -Uri "$base/$ProgressBlob" -Body '' -TimeoutSec 15)
    $env:AKVKSP_PROGRESS_URL = "$base/$ProgressBlob"
  } catch { Write-Output "progress blob unavailable: $($_.Exception.Message)" }
}

Say "VM: downloading package $Blob"
Invoke-WebRequest -UseBasicParsing -Headers $headers -Uri "$base/$Blob" -OutFile "$work\pkg.zip"
Remove-Item "$work\pkg" -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive "$work\pkg.zip" "$work\pkg" -Force

Say 'VM: package extracted, starting tests'
$log = "$work\logs\run.log"
if ($Suite -eq 'sp') {
  $testArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$work\pkg\sp-test.ps1", '-Root', "$work\pkg", '-TenantId', $TenantId, '-ClientId', $ClientId)
} elseif ($Suite -eq 'docs') {
  $testArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$work\pkg\docs-test.ps1", '-Root', "$work\pkg", '-VaultName', $VaultName, '-KeyVersion', $KeyVersion)
} else {
  $testArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$work\pkg\integration.ps1", '-Root', "$work\pkg", '-CaKey', $CaKey)
  if ($SkipCa -eq '1') { $testArgs += '-SkipCa' }
  if ($ResetCa -eq '1') { $testArgs += '-ResetCa' }
}

# A child process, so integration.ps1's exit code cannot end this script before the upload.
$old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
& powershell.exe @testArgs 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $log | Out-Null
$ErrorActionPreference = $old

$put = $headers + @{ 'x-ms-blob-type' = 'BlockBlob' }
Invoke-RestMethod -Method Put -Headers $put -Uri "$base/$ResultBlob" -InFile $log | Out-Null

Write-Output "full log: $base/$ResultBlob"
Get-Content $log | Where-Object { $_ -match '^(PASS|FAIL|\d+ steps|AKVKSP-RESULT)' }
if (-not (Select-String -Path $log -Pattern '^AKVKSP-RESULT: PASS' -Quiet)) {
  Write-Output '--- last lines of the log ---'
  Get-Content $log -Tail 15 | ForEach-Object { if ($_.Length -gt 300) { $_.Substring(0, 300) } else { $_ } }
}
