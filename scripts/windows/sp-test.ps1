<#
  Service principal authentication test, on the VM, against the CA that docs-test.ps1 set up
  ("SECOTRON Root CA R1"). Files in -Root (from scripts/azure/sp-test.sh, throwaway app
  registration deleted after the run): sp.pfx, sp-pfx-password.txt, sp-secret.txt.
  Each case rewrites config.json, restarts certsvc and has the CA publish a CRL, which is a
  real Key Vault signature through the provider.
#>
param(
  [Parameter(Mandatory)][string]$Root,
  [Parameter(Mandatory)][string]$TenantId,
  [Parameter(Mandatory)][string]$ClientId
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$CaName = 'SECOTRON Root CA R1'
$cfgPath = "$env:ProgramData\SECOTRON\AKV-KSP\config.json"
$cli = "$env:ProgramFiles\SECOTRON\AKV-KSP\secotron-akv-ksp.exe"
$script:Pass = 0; $script:Fail = 0

function Say([string]$Message) {
  Write-Output $Message
  if (-not $env:AKVKSP_PROGRESS_URL) { return }
  try {
    if (-not $script:ProgressHeaders) {
      $tok = (Invoke-RestMethod -Headers @{ Metadata = 'true' } -Uri 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F').access_token
      $script:ProgressHeaders = @{ Authorization = "Bearer $tok"; 'x-ms-version' = '2022-11-02' }
    }
    $line = '{0} {1}{2}' -f (Get-Date -Format 'HH:mm:ss'), $Message, "`n"
    [void](Invoke-RestMethod -Method Put -Headers $script:ProgressHeaders -Uri "$($env:AKVKSP_PROGRESS_URL)?comp=appendblock" `
      -Body ([Text.Encoding]::UTF8.GetBytes($line)) -TimeoutSec 15)
  } catch { }
}
function Step([string]$StepTitle, [scriptblock]$StepBody) {
  Say "--- $StepTitle"
  try { & $StepBody; $script:Pass++; Say "PASS $StepTitle" }
  catch { $script:Fail++; Say "FAIL $StepTitle :: $($_.Exception.Message)" }
}
function Assert($Condition, [string]$Message) { if (-not $Condition) { throw $Message } }

$original = Get-Content $cfgPath -Raw
$keyUri = (ConvertFrom-Json $original).keys.$CaName
Assert $keyUri "config.json has no key '$CaName' (run the docs suite first)"

function Use-Auth($Auth) {
  $cfg = [ordered]@{ keys = [ordered]@{ $CaName = $keyUri }; auth = $Auth }
  $cfg | ConvertTo-Json -Depth 5 | Set-Content $cfgPath -Encoding UTF8
  # certsvc may refuse to start when the CA key is unusable; the caller checks the result.
  try { Restart-Service certsvc -Force -ErrorAction Stop } catch { Say "    certsvc: $($_.Exception.Message)" }
  Start-Sleep -Seconds 4
}
# certutil -crl makes certsvc sign a new CRL with the CA key; returns events since $since.
function Publish-Crl([datetime]$Since = (Get-Date).AddSeconds(-1)) {
  $since = $Since
  $out = certutil -crl 2>&1 | Out-String
  $code = $LASTEXITCODE
  Start-Sleep -Seconds 2
  $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; StartTime = $since } -ErrorAction SilentlyContinue)
  foreach ($e in $events) { Say ("    event {0}: {1}" -f $e.Id, (($e.Message -replace '\s+', ' ').Trim())) }
  [pscustomobject]@{ ExitCode = $code; Output = $out; Ids = @($events | ForEach-Object Id) }
}

$thumb = $null
Step 'Import the certificate into LocalMachine\My (CNG, non-exportable) as TROUBLESHOOTING / TECHNICAL describe' {
  $pw = (Get-Content "$Root\sp-pfx-password.txt" -Raw).Trim()
  $out = certutil -f -p $pw -csp 'Microsoft Software Key Storage Provider' -importPFX My "$Root\sp.pfx" NoExport 2>&1 | Out-String
  Assert ($LASTEXITCODE -eq 0) "certutil -importPFX: $out"
  $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$Root\sp.pfx", $pw
  $script:thumb = $c.Thumbprint
  Assert (Test-Path "Cert:\LocalMachine\My\$($c.Thumbprint)") 'certificate not in LocalMachine\My'
  Say "    thumbprint $($c.Thumbprint)"
}

Step 'Service principal with certificate: the CA signs a CRL' {
  Use-Auth ([ordered]@{ method = 'service_principal'; tenant_id = $TenantId; client_id = $ClientId; certificate_thumbprint = $script:thumb })
  $r = Publish-Crl
  Assert ($r.ExitCode -eq 0) "certutil -crl failed: $($r.Output.Trim())"
  Assert (-not ($r.Ids | Where-Object { $_ -in 101, 300, 400 })) "error events: $($r.Ids -join ',')"
}

Step 'Thumbprint with spaces (as copied from certlm.msc) works too' {
  $spaced = ($script:thumb -split '(..)' | Where-Object { $_ }) -join ' '
  Use-Auth ([ordered]@{ method = 'service_principal'; tenant_id = $TenantId; client_id = $ClientId; certificate_thumbprint = $spaced })
  $r = Publish-Crl
  Assert ($r.ExitCode -eq 0) "certutil -crl failed: $($r.Output.Trim())"
}

Step 'protect-secret: DPAPI-encrypts the client secret read from stdin' {
  $secret = (Get-Content "$Root\sp-secret.txt" -Raw).Trim()
  $ErrorActionPreference = 'Continue'
  $script:protected = ($secret | & $cli protect-secret 2>$null | Out-String).Trim()
  $ErrorActionPreference = 'Stop'
  Assert ($LASTEXITCODE -eq 0) "protect-secret exit $LASTEXITCODE"
  Assert ($script:protected.Length -gt 100 -and $script:protected -notmatch [regex]::Escape($secret)) 'output does not look like a DPAPI blob'
}

Step 'Service principal with DPAPI-protected secret: the CA signs a CRL' {
  Use-Auth ([ordered]@{ method = 'service_principal'; tenant_id = $TenantId; client_id = $ClientId; client_secret_dpapi = $script:protected })
  $r = Publish-Crl
  Assert ($r.ExitCode -eq 0) "certutil -crl failed: $($r.Output.Trim())"
  Assert (-not ($r.Ids | Where-Object { $_ -in 101, 300, 400 })) "error events: $($r.Ids -join ',')"
}

Step 'Negative: unknown certificate thumbprint -> event 101, signing refused' {
  $t0 = (Get-Date).AddSeconds(-1)
  Use-Auth ([ordered]@{ method = 'service_principal'; tenant_id = $TenantId; client_id = $ClientId; certificate_thumbprint = ('AB' * 20) })
  $r = Publish-Crl $t0
  Assert ($r.ExitCode -ne 0) 'certutil -crl unexpectedly succeeded'
  Assert ($r.Ids -contains 101) "no event 101 (got: $($r.Ids -join ','))"
}

Step 'Negative: wrong client secret -> event 300 with the AADSTS code, secret not logged' {
  $ErrorActionPreference = 'Continue'
  $bad = ('not-the-secret' | & $cli protect-secret 2>$null | Out-String).Trim()
  $ErrorActionPreference = 'Stop'
  $since = (Get-Date).AddSeconds(-1)
  Use-Auth ([ordered]@{ method = 'service_principal'; tenant_id = $TenantId; client_id = $ClientId; client_secret_dpapi = $bad })
  $r = Publish-Crl $since
  Assert ($r.ExitCode -ne 0) 'certutil -crl unexpectedly succeeded'
  $msgs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; StartTime = $since } -ErrorAction SilentlyContinue | ForEach-Object Message) -join "`n"
  Assert ($msgs -match 'AADSTS') 'no AADSTS code in the events'
  Assert ($msgs -notmatch 'not-the-secret') 'the secret appears in the event log'
}

# Back to the managed identity configuration, remove the test certificate.
Set-Content $cfgPath -Value $original -Encoding UTF8
Restart-Service certsvc -Force
if ($script:thumb) { Remove-Item "Cert:\LocalMachine\My\$($script:thumb)" -DeleteKey -ErrorAction SilentlyContinue }
Remove-Item "$Root\sp.pfx", "$Root\sp-pfx-password.txt", "$Root\sp-secret.txt" -ErrorAction SilentlyContinue

Say ("{0} steps, {1} passed, {2} failed" -f ($script:Pass + $script:Fail), $script:Pass, $script:Fail)
if ($script:Fail -eq 0) { Say 'AKVKSP-RESULT: PASS'; exit 0 } else { Say 'AKVKSP-RESULT: FAIL'; exit 1 }
