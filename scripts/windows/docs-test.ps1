<#
  Documentation test, on the VM: runs the PowerShell blocks of docs/get-started/quickstart.md and
  docs/operations/troubleshooting.md (packaged flat as quickstart.md, troubleshooting.md) exactly as written, with only placeholders replaced, and checks the
  results. Run by bootstrap.ps1 when the suite is "docs"; scripts/azure/docs-test.sh runs the
  Azure CLI blocks on the workstation first (key, role assignment).
#>
param(
  [Parameter(Mandatory)][string]$Root,
  [Parameter(Mandatory)][string]$VaultName,   # replaces kv-pki / <vault>
  [Parameter(Mandatory)][string]$KeyVersion   # replaces <version>
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Provider = 'SECOTRON Azure Key Vault Key Storage Provider'
$CaName = 'SECOTRON Root CA R1'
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

# Fenced code blocks of one language, in document order, with the heading they sit under.
function Get-DocBlocks([string]$File, [string]$Lang) {
  $text = [IO.File]::ReadAllText($File)
  $heading = ''
  $blocks = @()
  $inBlock = $false; $buf = @(); $blockLang = ''
  foreach ($line in ($text -split "`r?`n")) {
    if (-not $inBlock -and $line -match '^#{1,6}\s+(.*)$') { $heading = $Matches[1] }
    if ($line -match '^```(\S*)\s*$') {
      if ($inBlock) {
        if ($blockLang -eq $Lang) { $blocks += [pscustomobject]@{ Heading = $heading; Code = ($buf -join "`n") } }
        $inBlock = $false; $buf = @()
      } else { $inBlock = $true; $blockLang = $Matches[1] }
      continue
    }
    if ($inBlock) { $buf += $line }
  }
  $blocks
}

$subst = [ordered]@{
  'kv-pki'                         = $VaultName
  '<vault>'                        = $VaultName
  '<version>'                      = $KeyVersion
  '<issued.cer>'                   = "$env:ProgramData\akvksp\docs-ca.cer"
}
function Expand([string]$Code) { foreach ($k in $subst.Keys) { $Code = $Code.Replace($k, $subst[$k]) }; $Code }

# Runs one documentation block in this session (so `secotron-akv-ksp` resolves via PATH) and
# returns its output; a terminating error fails the step.
function Invoke-Doc([string]$Code) {
  $code = Expand $Code
  if ($PSVersionTable.PSVersion.Major -lt 7) { $code = $code.Replace(' -NoProxy', '') }   # as the doc says
  Say ('    > ' + (($code -split "`n") -join "`n    > ")) | Out-Host
  $global:LASTEXITCODE = 0
  $out = & ([scriptblock]::Create($code)) 2>&1 | Out-String -Width 220
  foreach ($l in ($out -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 25)) { Say "    | $l" | Out-Host }
  [pscustomobject]@{ Output = $out; ExitCode = $global:LASTEXITCODE }
}

$readme = Get-DocBlocks "$Root\quickstart.md" 'powershell'
$readmeJson = Get-DocBlocks "$Root\quickstart.md" 'json'
$trouble = Get-DocBlocks "$Root\troubleshooting.md" 'powershell'
Say "quick start: $($readme.Count) PowerShell blocks, troubleshooting: $($trouble.Count)"

. "$Root\msi.ps1"
Step 'Clean start: remove any test CA, install the provider (MSI when the package has one)' {
  try { Uninstall-AdcsCertificationAuthority -Force -ErrorAction Stop | Out-Null } catch { }
  Get-Service CertSvc -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running' | Stop-Service -Force
  $dir = $script:KspInstallDir
  $msi = @(Get-KspMsi $Root) | Select-Object -Last 1
  $logDir = Join-Path (Split-Path $Root -Parent) 'logs'
  New-Item -ItemType Directory -Force $logDir | Out-Null
  if ($msi) {
    Uninstall-KspMsi $logDir
    try { & "$Root\secotron-akv-ksp.exe" uninstall 2>$null | Out-Null } catch { }   # a copied install from an earlier run
    Remove-Item "$env:windir\System32\secotron_akv_ksp.dll" -Force -ErrorAction SilentlyContinue
    $rc = Install-KspMsi $msi.FullName $logDir
    Say "    installed $($msi.Name) (msiexec $rc)"
    if (-not (Test-Path "$dir\secotron-akv-ksp.exe")) { throw 'the MSI did not install the CLI' }
  } else {
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item "$Root\secotron_akv_ksp.dll" "$env:windir\System32\" -Force
    Copy-Item "$Root\secotron-akv-ksp.exe" $dir -Force
    & "$dir\secotron-akv-ksp.exe" install | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "install exit $LASTEXITCODE" }
  }
  if ($env:Path -notlike "*$dir*") { $env:Path += ";$dir" }
}

Step 'Quick start step 3: configure writes config.json exactly as documented' {
  $json = ($readmeJson | Select-Object -First 1).Code
  $json = (($json -split "`n") | Where-Object { $_ -notmatch '^\s*//' }) -join "`n"
  $cfgDir = "$env:ProgramData\SECOTRON\AKV-KSP"
  # The quick start locks the folder down before writing the config; run that block as written.
  $lock = $readme | Where-Object { $_.Code -match 'icacls' } | Select-Object -First 1
  if ($lock) {
    $r = Invoke-Doc $lock.Code
    if ($r.ExitCode -ne 0) { throw "quick start folder lock block exit $($r.ExitCode)" }
  } else {
    Protect-KspConfigFolder $cfgDir
  }
  Remove-Item "$cfgDir\config.json" -ErrorAction SilentlyContinue   # a fresh server has none
  $b = $readme | Where-Object { $_.Code -match 'secotron-akv-ksp configure' } | Select-Object -First 1
  if (-not $b) { throw 'the quick start has no configure block' }
  # A role assigned moments ago can take a few minutes to apply (exit 5, as the doc says).
  for ($try = 1; $try -le 6; $try++) {
    $r = Invoke-Doc $b.Code
    if ($r.ExitCode -ne 5) { break }
    Start-Sleep -Seconds 30
  }
  if ($r.ExitCode -ne 0) { throw "configure exit $($r.ExitCode)" }
  if ($r.Output -notmatch 'test signature') { throw 'configure did not sign a test digest' }
  $c = Get-Content "$cfgDir\config.json" -Raw | ConvertFrom-Json
  # The hand-written alternative says the same.
  $hand = (Expand $json) | ConvertFrom-Json
  if (-not $c.keys.$CaName) { throw "config has no key named '$CaName'" }
  if ($c.keys.$CaName -ne $hand.keys.$CaName) { throw "configure wrote '$($c.keys.$CaName)', the JSON block says '$($hand.keys.$CaName)'" }
  Restart-Service certsvc -ErrorAction SilentlyContinue
}

Step 'Quick start step 4: status returns 0' {
  $b = $readme | Where-Object { $_.Code -match 'secotron-akv-ksp status' -and $_.Code -notmatch 'configure' } | Select-Object -First 1
  $r = Invoke-Doc $b.Code
  if ($r.ExitCode -ne 0) { throw "status exit $($r.ExitCode)" }
}

Step 'Quick start step 5: Install-AdcsCertificationAuthority as documented' {
  $b = $readme | Where-Object { $_.Code -match 'Install-AdcsCertificationAuthority' } | Select-Object -First 1
  $r = Invoke-Doc $b.Code
  if ($r.Output -match 'ErrorId\s*:\s*([1-9]\d*)') { throw "ErrorId $($Matches[1])" }
  Start-Sleep -Seconds 5
  if ((Get-Service certsvc).Status -ne 'Running') { Start-Service certsvc; Start-Sleep 5 }
  $cn = (certutil -getreg CA\CommonName | Select-String 'CommonName REG_SZ = (.*)').Matches.Groups[1].Value
  if ($cn -ne $CaName) { throw "CA common name is '$cn'" }
  Remove-Item "$env:ProgramData\akvksp\docs-ca.cer" -ErrorAction SilentlyContinue
  # Setup puts the CA certificate in LocalMachine\My; export the newest one for this CA.
  $caCert = Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=$CaName" |
    Sort-Object NotBefore | Select-Object -Last 1
  if (-not $caCert) { throw "no certificate CN=$CaName in LocalMachine\My" }
  Export-Certificate -Cert $caCert -FilePath "$env:ProgramData\akvksp\docs-ca.cer" -Type CERT | Out-Null
  $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$env:ProgramData\akvksp\docs-ca.cer"
  Say "    CA certificate: $($cert.Subject), $($cert.PublicKey.Key.KeySize)-bit, valid to $($cert.NotAfter.ToString('yyyy-MM-dd'))"
  if ($cert.Subject -ne "CN=$CaName") { throw "subject $($cert.Subject)" }
}

Step 'Quick start: the CA signs a CRL through Key Vault' {
  certutil -crl | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "certutil -crl exit $LASTEXITCODE" }
}

# Every troubleshooting block, in order. Expectations for the ones with checkable results.
$i = 0
foreach ($b in $trouble) {
  $i++
  $first = ($b.Code -split "`n")[0]
  Step ("Troubleshooting #{0} [{1}] {2}" -f $i, $b.Heading, $first.Substring(0, [Math]::Min(60, $first.Length))) {
    if ($b.Heading -match 'Debug tracing' -and $b.Code -match 'Id=500') {
      # The section says: turn verbose on, restart, reproduce. Do that first.
      $cfgPath = "$env:ProgramData\SECOTRON\AKV-KSP\config.json"
      $c = Get-Content $cfgPath -Raw | ConvertFrom-Json
      $c | Add-Member -NotePropertyName diagnostics -NotePropertyValue ([pscustomobject]@{ verbose = $true }) -Force
      $c | ConvertTo-Json -Depth 5 | Set-Content $cfgPath -Encoding UTF8
      Restart-Service certsvc; Start-Sleep 5; certutil -crl | Out-Null
    }
    $r = Invoke-Doc $b.Code
    switch -Regex ($b.Code) {
      'secotron-akv-ksp status'        { if ($r.Output -notmatch '(?i)healthy|ok') { Say '    (status output above)' } }
      '(?m)^certutil -csplist \|'      { if ($r.Output -notmatch [regex]::Escape($Provider)) { throw 'provider not in csplist' } }
      '(?m)^certutil -csp .* -key'     { if ($r.Output -notmatch [regex]::Escape($CaName)) { throw "key '$CaName' not listed" } }
      'ProviderName=.SECOTRON-AKV-KSP.; Id=500' { if ($r.Output -notmatch 'SignHash|OpenKey') { throw 'no trace events' } }
      'RSASignaturePadding'            { if ($r.Output -notmatch 'True') { throw 'signature did not verify' } }
      'Resolve-DnsName'                { if ($r.Output -notmatch '\d+\.\d+\.\d+\.\d+') { throw 'no address resolved' } }
      'Compress-Archive'               { if (-not (Test-Path "$env:TEMP\secotron-akv-ksp-support.zip")) { throw 'no bundle' } }
      'certutil -verify'               { if ($r.Output -notmatch 'completed successfully') { throw 'certutil -verify failed' } }
    }
  }
}

# Leave verbose tracing off again, as the doc says.
$cfgPath = "$env:ProgramData\SECOTRON\AKV-KSP\config.json"
$c = Get-Content $cfgPath -Raw | ConvertFrom-Json
if ($c.PSObject.Properties['diagnostics']) { $c.PSObject.Properties.Remove('diagnostics'); $c | ConvertTo-Json -Depth 5 | Set-Content $cfgPath -Encoding UTF8; Restart-Service certsvc }

Say ("{0} steps, {1} passed, {2} failed" -f ($script:Pass + $script:Fail), $script:Pass, $script:Fail)
if ($script:Fail -eq 0) { Say 'AKVKSP-RESULT: PASS'; exit 0 } else { Say 'AKVKSP-RESULT: FAIL'; exit 1 }
