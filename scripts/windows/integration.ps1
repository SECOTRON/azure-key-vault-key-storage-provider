<#
  On-VM integration tests for the Azure Key Vault key storage provider.
  Runs as SYSTEM (az vm run-command), Windows PowerShell 5.1 / .NET Framework 4.8.

  Stages: MSI lifecycle (install, upgrade, uninstall keep config.json) -> install + register
  the provider -> enumerate keys -> sign through CNG with RSA and EC keys and verify against
  Key Vault's public key -> stand up a throwaway standalone root CA whose private key lives in
  Key Vault -> issue a certificate and a CRL from it.

  With MSIs in the package (CI), the provider is installed through the MSI, as users do;
  without (local mingw builds), the binaries are copied and registered with the CLI.

  Prints PASS/FAIL per step and a final "AKVKSP-RESULT: PASS|FAIL" line.
#>
param(
  [Parameter(Mandatory)][string]$Root,      # extracted package: binaries (and MSIs), keys.json, msi.ps1
  [string]$CaKey = 'StdRsa',                # key (from keys.json) the test CA is built on
  [switch]$SkipCa,
  [switch]$ResetCa                          # remove an existing test CA first
)

$ErrorActionPreference = 'Stop'
$ProviderName = 'SECOTRON Azure Key Vault Key Storage Provider'
$Crypto = 'System.Security.Cryptography'
$results = New-Object System.Collections.Generic.List[object]

# ---- helpers ---------------------------------------------------------------------------

# Progress goes to stdout (kept in the log) and, when AKVKSP_PROGRESS_URL is set, is appended
# to an append blob so a workstation can follow the run live. It must never break a test.
$script:ProgressHeaders = $null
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

# Optional: one Application Insights event per step, so `make vm-watch` can follow a run.
$script:Telemetry = $null
$tfile = Join-Path $Root 'telemetry.json'
if (Test-Path $tfile) {
  try {
    $t = Get-Content $tfile -Raw | ConvertFrom-Json
    if ($t.connection_string -match 'InstrumentationKey=([^;]+)' ) {
      $ikey = $Matches[1]
      $ep = if ($t.connection_string -match 'IngestionEndpoint=([^;]+)') { $Matches[1].TrimEnd('/') } else { 'https://dc.services.visualstudio.com' }
      $script:Telemetry = @{ IKey = $ikey; Url = "$ep/v2/track"; Run = $t.run_id }
    }
  } catch { }
}
function Send-Telemetry([string]$Name, [hashtable]$Props, [hashtable]$Measures = @{}) {
  if (-not $script:Telemetry) { return }
  try {
    $props = @{ run = $script:Telemetry.Run }; foreach ($k in $Props.Keys) { $props[$k] = [string]$Props[$k] }
    $body = @(@{
      name = "Microsoft.ApplicationInsights.$($script:Telemetry.IKey.Replace('-', '')).Event"
      time = (Get-Date).ToUniversalTime().ToString('o')
      iKey = $script:Telemetry.IKey
      tags = @{ 'ai.cloud.role' = 'akv-ksp-tests'; 'ai.cloud.roleInstance' = $env:COMPUTERNAME }
      data = @{ baseType = 'EventData'; baseData = @{ ver = 2; name = $Name; properties = $props; measurements = $Measures } }
    }) | ConvertTo-Json -Depth 8 -Compress
    [void](Invoke-RestMethod -Method Post -Uri $script:Telemetry.Url -ContentType 'application/json' -Body $body -TimeoutSec 15)
  } catch { }
}

# NOTE: parameter names are deliberately unusual. PowerShell scoping is dynamic, so a parameter
# called $Name would shadow the $name a caller's scriptblock refers to.
function Step([string]$StepTitle, [scriptblock]$StepBody) {
  Say "== $StepTitle"
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    & $StepBody | Out-Null
    $results.Add([pscustomobject]@{ Name = $StepTitle; Ok = $true })
    Say ("PASS $StepTitle ({0:N1}s)" -f $sw.Elapsed.TotalSeconds)
    Send-Telemetry 'TestStep' @{ step = $StepTitle; status = 'pass' } @{ seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
  } catch {
    $results.Add([pscustomobject]@{ Name = $StepTitle; Ok = $false })
    $msg = $_.Exception.Message
    $ex = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
    if ($ex.HResult) { $msg += (' [HRESULT 0x{0:X8}]' -f $ex.HResult) }
    Say ("FAIL $StepTitle ({0:N1}s) :: $msg" -f $sw.Elapsed.TotalSeconds)
    Send-Telemetry 'TestStep' @{ step = $StepTitle; status = 'fail'; error = $msg } @{ seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
  }
}

function Assert($Condition, [string]$Message) {
  if (-not $Condition) { throw $Message }
}

# Runs a native command with a timeout, capturing stdout+stderr, without PowerShell turning
# stderr output into terminating errors. A hung command (e.g. certreq against a CA that does
# not exist) is killed instead of blocking the whole run.
function Invoke-Native([string]$File, [string[]]$Arguments, [int]$TimeoutSec = 120) {
  $out = [IO.Path]::GetTempFileName(); $err = [IO.Path]::GetTempFileName()
  try {
    $argLine = ($Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $p = Start-Process -FilePath $File -ArgumentList $argLine -NoNewWindow -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
    $null = $p.Handle   # Windows PowerShell 5.1: without this, ExitCode comes back $null
    $note = ''
    if ($p.WaitForExit($TimeoutSec * 1000)) {
      $p.WaitForExit()   # flush the redirected streams and cache ExitCode
      $code = $p.ExitCode
    } else {
      try { $p.Kill() } catch { }
      $code = -1
      $note = "`n[timed out after ${TimeoutSec}s and was killed]"
    }
    $text = ((Get-Content $out -Raw -ErrorAction SilentlyContinue) + (Get-Content $err -Raw -ErrorAction SilentlyContinue) + $note)
    [pscustomobject]@{ Code = $code; Output = "$text".Trim() }
  } finally { Remove-Item $out, $err -ErrorAction SilentlyContinue }
}

function ConvertFrom-B64Url([string]$s) {
  $s = $s.Replace('-', '+').Replace('_', '/')
  switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }
  , [Convert]::FromBase64String($s)
}

function Get-VaultToken {
  $uri = 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net'
  (Invoke-RestMethod -Headers @{ Metadata = 'true' } -Uri $uri).access_token
}

# Public key as Key Vault itself reports it: the independent reference for every check.
function Get-Jwk([string]$KeyUri) {
  (Invoke-RestMethod -Headers @{ Authorization = "Bearer $(Get-VaultToken)" } -Uri "${KeyUri}?api-version=7.4").key
}

function Same-Bytes([byte[]]$a, [byte[]]$b) {
  [Convert]::ToBase64String($a) -eq [Convert]::ToBase64String($b)
}

function Open-CngKey([string]$Name) {
  $provider = New-Object "$Crypto.CngProvider" -ArgumentList $ProviderName
  $opts = [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey
  try {
    [System.Security.Cryptography.CngKey]::Open($Name, $provider, $opts)
  } catch {
    $exists = try { [System.Security.Cryptography.CngKey]::Exists($Name, $provider, $opts) } catch { "error: $($_.Exception.Message)" }
    throw ("CngKey.Open(name='{0}' len={1}, provider='{2}', options={3}) failed; CngKey.Exists={4}: {5}" -f $Name, $Name.Length, $provider.Provider, $opts, $exists, $_.Exception.Message)
  }
}

function Test-RsaKey([string]$Name, [string]$Uri) {
  $jwk = Get-Jwk $Uri
  $cng = Open-CngKey $Name
  $rsa = New-Object "$Crypto.RSACng" -ArgumentList $cng
  try {
    Assert ($rsa.KeySize -eq 2048) "key size is $($rsa.KeySize), expected 2048"
    Assert (Same-Bytes $rsa.ExportParameters($false).Modulus (ConvertFrom-B64Url $jwk.n)) 'exported modulus differs from Key Vault'

    # Verifier built from Key Vault's JWK, not from anything our provider returned.
    $p = New-Object "$Crypto.RSAParameters"
    $p.Modulus = ConvertFrom-B64Url $jwk.n
    $p.Exponent = ConvertFrom-B64Url $jwk.e
    $ref = New-Object "$Crypto.RSACng"
    $ref.ImportParameters($p)

    $data = [Text.Encoding]::UTF8.GetBytes('SECOTRON AKV KSP on-VM test')
    $pad = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    foreach ($h in 'SHA256', 'SHA384', 'SHA512') {
      $alg = [System.Security.Cryptography.HashAlgorithmName]::new($h)
      $sig = $rsa.SignData($data, $alg, $pad)
      Assert ($sig.Length -eq 256) "$h signature is $($sig.Length) bytes"
      Assert ($ref.VerifyData($data, $sig, $alg, $pad)) "Key Vault public key does not verify the $h signature"
      $bad = $data.Clone(); $bad[0] = $bad[0] -bxor 1
      Assert (-not $ref.VerifyData($bad, $sig, $alg, $pad)) "$h signature verified over tampered data"
      # The provider verifies too (locally, BCrypt): .NET VerifyData on the provider key.
      Assert ($rsa.VerifyData($data, $sig, $alg, $pad)) "provider VerifySignature rejects a valid $h signature"
      Assert (-not $rsa.VerifyData($bad, $sig, $alg, $pad)) "provider VerifySignature accepts a tampered $h signature"
    }
  } finally { $rsa.Dispose(); $cng.Dispose() }
}

function Test-EcKey([string]$Name, [string]$Uri) {
  $jwk = Get-Jwk $Uri
  $cng = Open-CngKey $Name
  $ec = New-Object "$Crypto.ECDsaCng" -ArgumentList $cng
  try {
    Assert ($ec.KeySize -eq 256) "key size is $($ec.KeySize), expected 256"
    $q = $ec.ExportParameters($false).Q
    Assert (Same-Bytes $q.X (ConvertFrom-B64Url $jwk.x)) 'exported X differs from Key Vault'
    Assert (Same-Bytes $q.Y (ConvertFrom-B64Url $jwk.y)) 'exported Y differs from Key Vault'

    $point = New-Object "$Crypto.ECPoint"
    $point.X = ConvertFrom-B64Url $jwk.x
    $point.Y = ConvertFrom-B64Url $jwk.y
    $params = New-Object "$Crypto.ECParameters"
    $params.Curve = [System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256')
    $params.Q = $point
    $ref = [System.Security.Cryptography.ECDsa]::Create($params)

    $data = [Text.Encoding]::UTF8.GetBytes('SECOTRON AKV KSP on-VM test')
    $alg = [System.Security.Cryptography.HashAlgorithmName]::SHA256
    $sig = $ec.SignData($data, $alg)
    Assert ($sig.Length -eq 64) "ECDSA signature is $($sig.Length) bytes, expected 64 (r||s)"
    Assert ($ref.VerifyData($data, $sig, $alg)) 'Key Vault public key does not verify the ECDSA signature'
    $bad = $data.Clone(); $bad[0] = $bad[0] -bxor 1
    Assert (-not $ref.VerifyData($bad, $sig, $alg)) 'ECDSA signature verified over tampered data'
    Assert ($ec.VerifyData($data, $sig, $alg)) 'provider VerifySignature rejects a valid ECDSA signature'
    Assert (-not $ec.VerifyData($bad, $sig, $alg)) 'provider VerifySignature accepts a tampered ECDSA signature'
  } finally { $ec.Dispose(); $cng.Dispose() }
}

# Chain build with revocation off and an unknown root allowed: the only thing we assert is
# that every signature in the chain is valid, i.e. that the Key Vault key really signed it.
function Assert-ChainSignatures($Leaf, $Ca, [int]$ExpectedLength) {
  $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
  $chain.ChainPolicy.RevocationMode = 'NoCheck'
  $chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
  [void]$chain.ChainPolicy.ExtraStore.Add($Ca)
  [void]$chain.Build($Leaf)
  $bad = @($chain.ChainStatus | Where-Object { $_.Status -match 'NotSignatureValid' })
  Assert ($bad.Count -eq 0) "invalid signature in chain: $($bad | ForEach-Object { $_.StatusInformation })"
  Assert ($chain.ChainElements.Count -eq $ExpectedLength) "chain has $($chain.ChainElements.Count) elements, expected $ExpectedLength"
}

function Show-KspEvents([int]$Max = 15) {
  Say '--- recent SECOTRON-AKV-KSP events ---'
  try {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP' } -MaxEvents $Max -ErrorAction Stop |
      ForEach-Object { $m = ($_.Message -replace '\s+', ' '); if ($m.Length -gt 380) { $m = $m.Substring(0, 380) + '...' }
        Say "[$($_.TimeCreated.ToString('HH:mm:ss'))] $($_.Id) $($_.LevelDisplayName): $m" }
  } catch { Say '(no events from this source)' }
}

function Show-CaEvents {
  Say '--- recent CA / CertSvc events ---'
  try {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-CertificationAuthority', 'CertSvc' } -MaxEvents 5 -ErrorAction Stop |
      ForEach-Object { Say "[$($_.TimeCreated)] $($_.Id): $(($_.Message -split "`n")[0..2] -join ' ')" }
  } catch { Say '(none)' }
}

# ---- stages ----------------------------------------------------------------------------

$keys = Get-Content (Join-Path $Root 'keys.json') -Raw | ConvertFrom-Json
$keyUris = @{}
foreach ($p in $keys.PSObject.Properties) { $keyUris[$p.Name] = $p.Value }
. (Join-Path $Root 'msi.ps1')
$msis = Get-KspMsi $Root
$useMsi = $msis.Count -gt 0
$rawCli = Join-Path $Root 'secotron-akv-ksp.exe'
$register = if ($useMsi) { Join-Path $script:KspInstallDir 'secotron-akv-ksp.exe' } else { $rawCli }
$logDir = Join-Path (Split-Path $Root -Parent) 'logs'
New-Item -ItemType Directory -Force $logDir | Out-Null
$cfgDir = Join-Path $env:ProgramData 'SECOTRON\AKV-KSP'
$cfgFile = Join-Path $cfgDir 'config.json'
$providerKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Providers\$ProviderName"
$dllPath = Join-Path $env:windir 'System32\secotron_akv_ksp.dll'
Say ("install method: {0}" -f $(if ($useMsi) { "MSI ($(($msis | ForEach-Object Name) -join ', '))" } else { 'copy + CLI (no MSI in the package)' }))

# Clean slate: CertSvc must not hold the DLL, earlier installs (MSI or copied) are removed.
# This runs before anything in this process loads the provider, so the MSI can replace and
# remove the DLL without a pending reboot.
Get-Service CertSvc -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running' | Stop-Service -Force
if ($useMsi) { try { Uninstall-KspMsi $logDir } catch { Say "clean slate: $($_.Exception.Message)" } }
[void](Invoke-Native $rawCli @('uninstall'))   # a copied install from an earlier run; fine if none
[void](Invoke-Native $rawCli @('uninstall', 'Azure Key Vault Key Storage Provider'))   # registration from before the rename
# A DLL copied by an earlier non-MSI run: the MSI would keep a same-version file in place.
if ($useMsi) { Remove-Item $dllPath -Force -ErrorAction SilentlyContinue }

if ($useMsi -and $msis.Count -ge 2) {
  Step 'MSI: install, upgrade and uninstall leave config.json untouched' {
    $old = $msis[0]; $new = $msis[-1]
    New-Item -ItemType Directory -Force $cfgDir | Out-Null
    if (-not (Test-Path $cfgFile)) { '{ "keys": {} }' | Set-Content -Encoding ASCII $cfgFile }
    $hash = (Get-FileHash $cfgFile).Hash

    $rc = Install-KspMsi $old.FullName $logDir
    Assert ($rc -eq 0) "install of $($old.Name) needs a reboot ($rc): a file was in use"
    $p = @(Get-InstalledKsp)
    Assert ($p.Count -eq 1) "expected one installed product, found $($p.Count)"
    Assert ((Test-Path $dllPath) -and (Test-Path $register)) 'DLL or CLI missing after install'
    Assert (Test-Path $providerKey) 'provider not registered after install'

    $rc = Install-KspMsi $new.FullName $logDir
    Assert ($rc -eq 0) "upgrade to $($new.Name) needs a reboot ($rc): a file was in use"
    $p = @(Get-InstalledKsp)
    Assert ($p.Count -eq 1) "expected one installed product after the upgrade, found $($p.Count): $(($p | ForEach-Object Version) -join ', ')"
    Assert ([version]$p[0].Version -gt [version]((Split-Path $old.Name -Leaf) -replace '^secotron-akv-ksp-|-x64\.msi$', '')) "version after upgrade is $($p[0].Version)"
    Assert (Test-Path $providerKey) 'provider not registered after the upgrade (the old version unregistered it?)'
    Assert ((Get-FileHash $cfgFile).Hash -eq $hash) 'config.json changed during install/upgrade'

    $rc = Invoke-Msiexec @('/x', $p[0].ProductCode) (Join-Path $logDir 'msi-uninstall-lifecycle.log')
    Assert ($rc -eq 0) "uninstall needs a reboot ($rc): a file was in use"
    Assert (@(Get-InstalledKsp).Count -eq 0) 'product still installed after uninstall'
    Assert (-not (Test-Path $dllPath)) 'DLL still in System32 after uninstall'
    Assert (-not (Test-Path $register)) 'CLI still installed after uninstall'
    Assert (-not (Test-Path $providerKey)) 'provider still registered after uninstall'
    Assert (Test-Path $cfgFile) 'uninstall removed config.json'
    Assert ((Get-FileHash $cfgFile).Hash -eq $hash) 'uninstall changed config.json'
  }
}

Step 'Install and register the provider' {
  if ($useMsi) {
    $rc = Install-KspMsi $msis[-1].FullName $logDir
    Assert ($rc -eq 0) "MSI install needs a reboot ($rc)"
    Assert (Test-Path $dllPath) 'the MSI did not install the DLL into System32'
  } else {
    Copy-Item (Join-Path $Root 'secotron_akv_ksp.dll') $dllPath -Force
  }

  # A key whose URI points at a Key Vault key that does not exist: used to prove that the
  # failure is reported (event 203) rather than swallowed.
  $broken = ($keyUris['StdRsa'] -replace '/keys/[^/]+/[^/]+$', '/keys/no-such-key-akvksp')
  $cfgKeys = @{}; foreach ($k in $keyUris.Keys) { $cfgKeys[$k] = $keyUris[$k] }
  $cfgKeys['BrokenKey'] = $broken
  $diag = @{ event_log = $true; audit = $true; verbose = $true }
  if ($script:Telemetry) { $diag['app_insights_connection_string'] = (Get-Content $tfile -Raw | ConvertFrom-Json).connection_string }
  $cfg = @{ keys = $cfgKeys; diagnostics = $diag }
  New-Item -ItemType Directory -Force $cfgDir | Out-Null
  # Set-Content -Encoding ASCII writes no BOM.
  $cfg | ConvertTo-Json -Depth 4 | Set-Content -Encoding ASCII $cfgFile

  if (-not $useMsi) {
    $r = Invoke-Native $register @('install')
    Assert ($r.Code -eq 0) "secotron-akv-ksp install failed: $($r.Output)"
  }
  $r = Invoke-Native $register @('status')
  Assert ($r.Code -eq 0) "status is not healthy (exit $($r.Code)): $($r.Output)"
  $order = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\Default\00010001\KEY_STORAGE').Providers)
  Assert ($order[0] -eq 'Microsoft Software Key Storage Provider') "the Microsoft Software KSP must stay first, got: $($order -join ' | ')"
  Assert ($order[1] -eq $ProviderName) "provider should be second in the CNG list, got: $($order -join ' | ')"
  $csp = (Invoke-Native 'certutil' @('-csplist')).Output
  Assert ($csp -match [regex]::Escape($ProviderName)) 'certutil -csplist does not list the provider'
}

Step 'status warns when the provider sits behind a failing provider, and install repairs it' {
  $azure = 'Microsoft Azure Integrated HSM Key Storage Provider'
  $list = 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\Default\00010001\KEY_STORAGE'
  if (-not (@((Get-ItemProperty $list).Providers) -contains $azure)) { Say "  not applicable: '$azure' is not on this machine"; return }
  Add-Type -Namespace Akv -Name Ctx -MemberDefinition @'
[DllImport("bcrypt.dll", CharSet = CharSet.Unicode)] public static extern int BCryptAddContextFunctionProvider(int table, string ctx, int iface, string fn, string prov, uint pos);
[DllImport("bcrypt.dll", CharSet = CharSet.Unicode)] public static extern int BCryptRemoveContextFunctionProvider(int table, string ctx, int iface, string fn, string prov);
'@
  # Simulate what another installer (or an old version of ours) could do: push us to the end.
  [void][Akv.Ctx]::BCryptRemoveContextFunctionProvider(1, $null, 0x10001, 'KEY_STORAGE', $ProviderName)
  $a = [Akv.Ctx]::BCryptAddContextFunctionProvider(1, $null, 0x10001, 'KEY_STORAGE', $ProviderName, [uint32]::MaxValue)
  Assert ($a -eq 0) ('could not move the provider to the end: 0x{0:X8}' -f $a)
  try {
    $r = Invoke-Native $register @('status')
    Assert ($r.Code -eq 3) "status should exit 3 when hidden behind a failing provider, got $($r.Code): $($r.Output)"
    Assert ($r.Output -match 'WARNING' -and $r.Output -match [regex]::Escape($azure)) "warning does not name the failing provider: $($r.Output)"
  } finally {
    # Always repair, so a failed assertion here cannot break the CA stages that follow.
    $r = Invoke-Native $register @('install')
  }
  Assert ($r.Code -eq 0) "install (repair) failed: $($r.Output)"
  $r = Invoke-Native $register @('status')
  Assert ($r.Code -eq 0) "status not healthy after repair (exit $($r.Code)): $($r.Output)"
  Assert (@((Get-ItemProperty $list).Providers)[1] -eq $ProviderName) 'install did not restore position 1'
}

Step 'Enumerate keys with certutil' {
  $r = Invoke-Native 'certutil' @('-csp', $ProviderName, '-key')
  foreach ($name in $keyUris.Keys) {
    Assert ($r.Output -match [regex]::Escape($name)) "key $name not enumerated.`n$($r.Output)"
  }
}

Step 'A configured key that does not exist in Key Vault fails and is reported' {
  $threw = $false
  try { (Open-CngKey 'BrokenKey').Dispose() } catch { $threw = $true }
  Assert $threw 'CngKey.Open succeeded for a key that is missing from Key Vault'
}

Step 'Opening a key that is not configured fails cleanly' {
  $threw = $false
  try { (Open-CngKey 'NoSuchKey').Dispose() } catch { $threw = $true }
  Assert $threw 'CngKey.Open succeeded for an unknown key'
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class AkvNative {
  [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptOpenStorageProvider(out IntPtr h, string provider, int flags);
  [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptOpenKey(IntPtr prov, out IntPtr key, string name, int keySpec, int flags);
  [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptGetProperty(IntPtr obj, string prop, byte[] buf, int cb, out int result, int flags);
  [DllImport("ncrypt.dll")] static extern int NCryptFreeObject(IntPtr h);
  public static string Probe(string provider, string key, int flags) {
    var sb = new StringBuilder();
    IntPtr hp, hk;
    int s = NCryptOpenStorageProvider(out hp, provider, 0);
    sb.AppendFormat("NCryptOpenStorageProvider = 0x{0:X8}\n", s);
    if (s != 0) return sb.ToString();
    s = NCryptOpenKey(hp, out hk, key, 0, flags);
    sb.AppendFormat("NCryptOpenKey({0}, flags=0x{1:X}) = 0x{2:X8}\n", key, flags, s);
    if (s == 0) {
      foreach (string p in new string[] { "Algorithm Group", "Algorithm Name", "Length", "Key Usage", "Name", "Unique Name", "Export Policy", "Key Type", "Impl Type", "Security Descr Support", "Provider Handle" }) {
        int res; int r = NCryptGetProperty(hk, p, null, 0, out res, 0);
        sb.AppendFormat("  property {0,-24} = 0x{1:X8}  size={2}\n", p, r, res);
      }
      NCryptFreeObject(hk);
    }
    NCryptFreeObject(hp);
    return sb.ToString();
  }
}
'@

Step 'Diagnostic: raw ncrypt calls against the provider (information only)' {
  foreach ($f in 0, 0x20) {
    foreach ($line in ([AkvNative]::Probe($ProviderName, 'StdRsa', $f) -split "`n")) { if ($line.Trim()) { Say "  $line" } }
  }
}

foreach ($name in $keyUris.Keys | Sort-Object) {
  $uri = $keyUris[$name]
  if ($name -match 'Ec$') {
    Step "Sign with $name (ECDSA P-256) and verify against Key Vault" { Test-EcKey $name $uri }
  } else {
    Step "Sign with $name (RSA 2048, SHA-256/384/512) and verify against Key Vault" { Test-RsaKey $name $uri }
  }
}

Step 'The Event Log records provider activity (ids 100, 203, 410)' {
  Start-Sleep -Seconds 2
  Show-KspEvents 12
  $byId = @{}
  foreach ($id in 100, 203, 204, 410) {
    $e = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = $id } -MaxEvents 5 -ErrorAction SilentlyContinue)
    if ($e.Count) { $byId["$id"] = $e }
  }
  Assert ($byId.Count -gt 0) 'no events from source SECOTRON-AKV-KSP'
  Assert ($byId.ContainsKey('100')) 'no ProviderLoaded event (100)'
  Assert ($byId.ContainsKey('203')) 'no KeyNotFound event (203) for the broken key'
  Assert ($byId.ContainsKey('410')) 'no audit event (410) although audit is on'
  Assert ($byId['203'][0].LevelDisplayName -eq 'Error') '203 should be an Error'
  Assert ($byId['410'][0].Message -match 'key: ') 'audit event does not name the key'
  Say ("events: " + (($byId.Keys | Sort-Object | ForEach-Object { "$_ x$($byId[$_].Count)" }) -join ', '))
}

if (-not $SkipCa) {
  $script:CaReady = $false
  $caIsEc = $CaKey -match 'Ec$'
  $caAlg = if ($caIsEc) { 'ECDSA_P256' } else { 'RSA' }
  $caName = $CaKey   # an existing-key CA takes its name from the key container
  $caConfig = "$(hostname)\$caName"
  $caCert = Join-Path $Root 'ca.cer'

  Step 'Install the AD CS role (first run only; takes a few minutes)' {
    if (-not (Get-WindowsFeature ADCS-Cert-Authority).Installed) {
      $f = Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools
      Assert $f.Success 'Install-WindowsFeature ADCS-Cert-Authority failed'
    }
  }

  function Show-TraceSince($Since) {
    try { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = 500; StartTime = $Since } -MaxEvents 60 -ErrorAction Stop | Sort-Object TimeCreated | ForEach-Object { Say ('    ' + (($_.Message -replace '\s+', ' ').Trim())) } } catch { Say '    (no provider calls)' }
  }

  # Certificate enrollment and AD CS setup only offer providers that pass their own checks
  # (provider properties such as "Max Name Length"); both must accept ours.
  Step 'Certificate enrollment (X509Enrollment) accepts the provider' {
    $t0 = (Get-Date).AddSeconds(-1)
    $ci = New-Object -ComObject X509Enrollment.CCspInformation
    try { $ci.InitializeFromName($ProviderName) } catch { Say '  provider calls made by X509Enrollment:'; Show-TraceSince $t0; throw }
    Assert $ci.Valid 'X509Enrollment marks the provider as not valid'
    Say ("  algorithms: " + ((@($ci.CspAlgorithms) | ForEach-Object { "{0}({1})" -f $_.Name, $_.Type }) -join ', '))
    Say '  provider calls made by X509Enrollment:'; Show-TraceSince $t0
  }

  if ($ResetCa) { try { Uninstall-AdcsCertificationAuthority -Force -ErrorAction Stop | Out-Null } catch { } }
  # The setup object can only be initialized while no CA is configured on the machine.
  $caExists = (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CaKey") -and -not $ResetCa
  if ($caExists) { Say 'skipping the AD CS setup listing check: a CA is already configured (use RESET_CA=1 for a from-scratch run)' }
  else { Step "AD CS setup lists the provider for $caAlg" {
    $t0 = (Get-Date).AddSeconds(-1)
    $setup = New-Object -ComObject CertOcm.CertSrvSetup.1
    $setup.InitializeDefaults($true, $false)   # the object is unusable ('uninitialized') until this runs
    $names = @($setup.GetProviderNameList())
    $mine = @($names | Where-Object { $_ -match 'SECOTRON' })
    if (-not ($names -contains "$caAlg#$ProviderName")) {
      Say "  setup lists: $($names -join '; ')"
      Say '  provider calls made by AD CS setup:'; Show-TraceSince $t0
      throw "AD CS setup does not offer $caAlg#$ProviderName"
    }
    Say "  offered as: $($mine -join ', ')"
  } }

  Step "Configure a standalone root CA on the Key Vault key $CaKey (first run only)" {
    $caStart = (Get-Date).AddSeconds(-1)
    $cfgKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$caName"
    if (-not (Test-Path $cfgKey)) {
      try {
        # An existing key: its length comes from the key itself, so no -KeyLength here.
        $r = Install-AdcsCertificationAuthority -CAType StandaloneRootCA `
          -CryptoProviderName "$caAlg#$ProviderName" -KeyContainerName $CaKey `
          -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 2 -Force
        Assert ($r.ErrorId -eq 0) "Install-AdcsCertificationAuthority: $($r.ErrorString)"
      } catch {
        # The setup engine logs which property it rejected.
        Say '--- provider call trace during CA setup (event 500) ---'
        try { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = 500; StartTime = $caStart } -MaxEvents 80 -ErrorAction Stop | Sort-Object TimeCreated | ForEach-Object { Say ('  ' + (($_.Message -replace '\s+', ' ').Trim())) } } catch { Say '  (no trace events)' }
        Say '--- C:\Windows\certocm.log (last 45 relevant lines) ---'
        if (Test-Path 'C:\Windows\certocm.log') { Get-Content 'C:\Windows\certocm.log' -Tail 400 | Where-Object { $_ -notmatch 'AES-(GMAC|CMAC)|Integrated HSM|Begin: CCertSrvSetup::SetCASetupProperty|End: CCertSrvSetup::SetCASetupProperty' } | Select-Object -Last 45 | ForEach-Object { Say "  $_" } } else { Say '  (no certocm.log)' }
        Say '--- Install-AdcsCertificationAuthority parameter sets ---'
        (Get-Command Install-AdcsCertificationAuthority).ParameterSets | ForEach-Object { Say "  $($_.Name): $(($_.Parameters | Where-Object { -not $_.IsMandatory -or $true } | ForEach-Object Name | Where-Object { $_ -notmatch 'Verbose|Debug|Action|Variable|Buffer|WhatIf|Confirm' }) -join ' ')" }
        throw
      }
    }
    if ((Get-Service CertSvc).Status -ne 'Running') { Start-Service CertSvc }
    Start-Sleep -Seconds 5
    $script:CaReady = $true
  }

  # Control experiment, only when the real setup failed: the same call shape against the
  # Microsoft Software KSP with a key created there. It tells "my call is wrong" (fails the
  # same way) apart from "this provider is rejected" (works).
  if (-not $script:CaReady) {
    Step 'Control: the same Install-AdcsCertificationAuthority call against the Microsoft Software KSP (information only)' {
      $msKsp = 'Microsoft Software Key Storage Provider'
      $kp = New-Object System.Security.Cryptography.CngKeyCreationParameters
      $kp.Provider = New-Object System.Security.Cryptography.CngProvider -ArgumentList $msKsp
      $kp.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::MachineKey -bor [System.Security.Cryptography.CngKeyCreationOptions]::OverwriteExistingKey
      $kp.Parameters.Add((New-Object System.Security.Cryptography.CngProperty -ArgumentList 'Length', ([BitConverter]::GetBytes(2048)), 'None'))
      $ctl = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::Rsa, 'SecotronControlKey', $kp)
      $ctl.Dispose()
      try {
        $r = Install-AdcsCertificationAuthority -CAType StandaloneRootCA -CryptoProviderName "RSA#$msKsp" `
          -KeyContainerName 'SecotronControlKey' -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 1 -Force
        Say "  control result: ErrorId=$($r.ErrorId) $($r.ErrorString)"
      } catch { Say "  control FAILED: $($_.Exception.Message)" }
      try { Uninstall-AdcsCertificationAuthority -Force -ErrorAction Stop | Out-Null } catch { }
      try { [System.Security.Cryptography.CngKey]::Open('SecotronControlKey', $kp.Provider, [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey).Delete() } catch { }
    }
  }

  function Assert-CertKeyMatchesVault($Cert) {
    $jwk = Get-Jwk $keyUris[$CaKey]
    if ($caIsEc) {
      $q = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert).ExportParameters($false).Q
      Assert ((Same-Bytes $q.X (ConvertFrom-B64Url $jwk.x)) -and (Same-Bytes $q.Y (ConvertFrom-B64Url $jwk.y))) 'certificate public key differs from the Key Vault key'
    } else {
      $mod = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert).ExportParameters($false).Modulus
      Assert (Same-Bytes $mod (ConvertFrom-B64Url $jwk.n)) 'certificate public key differs from the Key Vault key'
    }
  }

  Step 'The CA uses the Key Vault provider and its certificate matches the Key Vault key' {
    Assert $script:CaReady 'skipped: the CA was not configured'
    $csp = (Invoke-Native 'certutil' @('-getreg', 'ca\csp\Provider')).Output
    Assert ($csp -match [regex]::Escape($ProviderName)) "CA is not using the provider:`n$csp"
    $r = Invoke-Native 'certutil' @('-ca.cert', $caCert)
    Assert ($r.Code -eq 0) "certutil -ca.cert failed: $($r.Output)"
    $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $caCert
    Assert ($ca.Subject -match $caName) "unexpected CA subject $($ca.Subject)"
    Assert-CertKeyMatchesVault $ca
    # Self-signed: its own signature must verify, which proves Key Vault signed the CA certificate.
    Assert-ChainSignatures $ca $ca 1
  }

  Step 'Issue a certificate signed by the Key Vault key' {
    Assert $script:CaReady 'skipped: the CA was not configured'
    $req = Join-Path $Root 'leaf.req'; $cer = Join-Path $Root 'leaf.cer'; $inf = Join-Path $Root 'leaf.inf'
    Remove-Item $req, $cer -ErrorAction SilentlyContinue
    @'
[NewRequest]
Subject = "CN=secotron-akv-test-leaf"
KeyLength = 2048
Exportable = FALSE
MachineKeySet = TRUE
RequestType = PKCS10
'@ | Set-Content -Encoding ASCII $inf
    $r = Invoke-Native 'certreq' @('-new', '-f', $inf, $req)
    Assert ($r.Code -eq 0) "certreq -new failed: $($r.Output)"
    $r = Invoke-Native 'certreq' @('-submit', '-f', '-config', $caConfig, $req, $cer)
    # A standalone CA leaves the request pending until an administrator issues it.
    Assert ($r.Output -match 'RequestId:\s*(\d+)') "no request id in certreq output:`n$($r.Output)"
    $id = $Matches[1]
    $r = Invoke-Native 'certutil' @('-config', $caConfig, '-resubmit', $id)
    Assert ($r.Code -eq 0) "certutil -resubmit failed: $($r.Output)"
    $r = Invoke-Native 'certreq' @('-retrieve', '-f', '-config', $caConfig, $id, $cer)
    Assert ($r.Code -eq 0) "certreq -retrieve failed: $($r.Output)"
    $leaf = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $cer
    $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $caCert
    Assert ($leaf.Issuer -eq $ca.Subject) "issuer $($leaf.Issuer) is not the CA"
    Assert-ChainSignatures $leaf $ca 2
  }

  Step 'Publish a CRL signed by the Key Vault key' {
    Assert $script:CaReady 'skipped: the CA was not configured'
    $r = Invoke-Native 'certutil' @('-CRL')
    Assert ($r.Code -eq 0) "certutil -CRL failed: $($r.Output)"
    $crl = Get-ChildItem (Join-Path $env:windir 'System32\CertSrv\CertEnroll\*.crl') | Sort-Object LastWriteTime | Select-Object -Last 1
    Assert ($null -ne $crl) 'no CRL file was published'
    $v = Invoke-Native 'certutil' @('-dump', $crl.FullName)
    Assert ($v.Code -eq 0) "certutil -dump of the CRL failed: $($v.Output)"
  }

  Step 'The CA service restarts and still signs with the Key Vault key' {
    Assert $script:CaReady 'skipped: the CA was not configured'
    Restart-Service CertSvc -Force
    Start-Sleep -Seconds 4
    Assert ((Get-Service CertSvc).Status -eq 'Running') 'CertSvc did not come back up'
    $r = Invoke-Native 'certutil' @('-CRL')
    Assert ($r.Code -eq 0) "certutil -CRL after restart failed: $($r.Output)"
  }

  Step 'Renew the CA certificate with the same Key Vault key' {
    Assert $script:CaReady 'skipped: the CA was not configured'
    $hashKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$caName"
    $before = @((Get-ItemProperty $hashKey).CACertHash)
    $r = Invoke-Native 'certutil' @('-f', '-renewCert', 'ReuseKeys') 180
    Assert ($r.Code -eq 0) "certutil -renewCert ReuseKeys failed: $($r.Output)"
    Restart-Service CertSvc -Force
    Start-Sleep -Seconds 4
    Assert ((Get-Service CertSvc).Status -eq 'Running') 'CertSvc did not come back up after the renewal'
    $after = @((Get-ItemProperty $hashKey).CACertHash)
    Assert ($after.Count -eq $before.Count + 1) "expected one more CA certificate, had $($before.Count), now $($after.Count)"
    $thumb = ($after[-1] -replace '\s', '').ToUpper()
    $new = Get-Item "Cert:\LocalMachine\My\$thumb"
    Assert-CertKeyMatchesVault $new
    Assert-ChainSignatures $new $new 1
    $r = Invoke-Native 'certutil' @('-CRL')
    Assert ($r.Code -eq 0) "certutil -CRL after renewal failed: $($r.Output)"
  }

  if ($results | Where-Object { -not $_.Ok -and $_.Name -match 'CA|Issue|CRL|Renew' }) { Show-CaEvents }
}

# ---- summary ---------------------------------------------------------------------------

$failed = @($results | Where-Object { -not $_.Ok })
if ($failed.Count -gt 0) { Show-KspEvents 25 }
Say ''
Say ("{0} steps, {1} passed, {2} failed" -f $results.Count, ($results.Count - $failed.Count), $failed.Count)
if ($failed.Count -eq 0) { Say 'AKVKSP-RESULT: PASS'; exit 0 }
Say 'AKVKSP-RESULT: FAIL'
exit 1
