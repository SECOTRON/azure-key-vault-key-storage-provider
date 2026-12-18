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

# PFXImportCertStore in-process: the PFX password never appears on a command line (certutil -p
# would put it in the process list and in process-creation audit events). The key goes to a
# CNG key storage provider (PKCS12_ALWAYS_CNG_KSP), machine key set, not exportable.
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
public static class AkvPfx {
  [StructLayout(LayoutKind.Sequential)] struct Blob { public int cbData; public IntPtr pbData; }
  [DllImport("crypt32.dll", SetLastError = true)] static extern IntPtr PFXImportCertStore(ref Blob pfx, IntPtr password, uint flags);
  [DllImport("crypt32.dll", SetLastError = true)] static extern IntPtr CertEnumCertificatesInStore(IntPtr store, IntPtr prev);
  [DllImport("crypt32.dll")] static extern bool CertCloseStore(IntPtr store, uint flags);
  const uint CRYPT_MACHINE_KEYSET = 0x20, PKCS12_ALWAYS_CNG_KSP = 0x200;
  public static string ImportToLocalMachineMy(byte[] pfx, IntPtr password) {
    var blob = new Blob { cbData = pfx.Length, pbData = Marshal.AllocHGlobal(pfx.Length) };
    try {
      Marshal.Copy(pfx, 0, blob.pbData, pfx.Length);
      IntPtr temp = PFXImportCertStore(ref blob, password, CRYPT_MACHINE_KEYSET | PKCS12_ALWAYS_CNG_KSP);
      if (temp == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
      try {
        var my = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        my.Open(OpenFlags.ReadWrite);
        try {
          string thumb = null;
          IntPtr ctx = IntPtr.Zero;
          while ((ctx = CertEnumCertificatesInStore(temp, ctx)) != IntPtr.Zero) {
            var c = new X509Certificate2(ctx);
            if (c.HasPrivateKey) { my.Add(c); thumb = c.Thumbprint; }
          }
          if (thumb == null) throw new InvalidOperationException("no certificate with a private key in the PFX");
          return thumb;
        } finally { my.Close(); }
      } finally { CertCloseStore(temp, 0); }
    } finally { Marshal.FreeHGlobal(blob.pbData); }
  }
}
"@

$script:thumb = $null
try {
Step 'Import the certificate into LocalMachine\My (CNG, non-exportable) as TROUBLESHOOTING / TECHNICAL describe' {
  # Unmanaged copy of the password for PFXImportCertStore, zeroed right after the import.
  $ptr = [Runtime.InteropServices.Marshal]::StringToHGlobalUni((Get-Content "$Root\sp-pfx-password.txt" -Raw).Trim())
  try { $script:thumb = [AkvPfx]::ImportToLocalMachineMy([IO.File]::ReadAllBytes("$Root\sp.pfx"), $ptr) }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($ptr) }
  Assert (Test-Path "Cert:\LocalMachine\My\$($script:thumb)") 'certificate not in LocalMachine\My'
  Say "    thumbprint $($script:thumb)"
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

Step 'set-secret: stores the client secret read from stdin in LSA private data' {
  $secret = (Get-Content "$Root\sp-secret.txt" -Raw).Trim()
  $ErrorActionPreference = 'Continue'
  $out = ($secret | & $cli set-secret $ClientId 2>&1 | Out-String)
  $ErrorActionPreference = 'Stop'
  Assert ($LASTEXITCODE -eq 0) "set-secret exit $LASTEXITCODE"
  Assert ($out -notmatch [regex]::Escape($secret)) 'set-secret echoed the secret'
}

Step 'Service principal with the LSA-stored secret: the CA signs a CRL' {
  Use-Auth ([ordered]@{ method = 'service_principal'; tenant_id = $TenantId; client_id = $ClientId; client_secret = 'lsa' })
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
  'not-the-secret' | & $cli set-secret $ClientId 2>&1 | Out-Null
  $ErrorActionPreference = 'Stop'
  $since = (Get-Date).AddSeconds(-1)
  Use-Auth ([ordered]@{ method = 'service_principal'; tenant_id = $TenantId; client_id = $ClientId; client_secret = 'lsa' })
  $r = Publish-Crl $since
  Assert ($r.ExitCode -ne 0) 'certutil -crl unexpectedly succeeded'
  $msgs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; StartTime = $since } -ErrorAction SilentlyContinue | ForEach-Object Message) -join "`n"
  Assert ($msgs -match 'AADSTS') 'no AADSTS code in the events'
  Assert ($msgs -notmatch 'not-the-secret') 'the secret appears in the event log'
}

} finally {
  # Back to the managed identity configuration, remove the test certificate and the
  # credential files, whatever happened above.
  Set-Content $cfgPath -Value $original -Encoding UTF8
  try { Restart-Service certsvc -Force -ErrorAction Stop } catch { Say "    certsvc: $($_.Exception.Message)" }
  if ($script:thumb) { Remove-Item "Cert:\LocalMachine\My\$($script:thumb)" -DeleteKey -ErrorAction SilentlyContinue }
  try { & $cli remove-secret $ClientId 2>&1 | Out-Null } catch { }
  Remove-Item "$Root\sp.pfx", "$Root\sp-pfx-password.txt", "$Root\sp-secret.txt" -Force -ErrorAction SilentlyContinue
}

Say ("{0} steps, {1} passed, {2} failed" -f ($script:Pass + $script:Fail), $script:Pass, $script:Fail)
if ($script:Fail -eq 0) { Say 'AKVKSP-RESULT: PASS'; exit 0 } else { Say 'AKVKSP-RESULT: FAIL'; exit 1 }
