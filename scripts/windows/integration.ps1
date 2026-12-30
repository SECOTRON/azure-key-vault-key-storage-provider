<#
  On-VM integration tests for the Azure Key Vault key storage provider.
  Runs as SYSTEM (az vm run-command), Windows PowerShell 5.1 / .NET Framework 4.8.

  Stages: MSI lifecycle (install, upgrade, uninstall keep config.json) -> install + register
  the provider -> enumerate keys -> sign through CNG with RSA and EC keys and verify against
  Key Vault's public key -> stand up a throwaway standalone root CA whose private key lives in
  Key Vault -> issue a certificate and a CRL from it -> renew the CA certificate with the same
  key, then with a new Key Vault key -> optionally (-SubCa) a subordinate CA on a Key Vault key,
  signed by a throwaway local test root.

  With MSIs in the package (CI), the provider is installed through the MSI, as users do;
  without (local mingw builds), the binaries are copied and registered with the CLI.

  Prints PASS/FAIL per step and a final "AKVKSP-RESULT: PASS|FAIL" line.
#>
param(
  [Parameter(Mandatory)][string]$Root,      # extracted package: binaries (and MSIs), keys.json, msi.ps1
  [string]$CaKey = 'StdRsa',                # key (from keys.json) the test CA is built on
  [switch]$SkipCa,
  [switch]$ResetCa,                         # remove an existing test CA first
  [switch]$SubCa,                           # afterwards, replace the root CA by a subordinate CA
  [switch]$SkipCreate                       # skip the key creation step (runs when create-vault.json is in the package)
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
      # A tool that waits on a message box (session 0: nobody can answer it). Say what it asked.
      $dialog = try { (Get-WindowText $p.Id) -join ' | ' } catch { '' }
      try { $p.Kill() } catch { }
      $code = -1
      $note = "`n[timed out after ${TimeoutSec}s and was killed]"
      if ($dialog) { $note += " [window: $dialog]" }
    }
    $text = ((Get-Content $out -Raw -ErrorAction SilentlyContinue) + (Get-Content $err -Raw -ErrorAction SilentlyContinue) + $note)
    [pscustomobject]@{ Code = $code; Output = "$text".Trim() }
  } finally { Remove-Item $out, $err -ErrorAction SilentlyContinue }
}

# Text of the windows (and their controls) a process shows, e.g. a message box.
function Get-WindowText([int]$ProcessId) {
  if (-not ('AkvWin' -as [type])) {
    Add-Type -TypeDefinition @'
using System; using System.Text; using System.Runtime.InteropServices; using System.Collections.Generic;
public static class AkvWin {
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr p, EnumProc f, IntPtr l);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  static string Text(IntPtr h) { var sb = new StringBuilder(2048); GetWindowText(h, sb, 2048); return sb.ToString(); }
  public static List<string> Of(uint pid) {
    var r = new List<string>();
    EnumWindows((h, l) => {
      uint p; GetWindowThreadProcessId(h, out p);
      if (p == pid) { r.Add(Text(h)); EnumChildWindows(h, (c, l2) => { var t = Text(c); if (t.Length > 0) r.Add(t); return true; }, IntPtr.Zero); }
      return true;
    }, IntPtr.Zero);
    return r;
  }
}
'@
  }
  @([AkvWin]::Of([uint32]$ProcessId) | Where-Object { $_ })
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

# HTTP status of a failed Invoke-RestMethod / Invoke-WebRequest; 0 without an HTTP response.
function Get-HttpStatus($ErrorRecord) {
  $resp = $ErrorRecord.Exception.Response
  if ($null -eq $resp -or $null -eq $resp.StatusCode) { return 0 }
  [int]$resp.StatusCode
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

# Curve details of an EC JWK: the .NET curve name, key size, the hash that pairs with it and
# the AD CS / CNG algorithm names.
function Get-EcCurve($Jwk) {
  switch ($Jwk.crv) {
    'P-256' { @{ Name = 'nistP256'; Bits = 256; Hash = 'SHA256'; AdcsAlg = 'ECDSA_P256'; Cng = [System.Security.Cryptography.CngAlgorithm]::ECDsaP256 } }
    'P-384' { @{ Name = 'nistP384'; Bits = 384; Hash = 'SHA384'; AdcsAlg = 'ECDSA_P384'; Cng = [System.Security.Cryptography.CngAlgorithm]::ECDsaP384 } }
    'P-521' { @{ Name = 'nistP521'; Bits = 521; Hash = 'SHA512'; AdcsAlg = 'ECDSA_P521'; Cng = [System.Security.Cryptography.CngAlgorithm]::ECDsaP521 } }
    default { throw "unsupported curve $($Jwk.crv)" }
  }
}

function Test-RsaKey([string]$Name, [string]$Uri) {
  $jwk = Get-Jwk $Uri
  $cng = Open-CngKey $Name
  $rsa = New-Object "$Crypto.RSACng" -ArgumentList $cng
  try {
    $bits = (ConvertFrom-B64Url $jwk.n).Length * 8
    Assert ($rsa.KeySize -eq $bits) "key size is $($rsa.KeySize), expected $bits"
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
      Assert ($sig.Length -eq $bits / 8) "$h signature is $($sig.Length) bytes, expected $($bits / 8)"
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
  $curve = Get-EcCurve $jwk
  try {
    Assert ($ec.KeySize -eq $curve.Bits) "key size is $($ec.KeySize), expected $($curve.Bits)"
    $q = $ec.ExportParameters($false).Q
    Assert (Same-Bytes $q.X (ConvertFrom-B64Url $jwk.x)) 'exported X differs from Key Vault'
    Assert (Same-Bytes $q.Y (ConvertFrom-B64Url $jwk.y)) 'exported Y differs from Key Vault'

    $point = New-Object "$Crypto.ECPoint"
    $point.X = ConvertFrom-B64Url $jwk.x
    $point.Y = ConvertFrom-B64Url $jwk.y
    $params = New-Object "$Crypto.ECParameters"
    $params.Curve = [System.Security.Cryptography.ECCurve]::CreateFromFriendlyName($curve.Name)
    $params.Q = $point
    $ref = [System.Security.Cryptography.ECDsa]::Create($params)

    $data = [Text.Encoding]::UTF8.GetBytes('SECOTRON AKV KSP on-VM test')
    $alg = [System.Security.Cryptography.HashAlgorithmName]::new($curve.Hash)
    $sig = $ec.SignData($data, $alg)
    $len = 2 * [math]::Ceiling($curve.Bits / 8)
    Assert ($sig.Length -eq $len) "ECDSA signature is $($sig.Length) bytes, expected $len (r||s)"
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

# ---- independent signature checks: DER structure + Key Vault's public key ---------------

function Read-Der([byte[]]$B, [int]$At) {
  $len = [int]$B[$At + 1]; $hdr = 2
  if ($len -band 0x80) {
    $n = $len -band 0x7F; $len = 0
    for ($i = 0; $i -lt $n; $i++) { $len = ($len -shl 8) -bor $B[$At + 2 + $i] }
    $hdr += $n
  }
  [pscustomobject]@{ Tag = $B[$At]; Start = $At; Content = $At + $hdr; Length = $len; End = $At + $hdr + $len }
}

function Get-Slice([byte[]]$B, [int]$From, [int]$Count) {
  $r = New-Object byte[] $Count
  [Array]::Copy($B, $From, $r, 0, $Count)
  , $r
}

# One DER element: tag, definite length, content.
function New-Der([byte]$Tag, [byte[]]$Content) {
  $n = $Content.Length
  $hdr = if ($n -lt 0x80) { @($Tag, $n) } elseif ($n -lt 0x100) { @($Tag, 0x81, $n) } else { @($Tag, 0x82, ($n -shr 8), ($n -band 0xFF)) }
  , [byte[]]($hdr + $Content)
}

# A certificate or CRL is SEQUENCE { tbs, signatureAlgorithm, BIT STRING signature }.
function Split-Signed([byte[]]$Der) {
  $outer = Read-Der $Der 0
  $tbs = Read-Der $Der $outer.Content
  $alg = Read-Der $Der $tbs.End
  $sig = Read-Der $Der $alg.End
  [pscustomobject]@{
    Tbs       = (Get-Slice $Der $tbs.Start ($tbs.End - $tbs.Start))
    Signature = (Get-Slice $Der ($sig.Content + 1) ($sig.Length - 1))   # skip the unused-bits byte
  }
}

# ECDSA signatures in X.509 are DER SEQUENCE { r, s }; .NET Framework verifies r || s.
function ConvertFrom-DerEcdsa([byte[]]$Sig, [int]$Size = 32) {
  $seq = Read-Der $Sig 0
  $out = New-Object byte[] (2 * $Size)
  $at = $seq.Content
  foreach ($half in 0, 1) {
    $int = Read-Der $Sig $at
    $skip = [Math]::Max(0, $int.Length - $Size)   # a leading 0x00 keeps an INTEGER positive
    $n = $int.Length - $skip
    [Array]::Copy($Sig, $int.Content + $skip, $out, $half * $Size + ($Size - $n), $n)
    $at = $int.End
  }
  , $out
}

# Whether $Der (a certificate or CRL) was signed by the Key Vault key $Jwk, with SHA-256, -384
# or -512 (a P-384 CA signs with SHA-384).
function Test-SignedBy([byte[]]$Der, $Jwk) {
  $s = Split-Signed $Der
  $hashes = 'SHA256', 'SHA384', 'SHA512' | ForEach-Object { [System.Security.Cryptography.HashAlgorithmName]::new($_) }
  if ($Jwk.kty -match '^EC') {
    $point = New-Object "$Crypto.ECPoint"
    $point.X = ConvertFrom-B64Url $Jwk.x
    $point.Y = ConvertFrom-B64Url $Jwk.y
    $params = New-Object "$Crypto.ECParameters"
    $params.Curve = [System.Security.Cryptography.ECCurve]::CreateFromFriendlyName((Get-EcCurve $Jwk).Name)
    $params.Q = $point
    $ec = [System.Security.Cryptography.ECDsa]::Create($params)
    $sig = ConvertFrom-DerEcdsa $s.Signature ([math]::Ceiling((Get-EcCurve $Jwk).Bits / 8))
    try { [bool](@($hashes | Where-Object { $ec.VerifyData($s.Tbs, $sig, $_) }).Count) } finally { $ec.Dispose() }
  } else {
    $p = New-Object "$Crypto.RSAParameters"
    $p.Modulus = ConvertFrom-B64Url $Jwk.n
    $p.Exponent = ConvertFrom-B64Url $Jwk.e
    $rsa = [System.Security.Cryptography.RSA]::Create()
    $rsa.ImportParameters($p)
    $pad = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    try { [bool](@($hashes | Where-Object { $rsa.VerifyData($s.Tbs, $s.Signature, $_, $pad) }).Count) } finally { $rsa.Dispose() }
  }
}

# Whether a certificate's public key is the Key Vault key $Jwk.
function Test-CertKey($Cert, $Jwk) {
  if ($Jwk.kty -match '^EC') {
    $q = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert).ExportParameters($false).Q
    (Same-Bytes $q.X (ConvertFrom-B64Url $Jwk.x)) -and (Same-Bytes $q.Y (ConvertFrom-B64Url $Jwk.y))
  } else {
    $mod = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert).ExportParameters($false).Modulus
    Same-Bytes $mod (ConvertFrom-B64Url $Jwk.n)
  }
}

# (Re)starts CertSvc and waits until the CA answers requests (certutil -ping), not just until
# the service reports Running: the RPC interface comes up a few seconds later.
function Start-Ca([switch]$Restart, [int]$TimeoutSec = 90) {
  if ($Restart) { Restart-Service CertSvc -Force } elseif ((Get-Service CertSvc).Status -ne 'Running') { Start-Service CertSvc }
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  do {
    if ((Invoke-Native 'certutil' @('-ping') 20).Code -eq 0) { return }
    Start-Sleep -Seconds 2
  } while ((Get-Date) -lt $deadline)
  throw "the CA does not answer certutil -ping after ${TimeoutSec}s (service: $((Get-Service CertSvc).Status))"
}

# A CRL in LocalMachine\CA, where revocation checking finds it without fetching a URL.
function Set-StoreCrl([byte[]]$Crl, [switch]$Remove) {
  if (-not ('AkvCrl' -as [type])) {
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class AkvCrl {
  [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CertOpenStore(IntPtr prov, uint enc, IntPtr hprov, uint flags, string para);
  [DllImport("crypt32.dll", SetLastError = true)] static extern bool CertCloseStore(IntPtr s, uint f);
  [DllImport("crypt32.dll", SetLastError = true)] static extern bool CertAddEncodedCRLToStore(IntPtr s, uint enc, byte[] pb, uint cb, uint disp, IntPtr pp);
  [DllImport("crypt32.dll")] static extern IntPtr CertEnumCRLsInStore(IntPtr s, IntPtr prev);
  [DllImport("crypt32.dll")] static extern IntPtr CertDuplicateCRLContext(IntPtr c);
  [DllImport("crypt32.dll", SetLastError = true)] static extern bool CertDeleteCRLFromStore(IntPtr c);
  [StructLayout(LayoutKind.Sequential)] struct CRL_CONTEXT { public uint enc; public IntPtr pb; public uint cb; public IntPtr info; public IntPtr store; }
  static IntPtr Open() {
    IntPtr s = CertOpenStore((IntPtr)10, 0, IntPtr.Zero, 0x20000, "CA");   // SYSTEM_W, LOCAL_MACHINE
    if (s == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
    return s;
  }
  public static void Add(byte[] crl) {
    IntPtr s = Open();
    try { if (!CertAddEncodedCRLToStore(s, 0x10001, crl, (uint)crl.Length, 3, IntPtr.Zero)) throw new System.ComponentModel.Win32Exception(); }
    finally { CertCloseStore(s, 0); }
  }
  public static int Remove(byte[] crl) {
    IntPtr s = Open(); int n = 0;
    try {
      IntPtr c = IntPtr.Zero;
      while ((c = CertEnumCRLsInStore(s, c)) != IntPtr.Zero) {
        var ctx = (CRL_CONTEXT)Marshal.PtrToStructure(c, typeof(CRL_CONTEXT));
        var b = new byte[ctx.cb]; Marshal.Copy(ctx.pb, b, 0, b.Length);
        if (Convert.ToBase64String(b) == Convert.ToBase64String(crl)) { CertDeleteCRLFromStore(CertDuplicateCRLContext(c)); n++; }
      }
    } finally { CertCloseStore(s, 0); }
    return n;
  }
}
'@
  }
  if ($Remove) { [void][AkvCrl]::Remove($Crl) } else { [AkvCrl]::Add($Crl) }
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
# CA key -> a second key of the same type, for the new-key renewal (software keys only).
$renewalUris = @{}
$rfile = Join-Path $Root 'renewal-keys.json'
if (Test-Path $rfile) { foreach ($p in (Get-Content $rfile -Raw | ConvertFrom-Json).PSObject.Properties) { $renewalUris[$p.Name] = $p.Value } }
# The subordinate CA (-SubCa) gets its own key container, on the same Key Vault key as the root.
$SubCaName = 'AKVKSP Test Sub CA'
$TestRootKey = 'AkvKspThrowawayTestRoot'
$TestRootSubject = 'CN=AKVKSP Throwaway Test Root, O=SECOTRON test'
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
# Keys created (adopted) by an earlier run's CA renewal: a fresh CA must create them again.
# Records of keys the provider generated (config.json "create") go too: a clean slate.
if ($ResetCa) {
  Remove-Item 'HKLM:\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys' -Recurse -ErrorAction SilentlyContinue
  Remove-Item 'HKLM:\SOFTWARE\SECOTRON\AKV-KSP\GeneratedKeys' -Recurse -ErrorAction SilentlyContinue
}
# A DLL copied by an earlier non-MSI run: the MSI would keep a same-version file in place.
if ($useMsi) { Remove-Item $dllPath -Force -ErrorAction SilentlyContinue }

if ($useMsi -and $msis.Count -ge 2) {
  Step 'MSI: install, upgrade and uninstall leave config.json untouched' {
    $old = $msis[0]; $new = $msis[-1]
    Protect-KspConfigFolder $cfgDir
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
  if ($SubCa) { $cfgKeys[$SubCaName] = $keyUris[$CaKey] }
  $diag = @{ event_log = $true; audit = $true; verbose = $true }
  if ($script:Telemetry) { $diag['app_insights_connection_string'] = (Get-Content $tfile -Raw | ConvertFrom-Json).connection_string }
  $cfg = @{ keys = $cfgKeys; diagnostics = $diag }
  Protect-KspConfigFolder $cfgDir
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

# configure (docs/reference/configure.md). This process has loaded config.json already, so the
# edits below do not affect later steps; the original file is put back byte for byte.
Step 'configure: checks keys live, refuses to write on a failure, writes atomically with a backup and keeps the protection' {
  $orig = [IO.File]::ReadAllBytes($cfgFile)
  $origHash = (Get-FileHash $cfgFile).Hash
  $dirSddl = (Get-Acl $cfgDir).Sddl
  $oldBackups = @(Get-ChildItem $cfgDir -Filter 'config.json.bak-*' | ForEach-Object FullName)
  $uri = $keyUris[$CaKey]
  try {
    $r = Invoke-Native $register @('configure', '--client-secret', 'x')
    Assert ($r.Code -eq 2) "a secret on the command line was not refused (exit $($r.Code)): $($r.Output)"

    # BrokenKey (no such key in Key Vault) fails its check: exit 5, nothing written.
    $r = Invoke-Native $register @('configure', '--key', "Configure Test=$uri", '--dry-run')
    Say ($r.Output -split "`r?`n" | Where-Object { $_ -match '^\s+\[' } | Out-String).TrimEnd() | Out-Host
    Assert ($r.Code -eq 5) "dry run with a missing key should exit 5, got $($r.Code): $($r.Output)"
    Assert ($r.Output -match '\[OK  \] keys "Configure Test": (RSA|EC) .*test signature (RS|ES)\d{3}') "no passing test signature for the new key: $($r.Output)"
    Assert ($r.Output -match '\[FAIL\] keys "BrokenKey"') "the missing key did not fail its check: $($r.Output)"
    $r = Invoke-Native $register @('configure', '--key', "Configure Test=$uri", '--yes')
    Assert ($r.Code -eq 5 -and $r.Output -match 'nothing written') "a failed check still wrote (exit $($r.Code)): $($r.Output)"
    Assert ((Get-FileHash $cfgFile).Hash -eq $origHash) 'config.json changed although the checks failed'

    $r = Invoke-Native $register @('configure', '--key', "Configure Test=$uri", '--remove-key', 'BrokenKey', '--yes')
    Assert ($r.Code -eq 0) "configure failed (exit $($r.Code)): $($r.Output)"
    $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json
    Assert ($cfg.keys.'Configure Test' -eq $uri) 'the new key is not in config.json'
    Assert (-not $cfg.keys.BrokenKey) 'the removed key is still in config.json'
    Assert ($r.Output -match [regex]::Escape($ProviderName)) "configure did not show status: $($r.Output)"
    $backups = @(Get-ChildItem $cfgDir -Filter 'config.json.bak-*' | Where-Object { $oldBackups -notcontains $_.FullName })
    Assert ($backups.Count -eq 1) "expected one new backup, found $($backups.Count)"
    Assert (Same-Bytes ([IO.File]::ReadAllBytes($backups[0].FullName)) $orig) 'the backup is not the previous config.json'
    Assert (-not (Test-Path "$cfgFile.new")) 'config.json.new was left behind'
    Assert ((Get-Acl $cfgDir).Sddl -eq $dirSddl) 'the folder permissions changed'
    $acl = Get-Acl $cfgFile
    Assert ($acl.Owner -match 'SYSTEM|Administrators') "config.json is owned by $($acl.Owner)"
    $writers = @($acl.Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.FileSystemRights -match 'Write|Modify|FullControl|Delete|ChangePermissions|TakeOwnership' -and
        $_.IdentityReference -notmatch 'SYSTEM|Administrators|TrustedInstaller' })
    Assert ($writers.Count -eq 0) "config.json is writable by $(($writers | ForEach-Object IdentityReference) -join ', ')"

    # Unchanged: says so, writes nothing.
    $h = (Get-FileHash $cfgFile).Hash
    $r = Invoke-Native $register @('configure', '--key', "Configure Test=$uri", '--yes', '--no-validate')
    Assert ($r.Code -eq 0 -and $r.Output -match 'up to date') "re-running the same change: exit $($r.Code): $($r.Output)"
    Assert ((Get-FileHash $cfgFile).Hash -eq $h) 'an unchanged configuration was rewritten'
  } finally {
    [IO.File]::WriteAllBytes($cfgFile, $orig)
    Get-ChildItem $cfgDir -Filter 'config.json.bak-*' | Where-Object { $oldBackups -notcontains $_.FullName } | Remove-Item -Force
  }
}

Step 'configure --migrate: misspelt settings renamed, unversioned key pinned, backup kept' {
  $orig = [IO.File]::ReadAllBytes($cfgFile)
  $oldBackups = @(Get-ChildItem $cfgDir -Filter 'config.json.bak-*' | ForEach-Object FullName)
  $unversioned = $keyUris[$CaKey] -replace '/[0-9a-fA-F]{32}$', ''
  try {
    # Hand-edited the old way: a misspelt top-level and diagnostics setting, no key version.
    $legacy = @{ keys = @{ 'Migrate Test' = $unversioned }; allowed_caller = @('S-1-5-19'); diagnostics = @{ verbos = $true } }
    [IO.File]::WriteAllText($cfgFile, ($legacy | ConvertTo-Json -Depth 4))
    $r = Invoke-Native $register @('configure', '--migrate', '--check')
    Assert ($r.Code -eq 6) "--migrate --check on an old file should exit 6, got $($r.Code): $($r.Output)"
    Assert ($r.Output -match 'allowed_callers' -and $r.Output -match 'no version') "--check does not name the fixes: $($r.Output)"

    $r = Invoke-Native $register @('configure', '--migrate', '--yes')
    Assert ($r.Code -eq 0) "--migrate failed (exit $($r.Code)): $($r.Output)"
    $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json
    Assert (@($cfg.allowed_callers) -contains 'S-1-5-19') 'allowed_caller was not renamed'
    Assert (-not $cfg.PSObject.Properties['allowed_caller']) 'the misspelt setting is still there'
    Assert ($cfg.diagnostics.verbose -eq $true) 'diagnostics.verbos was not renamed'
    Assert ($cfg.keys.'Migrate Test' -match ([regex]::Escape($unversioned) + '/[0-9a-f]{32}$')) "the key was not pinned: $($cfg.keys.'Migrate Test')"
    $backups = @(Get-ChildItem $cfgDir -Filter 'config.json.bak-*' | Where-Object { $oldBackups -notcontains $_.FullName })
    Assert ($backups.Count -eq 1) "expected one backup of the old file, found $($backups.Count)"

    $r = Invoke-Native $register @('configure', '--migrate', '--check')
    Assert ($r.Code -eq 0) "a migrated file still needs migrating (exit $($r.Code)): $($r.Output)"
  } finally {
    [IO.File]::WriteAllBytes($cfgFile, $orig)
    Get-ChildItem $cfgDir -Filter 'config.json.bak-*' | Where-Object { $oldBackups -notcontains $_.FullName } | Remove-Item -Force
  }
}

Step 'Unattended: configure --from an answers file and the VM user data; MSI properties run configure' {
  $orig = [IO.File]::ReadAllBytes($cfgFile)
  $oldBackups = @(Get-ChildItem $cfgDir -Filter 'config.json.bak-*' | ForEach-Object FullName)
  $uri = $keyUris[$CaKey]
  $answers = Join-Path $env:TEMP 'akvksp-answers.json'
  try {
    @{ keys = @{ 'Answers Test' = $uri } } | ConvertTo-Json | Set-Content -Encoding ASCII $answers
    $r = Invoke-Native $register @('configure', '--from', $answers, '--yes')
    Assert ($r.Code -eq 0) "--from file failed (exit $($r.Code)): $($r.Output)"
    $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json
    Assert ($cfg.keys.'Answers Test' -eq $uri -and @($cfg.keys.PSObject.Properties).Count -eq 1) "config.json is not the answers file: $($cfg | ConvertTo-Json -Compress)"

    # infra/main.tf gives the VM user data with a secotron_akv_ksp section.
    $r = Invoke-Native $register @('configure', '--from', 'azure-user-data', '--yes')
    Assert ($r.Code -eq 0) "--from azure-user-data failed (exit $($r.Code)): $($r.Output)"
    $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json
    Assert ($cfg.keys.'UserData Test' -match '^https://.*/keys/') "user data key missing: $($cfg | ConvertTo-Json -Compress)"
    Assert (-not $cfg.PSObject.Properties['other_tool']) 'another tool''s user data leaked into config.json'

    if ($useMsi) {
      # A repair with the properties set: configure runs as LocalSystem and merges the key.
      $msi = $msis[-1].FullName
      $repair = @('/i', "`"$msi`"", 'REINSTALL=ALL', 'REINSTALLMODE=omus')
      $rc = Invoke-Msiexec ($repair + @('AKV_KEY_NAME="MSI Test"', "AKV_KEY_URI=$uri")) (Join-Path $logDir 'msi-configure.log')
      Assert ($rc -in 0, 3010) "msiexec with AKV_KEY_URI exited $rc"
      $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json
      Assert ($cfg.keys.'MSI Test' -eq $uri) 'AKV_KEY_NAME / AKV_KEY_URI did not reach config.json'
      Assert ($cfg.keys.'UserData Test') 'the MSI replaced instead of merging'
      # A key that fails its check: logged, written anyway, the installation still succeeds.
      $broken = $uri -replace '/keys/[^/]+/[^/]+$', '/keys/no-such-key-akvksp/0123456789abcdef0123456789abcdef'
      $rc = Invoke-Msiexec ($repair + @('AKV_KEY_NAME="MSI Broken"', "AKV_KEY_URI=$broken")) (Join-Path $logDir 'msi-configure-broken.log')
      Assert ($rc -in 0, 3010) "a failed check failed the installation ($rc) without AKV_STRICT"
      $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json
      Assert ($cfg.keys.'MSI Broken' -eq $broken) 'without AKV_STRICT the configuration is written despite the failed check'
    }
  } finally {
    Remove-Item $answers -ErrorAction SilentlyContinue
    [IO.File]::WriteAllBytes($cfgFile, $orig)
    Get-ChildItem $cfgDir -Filter 'config.json.bak-*' | Where-Object { $oldBackups -notcontains $_.FullName } | Remove-Item -Force
  }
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
  $jwk = try { Get-Jwk $uri } catch { $null }
  if ($null -eq $jwk) {
    Step "Read $name from Key Vault" { throw "GET $uri failed" }
  } elseif ($jwk.kty -match '^EC') {
    $c = Get-EcCurve $jwk
    Step "Sign with $name (ECDSA $($jwk.crv), $($c.Hash)) and verify against Key Vault" { Test-EcKey $name $uri }
  } else {
    Step "Sign with $name (RSA $((ConvertFrom-B64Url $jwk.n).Length * 8), SHA-256/384/512) and verify against Key Vault" { Test-RsaKey $name $uri }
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

# ---- key creation (config.json "create"): one step, in a child powershell.exe ------------
# The provider reads config.json once per process and this process has already loaded it
# (without "create": the CA stages below must refuse unlisted names, event 206). A child
# powershell.exe gets a config that lets it create keys in the run's dedicated vault; the
# original config.json is restored before anything else runs.
$createFile = Join-Path $Root 'create-vault.json'
$createVault = if (Test-Path $createFile) { "$((Get-Content $createFile -Raw | ConvertFrom-Json).vault)".TrimEnd('/') } else { '' }
if ($SkipCreate) {
  Say 'skipping key creation: -SkipCreate'
} elseif (-not $createVault) {
  Say 'skipping key creation: no create-vault.json in the package (CI only: enable_create_test)'
} else {
  Step 'Key creation: an RSA key created through CNG signs, decrypts (OAEP-256 / OAEP / PKCS#1) and is deleted in Key Vault' {
    $name = "akvksp-create-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    $child = Join-Path $Root 'create-child.ps1'
    @'
param([string]$Provider, [string]$KeyName)
$ErrorActionPreference = 'Stop'
$C = 'System.Security.Cryptography'
$p = New-Object "$C.CngKeyCreationParameters"
$p.Provider = New-Object "$C.CngProvider" -ArgumentList $Provider
$p.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::MachineKey
$p.KeyUsage = [System.Security.Cryptography.CngKeyUsages]::AllUsages
$p.Parameters.Add((New-Object "$C.CngProperty" -ArgumentList 'Length', ([BitConverter]::GetBytes([int]2048)), ([System.Security.Cryptography.CngPropertyOptions]::None)))
$key = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::Rsa, $KeyName, $p)
$deleted = $false
try {
  $rsa = New-Object "$C.RSACng" -ArgumentList $key
  # Reference from the exported public key: encryption and verification stay in software.
  $ref = New-Object "$C.RSACng"
  $ref.ImportParameters($rsa.ExportParameters($false))
  $data = [Text.Encoding]::UTF8.GetBytes("akvksp create check $KeyName")
  $h = [System.Security.Cryptography.HashAlgorithmName]::SHA256
  $sig = $rsa.SignData($data, $h, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
  if (-not $ref.VerifyData($data, $sig, $h, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)) { throw 'the signature does not verify' }
  foreach ($pad in @([System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA1, [System.Security.Cryptography.RSAEncryptionPadding]::Pkcs1)) {
    $pt = $rsa.Decrypt($ref.Encrypt($data, $pad), $pad)
    if ([Convert]::ToBase64String($pt) -ne [Convert]::ToBase64String($data)) { throw "the $pad round trip returned other data" }
    "decrypted $pad"
  }
  $key.Delete(); $deleted = $true
  'deleted'
} finally {
  # A failed assertion must not leave the Key Vault key and its HKLM record behind.
  if (-not $deleted) { try { $key.Delete() } catch { "cleanup delete failed: $($_.Exception.Message)" } }
  $key.Dispose()
}
$reopen = $null
try { $reopen = [System.Security.Cryptography.CngKey]::Open($KeyName, (New-Object "$C.CngProvider" -ArgumentList $Provider), [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey) } catch { }
if ($reopen) { $reopen.Dispose(); throw "$KeyName still opens after the delete" }
'AKVKSP-CREATE: OK'
'@ | Set-Content -Encoding ASCII $child
    $original = Get-Content $cfgFile -Raw
    $t0 = (Get-Date).AddSeconds(-1)
    try {
      $cfg = $original | ConvertFrom-Json
      $cfg | Add-Member -NotePropertyName create -NotePropertyValue ([pscustomobject]@{ 'powershell.exe' = [pscustomobject]@{ vault = $createVault; kty = @('RSA'); prefix = 'vmtest-' } }) -Force
      $cfg | ConvertTo-Json -Depth 6 | Set-Content -Encoding ASCII $cfgFile
      $r = Invoke-Native 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $child, '-Provider', $ProviderName, '-KeyName', $name) 300
    } finally {
      [IO.File]::WriteAllText($cfgFile, $original)
      Remove-Item $child -ErrorAction SilentlyContinue
    }
    foreach ($line in ($r.Output -split "`r?`n")) { if ($line.Trim()) { Say "  child: $line" } }
    Assert ($r.Code -eq 0 -and $r.Output -match 'AKVKSP-CREATE: OK') "the child process failed (exit $($r.Code))"
    Start-Sleep -Seconds 2
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = 209, 420; StartTime = $t0 } -MaxEvents 50 -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match [regex]::Escape($name) })
    $created = @($ev | Where-Object { $_.Id -eq 209 -and $_.Message -match '^Created' })
    Assert ($created.Count -eq 1 -and $created[0].Message -match 'keyVaultKey: (\S+)') "expected one KeyCreated event (209) for $name, found $($created.Count)"
    $kid = $Matches[1]
    Assert ($kid.StartsWith("$createVault/keys/", [StringComparison]::OrdinalIgnoreCase)) "the key was created outside the dedicated vault: $kid"
    Assert (@($ev | Where-Object { $_.Id -eq 209 -and $_.Message -match 'deleted through CNG and in Key Vault' }).Count -eq 1) "no KeyDeleted event (209) for $name"
    $audit = @($ev | Where-Object { $_.Id -eq 420 })
    Assert ($audit.Count -ge 3) "expected 3 decryption audit events (420), found $($audit.Count)"
    $status = 200
    try { [void](Invoke-RestMethod -Headers @{ Authorization = "Bearer $(Get-VaultToken)" } -Uri "${kid}?api-version=7.4") } catch { $status = Get-HttpStatus $_ }
    Assert ($status -eq 404) "GET $kid answered HTTP $status after the delete, expected 404 (soft-deleted)"
    $rec = (Get-ItemProperty 'HKLM:\SOFTWARE\SECOTRON\AKV-KSP\GeneratedKeys' -ErrorAction SilentlyContinue).$name
    Assert (-not $rec) "the record of $name is still in HKLM\SOFTWARE\SECOTRON\AKV-KSP\GeneratedKeys"
    Say "  $kid created, signed, 3 decryptions (events 420), deleted (404); config.json restored"
  }
}

if (-not $SkipCa) {
  $script:CaReady = $false
  $script:CaFresh = $false
  # Algorithm and hash from the key itself: RSA with SHA-256, EC with the hash of its curve
  # (P-256: SHA-256, P-384: SHA-384, P-521: SHA-512).
  $caJwk = Get-Jwk $keyUris[$CaKey]
  $caIsEc = $caJwk.kty -match '^EC'
  $caCurve = if ($caIsEc) { Get-EcCurve $caJwk } else { $null }
  $caAlg = if ($caIsEc) { $caCurve.AdcsAlg } else { 'RSA' }
  $caHash = if ($caIsEc) { $caCurve.Hash } else { 'SHA256' }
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
    try { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = 500; StartTime = $Since } -MaxEvents 150 -ErrorAction Stop | Sort-Object RecordId | Where-Object { $_.Message -notmatch 'Algorithm Name|FreeKey|FreeProvider|FreeBuffer' } | ForEach-Object { Say ('    ' + (($_.Message -replace '\s+', ' ').Trim())) } } catch { Say '    (no provider calls)' }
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
          -HashAlgorithmName $caHash -ValidityPeriod Years -ValidityPeriodUnits 2 -Force
        Assert ($r.ErrorId -eq 0) "Install-AdcsCertificationAuthority: $($r.ErrorString)"
        $script:CaFresh = $true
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
    Start-Ca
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

  function Assert-CertKeyMatchesVault($Cert, [string]$Uri = $keyUris[$CaKey]) {
    Assert (Test-CertKey $Cert (Get-Jwk $Uri)) 'certificate public key differs from the Key Vault key'
  }

  # certreq against a standalone CA: submit, issue the pending request, retrieve the certificate.
  function Request-TestCertificate([string]$Config, [string]$Base) {
    $req = Join-Path $Root "$Base.req"; $cer = Join-Path $Root "$Base.cer"; $inf = Join-Path $Root "$Base.inf"
    Remove-Item $req, $cer -ErrorAction SilentlyContinue
    @"
[NewRequest]
Subject = "CN=secotron-akv-test-$Base"
KeyLength = 2048
Exportable = FALSE
MachineKeySet = TRUE
RequestType = PKCS10
"@ | Set-Content -Encoding ASCII $inf
    $r = Invoke-Native 'certreq' @('-new', '-f', $inf, $req)
    Assert ($r.Code -eq 0) "certreq -new failed: $($r.Output)"
    $r = Invoke-Native 'certreq' @('-submit', '-f', '-config', $Config, $req, $cer)
    # A standalone CA leaves the request pending until an administrator issues it.
    Assert ($r.Output -match 'RequestId:\s*(\d+)') "no request id in certreq output:`n$($r.Output)"
    $id = $Matches[1]
    $r = Invoke-Native 'certutil' @('-config', $Config, '-resubmit', $id)
    Assert ($r.Code -eq 0) "certutil -resubmit failed: $($r.Output)"
    $r = Invoke-Native 'certreq' @('-retrieve', '-f', '-config', $Config, $id, $cer)
    Assert ($r.Code -eq 0) "certreq -retrieve failed: $($r.Output)"
    New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $cer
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
    $leaf = Request-TestCertificate $caConfig 'leaf'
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
    Start-Ca -Restart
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
    Start-Ca -Restart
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


  # ---- renewal with a NEW key: AD CS creates "<CA name>(1)"; config.json maps it to a second
  # Key Vault key, which the provider adopts. The old key keeps signing CRLs for its certificates.
  # AD CS names the new key after the index of the CA certificate the renewal creates, which is
  # the number of CA certificates so far (`certutil -cainfo certcount`): "(2)" here, as the CA
  # was already renewed once with the same key.
  $certCount = try { @((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$caName" -ErrorAction Stop).CACertHash).Count } catch { 0 }
  $newKeyName = "$caName($certCount)"
  $newKeyUri = $renewalUris[$CaKey]
  if (-not $newKeyUri) {
    Say "skipping the new-key renewal: no second key for $CaKey in renewal-keys.json (software keys only: HSM keys cost per key version; the provider path is the same)"
  } elseif (-not $script:CaFresh) {
    Say 'skipping the new-key renewal: the CA was not installed by this run, so its next key index is unknown (use RESET_CA=1)'
  } else {
    Step "A new key named '$newKeyName' is refused while config.json does not list it (event 206)" {
      Assert $script:CaReady 'skipped: the CA was not configured'
      $t0 = (Get-Date).AddSeconds(-1)
      $kp = New-Object System.Security.Cryptography.CngKeyCreationParameters
      $kp.Provider = New-Object System.Security.Cryptography.CngProvider -ArgumentList $ProviderName
      $kp.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::MachineKey
      $alg = if ($caIsEc) { $caCurve.Cng } else { [System.Security.Cryptography.CngAlgorithm]::Rsa }
      $threw = $false
      try { [System.Security.Cryptography.CngKey]::Create($alg, $newKeyName, $kp).Dispose() } catch { $threw = $true }
      Assert $threw "creating '$newKeyName' succeeded although config.json does not list it"
      Start-Sleep -Seconds 2
      $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = 206; StartTime = $t0 } -MaxEvents 5 -ErrorAction SilentlyContinue)
      Assert ($ev.Count -gt 0) 'no event 206 for the refused key creation'
      Assert ($ev[0].Message -match [regex]::Escape("add '$newKeyName' to config.json")) "event 206 does not tell what to add: $($ev[0].Message)"
    }

    Step "Renew the CA certificate with a new Key Vault key ('$newKeyName')" {
      Assert $script:CaReady 'skipped: the CA was not configured'
      # As documented: list the new key under new_keys with the name AD CS will create, restart
      # certsvc. Until AD CS creates it, the provider reports it as not existing.
      $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json
      $cfg | Add-Member -NotePropertyName new_keys -NotePropertyValue ([pscustomobject]@{ $newKeyName = $newKeyUri }) -Force
      $cfg | ConvertTo-Json -Depth 4 | Set-Content -Encoding ASCII $cfgFile
      Start-Ca -Restart
      $hashKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$caName"
      $before = @((Get-ItemProperty $hashKey).CACertHash)
      $t0 = (Get-Date).AddSeconds(-1)
      $r = Invoke-Native 'certutil' @('-f', '-renewCert') 240
      if ($r.Code -ne 0) {
        Say '  provider calls during the renewal:'; Show-TraceSince $t0
        throw "certutil -renewCert (new key) failed: $($r.Output)"
      }
      Start-Ca -Restart
      Assert ((Get-Service CertSvc).Status -eq 'Running') 'CertSvc did not come back up after the renewal'
      $after = @((Get-ItemProperty $hashKey).CACertHash)
      Assert ($after.Count -eq $before.Count + 1) "expected one more CA certificate, had $($before.Count), now $($after.Count)"
      $script:OldCaCerts = @($before | ForEach-Object { Get-Item ("Cert:\LocalMachine\My\" + ($_ -replace '\s', '').ToUpper()) })
      $script:NewCaCert = Get-Item ("Cert:\LocalMachine\My\" + ($after[-1] -replace '\s', '').ToUpper())
      Assert (Test-CertKey $script:NewCaCert (Get-Jwk $newKeyUri)) 'the new CA certificate does not carry the new Key Vault key'
      Assert (-not (Test-CertKey $script:NewCaCert (Get-Jwk $keyUris[$CaKey]))) 'the new CA certificate still carries the old key'
      $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = 208; StartTime = $t0 } -MaxEvents 5 -ErrorAction SilentlyContinue)
      Assert ($ev.Count -gt 0) 'no KeyAdopted event (208) for the new key'
      $rec = (Get-ItemProperty 'HKLM:\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys' -ErrorAction SilentlyContinue).$newKeyName
      Assert ($rec -eq $newKeyUri) "the creation of $newKeyName was not recorded (HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys: '$rec')"
    }

    Step 'Old and new CA certificates are valid, each signed by its own Key Vault key' {
      Assert ($null -ne $script:NewCaCert) 'skipped: the new-key renewal did not complete'
      $oldJwk = Get-Jwk $keyUris[$CaKey]; $newJwk = Get-Jwk $newKeyUri
      foreach ($c in $script:OldCaCerts) {
        Assert ($c.NotAfter -gt (Get-Date)) "old CA certificate $($c.Thumbprint) has expired"
        Assert (Test-CertKey $c $oldJwk) "old CA certificate $($c.Thumbprint) does not carry the old key"
        Assert (Test-SignedBy $c.RawData $oldJwk) "old CA certificate $($c.Thumbprint) is not signed by the old key"
      }
      Assert (Test-SignedBy $script:NewCaCert.RawData $newJwk) 'the new CA certificate is not signed by the new key'
      Assert (-not (Test-SignedBy $script:NewCaCert.RawData $oldJwk)) 'the new CA certificate verifies with the old key'
      $r = Invoke-Native 'certutil' @('-verifykeys')
      Say "  certutil -verifykeys: exit $($r.Code)"
      Assert ($r.Code -eq 0) "certutil -verifykeys failed: $($r.Output)"
    }

    Step 'A CRL is published per CA key, each signed by its own Key Vault key' {
      Assert ($null -ne $script:NewCaCert) 'skipped: the new-key renewal did not complete'
      $r = Invoke-Native 'certutil' @('-CRL')
      Assert ($r.Code -eq 0) "certutil -CRL failed: $($r.Output)"
      $dir = Join-Path $env:windir 'System32\CertSrv\CertEnroll'
      $oldJwk = Get-Jwk $keyUris[$CaKey]; $newJwk = Get-Jwk $newKeyUri
      foreach ($c in @(@{ File = "$caName.crl"; Jwk = $oldJwk; Other = $newJwk }, @{ File = "$newKeyName.crl"; Jwk = $newJwk; Other = $oldJwk })) {
        $path = Join-Path $dir $c.File
        Assert (Test-Path $path) "no CRL $($c.File) in $dir (found: $((Get-ChildItem $dir -Filter *.crl | ForEach-Object Name) -join ', '))"
        $der = [IO.File]::ReadAllBytes($path)
        Assert (Test-SignedBy $der $c.Jwk) "$($c.File) is not signed by its own key"
        Assert (-not (Test-SignedBy $der $c.Other)) "$($c.File) verifies with the other key"
      }
    }

    Step 'Issue a certificate under the new key' {
      Assert ($null -ne $script:NewCaCert) 'skipped: the new-key renewal did not complete'
      $leaf = Request-TestCertificate $caConfig 'leaf-k1'
      Assert ($leaf.Issuer -eq $script:NewCaCert.Subject) "issuer $($leaf.Issuer) is not the CA"
      Assert (Test-SignedBy $leaf.RawData (Get-Jwk $newKeyUri)) 'the certificate is not signed by the new key'
      Assert-ChainSignatures $leaf $script:NewCaCert 2
    }
  }

  if ($results | Where-Object { -not $_.Ok -and $_.Name -match 'CA|Issue|CRL|Renew' }) { Show-CaEvents }

  # ---- subordinate CA on a Key Vault key, signed by a throwaway local test root ----------
  if ($SubCa) {
    $subConfig = "$(hostname)\$SubCaName"
    $subReq = Join-Path $Root 'subca.req'
    $subCer = Join-Path $Root 'subca.cer'

    Step 'Subordinate CA: set up on the Key Vault key and write the CA certificate request' {
      try { Uninstall-AdcsCertificationAuthority -Force -ErrorAction Stop | Out-Null } catch { }
      Remove-Item $subReq, $subCer -ErrorAction SilentlyContinue
      $t0 = (Get-Date).AddSeconds(-1)
      try {
        $r = Install-AdcsCertificationAuthority -CAType StandaloneSubordinateCA `
          -CryptoProviderName "$caAlg#$ProviderName" -KeyContainerName $SubCaName `
          -HashAlgorithmName $caHash -OutputCertRequestFile $subReq -OverwriteExistingDatabase -Force
      } catch { Say '  provider calls during setup:'; Show-TraceSince $t0; throw }
      # 398: "installation is incomplete" until the CA certificate is installed; expected here.
      Assert ($r.ErrorId -in 0, 398) "Install-AdcsCertificationAuthority: $($r.ErrorId) $($r.ErrorString)"
      Assert (Test-Path $subReq) 'no CA certificate request was written'
    }

    Step 'Subordinate CA: a throwaway test root signs the request; install the certificate' {
      Assert (Test-Path $subReq) 'skipped: no request'
      $cng = [System.Security.Cryptography.CngKey]
      $msKsp = New-Object System.Security.Cryptography.CngProvider -ArgumentList 'Microsoft Software Key Storage Provider'
      $kp = New-Object System.Security.Cryptography.CngKeyCreationParameters
      $kp.Provider = $msKsp
      $kp.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::MachineKey -bor [System.Security.Cryptography.CngKeyCreationOptions]::OverwriteExistingKey
      $kp.Parameters.Add((New-Object System.Security.Cryptography.CngProperty -ArgumentList 'Length', ([BitConverter]::GetBytes(2048)), 'None'))
      $rootRsa = New-Object System.Security.Cryptography.RSACng -ArgumentList ($cng::Create([System.Security.Cryptography.CngAlgorithm]::Rsa, $TestRootKey, $kp))
      $X509 = 'System.Security.Cryptography.X509Certificates'
      $sha256 = [System.Security.Cryptography.HashAlgorithmName]::SHA256
      $pkcs1 = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
      $caUsage = [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]'KeyCertSign, CrlSign, DigitalSignature'
      $rootReq = New-Object "$X509.CertificateRequest" -ArgumentList $TestRootSubject, $rootRsa, $sha256, $pkcs1
      $rootReq.CertificateExtensions.Add((New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $false, 0, $true))
      $rootReq.CertificateExtensions.Add((New-Object "$X509.X509KeyUsageExtension" -ArgumentList $caUsage, $true))
      $rootReq.CertificateExtensions.Add((New-Object "$X509.X509SubjectKeyIdentifierExtension" -ArgumentList $rootReq.PublicKey, $false))
      $now = [DateTimeOffset]::UtcNow
      $testRoot = $rootReq.CreateSelfSigned($now.AddHours(-1), $now.AddDays(30))
      $store = New-Object "$X509.X509Store" -ArgumentList 'Root', 'LocalMachine'
      $store.Open('ReadWrite'); $store.Add((New-Object "$X509.X509Certificate2" -ArgumentList (, $testRoot.RawData))); $store.Close()
      $script:TestRootThumb = $testRoot.Thumbprint

      # The subordinate CA's request, decoded by CertEnroll: subject and public key as AD CS sent them.
      $p10 = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs10
      $p10.InitializeDecode((Get-Content $subReq -Raw), 6)   # XCN_CRYPT_STRING_BASE64_ANY
      $subject = New-Object "$X509.X500DistinguishedName" -ArgumentList (, [Convert]::FromBase64String($p10.Subject.EncodedName(1)))
      $pk = $p10.PublicKey
      $params = [Convert]::FromBase64String($pk.EncodedParameters(1))
      $public = New-Object "$X509.PublicKey" -ArgumentList (New-Object System.Security.Cryptography.Oid -ArgumentList $pk.Algorithm.Value),
        (New-Object System.Security.Cryptography.AsnEncodedData -ArgumentList (, $params)),
        (New-Object System.Security.Cryptography.AsnEncodedData -ArgumentList (, [Convert]::FromBase64String($pk.EncodedKey(1))))
      $req = New-Object "$X509.CertificateRequest" -ArgumentList $subject, $public, $sha256
      $req.CertificateExtensions.Add((New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $true, 0, $true))
      $req.CertificateExtensions.Add((New-Object "$X509.X509KeyUsageExtension" -ArgumentList $caUsage, $true))
      $req.CertificateExtensions.Add((New-Object "$X509.X509SubjectKeyIdentifierExtension" -ArgumentList $public, $false))
      # A CRL distribution point with a real (empty) CRL from the test root, so the chain fully
      # verifies, revocation included, and certutil -installcert has nothing to ask about.
      $crlPath = Join-Path $env:ProgramData 'akvksp\akvksp-test-root.crl'
      $uri = [Text.Encoding]::ASCII.GetBytes('file:///' + ($crlPath -replace '\\', '/'))
      $cdp = New-Der 0x30 (New-Der 0x30 (New-Der 0xA0 (New-Der 0xA0 (New-Der 0x86 $uri))))
      $req.CertificateExtensions.Add((New-Object "$X509.X509Extension" -ArgumentList '2.5.29.31', $cdp, $false))
      $sha256Rsa = [byte[]](0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00)
      $utc = { param($t) New-Der 0x17 ([Text.Encoding]::ASCII.GetBytes($t.UtcDateTime.ToString('yyMMddHHmmss') + 'Z')) }
      $tbs = New-Der 0x30 ([byte[]]($sha256Rsa + $testRoot.SubjectName.RawData + (& $utc $now.AddHours(-1)) + (& $utc $now.AddDays(7))))
      $crlSig = $rootRsa.SignData($tbs, $sha256, $pkcs1)
      $script:TestRootCrl = New-Der 0x30 ([byte[]]($tbs + $sha256Rsa + (New-Der 0x03 ([byte[]](@(0) + $crlSig)))))
      [IO.File]::WriteAllBytes($crlPath, $script:TestRootCrl)
      # Revocation checking does not fetch file: URLs; it finds a CRL in the machine CA store.
      Set-StoreCrl $script:TestRootCrl
      $serial = New-Object byte[] 16; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($serial); $serial[0] = $serial[0] -band 0x7F
      $gen = [System.Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($rootRsa, $pkcs1)
      $sub = $req.Create($testRoot.SubjectName, $gen, $now.AddMinutes(-30), $now.AddDays(20), $serial)
      [IO.File]::WriteAllBytes($subCer, $sub.RawData)

      # No CDP in the throwaway chain: tell the CA not to fail on a missing revocation check.
      [void](Invoke-Native 'certutil' @('-setreg', 'CA\CRLFlags', '+CRLF_REVCHECK_IGNORE_OFFLINE'))
      [void](Invoke-Native 'certutil' @('-setreg', 'CA\CRLFlags', '+CRLF_REVCHECK_IGNORE_NOREVCHECK'))
      $v = Invoke-Native 'certutil' @('-verify', '-urlfetch', $subCer) 120
      Say ('  certutil -verify -urlfetch: exit {0}; {1}' -f $v.Code, ((($v.Output -split "`n") | Where-Object { $_ -match 'Verified|Revocation|CRL|error|Error|0x8' } | Select-Object -First 12) -join ' / '))
      $t0 = (Get-Date).AddSeconds(-1)
      $r = Invoke-Native 'certutil' @('-f', '-installcert', $subCer) 180
      if ($r.Code -ne 0) { Say '  provider calls during -installcert:'; Show-TraceSince $t0; throw "certutil -installcert failed: $($r.Output)" }
      Start-Ca
      Assert ((Get-Service CertSvc).Status -eq 'Running') 'CertSvc did not start with the subordinate CA certificate'
    }

    Step 'Subordinate CA: its certificate carries the Key Vault key and chains to the test root' {
      Assert $script:TestRootThumb 'skipped: no subordinate CA certificate'
      $installed = Join-Path $Root 'subca-installed.cer'
      $r = Invoke-Native 'certutil' @('-f', '-ca.cert', $installed)
      Assert ($r.Code -eq 0) "certutil -ca.cert failed: $($r.Output)"
      $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $installed
      Assert ((Get-Item $subCer).Length -gt 0 -and $ca.Thumbprint -eq (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $subCer).Thumbprint) 'the CA runs with another certificate than the one installed' 
      Assert ($ca.Subject -match [regex]::Escape($SubCaName)) "unexpected CA subject $($ca.Subject)"
      Assert-CertKeyMatchesVault $ca
      $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
      $chain.ChainPolicy.RevocationMode = 'NoCheck'
      Assert ($chain.Build($ca)) "chain does not build: $(($chain.ChainStatus | ForEach-Object { $_.StatusInformation }) -join '; ')"
      Assert ($chain.ChainElements[1].Certificate.Thumbprint -eq $script:TestRootThumb) 'chain does not end at the test root'
    }

    Step 'Subordinate CA: issue a certificate and publish a CRL, both signed by the Key Vault key' {
      Assert $script:TestRootThumb 'skipped: no subordinate CA certificate'
      $jwk = Get-Jwk $keyUris[$CaKey]
      $leaf = Request-TestCertificate $subConfig 'leaf-sub'
      Assert (Test-SignedBy $leaf.RawData $jwk) 'the certificate is not signed by the Key Vault key'
      $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
      $chain.ChainPolicy.RevocationMode = 'NoCheck'
      [void]$chain.ChainPolicy.ExtraStore.Add((New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $subCer))
      Assert ($chain.Build($leaf)) "leaf chain does not build: $(($chain.ChainStatus | ForEach-Object { $_.StatusInformation }) -join '; ')"
      Assert ($chain.ChainElements.Count -eq 3) "chain has $($chain.ChainElements.Count) elements, expected 3"
      $r = Invoke-Native 'certutil' @('-CRL')
      Assert ($r.Code -eq 0) "certutil -CRL failed: $($r.Output)"
      $crl = Join-Path $env:windir "System32\CertSrv\CertEnroll\$SubCaName.crl"
      Assert (Test-Path $crl) "no CRL $crl"
      Assert (Test-SignedBy ([IO.File]::ReadAllBytes($crl)) $jwk) 'the CRL is not signed by the Key Vault key'
    }

    # Always: the next run starts from a machine without a CA and without the test root.
    Step 'Subordinate CA: clean up (uninstall the CA, remove the test root and its key)' {
      try { Uninstall-AdcsCertificationAuthority -Force -ErrorAction Stop | Out-Null } catch { Say "  uninstall: $($_.Exception.Message)" }
      $store = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList 'Root', 'LocalMachine'
      $store.Open('ReadWrite')
      @($store.Certificates | Where-Object { $_.Subject -eq $TestRootSubject }) | ForEach-Object { $store.Remove($_) }
      $store.Close()
      $ms = New-Object System.Security.Cryptography.CngProvider -ArgumentList 'Microsoft Software Key Storage Provider'
      $opt = [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey
      if ([System.Security.Cryptography.CngKey]::Exists($TestRootKey, $ms, $opt)) { [System.Security.Cryptography.CngKey]::Open($TestRootKey, $ms, $opt).Delete() }
      if ($script:TestRootCrl) { Set-StoreCrl $script:TestRootCrl -Remove }
      Remove-Item (Join-Path $env:ProgramData 'akvksp\akvksp-test-root.crl') -ErrorAction SilentlyContinue
      Remove-Item 'HKLM:\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys' -Recurse -ErrorAction SilentlyContinue
      $left = @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -eq $TestRootSubject })
      Assert ($left.Count -eq 0) 'the test root is still trusted'
    }
    if ($results | Where-Object { -not $_.Ok -and $_.Name -match 'Subordinate' }) { Show-CaEvents }
  }
}

# ---- summary ---------------------------------------------------------------------------

$failed = @($results | Where-Object { -not $_.Ok })
if ($failed.Count -gt 0) { Show-KspEvents 25 }
Say ''
Say ("{0} steps, {1} passed, {2} failed" -f $results.Count, ($results.Count - $failed.Count), $failed.Count)
if ($failed.Count -eq 0) { Say 'AKVKSP-RESULT: PASS'; exit 0 }
Say 'AKVKSP-RESULT: FAIL'
exit 1
