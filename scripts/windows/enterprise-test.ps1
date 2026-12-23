<#
  Enterprise CA + Online Responder test. Runs on the test VMs through 'az vm run-command'
  (SYSTEM, Windows PowerShell 5.1); scripts/ci/enterprise-test.sh calls the phases in order and
  waits for the reboots in between:

    dc-promote    DC: AD DS role, new forest (random DSRM password, never stored), reboot
    member-prep   CA VM (while the DC promotes): AD CS role binaries (CA + Online Responder)
    dc-configure  DC: DNS forwarder to Azure DNS, PKI admin account with a random password. The
                  credential goes to the run's private blob container (Entra ID only, no keys
                  or SAS; readable by the run's two VMs and the CI identity) and is deleted at
                  the end of the 'ca' phase. Run-command parameters would show up in the VM's
                  instance view, so the credential never travels that way.
    member-join   CA VM: DNS -> the DC, join the domain, reboot
    ca            CA VM: provider (MSI) and config, Enterprise root CA on a Key Vault key, AD
                  checks, CA exchange key on the Microsoft software KSP, Machine certificate
                  from a template, OCSP signing certificate bound to a second Key Vault key
                  (existing key, certreq UseExistingKeySet), Online Responder that signs with
                  it, OCSP good / revoked answers verified against Key Vault's public key, CA
                  certificate renewal with the same key and enrollment under the renewed CA.

    dc-dnssec     DC: provider on the DNS server, a DNSSEC key signing key (KSK) that the
                  provider creates in a dedicated vault when the DNS server generates it
                  (config.json "create" for dns.exe), a software zone signing key, a signed
                  test zone, the KSK opened by name from another process; keys created through
                  CNG from PowerShell (RSA, ECDSA P-256 / P-384, RSA decryption), deleted
                  through CNG; the sign-only KSK refuses to decrypt; a delete without
                  keys/delete is refused (NTE_PERM, event 210).

  Experimental (scripts/ci/enterprise-test.sh only warns when it fails):

    adfs          CA VM: AD FS farm (WID, gMSA), token-signing certificate on a third Key Vault
                  key (manual rollover), federation metadata signature verified against Key
                  Vault's public key. Deletes the PKI admin credential at its end.

  Every phase prints PASS/FAIL per step and "AKVKSP-RESULT: PASS|FAIL"; the full log goes to
  results/enterprise-<RunId>-<Phase>.log in the run's container (run-command keeps ~4 KB).
#>
param(
  [Parameter(Mandatory)][ValidateSet('dc-promote', 'member-prep', 'dc-configure', 'member-join', 'ca', 'dc-dnssec', 'adfs')][string]$Phase,
  [Parameter(Mandatory)][string]$StorageAccount,
  [Parameter(Mandatory)][string]$Container,
  [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9-]{1,40}$')][string]$RunId,
  [string]$DomainName = 'ad.akvksp.test',
  [string]$NetbiosName = 'AKVKSPAD',
  [string]$DcIp = '',
  [string]$Package = ''   # blob name of the test package (ca phase)
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ProviderName = 'SECOTRON Azure Key Vault Key Storage Provider'
$Crypto = 'System.Security.Cryptography'
$base = "https://$StorageAccount.blob.core.windows.net/$Container"
$secretBlob = "secrets/enterprise-$RunId-pki-admin.json"
$pkiAdmin = 'akvksp-pki-admin'
$results = New-Object System.Collections.Generic.List[object]
$script:LogLines = New-Object System.Collections.Generic.List[string]
$script:Reboot = $false

# Working folder: SYSTEM and Administrators only (the credential passes through it).
$work = Join-Path $env:ProgramData 'akvksp'
New-Item -ItemType Directory -Force $work | Out-Null
& icacls.exe $work /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

# ---- helpers ---------------------------------------------------------------------------

function Get-MiToken([string]$Resource) {
  $uri = 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=' + [uri]::EscapeDataString($Resource)
  (Invoke-RestMethod -Headers @{ Metadata = 'true' } -Uri $uri -TimeoutSec 30).access_token
}
function Get-BlobHeader { @{ Authorization = "Bearer $(Get-MiToken 'https://storage.azure.com/')"; 'x-ms-version' = '2022-11-02' } }
# Retries throttling (429) and server errors (5xx) with backoff (5, 10, 20, 40 s); other
# failures throw at once.
function Send-Blob([string]$BlobName, [byte[]]$Bytes, [int]$Attempts = 5) {
  for ($i = 1; ; $i++) {
    try {
      $h = (Get-BlobHeader) + @{ 'x-ms-blob-type' = 'BlockBlob' }
      [void](Invoke-RestMethod -Method Put -Headers $h -Uri "$base/$BlobName" -Body $Bytes -ContentType 'application/octet-stream' -TimeoutSec 60)
      return
    } catch {
      $status = Get-HttpStatus $_
      if ($i -ge $Attempts -or -not ($status -eq 429 -or $status -ge 500)) { throw }
      Start-Sleep -Seconds (5 * [Math]::Pow(2, $i - 1))
    }
  }
}
function Receive-Blob([string]$BlobName, [string]$OutFile) {
  Invoke-WebRequest -UseBasicParsing -Headers (Get-BlobHeader) -Uri "$base/$BlobName" -OutFile $OutFile -TimeoutSec 300
}
function Remove-Blob([string]$BlobName) {
  try { [void](Invoke-RestMethod -Method Delete -Headers (Get-BlobHeader) -Uri "$base/$BlobName" -TimeoutSec 30) } catch { }
}

# Live progress (append blob, best effort) plus the full log uploaded at the end.
$progressBlob = "results/progress-enterprise-$RunId.log"
function Say([string]$Message) {
  Write-Output $Message
  $script:LogLines.Add($Message)
  try {
    $line = '{0} [{1}] {2}{3}' -f (Get-Date -Format 'HH:mm:ss'), $Phase, $Message, "`n"
    $h = Get-BlobHeader
    try {
      [void](Invoke-RestMethod -Method Put -Headers $h -Uri "$base/${progressBlob}?comp=appendblock" -Body ([Text.Encoding]::UTF8.GetBytes($line)) -TimeoutSec 15)
    } catch {
      [void](Invoke-RestMethod -Method Put -Headers ($h + @{ 'x-ms-blob-type' = 'AppendBlob'; 'If-None-Match' = '*' }) -Uri "$base/$progressBlob" -Body '' -TimeoutSec 15)
      [void](Invoke-RestMethod -Method Put -Headers $h -Uri "$base/${progressBlob}?comp=appendblock" -Body ([Text.Encoding]::UTF8.GetBytes($line)) -TimeoutSec 15)
    }
  } catch { }
}

# Parameter names are deliberately unusual: PowerShell scoping is dynamic (see integration.ps1).
function Step([string]$StepTitle, [scriptblock]$StepBody) {
  Say "== $StepTitle"
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    & $StepBody | ForEach-Object { if ($null -ne $_ -and "$_" -ne '') { Say "  $_" } }
    $results.Add([pscustomobject]@{ Name = $StepTitle; Ok = $true; Error = '' })
    Say ("PASS $StepTitle ({0:N1}s)" -f $sw.Elapsed.TotalSeconds)
  } catch {
    $msg = $_.Exception.Message
    $ex = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
    if ($ex.HResult) { $msg += (' [HRESULT 0x{0:X8}]' -f $ex.HResult) }
    $results.Add([pscustomobject]@{ Name = $StepTitle; Ok = $false; Error = $msg })
    Say (("FAIL $StepTitle ({0:N1}s) :: " -f $sw.Elapsed.TotalSeconds) + $msg)   # $msg may hold braces
  }
}

function Assert($Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
# Phases are chains: a step after a failed one would only time out.
function Assert-NoEarlierFailure { if (@($results | Where-Object { -not $_.Ok }).Count) { throw 'skipped: an earlier step failed' } }
# For a step that only needs one earlier step (named by its title's start), not the whole chain.
function Assert-StepPassed([string]$TitleStart) {
  if (-not @($results | Where-Object { $_.Ok -and $_.Name.StartsWith($TitleStart) }).Count) { throw "skipped: no passed step '$TitleStart...'" }
}
# One line per failed step (title and error, truncated), printed last: run-command keeps only
# the final ~4 KB of output, so this recap must come after every longer dump.
function Format-FailureRecap($Results, [int]$Width = 200) {
  @($Results | Where-Object { -not $_.Ok } | ForEach-Object {
      $line = "FAILED: $($_.Name) :: $(("$($_.Error)" -replace '\s+', ' '))"
      if ($line.Length -gt $Width) { $line.Substring(0, $Width - 3) + '...' } else { $line }
    })
}

# Native command with a timeout, stdout+stderr captured (same as integration.ps1).
function Invoke-Native([string]$File, [string[]]$Arguments, [int]$TimeoutSec = 180) {
  $out = [IO.Path]::GetTempFileName(); $err = [IO.Path]::GetTempFileName()
  try {
    $argLine = ($Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $p = Start-Process -FilePath $File -ArgumentList $argLine -NoNewWindow -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
    $null = $p.Handle
    $note = ''
    if ($p.WaitForExit($TimeoutSec * 1000)) { $p.WaitForExit(); $code = $p.ExitCode }
    else { try { $p.Kill() } catch { }; $code = -1; $note = "`n[timed out after ${TimeoutSec}s and was killed]" }
    $text = ((Get-Content $out -Raw -ErrorAction SilentlyContinue) + (Get-Content $err -Raw -ErrorAction SilentlyContinue) + $note)
    [pscustomobject]@{ Code = $code; Output = "$text".Trim() }
  } finally { Remove-Item $out, $err -ErrorAction SilentlyContinue }
}

# Native command as another account (e.g. the PKI admin, for what needs Enterprise Admins), through
# a one-shot scheduled task: run-command runs as SYSTEM, and a batch logon with the password gives
# the command a full token that reaches Active Directory (no second hop, unlike a remote session).
function Invoke-NativeAs([pscredential]$Credential, [string]$File, [string[]]$Arguments, [int]$TimeoutSec = 180) {
  $name = "akvksp-as-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
  $out = Join-Path $work "$name.out"
  $argLine = ($Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
  try {
    $action = New-ScheduledTaskAction -Execute "$env:windir\System32\cmd.exe" -Argument "/d /c `"$File $argLine > `"$out`" 2>&1`""
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::FromSeconds($TimeoutSec + 60))
    [void](Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -RunLevel Highest `
        -User $Credential.UserName -Password $Credential.GetNetworkCredential().Password -Force)
    Start-ScheduledTask -TaskName $name
    $deadline = (Get-Date).AddSeconds($TimeoutSec); $note = ''
    # 0x41301 running, 0x41303 not run yet (the task may still read Ready right after the start).
    do {
      Start-Sleep -Seconds 2
      $state = (Get-ScheduledTask -TaskName $name).State; $code = [int](Get-ScheduledTaskInfo -TaskName $name).LastTaskResult
    } while (($state -eq 'Running' -or $code -in 0x41301, 0x41303) -and (Get-Date) -lt $deadline)
    if ($state -eq 'Running' -or $code -in 0x41301, 0x41303) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue; $code = -1; $note = "`n[did not finish within ${TimeoutSec}s]" }
    [pscustomobject]@{ Code = $code; Output = ("$(Get-Content $out -Raw -ErrorAction SilentlyContinue)$note").Trim() }
  } finally {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item $out -Force -ErrorAction SilentlyContinue
  }
}

# Waits until $Probe returns something truthy without throwing.
function Wait-Until([scriptblock]$Probe, [int]$TimeoutSec, [string]$What, [int]$EverySec = 15) {
  $deadline = (Get-Date).AddSeconds($TimeoutSec); $last = ''
  while ((Get-Date) -lt $deadline) {
    try { $r = & $Probe; if ($r) { return $r } } catch { $last = $_.Exception.Message }
    Start-Sleep -Seconds $EverySec
  }
  throw "timed out after ${TimeoutSec}s waiting for $What $(if ($last) { "(last error: $last)" })"
}

# Random secret from the system CSPRNG: 2 of each class, rest mixed, shuffled.
function New-RandomSecret([int]$Length = 28) {
  $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%*-_+='
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  $buf = New-Object byte[] 4
  $next = { param([int]$n) $rng.GetBytes($buf); [int]([BitConverter]::ToUInt32($buf, 0) % [uint32]$n) }
  $chars = New-Object System.Collections.Generic.List[char]
  foreach ($s in $sets) { 1..2 | ForEach-Object { $chars.Add($s[(& $next $s.Length)]) } }
  $all = -join $sets
  while ($chars.Count -lt $Length) { $chars.Add($all[(& $next $all.Length)]) }
  for ($i = $chars.Count - 1; $i -gt 0; $i--) { $j = & $next ($i + 1); $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t }
  -join $chars
}
function ConvertTo-SecretString([string]$Plain) {
  $s = New-Object Security.SecureString
  foreach ($c in $Plain.ToCharArray()) { $s.AppendChar($c) }
  $s.MakeReadOnly(); $s
}

# The PKI admin credential the DC left in the run container.
function Get-PkiAdminCredential {
  $f = Join-Path $work 'pki-admin.json'
  try {
    Receive-Blob $secretBlob $f
    $j = Get-Content $f -Raw | ConvertFrom-Json
  } finally { Remove-Item $f -Force -ErrorAction SilentlyContinue }
  New-Object Management.Automation.PSCredential -ArgumentList $j.user, (ConvertTo-SecretString $j.password)
}

function ConvertFrom-B64Url([string]$s) {
  $s = $s.Replace('-', '+').Replace('_', '/')
  switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }
  , [Convert]::FromBase64String($s)
}
function Same-Bytes([byte[]]$a, [byte[]]$b) { [Convert]::ToBase64String($a) -eq [Convert]::ToBase64String($b) }

# HTTP status of a failed Invoke-RestMethod / Invoke-WebRequest; 0 when there was no HTTP
# response (DNS, TLS, timeout). Never match the message text: it is localized and varies.
function Get-HttpStatus($ErrorRecord) {
  $resp = $ErrorRecord.Exception.Response
  if ($null -eq $resp -or $null -eq $resp.StatusCode) { return 0 }
  [int]$resp.StatusCode
}
# Whether a Key Vault key id answers 404 (deleted: soft-deleted keys are not found). Any other
# failure is thrown, so an outage or a missing role never reads as "gone".
function Test-VaultKeyGone([string]$Kid) {
  try {
    [void](Invoke-RestMethod -Headers @{ Authorization = "Bearer $(Get-MiToken 'https://vault.azure.net')" } -Uri "$($Kid)?api-version=7.4" -TimeoutSec 60)
    $false
  } catch {
    $status = Get-HttpStatus $_
    if ($status -eq 404) { return $true }
    throw "GET $Kid failed with HTTP $status`: $($_.Exception.Message)"
  }
}
# The NTE_* code of a failed CNG call, as 8 hex digits ('' when there is none).
function Get-CngErrorCode($ErrorRecord) {
  $ex = $ErrorRecord.Exception
  while ($ex) {
    if ($ex -is [System.Security.Cryptography.CryptographicException] -and $ex.HResult) { return ('{0:X8}' -f $ex.HResult) }
    $ex = $ex.InnerException
  }
  ''
}

# Public key as Key Vault reports it: the independent reference for every signature check.
function Get-VaultRsa([string]$KeyUri) {
  $jwk = (Invoke-RestMethod -Headers @{ Authorization = "Bearer $(Get-MiToken 'https://vault.azure.net')" } -Uri "${KeyUri}?api-version=7.4").key
  $p = New-Object "$Crypto.RSAParameters"
  $p.Modulus = ConvertFrom-B64Url $jwk.n
  $p.Exponent = ConvertFrom-B64Url $jwk.e
  $rsa = New-Object "$Crypto.RSACng"
  $rsa.ImportParameters($p)
  $rsa
}
function Assert-CertKeyIsVaultKey($Cert, [string]$KeyUri) {
  $ref = Get-VaultRsa $KeyUri
  $mod = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert).ExportParameters($false).Modulus
  Assert (Same-Bytes $mod $ref.ExportParameters($false).Modulus) "public key of $($Cert.Subject) differs from Key Vault key $KeyUri"
}

# Every signature in the chain valid (revocation off, unknown root allowed).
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

# ---- minimal DER, enough for an OCSP request and response ------------------------------

function New-Tlv([int]$Tag, $Content) {
  [byte[]]$c = $Content
  $len = $c.Length
  $hdr = if ($len -lt 0x80) { [byte[]]@($Tag, $len) }
  elseif ($len -lt 0x100) { [byte[]]@($Tag, 0x81, $len) }
  else { [byte[]]@($Tag, 0x82, [byte]($len -shr 8), [byte]($len -band 0xFF)) }
  [byte[]]($hdr + $c)
}
function Read-Tlv([byte[]]$B, [int]$Offset) {
  $len = [int]$B[$Offset + 1]; $hdr = 2
  if ($len -band 0x80) {
    $n = $len -band 0x7F; $len = 0
    for ($i = 0; $i -lt $n; $i++) { $len = ($len * 256) + $B[$Offset + 2 + $i] }
    $hdr += $n
  }
  [pscustomobject]@{ Tag = [int]$B[$Offset]; Offset = $Offset; Start = $Offset + $hdr; End = $Offset + $hdr + $len }
}
function Get-TlvChildren([byte[]]$B, $Tlv) {
  $list = New-Object System.Collections.Generic.List[object]
  $o = $Tlv.Start
  while ($o -lt $Tlv.End) { $c = Read-Tlv $B $o; $list.Add($c); $o = $c.End }
  , $list
}
function Get-TlvBytes([byte[]]$B, $Tlv, [switch]$Content) {
  $from = if ($Content) { $Tlv.Start } else { $Tlv.Offset }
  $out = New-Object byte[] ($Tlv.End - $from)
  [Array]::Copy($B, $from, $out, 0, $out.Length)
  , $out
}

# Sends an OCSP request for $Leaf to $Url and returns the parsed response.
function Invoke-OcspQuery($Leaf, $Issuer, [string]$Url) {
  $sha1 = [Security.Cryptography.SHA1]::Create()
  $serial = $Leaf.GetSerialNumber(); [Array]::Reverse($serial)   # little-endian -> as encoded
  $algId = [byte[]](0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00)   # SHA-1, NULL
  $certId = New-Tlv 0x30 ([byte[]]($algId + (New-Tlv 0x04 $sha1.ComputeHash($Issuer.SubjectName.RawData)) +
      (New-Tlv 0x04 $sha1.ComputeHash($Issuer.PublicKey.EncodedKeyValue.RawData)) + (New-Tlv 0x02 $serial)))
  $req = New-Tlv 0x30 (New-Tlv 0x30 (New-Tlv 0x30 (New-Tlv 0x30 $certId)))
  $wc = New-Object Net.WebClient
  $wc.Headers.Add('Content-Type', 'application/ocsp-request')
  ConvertFrom-OcspResponse ([byte[]]$wc.UploadData($Url, 'POST', $req))
}

# Parses a DER OCSPResponse (RFC 6960): response status, and for a successful one the signed
# part, signature algorithm, signature, embedded certificates and the first certificate status.
function ConvertFrom-OcspResponse([byte[]]$b) {
  $top = Get-TlvChildren $b (Read-Tlv $b 0)
  $r = [pscustomobject]@{ Status = [int]$b[$top[0].Start]; CertStatus = $null; SignatureAlgorithm = ''; Tbs = $null; Signature = $null; Certs = @() }
  if ($r.Status -ne 0) { return $r }
  $rb = Get-TlvChildren $b (Get-TlvChildren $b $top[1])[0]          # [0] -> ResponseBytes
  [byte[]]$basic = Get-TlvBytes $b $rb[1] -Content                    # BasicOCSPResponse
  $bc = Get-TlvChildren $basic (Read-Tlv $basic 0)
  $r.Tbs = Get-TlvBytes $basic $bc[0]
  $r.SignatureAlgorithm = [BitConverter]::ToString((Get-TlvBytes $basic (Get-TlvChildren $basic $bc[1])[0] -Content))
  $sig = Get-TlvBytes $basic $bc[2] -Content
  $r.Signature = [byte[]]$sig[1..($sig.Length - 1)]                    # drop the unused-bits byte
  if ($bc.Count -gt 3) {
    $r.Certs = @(Get-TlvChildren $basic (Get-TlvChildren $basic $bc[3])[0] | ForEach-Object {
        New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, (Get-TlvBytes $basic $_)) })
  }
  $tbs = Get-TlvChildren $basic $bc[0]
  $responses = @($tbs | Where-Object { $_.Tag -eq 0x30 })[0]
  $single = Get-TlvChildren $basic (Get-TlvChildren $basic $responses)[0]
  $r.CertStatus = switch ($single[1].Tag) { 0x80 { 'good' } 0xA1 { 'revoked' } 0x82 { 'unknown' } default { "tag $($single[1].Tag)" } }
  $r
}

function Test-OcspSignature($Response, [string]$KeyUri) {
  $hash = switch ($Response.SignatureAlgorithm) {
    '2A-86-48-86-F7-0D-01-01-05' { 'SHA1' }
    '2A-86-48-86-F7-0D-01-01-0B' { 'SHA256' }
    '2A-86-48-86-F7-0D-01-01-0C' { 'SHA384' }
    '2A-86-48-86-F7-0D-01-01-0D' { 'SHA512' }
    default { throw "unexpected OCSP signature algorithm $($Response.SignatureAlgorithm)" }
  }
  $ref = Get-VaultRsa $KeyUri
  $ref.VerifyData($Response.Tbs, $Response.Signature, [System.Security.Cryptography.HashAlgorithmName]::new($hash),
    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
}

# ---- phases ----------------------------------------------------------------------------

function Invoke-DcPromote {
  Step 'Install the AD DS role' {
    if (-not (Get-WindowsFeature AD-Domain-Services).Installed) {
      $f = Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
      Assert $f.Success 'Install-WindowsFeature AD-Domain-Services failed'
    }
  }
  Step "Create the forest $DomainName" {
    Assert-NoEarlierFailure
    if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) { 'already a domain controller'; return }
    Import-Module ADDSDeployment
    # DSRM is only needed to repair this DC; the forest lives for one test run.
    $dsrm = ConvertTo-SecretString (New-RandomSecret)
    $r = Install-ADDSForest -DomainName $DomainName -DomainNetbiosName $NetbiosName -SafeModeAdministratorPassword $dsrm `
      -InstallDns -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
    Assert ($r.Status -eq 'Success') "Install-ADDSForest: $($r.Status) $($r.Message)"
    $script:Reboot = $true
  }
}

function Invoke-MemberPrep {
  Step 'Install the AD CS roles (Certification Authority, Online Responder)' {
    foreach ($n in 'ADCS-Cert-Authority', 'ADCS-Online-Cert') {
      if (-not (Get-WindowsFeature $n).Installed) {
        $f = Install-WindowsFeature $n -IncludeManagementTools
        Assert $f.Success "Install-WindowsFeature $n failed"
      }
    }
  }
  # AD FS (adfs phase) runs on the Windows Internal Database, which, like every SQL Server, fails
  # on disks that report sectors larger than 4 KB ("misaligned log IOs", error 5173 on
  # master.mdf; seen on this VM size). Microsoft's workaround: NVMe devices emulate 4 KB sectors
  # after a reboot; member-join reboots next, before the AD FS role (and WID) is installed.
  # https://learn.microsoft.com/troubleshoot/sql/database-engine/database-file-operations/troubleshoot-os-4kb-disk-sector-size
  Step 'Disks report at most 4 KB sectors after the next reboot (Windows Internal Database for AD FS)' {
    $info = (& fsutil fsinfo sectorinfo C: 2>&1) -join "`n"
    $phys = if ($info -match 'PhysicalBytesPerSectorForPerformance\s*:\s*(\d+)') { [int]$Matches[1] } else { 0 }
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\stornvme\Parameters\Device'
    New-Item -Path $key -Force | Out-Null
    New-ItemProperty -Path $key -Name ForcedPhysicalSectorSizeInBytes -PropertyType MultiString -Value @('* 4095') -Force | Out-Null
    "C: PhysicalBytesPerSectorForPerformance $phys; stornvme ForcedPhysicalSectorSizeInBytes = * 4095"
  }
}

function Invoke-DcConfigure {
  Step 'Active Directory is up after the promotion' {
    $d = Wait-Until { Get-ADDomain -ErrorAction Stop } 900 'Active Directory Web Services'
    "domain $($d.DNSRoot) ($($d.NetBIOSName)), DC $env:COMPUTERNAME"
  }
  Step 'DNS forwards everything else to Azure DNS' {
    Assert-NoEarlierFailure
    Set-DnsServerForwarder -IPAddress 168.63.129.16
    $n = Wait-Until { Resolve-DnsName "$StorageAccount.blob.core.windows.net" -Server 127.0.0.1 -DnsOnly -ErrorAction Stop } 300 'name resolution through the forwarder'
    "storage resolves to $(@($n | Where-Object IPAddress | ForEach-Object IPAddress) -join ', ')"
  }
  Step 'PKI admin account (Domain Admins, Enterprise Admins); credential to the run container' {
    Assert-NoEarlierFailure
    $pw = New-RandomSecret
    $ss = ConvertTo-SecretString $pw
    if (Get-ADUser -Filter "SamAccountName -eq '$pkiAdmin'") {
      Set-ADAccountPassword -Identity $pkiAdmin -Reset -NewPassword $ss
    } else {
      New-ADUser -Name $pkiAdmin -SamAccountName $pkiAdmin -UserPrincipalName "$pkiAdmin@$DomainName" -AccountPassword $ss `
        -Enabled $true -PasswordNeverExpires $true -Description 'AKV KSP enterprise CA test (throwaway forest)'
    }
    foreach ($g in 'Domain Admins', 'Enterprise Admins') { Add-ADGroupMember -Identity $g -Members $pkiAdmin }
    $json = @{ user = "$NetbiosName\$pkiAdmin"; password = $pw } | ConvertTo-Json -Compress
    Send-Blob $secretBlob ([Text.Encoding]::UTF8.GetBytes($json))
    "credential stored as $secretBlob"
  }
  Step 'KDS root key for group managed service accounts (adfs phase; backdated, single-DC lab)' {
    Assert-NoEarlierFailure
    if (-not (Get-KdsRootKey)) { [void](Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10))) }
    "$(@(Get-KdsRootKey).Count) KDS root key(s)"
  }
}

function Invoke-MemberJoin {
  Step "DNS points at the domain controller $DcIp" {
    Assert ($DcIp -match '^\d+\.\d+\.\d+\.\d+$') "DcIp '$DcIp' is not an IPv4 address"
    # Every interface with DNS servers (DHCP from Azure); the adapter list can lag behind right
    # after boot, so retry until the DNS client knows the interface.
    $names = Wait-Until {
      $ifs = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notmatch 'Loopback' -and $_.ServerAddresses })
      foreach ($i in $ifs) { Set-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -ServerAddresses $DcIp -ErrorAction Stop }
      if ($ifs.Count) { ($ifs | ForEach-Object InterfaceAlias) -join ', ' }
    } 300 'a network interface to configure' 10
    Clear-DnsClientCache
    [void](Wait-Until { Resolve-DnsName "_ldap._tcp.dc._msdcs.$DomainName" -Type SRV -DnsOnly -ErrorAction Stop } 600 "the SRV records of $DomainName")
    [void](Resolve-DnsName "$StorageAccount.blob.core.windows.net" -DnsOnly -ErrorAction Stop)
    "$names -> $DcIp; $DomainName and internet names resolve"
  }
  Step "Join $DomainName" {
    Assert-NoEarlierFailure
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { 'already joined'; return }
    $cred = Get-PkiAdminCredential
    [void](Wait-Until { Add-Computer -DomainName $DomainName -Credential $cred -Force -ErrorAction Stop -WarningAction SilentlyContinue; $true } 600 'the domain join' 30)
    $script:Reboot = $true
  }
}

function Invoke-Ca {
  $pkg = Join-Path $work 'enterprise-pkg'
  Remove-Item $pkg -Recurse -Force -ErrorAction SilentlyContinue
  $zip = Join-Path $work 'enterprise-pkg.zip'
  try { Receive-Blob $Package $zip; Expand-Archive $zip $pkg -Force } finally { Remove-Item $zip -Force -ErrorAction SilentlyContinue }
  $ent = Get-Content (Join-Path $pkg 'enterprise.json') -Raw | ConvertFrom-Json
  $caName = $ent.ca_name; $ocspName = $ent.ocsp_name
  $keyUris = @{}; foreach ($p in $ent.keys.PSObject.Properties) { $keyUris[$p.Name] = $p.Value }
  . (Join-Path $pkg 'msi.ps1')
  $msis = Get-KspMsi $pkg
  $logDir = Join-Path $work 'logs'; New-Item -ItemType Directory -Force $logDir | Out-Null
  $cfgDir = Join-Path $env:ProgramData 'SECOTRON\AKV-KSP'
  $cli = if ($msis.Count) { Join-Path $script:KspInstallDir 'secotron-akv-ksp.exe' } else { Join-Path $pkg 'secotron-akv-ksp.exe' }
  $fqdn = ("$env:COMPUTERNAME.$DomainName").ToLowerInvariant()
  $caConfig = "$fqdn\$caName"
  $ocspUrl = "http://$fqdn/ocsp"
  $caCertFile = Join-Path $pkg 'ca.cer'
  $caRegKey = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$caName"
  $script:Ca = $null; $script:OcspCert = $null; $script:Leaf = $null
  Say ("install method: {0}; CA '{1}', OCSP key '{2}'" -f $(if ($msis.Count) { 'MSI' } else { 'copy + CLI' }), $caName, $ocspName)

  try {
    $cred = Get-PkiAdminCredential

    Step "The CA VM is a member of $DomainName" {
      $cs = Get-CimInstance Win32_ComputerSystem
      Assert ($cs.PartOfDomain -and $cs.Domain -eq $DomainName) "domain is '$($cs.Domain)', part of domain: $($cs.PartOfDomain)"
    }

    Step 'Install the provider; NETWORK SERVICE (Online Responder) may read the config and use the keys' {
      Get-Service CertSvc, OcspSvc -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running' | Stop-Service -Force
      if ($msis.Count) {
        try { Uninstall-KspMsi $logDir } catch { "clean slate: $($_.Exception.Message)" }
        $rc = Install-KspMsi $msis[-1].FullName $logDir
        Assert ($rc -eq 0) "MSI install needs a reboot ($rc)"
      } else {
        Copy-Item (Join-Path $pkg 'secotron_akv_ksp.dll') (Join-Path $env:windir 'System32\secotron_akv_ksp.dll') -Force
      }
      Protect-KspConfigFolder $cfgDir
      # Read only: the provider refuses a config anyone but SYSTEM / Administrators can change.
      & icacls.exe $cfgDir /grant '*S-1-5-20:(OI)(CI)RX' | Out-Null
      Assert ($LASTEXITCODE -eq 0) "icacls (NETWORK SERVICE read) failed ($LASTEXITCODE)"
      $cfg = @{ keys = $keyUris; allowed_callers = @('S-1-5-20'); diagnostics = @{ event_log = $true; audit = $true } }
      $cfg | ConvertTo-Json -Depth 4 | Set-Content -Encoding ASCII (Join-Path $cfgDir 'config.json')
      if (-not $msis.Count) { $r = Invoke-Native $cli @('install'); Assert ($r.Code -eq 0) "install failed: $($r.Output)" }
      $r = Invoke-Native $cli @('status')
      Assert ($r.Code -eq 0) "status is not healthy (exit $($r.Code)): $($r.Output)"
    }

    Step "Enterprise root CA '$caName' on its Key Vault key" {
      foreach ($n in 'ADCS-Cert-Authority', 'ADCS-Online-Cert') {
        if (-not (Get-WindowsFeature $n).Installed) { Assert (Install-WindowsFeature $n -IncludeManagementTools).Success "install $n failed" }
      }
      if (-not (Test-Path $caRegKey)) {
        # An existing key: the CA name and key length come from the key container.
        $r = Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -CryptoProviderName "RSA#$ProviderName" `
          -KeyContainerName $caName -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 2 -Credential $cred -Force
        Assert ($r.ErrorId -eq 0) "Install-AdcsCertificationAuthority: $($r.ErrorString)"
      }
      if ((Get-Service CertSvc).Status -ne 'Running') { Start-Service CertSvc }
      [void](Wait-Until { (Invoke-Native 'certutil' @('-config', $caConfig, '-ping')).Code -eq 0 } 180 'the CA to answer' 5)
      $csp = (Invoke-Native 'certutil' @('-getreg', 'ca\csp\Provider')).Output
      Assert ($csp -match [regex]::Escape($ProviderName)) "CA is not using the provider:`n$csp"
      $r = Invoke-Native 'certutil' @('-ca.cert', $caCertFile)
      Assert ($r.Code -eq 0) "certutil -ca.cert failed: $($r.Output)"
      $script:Ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $caCertFile
      Assert ($script:Ca.Subject -match [regex]::Escape($caName)) "unexpected CA subject $($script:Ca.Subject)"
      Assert-CertKeyIsVaultKey $script:Ca $keyUris[$caName]
      Assert-ChainSignatures $script:Ca $script:Ca 1
      "CA certificate $($script:Ca.Thumbprint), $($script:Ca.Subject)"
    }

    Step 'The CA is published in Active Directory (Enrollment Services, NTAuth)' {
      Assert $script:Ca 'skipped: no CA'
      $pks = "CN=Public Key Services,CN=Services,$(([adsi]'LDAP://RootDSE').configurationNamingContext)"
      $es = [adsi]"LDAP://CN=$caName,CN=Enrollment Services,$pks"
      Assert ($es.Properties['dNSHostName'].Value -eq $fqdn) "enrollment service object: dNSHostName '$($es.Properties['dNSHostName'].Value)'"
      Assert (Same-Bytes ([byte[]]$es.Properties['cACertificate'].Value) $script:Ca.RawData) 'enrollment service object holds another CA certificate'
      $nt = [adsi]"LDAP://CN=NTAuthCertificates,$pks"
      Assert (@($nt.Properties['cACertificate'] | Where-Object { Same-Bytes ([byte[]]$_) $script:Ca.RawData }).Count -eq 1) 'CA certificate is not in NTAuthCertificates'
      "templates offered: $((@($es.Properties['certificateTemplates']) | Sort-Object) -join ', ')"
    }

    Step 'The CA exchange key goes to the Microsoft Software KSP (EncryptionCSP), signed by the CA key' {
      Assert $script:Ca 'skipped: no CA'
      # AD CS creates the exchange key (key archival, CA exchange certificate) with the provider
      # under EncryptionCSP. Setup copies the signing provider there (seen on Windows Server
      # 2022), and this sign-only provider refuses to create keys: move it to the Microsoft
      # software provider, as docs/setups/adcs-new-ca.md (Enterprise CA) tells operators to.
      $r = Invoke-Native 'certutil' @('-getreg', 'ca\EncryptionCSP\Provider')
      Say "  after setup: EncryptionCSP\Provider = $(if ($r.Output -match 'Provider\s+REG_SZ\s+=\s+(.+)') { $Matches[1].Trim() } else { '?' })"
      if ($r.Output -notmatch 'Microsoft Software Key Storage Provider') {
        $r = Invoke-Native 'certutil' @('-setreg', 'ca\EncryptionCSP\Provider', 'Microsoft Software Key Storage Provider')
        Assert ($r.Code -eq 0) "certutil -setreg ca\EncryptionCSP\Provider failed: $($r.Output)"
        Restart-Service CertSvc -Force
        [void](Wait-Until { (Invoke-Native 'certutil' @('-config', $caConfig, '-ping')).Code -eq 0 } 180 'the CA to answer after the EncryptionCSP change' 5)
      }
      $r = Invoke-Native 'certutil' @('-getreg', 'ca\EncryptionCSP\Provider')
      Assert ($r.Output -match 'Microsoft Software Key Storage Provider') "unexpected EncryptionCSP provider:`n$($r.Output)"
      # certutil -CAInfo xchg (documented) prints the exchange certificate; the CA creates it on
      # first request. Fall back to ICertRequest2::GetCAProperty(CR_PROP_CAXCHGCERT) if the
      # output carries no PEM block, and say so: the docs show the certutil form.
      $r = Invoke-Native 'certutil' @('-config', $caConfig, '-CAInfo', 'xchg') 180
      $der = $null
      if ($r.Code -eq 0 -and $r.Output -match '(?s)-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----') {
        $der = [Convert]::FromBase64String(($Matches[1] -replace '\s', ''))
      } else {
        Say "  WARNING: certutil -CAInfo xchg gave no PEM block (exit $($r.Code)); using GetCAProperty:`n$($r.Output)"
        $cr = New-Object -ComObject CertificateAuthority.Request
        $b64 = $cr.GetCAProperty($caConfig, 15, -1, 3, 1)   # CR_PROP_CAXCHGCERT, current, PROPTYPE_BINARY, CR_OUT_BASE64
        $der = [Convert]::FromBase64String(($b64 -replace '-----[A-Z ]+-----|\s', ''))
      }
      Assert $der 'no CA exchange certificate'
      $xc = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (,[byte[]]$der)
      Assert ($xc.Issuer -eq $script:Ca.Subject) "exchange certificate issuer $($xc.Issuer)"
      Assert-ChainSignatures $xc $script:Ca 2
      "CA exchange certificate $($xc.Thumbprint), valid to $($xc.NotAfter)"
    }

    Step "Issued certificates point at the Online Responder ($ocspUrl)" {
      Assert $script:Ca 'skipped: no CA'
      $aia = @((Get-ItemProperty $caRegKey).CACertPublicationURLs)
      $entry = "32:$ocspUrl"
      if ($aia -notcontains $entry) { Set-ItemProperty $caRegKey -Name CACertPublicationURLs -Value ([string[]]($aia + $entry)) -Type MultiString }
      # The CA reads template permissions from AD; grant this computer Enroll on the OCSP
      # Response Signing template (the documented Online Responder setup) and publish it.
      $pks = "CN=Public Key Services,CN=Services,$(([adsi]'LDAP://RootDSE').configurationNamingContext)"
      $de = New-Object DirectoryServices.DirectoryEntry -ArgumentList "LDAP://$DomainName/CN=OCSPResponseSigning,CN=Certificate Templates,$pks", $cred.UserName, $cred.GetNetworkCredential().Password
      $sid = (New-Object Security.Principal.NTAccount -ArgumentList $NetbiosName, "$env:COMPUTERNAME`$").Translate([Security.Principal.SecurityIdentifier])
      $enroll = [Guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
      $de.ObjectSecurity.AddAccessRule((New-Object DirectoryServices.ActiveDirectoryAccessRule -ArgumentList $sid, ([DirectoryServices.ActiveDirectoryRights]::ExtendedRight), ([Security.AccessControl.AccessControlType]::Allow), $enroll))
      $de.CommitChanges()
      $r = Invoke-Native 'certutil' @('-SetCATemplates', '+OCSPResponseSigning')
      Assert ($r.Code -eq 0) "certutil -SetCATemplates failed: $($r.Output)"
      Restart-Service CertSvc -Force
      [void](Wait-Until { (Invoke-Native 'certutil' @('-config', $caConfig, '-ping')).Code -eq 0 } 120 'the CA to answer' 5)
      $r = Invoke-Native 'certutil' @('-CRL')
      Assert ($r.Code -eq 0) "certutil -CRL failed: $($r.Output)"
    }

    Step "OCSP signing certificate for the existing Key Vault key '$ocspName' (template OCSPResponseSigning)" {
      Assert $script:Ca 'skipped: no CA'
      $inf = Join-Path $pkg 'ocsp.inf'; $req = Join-Path $pkg 'ocsp.req'; $cer = Join-Path $pkg 'ocsp.cer'
      Remove-Item $req, $cer -ErrorAction SilentlyContinue
      @"
[Version]
Signature = "`$Windows NT`$"
[NewRequest]
Subject = "CN=$ocspName"
ProviderName = "$ProviderName"
KeyContainer = "$ocspName"
UseExistingKeySet = TRUE
MachineKeySet = TRUE
RequestType = PKCS10
HashAlgorithm = SHA256
KeyUsage = 0x80
[RequestAttributes]
CertificateTemplate = OCSPResponseSigning
"@ | Set-Content -Encoding ASCII $inf
      $r = Invoke-Native 'certreq' @('-new', '-q', '-f', $inf, $req)
      Assert ($r.Code -eq 0) "certreq -new failed: $($r.Output)"
      $r = Invoke-Native 'certreq' @('-submit', '-q', '-f', '-config', $caConfig, $req, $cer)
      Assert ($r.Code -eq 0 -and (Test-Path $cer)) "certreq -submit failed (template permissions?): $($r.Output)"
      $r = Invoke-Native 'certreq' @('-accept', '-q', '-machine', $cer)
      Assert ($r.Code -eq 0) "certreq -accept failed: $($r.Output)"
      $issued = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $cer
      $c = Get-Item "Cert:\LocalMachine\My\$($issued.Thumbprint)"
      Assert (@($c.EnhancedKeyUsageList | Where-Object ObjectId -eq '1.3.6.1.5.5.7.3.9').Count -eq 1) 'no OCSP Signing EKU'
      Assert-CertKeyIsVaultKey $c $keyUris[$ocspName]
      Assert-ChainSignatures $c $script:Ca 2
      $k = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
      Assert ($k.Key.Provider.Provider -eq $ProviderName -and $k.Key.KeyName -eq $ocspName) "private key is '$($k.Key.KeyName)' in '$($k.Key.Provider.Provider)'"
      $script:OcspCert = $c
      "OCSP signing certificate $($c.Thumbprint), $($c.Subject), valid to $($c.NotAfter)"
    }

    Step 'Online Responder: revocation configuration signing with the Key Vault key' {
      Assert $script:OcspCert 'skipped: no OCSP signing certificate'
      try { [void](Install-AdcsOnlineResponder -Force -WarningAction SilentlyContinue) } catch { if ($_.Exception.Message -notmatch 'already') { throw } }
      $pks = "CN=Public Key Services,CN=Services,$(([adsi]'LDAP://RootDSE').configurationNamingContext)"
      $crlUrl = "ldap:///CN=$caName,CN=$env:COMPUTERNAME,CN=CDP,$pks`?certificateRevocationList?base?objectClass=cRLDistributionPoint"
      if ((Get-Service OcspSvc).Status -ne 'Running') { Start-Service OcspSvc }
      $admin = New-Object -ComObject CertAdm.OCSPAdmin
      $admin.GetConfiguration($env:COMPUTERNAME, $true)
      try { $admin.OCSPCAConfigurationCollection.DeleteCAConfiguration($caName) } catch { }
      $rc = $admin.OCSPCAConfigurationCollection.CreateCAConfiguration($caName, [byte[]]$script:Ca.RawData)
      $rc.HashAlgorithm = 'SHA256'
      # SILENT | FORCE_SIGNINGCERT_ISSUER_ISCA | MANUAL_ASSIGN_SIGNINGCERT | RESPONDER_ID_KEYHASH
      $rc.SigningFlags = 0x1 -bor 0x8 -bor 0x20 -bor 0x40
      $rc.SigningCertificate = [byte[]]$script:OcspCert.RawData
      $rc.ReminderDuration = 90
      $rc.ProviderCLSID = '{4956d17f-88fd-4198-b287-1e6e65883b19}'   # the built-in revocation (CRL) provider
      $props = New-Object -ComObject CertAdm.OCSPPropertyCollection
      [void]$props.CreateProperty('BaseCrlUrls', [string[]]@($crlUrl))
      [void]$props.CreateProperty('RevocationErrorCode', 0)
      $rc.ProviderProperties = $props.GetAllProperties()
      $admin.SetConfiguration($env:COMPUTERNAME, $true)
      $code = Wait-Until {
        $admin.GetConfiguration($env:COMPUTERNAME, $true)
        $c = $admin.OCSPCAConfigurationCollection.ItemByName($caName)
        if ($c.ErrorCode -eq 0 -and $c.SigningCertificate) { 'ok' }
      } 180 'the revocation configuration to load' 10
      "revocation configuration '$caName': $code, CRL $crlUrl"
    }

    Step 'Enroll a machine certificate from the Machine template' {
      Assert $script:Ca 'skipped: no CA'
      $e = Wait-Until {
        $x = Get-Certificate -Template Machine -CertStoreLocation Cert:\LocalMachine\My -ErrorAction Stop
        if ($x.Status -eq 'Issued') { $x }
      } 300 'Machine enrollment' 20
      $leaf = $e.Certificate
      Assert ($leaf.Issuer -eq $script:Ca.Subject) "issuer $($leaf.Issuer) is not the CA"
      Assert-ChainSignatures $leaf $script:Ca 2
      $aia = $leaf.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.5.5.7.1.1' }
      Assert ($aia -and $aia.Format($false) -match [regex]::Escape($ocspUrl)) "no OCSP URL in the certificate: $(if ($aia) { $aia.Format($false) })"
      $script:Leaf = $leaf
      "issued $($leaf.Subject), serial $($leaf.SerialNumber)"
    }

    Step 'OCSP answers "good", signed by the Key Vault OCSP key' {
      Assert ($script:Leaf -and $script:OcspCert) 'skipped: no certificate or no responder'
      $resp = Wait-Until { $x = Invoke-OcspQuery $script:Leaf $script:Ca $ocspUrl; if ($x.Status -eq 0) { $x } } 180 'a successful OCSP response' 10
      Assert ($resp.CertStatus -eq 'good') "certificate status is '$($resp.CertStatus)'"
      Assert (Test-OcspSignature $resp $keyUris[$ocspName]) 'the OCSP response signature does not verify with the Key Vault OCSP key'
      Assert (@($resp.Certs | Where-Object Thumbprint -eq $script:OcspCert.Thumbprint).Count -eq 1) 'the response does not carry the OCSP signing certificate'
      "status good, signature $($resp.SignatureAlgorithm) verified with Key Vault's public key"
    }

    Step 'certutil -verify -urlfetch accepts the certificate through OCSP' {
      Assert $script:Leaf 'skipped: no certificate'
      $f = Join-Path $pkg 'leaf.cer'
      [IO.File]::WriteAllBytes($f, $script:Leaf.RawData)
      $r = Invoke-Native 'certutil' @('-verify', '-urlfetch', $f) 180
      Assert ($r.Output -match 'Verified "OCSP"') "certutil did not verify via OCSP:`n$($r.Output)"
      Assert ($r.Code -eq 0) "certutil -verify failed: $($r.Output)"
    }

    Step 'After revocation, OCSP answers "revoked", signed by the Key Vault OCSP key' {
      Assert ($script:Leaf -and $script:OcspCert) 'skipped: no certificate or no responder'
      $r = Invoke-Native 'certutil' @('-config', $caConfig, '-revoke', $script:Leaf.SerialNumber, '1')
      Assert ($r.Code -eq 0) "certutil -revoke failed: $($r.Output)"
      $r = Invoke-Native 'certutil' @('-CRL')
      Assert ($r.Code -eq 0) "certutil -CRL failed: $($r.Output)"
      # The responder keeps the previous CRL until it refreshes, and its IIS front end caches
      # responses: restart the service and recycle the OCSP application pool.
      Restart-Service OcspSvc -Force
      $r = Invoke-Native (Join-Path $env:windir 'System32\inetsrv\appcmd.exe') @('recycle', 'apppool', '/apppool.name:OCSPISAPIAppPool')
      Assert ($r.Code -eq 0) "recycling the OCSP application pool failed: $($r.Output)"
      $resp = Wait-Until { $x = Invoke-OcspQuery $script:Leaf $script:Ca $ocspUrl; if ($x.Status -eq 0 -and $x.CertStatus -eq 'revoked') { $x } } 300 'OCSP to report the revocation' 15
      Assert (Test-OcspSignature $resp $keyUris[$ocspName]) 'the OCSP response signature does not verify with the Key Vault OCSP key'
      'status revoked'
    }

    Step 'Renew the Enterprise CA certificate with the same key; a template enrollment chains to the renewed certificate' {
      Assert $script:Ca 'skipped: no CA'
      $before = @((Get-ItemProperty $caRegKey).CACertHash)
      # An Enterprise CA renewal publishes to Active Directory (AIA, NTAuth, enrollment service):
      # Enterprise Admins only. As SYSTEM (the CA computer account) it ends in ERROR_ACCESS_DENIED.
      $r = Invoke-NativeAs $cred 'certutil' @('-f', '-renewCert', 'ReuseKeys') 240
      Assert ($r.Code -eq 0) "certutil -renewCert ReuseKeys (as $($cred.UserName)) failed: $($r.Output)"
      Restart-Service CertSvc -Force
      [void](Wait-Until { (Invoke-Native 'certutil' @('-config', $caConfig, '-ping')).Code -eq 0 } 180 'the CA to answer after the renewal' 5)
      $after = @((Get-ItemProperty $caRegKey).CACertHash)
      Assert ($after.Count -eq $before.Count + 1) "expected one more CA certificate, had $($before.Count), now $($after.Count)"
      $new = Get-Item ("Cert:\LocalMachine\My\" + ($after[-1] -replace '\s', '').ToUpper())
      Assert-CertKeyIsVaultKey $new $keyUris[$caName]
      Assert-ChainSignatures $new $new 1
      $r = Invoke-Native 'certutil' @('-CRL')
      Assert ($r.Code -eq 0) "certutil -CRL after the renewal failed: $($r.Output)"
      $pks = "CN=Public Key Services,CN=Services,$(([adsi]'LDAP://RootDSE').configurationNamingContext)"
      $es = [adsi]"LDAP://CN=$caName,CN=Enrollment Services,$pks"
      $published = Same-Bytes ([byte[]]$es.Properties['cACertificate'].Value) $new.RawData
      Say "  renewed certificate on the enrollment service object: $published"
      $e = Wait-Until {
        $x = Get-Certificate -Template Machine -CertStoreLocation Cert:\LocalMachine\My -ErrorAction Stop
        if ($x.Status -eq 'Issued') { $x }
      } 300 'Machine enrollment after the renewal' 20
      Assert-ChainSignatures $e.Certificate $new 2
      "renewed CA certificate $($new.Thumbprint); issued $($e.Certificate.SerialNumber) under it"
    }

    Step 'The audit log names both Key Vault keys (CA and OCSP signing)' {
      $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = 410 } -MaxEvents 500 -ErrorAction SilentlyContinue)
      foreach ($n in $caName, $ocspName) {
        Assert (@($ev | Where-Object { $_.Message -match [regex]::Escape($n) }).Count -gt 0) "no audit event (410) for '$n'"
      }
      "$($ev.Count) audit events"
    }
  } finally {
    # The credential stays for the adfs phase, which deletes it (enterprise-test.sh deletes it
    # too, whatever ran).
    if ($results | Where-Object { -not $_.Ok }) {
      Say '--- recent SECOTRON-AKV-KSP / CA / OCSP events ---'
      foreach ($src in 'SECOTRON-AKV-KSP', 'Microsoft-Windows-CertificationAuthority', 'Microsoft-Windows-OnlineRevocationServices') {
        try {
          Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $src; Level = 1, 2, 3 } -MaxEvents 8 -ErrorAction Stop |
            ForEach-Object { $m = ($_.Message -replace '\s+', ' '); if ($m.Length -gt 300) { $m = $m.Substring(0, 300) + '...' }; Say "[$($_.TimeCreated.ToString('HH:mm:ss'))] $src $($_.Id): $m" }
        } catch { }
      }
    }
  }
}

# Test package of the run, expanded under $work\<Name> (the ca phase leaves its copy in place).
function Get-TestPackage([string]$Name) {
  $dir = Join-Path $work $Name
  if (-not (Test-Path (Join-Path $dir 'enterprise.json'))) {
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
    $zip = Join-Path $work "$Name.zip"
    try { Receive-Blob $Package $zip; Expand-Archive $zip $dir -Force } finally { Remove-Item $zip -Force -ErrorAction SilentlyContinue }
  }
  $dir
}

function Show-RecentEvent([string[]]$Sources, [string[]]$Logs = @()) {
  foreach ($src in $Sources) {
    try {
      Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $src; Level = 1, 2, 3 } -MaxEvents 8 -ErrorAction Stop |
        ForEach-Object { $m = ($_.Message -replace '\s+', ' '); if ($m.Length -gt 300) { $m = $m.Substring(0, 300) + '...' }; Say "[$($_.TimeCreated.ToString('HH:mm:ss'))] $src $($_.Id): $m" }
    } catch { }
  }
  foreach ($log in $Logs) {
    try {
      Get-WinEvent -FilterHashtable @{ LogName = $log; Level = 1, 2, 3 } -MaxEvents 8 -ErrorAction Stop |
        ForEach-Object { $m = ($_.Message -replace '\s+', ' '); if ($m.Length -gt 300) { $m = $m.Substring(0, 300) + '...' }; Say "[$($_.TimeCreated.ToString('HH:mm:ss'))] $log $($_.Id): $m" }
    } catch { }
  }
}

# ---- dc-dnssec ------------------------------------------------------------------------
# The DNS server generates its signing keys itself (Add-DnsServerSigningKey -KeyStorageProvider)
# under a new random name (a GUID) on every attempt. config.json lists dns.exe under "create":
# the provider then creates the key in a vault dedicated to it (Key Vault keys/create) and
# records the name, so the DNS server and every later process open it. The phase signs a
# file-backed test zone with the KSK on Key Vault and a software ZSK (the ZSK signs every record
# set: too many signatures for a remote key).
function Invoke-DcDnssec {
  $pkg = Get-TestPackage 'dnssec-pkg'
  $ent = Get-Content (Join-Path $pkg 'enterprise.json') -Raw | ConvertFrom-Json
  $vault = "$($ent.dnssec_vault)".TrimEnd('/')
  . (Join-Path $pkg 'msi.ps1')
  $msis = Get-KspMsi $pkg
  $logDir = Join-Path $work 'logs'; New-Item -ItemType Directory -Force $logDir | Out-Null
  $cfgDir = Join-Path $env:ProgramData 'SECOTRON\AKV-KSP'
  $cfgFile = Join-Path $cfgDir 'config.json'
  $cli = if ($msis.Count) { Join-Path $script:KspInstallDir 'secotron-akv-ksp.exe' } else { Join-Path $pkg 'secotron-akv-ksp.exe' }
  $zone = "dnssec-test.$DomainName"
  $script:KskName = $null; $script:KskKid = $null; $script:SignStart = $null
  Say "dedicated vault $vault, zone $zone"

  # An event of the provider since $Since with one of $Ids, newest first.
  function Get-KspEvent([int[]]$Ids, [datetime]$Since) {
    @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = $Ids; StartTime = $Since } -MaxEvents 200 -ErrorAction SilentlyContinue)
  }
  # Sign the zone; returns 'signed', or the text of the provider event that refused or failed
  # the key creation (206 not listed, 210 refused, 211 failed).
  function Invoke-Sign([datetime]$Since) {
    # Say writes to the output stream: keep it out of this function's return value.
    try { Invoke-DnsServerZoneSign -ZoneName $zone -Force -ErrorAction Stop } catch { Say "  Invoke-DnsServerZoneSign: $($_.Exception.Message)" | Out-Null }
    Wait-Until {
      if ((Get-DnsServerZone -Name $zone).IsSigned) { 'signed' }
      else { $e = Get-KspEvent @(206, 210, 211) $Since | Select-Object -First 1; if ($e) { "event $($e.Id): $($e.Message -replace '\s+', ' ')" } }
    } 300 'the zone to be signed or a key creation to be refused (events 206/210/211)' 10
  }

  try {
    Step 'Install the provider on the domain controller (DNS server runs as LocalSystem)' {
      if ($msis.Count) {
        try { Uninstall-KspMsi $logDir } catch { "clean slate: $($_.Exception.Message)" }
        $rc = Install-KspMsi $msis[-1].FullName $logDir
        Assert ($rc -eq 0) "MSI install needs a reboot ($rc)"
      } else {
        Copy-Item (Join-Path $pkg 'secotron_akv_ksp.dll') (Join-Path $env:windir 'System32\secotron_akv_ksp.dll') -Force
        $r = Invoke-Native $cli @('install'); Assert ($r.Code -eq 0) "install failed: $($r.Output)"
      }
      Protect-KspConfigFolder $cfgDir
      # dns.exe may create RSA keys (a Standard vault has no HSM keys), this PowerShell (the
      # create/delete, ECDSA and decryption checks) RSA and EC keys, only in the dedicated vault.
      $create = @{
        'dns.exe'        = @{ vault = $vault; kty = @('RSA'); prefix = 'dnssec-'; tags = @{ purpose = 'dnssec-ksk-test' } }
        'powershell.exe' = @{ vault = $vault; kty = @('RSA', 'EC'); prefix = 'pwsh-' }
      }
      # The refused-delete check: the run's Standard vault, where this computer may only use
      # one key (Key Vault Crypto User at key scope, no keys/delete). Listed for a process that
      # never runs, so that a key recorded there opens; nothing is ever created in it.
      if ($ent.no_delete_key) {
        $create['akvksp-no-such-process.exe'] = @{ vault = ("$($ent.no_delete_key)" -replace '/keys/.*$', ''); kty = @('RSA') }
      }
      $cfg = @{
        keys        = @{}
        create      = $create
        # verbose: one event 500 per provider call, shown when a step fails.
        diagnostics = @{ event_log = $true; audit = $true; verbose = $true }
      }
      $cfg | ConvertTo-Json -Depth 5 | Set-Content -Encoding ASCII $cfgFile
      # The DNS server reads the provider config once per process.
      Restart-Service DNS -Force
      [void](Wait-Until { (Get-Service DNS).Status -eq 'Running' } 120 'the DNS server' 5)
      $r = Invoke-Native $cli @('status')
      Assert ($r.Output -match "Key creation: on for $($create.Count) process") "status does not report the create section: $($r.Output)"
      "status exit $($r.Code); create section reported"
    }

    Step "File-backed test zone $zone" {
      Assert-NoEarlierFailure
      if (-not (Get-DnsServerZone -Name $zone -ErrorAction SilentlyContinue)) {
        Add-DnsServerPrimaryZone -Name $zone -ZoneFile "$zone.dns"
      }
      foreach ($n in 'www', 'mail') {
        if (-not (Get-DnsServerResourceRecord -ZoneName $zone -Name $n -RRType A -ErrorAction SilentlyContinue)) {
          Add-DnsServerResourceRecordA -ZoneName $zone -Name $n -IPv4Address '192.0.2.10'
        }
      }
      # On a domain controller the DNS server waits for AD DS (event 4013) before it serves zones.
      [void](Wait-Until { Resolve-DnsName "www.$zone" -Type A -Server 127.0.0.1 -DnsOnly -ErrorAction Stop } 300 "the DNS server to serve $zone" 10)
      "zone $zone with test records"
    }

    Step 'KSK on this provider, ZSK in software; signing the zone creates the KSK in Key Vault' {
      Assert-NoEarlierFailure
      $script:SignStart = (Get-Date).AddSeconds(-1)
      $have = @(Get-DnsServerSigningKey -ZoneName $zone -ErrorAction SilentlyContinue)
      if (-not ($have | Where-Object { $_.KeyType -eq 'KeySigningKey' })) {
        [void](Add-DnsServerSigningKey -ZoneName $zone -Type KeySigningKey -CryptoAlgorithm RsaSha256 -KeyLength 2048 `
            -KeyStorageProvider $ProviderName -ErrorAction Stop)
      }
      if (-not ($have | Where-Object { $_.KeyType -eq 'ZoneSigningKey' })) {
        [void](Add-DnsServerSigningKey -ZoneName $zone -Type ZoneSigningKey -CryptoAlgorithm RsaSha256 -KeyLength 1024 -ErrorAction Stop)
      }
      Get-DnsServerSigningKey -ZoneName $zone | ForEach-Object { Say "  signing key $($_.KeyId) $($_.KeyType) $($_.KeyStorageProvider) state=$($_.CurrentState)" }
      $r = Invoke-Sign $script:SignStart
      Assert ($r -eq 'signed') "the zone was not signed: $r"
      # KeyCreated (209; also used for a forgotten key, whose message starts differently).
      $script:Created = @(Get-KspEvent @(209) $script:SignStart | Where-Object { $_.Message -match '^(Created|Used the key)' } | ForEach-Object {
          $m = $_.Message
          if ($m -match 'keyVaultKey: (\S+)') { $kid = $Matches[1] } else { $kid = $null }
          if ($m -match '(?m)^key: (.+?)\s*$') { $n = $Matches[1] } else { $n = $null }
          [pscustomobject]@{ Name = $n; Kid = $kid }
        })
      Assert ($script:Created.Count -gt 0) 'no KeyCreated event (209)'
      foreach ($c in $script:Created) {
        Assert $c.Name 'a KeyCreated event names no key (audit is on)'
        Assert ("$($c.Kid)".StartsWith("$vault/keys/dnssec-", [StringComparison]::OrdinalIgnoreCase)) "a key was created outside the dedicated vault: $($c.Kid)"
      }
      "zone signed; $($script:Created.Count) key(s) created: $(($script:Created | ForEach-Object { "'$($_.Name)' -> $($_.Kid)" }) -join ', ')"
    }

    Step 'The DNSKEY set is signed through Key Vault (an RRSIG over DNSKEY, audit event 410 for the KSK)' {
      Assert-NoEarlierFailure
      $keys = @(Get-DnsServerResourceRecord -ZoneName $zone -RRType DnsKey)
      Assert ($keys.Count -ge 2) "expected a KSK and a ZSK DNSKEY, found $($keys.Count)"
      $sigs = @(Get-DnsServerResourceRecord -ZoneName $zone -RRType RRSig | Where-Object { "$($_.RecordData.TypeCovered)" -match 'DnsKey' })
      Assert ($sigs.Count -ge 1) 'no RRSIG over the DNSKEY set'
      # The KSK: the created key that signed (audit event 410 names it).
      $signed = @(Get-KspEvent @(410) $script:SignStart)
      $ksk = $script:Created | Where-Object { $n = $_.Name; @($signed | Where-Object { $_.Message -match [regex]::Escape($n) }).Count } | Select-Object -First 1
      Assert $ksk "no audit event (410) for a created key ($(($script:Created.Name) -join ', '))"
      $script:KskName = $ksk.Name; $script:KskKid = $ksk.Kid
      $ev = @($signed | Where-Object { $_.Message -match [regex]::Escape($script:KskName) })
      $r = @(Resolve-DnsName $zone -Type DNSKEY -Server 127.0.0.1 -DnssecOk -DnsOnly -ErrorAction Stop)
      # The answer itself must carry an RRSIG covering DNSKEY (a bare record count proves nothing).
      $rrsig = @($r | Where-Object { "$($_.Type)" -eq 'RRSIG' -and "$($_.TypeCovered)" -eq 'DNSKEY' })
      Assert ($rrsig.Count -ge 1) "the resolver returned no RRSIG over the DNSKEY set (record types: $(($r | ForEach-Object { "$($_.Type)" }) -join ', '))"
      "$($keys.Count) DNSKEY, $($sigs.Count) RRSIG over DNSKEY, $($ev.Count) KSK signatures through Key Vault; resolver returned $($r.Count) records, $($rrsig.Count) RRSIG over DNSKEY"
    }

    Step 'The KSK is in the dedicated vault: sign/verify only, tagged with its CNG name' {
      Assert-NoEarlierFailure
      $h = @{ Authorization = "Bearer $(Get-MiToken 'https://vault.azure.net')" }
      $k = Invoke-RestMethod -Headers $h -Uri "$($script:KskKid)?api-version=7.4" -TimeoutSec 60
      Assert ($k.tags.'cng-name' -eq $script:KskName) "tag cng-name is '$($k.tags.'cng-name')', expected '$($script:KskName)'"
      Assert ($k.tags.process -eq 'dns.exe') "tag process is '$($k.tags.process)'"
      $ops = @($k.key.key_ops) | Sort-Object
      Assert (($ops -join ',') -eq 'sign,verify') "key_ops are $($ops -join ',')"
      Assert ($k.key.kty -eq 'RSA') "kty $($k.key.kty)"
      "$($k.key.kid): kty $($k.key.kty), key_ops $($ops -join ','), tags cng-name/host/process/created-by"
    }

    Step 'Another process opens the created KSK by name (recorded for every process)' {
      Assert-NoEarlierFailure
      $key = [System.Security.Cryptography.CngKey]::Open($script:KskName, [System.Security.Cryptography.CngProvider]::new($ProviderName), [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey)
      try {
        Assert ($key.Algorithm.Algorithm -eq 'RSA' -and $key.KeySize -eq 2048) "opened $($key.Algorithm.Algorithm) $($key.KeySize)"
      } finally { $key.Dispose() }
      $r = Invoke-Native $cli @('status')
      Assert ($r.Output -match '([1-9]\d*) created key\(s\) recorded') "status reports no created key: $($r.Output)"
      "PowerShell opened '$($script:KskName)' (RSA 2048); status: $($Matches[1]) created key(s)"
    }

    # A key this PowerShell creates through CNG; returns the key and its Key Vault key id
    # (from the KeyCreated event 209). $Usage: CngKeyUsages, $null for the default (signing).
    function New-CreatedKey([string]$KeyName, [System.Security.Cryptography.CngAlgorithm]$Algorithm, [int]$Bits, $Usage, [datetime]$Since) {
      $p = [System.Security.Cryptography.CngKeyCreationParameters]::new()
      $p.Provider = [System.Security.Cryptography.CngProvider]::new($ProviderName)
      $p.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::MachineKey
      if ($null -ne $Usage) { $p.KeyUsage = $Usage }
      if ($Bits) { $p.Parameters.Add([System.Security.Cryptography.CngProperty]::new('Length', [BitConverter]::GetBytes([int]$Bits), [System.Security.Cryptography.CngPropertyOptions]::None)) }
      $k = [System.Security.Cryptography.CngKey]::Create($Algorithm, $KeyName, $p)
      $created = @(Get-KspEvent @(209) $Since | Where-Object { $_.Message -match '^Created' -and $_.Message -match [regex]::Escape($KeyName) })
      $kid = if ($created.Count -eq 1 -and $created[0].Message -match 'keyVaultKey: (\S+)') { $Matches[1] } else { $null }
      [pscustomobject]@{ Key = $k; Kid = $kid; Events = $created.Count }
    }
    # Cleanup for a step that failed half-way: the Key Vault key and the HKLM record go away
    # whatever the assertions said (a second delete of a deleted key is harmless).
    function Remove-CreatedKey($Made, [ref]$Deleted) {
      if (-not $Deleted.Value) { try { $Made.Key.Delete(); $Deleted.Value = $true } catch { Say "  cleanup: delete failed: $($_.Exception.Message)" | Out-Null } }
      $Made.Key.Dispose()
    }

    Step 'Create, sign with and delete a key through CNG (deleted in Key Vault: the role has keys/delete)' {
      Assert-StepPassed 'Install the provider'   # independent of the DNSSEC chain
      $name = "akvksp-cng-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
      $t0 = (Get-Date).AddSeconds(-1)
      $made = New-CreatedKey $name ([System.Security.Cryptography.CngAlgorithm]::Rsa) 2048 $null $t0
      $deleted = $false
      try {
        $rsa = [System.Security.Cryptography.RSACng]::new($made.Key)
        $data = [Text.Encoding]::UTF8.GetBytes('akvksp create/delete check')
        $sig = $rsa.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        Assert $rsa.VerifyData($data, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) 'the signature does not verify with the public key'
        Assert ($made.Events -eq 1 -and $made.Kid) "expected one KeyCreated event for $name, found $($made.Events)"
        $made.Key.Delete(); $deleted = $true
      } finally { Remove-CreatedKey $made ([ref]$deleted) }
      $kid = $made.Kid
      $ev = @(Get-KspEvent @(209) $t0 | Where-Object { $_.Message -match 'deleted through CNG and in Key Vault' -and $_.Message -match [regex]::Escape($name) })
      Assert ($ev.Count -eq 1) "no KeyDeleted event for $name"
      Assert (Test-VaultKeyGone $kid) "$kid is still in Key Vault"
      $reopen = $null
      try { $reopen = [System.Security.Cryptography.CngKey]::Open($name, [System.Security.Cryptography.CngProvider]::new($ProviderName), [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey) } catch { }
      Assert (-not $reopen) "$name still opens after deletion"
      "created $kid, signed (verified), deleted: soft-deleted in Key Vault (404), name no longer opens"
    }

    Step 'ECDSA keys created through CNG: P-256 and P-384 sign, verify against Key Vault, delete' {
      Assert-StepPassed 'Install the provider'   # independent of the DNSSEC chain
      $out = @()
      foreach ($c in @(@{ Alg = [System.Security.Cryptography.CngAlgorithm]::ECDsaP256; Crv = 'P-256'; Size = 256; Hash = 'SHA256'; Curve = 'nistP256' },
                       @{ Alg = [System.Security.Cryptography.CngAlgorithm]::ECDsaP384; Crv = 'P-384'; Size = 384; Hash = 'SHA384'; Curve = 'nistP384' })) {
        $name = "akvksp-ec-$($c.Size)-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
        $t0 = (Get-Date).AddSeconds(-1)
        $made = New-CreatedKey $name $c.Alg 0 $null $t0
        $deleted = $false
        try {
          Assert ($made.Events -eq 1 -and $made.Kid) "expected one KeyCreated event for $name, found $($made.Events)"
          $k = Invoke-RestMethod -Headers @{ Authorization = "Bearer $(Get-MiToken 'https://vault.azure.net')" } -Uri "$($made.Kid)?api-version=7.4" -TimeoutSec 60
          Assert ($k.key.kty -eq 'EC' -and $k.key.crv -eq $c.Crv) "Key Vault reports $($k.key.kty) $($k.key.crv), expected EC $($c.Crv)"
          $ops = (@($k.key.key_ops) | Sort-Object) -join ','
          Assert ($ops -eq 'sign,verify') "key_ops are $ops"
          $ec = [System.Security.Cryptography.ECDsaCng]::new($made.Key)
          Assert ($ec.KeySize -eq $c.Size) "key size $($ec.KeySize)"
          # Verifier from Key Vault's JWK, not from anything the provider returned.
          $q = New-Object System.Security.Cryptography.ECPoint
          $q.X = ConvertFrom-B64Url $k.key.x; $q.Y = ConvertFrom-B64Url $k.key.y
          $prm = New-Object System.Security.Cryptography.ECParameters
          $prm.Curve = [System.Security.Cryptography.ECCurve]::CreateFromFriendlyName($c.Curve); $prm.Q = $q
          $ref = [System.Security.Cryptography.ECDsa]::Create($prm)
          $alg = [System.Security.Cryptography.HashAlgorithmName]::new($c.Hash)
          $data = [Text.Encoding]::UTF8.GetBytes("akvksp ecdsa check $name")
          $sig = $ec.SignData($data, $alg)
          Assert ($sig.Length -eq 2 * $c.Size / 8) "signature of $($sig.Length) bytes"
          Assert $ref.VerifyData($data, $sig, $alg) "Key Vault's public key does not verify the $($c.Crv) signature"
          $bad = [byte[]]$data.Clone(); $bad[0] = $bad[0] -bxor 1
          Assert (-not $ref.VerifyData($bad, $sig, $alg)) "the $($c.Crv) signature verifies over tampered data"
          $made.Key.Delete(); $deleted = $true
        } finally { Remove-CreatedKey $made ([ref]$deleted) }
        Assert (Test-VaultKeyGone $made.Kid) "$($made.Kid) is still in Key Vault"
        $out += "$($c.Crv) $($made.Kid)"
      }
      "created, signed (verified with Key Vault's key), deleted: $($out -join '; ')"
    }

    Step 'RSA decryption through Key Vault: a key created for all usages, OAEP-256 / OAEP / PKCS#1 round trips' {
      Assert-StepPassed 'Install the provider'   # independent of the DNSSEC chain
      $name = "akvksp-dec-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
      $t0 = (Get-Date).AddSeconds(-1)
      $made = New-CreatedKey $name ([System.Security.Cryptography.CngAlgorithm]::Rsa) 2048 ([System.Security.Cryptography.CngKeyUsages]::AllUsages) $t0
      $deleted = $false
      $done = @()
      try {
        $key = $made.Key
        Assert (($key.KeyUsage -band [System.Security.Cryptography.CngKeyUsages]::Decryption) -ne 0) "the key does not report decryption usage ($($key.KeyUsage))"
        $rsa = [System.Security.Cryptography.RSACng]::new($key)
        $secret = [Text.Encoding]::UTF8.GetBytes("akvksp decrypt check $name")
        foreach ($pad in @([System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA1, [System.Security.Cryptography.RSAEncryptionPadding]::Pkcs1)) {
          $ct = $rsa.Encrypt($secret, $pad)
          Assert ($ct.Length -eq 256) "ciphertext of $($ct.Length) bytes"
          $pt = $rsa.Decrypt($ct, $pad)
          Assert ([Convert]::ToBase64String($pt) -eq [Convert]::ToBase64String($secret)) "the $pad round trip returned other data"
          $done += "$pad"
        }
        Assert ($made.Events -eq 1 -and $made.Kid) "expected one KeyCreated event for $name, found $($made.Events)"
        $k = Invoke-RestMethod -Headers @{ Authorization = "Bearer $(Get-MiToken 'https://vault.azure.net')" } -Uri "$($made.Kid)?api-version=7.4" -TimeoutSec 60
        $ops = (@($k.key.key_ops) | Sort-Object) -join ','
        Assert ($ops -eq 'decrypt,encrypt,sign,verify') "key_ops are $ops"
        $audit = @(Get-KspEvent @(420) $t0 | Where-Object { $_.Message -match [regex]::Escape($name) })
        Assert ($audit.Count -ge 3) "expected 3 decryption audit events (420), found $($audit.Count)"
        $key.Delete(); $deleted = $true
      } finally { Remove-CreatedKey $made ([ref]$deleted) }
      Assert (Test-VaultKeyGone $made.Kid) "$($made.Kid) is still in Key Vault"
      "$($made.Kid) (key_ops $ops): $($done -join ', ') round trips decrypted in Key Vault, $($audit.Count) audit events 420; key deleted"
    }

    Step 'The sign-only KSK refuses to decrypt (no Key Vault decrypt, no audit event 420)' {
      Assert $script:KskName 'skipped: no KSK was created'   # independent of the steps since
      $t0 = (Get-Date).AddSeconds(-1)
      $key = [System.Security.Cryptography.CngKey]::Open($script:KskName, [System.Security.Cryptography.CngProvider]::new($ProviderName), [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey)
      try {
        $rsa = [System.Security.Cryptography.RSACng]::new($key)
        # Ciphertext made in software from the public key: only the decryption touches the provider.
        $pub = [System.Security.Cryptography.RSACng]::new()
        $pub.ImportParameters($rsa.ExportParameters($false))
        $ct = $pub.Encrypt([Text.Encoding]::UTF8.GetBytes('akvksp negative decrypt'), [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
        $plain = $null; $err = ''
        try { $plain = $rsa.Decrypt($ct, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256) }
        catch { $err = "$($_.Exception.Message) [$(Get-CngErrorCode $_)]" }
        Assert ($null -eq $plain) "the sign-only KSK '$($script:KskName)' decrypted"
      } finally { $key.Dispose() }
      Start-Sleep -Seconds 2
      # Only the KSK's events: the decryption step just before wrote 420s within the same second.
      $audit = @(Get-KspEvent @(420) $t0 | Where-Object { $_.Message -match [regex]::Escape($script:KskName) })
      Assert ($audit.Count -eq 0) "$($audit.Count) decryption audit event(s) 420 for the KSK after a refused decryption"
      "Decrypt with '$($script:KskName)' failed as expected: $err; no event 420"
    }

    Step 'A created key whose role has no keys/delete: CNG delete fails with NTE_PERM, nothing changes (event 210)' {
      Assert-StepPassed 'Install the provider'   # independent of the DNSSEC chain
      if (-not $ent.no_delete_key) { return 'skipped: this environment has no no_delete_key (older infra)' }
      $kid = "$($ent.no_delete_key)"
      $name = "akvksp-nodel-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
      $reg = 'HKLM:\SOFTWARE\SECOTRON\AKV-KSP\GeneratedKeys'
      # The record the provider writes for a key it created (value: CNG name, data: versioned
      # key id), here for a key in the run's Standard vault that this computer may use but not
      # delete. Removed again whatever happens.
      if (-not (Test-Path $reg)) { New-Item $reg -Force | Out-Null }
      New-ItemProperty $reg -Name $name -Value $kid -PropertyType String -Force | Out-Null
      try {
        $t0 = (Get-Date).AddSeconds(-1)
        $key = [System.Security.Cryptography.CngKey]::Open($name, [System.Security.Cryptography.CngProvider]::new($ProviderName), [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey)
        $code = ''; $gone = $false
        try { $key.Delete(); $gone = $true } catch { $code = Get-CngErrorCode $_ } finally { $key.Dispose() }
        Assert (-not $gone) "the delete of $name succeeded although the role has no keys/delete"
        Assert ($code -eq '80090010') "the delete failed with '$code', expected NTE_PERM (80090010)"
        Start-Sleep -Seconds 2
        $ev = @(Get-KspEvent @(210) $t0 | Where-Object { $_.Message -match 'not deleted' -and $_.Message -match [regex]::Escape($name) })
        Assert ($ev.Count -ge 1) "no KeyDeleteRefused event (210) for $name"
        Assert ((Get-ItemProperty $reg -ErrorAction SilentlyContinue).$name -eq $kid) "the record of $name changed after the refused delete"
        Assert (-not (Test-VaultKeyGone $kid)) "$kid was deleted in Key Vault"
        $again = [System.Security.Cryptography.CngKey]::Open($name, [System.Security.Cryptography.CngProvider]::new($ProviderName), [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey)
        $again.Dispose()
        "delete refused with NTE_PERM, event 210, $kid still in Key Vault and '$name' still opens"
      } finally { Remove-ItemProperty $reg -Name $name -ErrorAction SilentlyContinue }
    }
  } finally {
    if ($results | Where-Object { -not $_.Ok }) {
      Say '--- recent SECOTRON-AKV-KSP / DNS events ---'
      Show-RecentEvent @('SECOTRON-AKV-KSP') @('DNS Server')
      if ($script:SignStart) {
        Say '--- last 25 provider calls (verbose trace, event 500) and key events since signing started ---'
        @(Get-KspEvent @(500, 209, 210, 211) $script:SignStart) | Select-Object -First 25 | Sort-Object TimeCreated |
          ForEach-Object { $m = "[$($_.TimeCreated.ToString('HH:mm:ss.fff'))] $($_.Id): $($_.Message -replace '\s+', ' ')"; Say $(if ($m.Length -gt 200) { $m.Substring(0, 197) + '...' } else { $m }) }
      }
    }
  }
}

# ---- adfs (experimental) -------------------------------------------------------------------
# AD FS farm on the CA VM; the token-signing certificate is self-signed on an existing Key Vault
# key (as an HSM vendor's AD FS guide does), AutoCertificateRollover off. The federation
# metadata is signed with the token-signing key: its signature must verify with Key Vault's
# public key. The token-decrypting certificate stays in software (decryption, sign-only provider).
# Restarts AD FS and waits until it answers; a start can take minutes or fail once while the
# federation service reloads its certificates.
function Restart-AdfsService {
  Stop-Service adfssrv -Force -ErrorAction SilentlyContinue
  [void](Wait-Until {
      if ((Get-Service adfssrv).Status -ne 'Running') { Start-Service adfssrv -ErrorAction Stop }
      Get-AdfsProperties -ErrorAction Stop
    } 600 'the AD FS service to start and answer' 20)
}

function Invoke-Adfs {
  $pkg = Get-TestPackage 'enterprise-pkg'
  $ent = Get-Content (Join-Path $pkg 'enterprise.json') -Raw | ConvertFrom-Json
  $adfsName = $ent.adfs_name
  $keyUris = @{}; foreach ($p in $ent.keys.PSObject.Properties) { $keyUris[$p.Name] = $p.Value }
  $cfgFile = Join-Path $env:ProgramData 'SECOTRON\AKV-KSP\config.json'
  $fsName = "adfs.$DomainName".ToLowerInvariant()
  $gmsa = 'akvksp-adfs'
  $script:TokenCert = $null; $script:FarmReady = $false
  Say "federation service $fsName, token-signing key '$adfsName'"

  try {
    $cred = Get-PkiAdminCredential

    Step 'AD FS role and the AD PowerShell module' {
      foreach ($n in 'ADFS-Federation', 'RSAT-AD-PowerShell') {
        if (-not (Get-WindowsFeature $n).Installed) { Assert (Install-WindowsFeature $n -IncludeManagementTools).Success "install $n failed" }
      }
      Import-Module ActiveDirectory
      'installed'
    }

    Step "Group managed service account $gmsa (this computer may retrieve its password)" {
      Assert-NoEarlierFailure
      $dc = "$((Get-ADDomainController -DomainName $DomainName -Discover).HostName)"
      if (-not (Get-ADServiceAccount -Filter "Name -eq '$gmsa'" -Server $dc -Credential $cred)) {
        New-ADServiceAccount -Name $gmsa -DNSHostName $fsName -ServicePrincipalNames "http/$fsName" `
          -PrincipalsAllowedToRetrieveManagedPassword "$env:COMPUTERNAME`$" -Server $dc -Credential $cred
      }
      [void](Wait-Until { Test-ADServiceAccount $gmsa } 600 'the gMSA password to be retrievable' 20)
      $script:GmsaSid = (Get-ADServiceAccount $gmsa -Server $dc -Credential $cred).SID.Value
      "gMSA $gmsa ($($script:GmsaSid))"
    }

    Step "TLS certificate for $fsName (self-signed, lab only) and a hosts entry" {
      Assert-NoEarlierFailure
      $ssl = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$fsName" -and $_.NotAfter -gt (Get-Date).AddDays(7) })[0]
      if (-not $ssl) {
        $ssl = New-SelfSignedCertificate -DnsName $fsName -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy NonExportable `
          -Provider 'Microsoft Software Key Storage Provider' -NotAfter (Get-Date).AddDays(30)
      }
      $root = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList 'Root', 'LocalMachine'
      $root.Open('ReadWrite'); $root.Add($ssl); $root.Close()
      $hosts = Join-Path $env:windir 'System32\drivers\etc\hosts'
      if (-not (Select-String -Path $hosts -Pattern ([regex]::Escape($fsName)) -Quiet)) { Add-Content -Path $hosts -Value "127.0.0.1 $fsName" -Encoding ASCII }
      $script:SslThumb = $ssl.Thumbprint
      "TLS certificate $($ssl.Thumbprint)"
    }

    Step "AD FS farm $fsName (Windows Internal Database)" {
      Assert-NoEarlierFailure
      $configured = $false
      try { [void](Get-AdfsProperties -ErrorAction Stop); $configured = $true } catch { }
      if (-not $configured) {
        # Install-AdfsFarm has timed out on WID ("Time out has expired", 0x80131906) on a fresh
        # VM. Microsoft's AD FS troubleshooting: make sure the Windows Internal Database runs.
        $si = (& fsutil fsinfo sectorinfo C: 2>&1) -join "`n"
        if ($si -match 'PhysicalBytesPerSectorForPerformance\s*:\s*(\d+)') { Say "  C: PhysicalBytesPerSectorForPerformance $($Matches[1])" | Out-Null }
        $wid = 'MSSQL$MICROSOFT##WID'
        if (Get-Service $wid -ErrorAction SilentlyContinue) {
          Set-Service $wid -StartupType Automatic
          if ((Get-Service $wid).Status -ne 'Running') { Start-Service $wid }
          [void](Wait-Until { (Get-Service $wid).Status -eq 'Running' } 120 'the Windows Internal Database' 5)
        }
        $r = $null
        foreach ($attempt in 1..3) {
          try {
            $r = Install-AdfsFarm -CertificateThumbprint $script:SslThumb -FederationServiceName $fsName `
              -GroupServiceAccountIdentifier "$NetbiosName\$gmsa`$" -Credential $cred -OverwriteConfiguration -ErrorAction Stop -WarningAction SilentlyContinue
            break
          } catch {
            Say "  Install-AdfsFarm attempt $attempt failed: $($_.Exception.Message)"
            if ($attempt -eq 3) {
              $log = Join-Path $env:windir 'WID\Log\error.log'
              if (Test-Path $log) { Get-Content $log -Tail 25 | ForEach-Object { Say "  WID: $_" } }
              throw
            }
            Start-Sleep -Seconds 60
          }
        }
        Assert ("$($r.Status)" -eq 'Success') "Install-AdfsFarm: $($r.Status) $($r.Message)"
      }
      if ((Get-Service adfssrv).Status -ne 'Running') { Start-Service adfssrv }
      $p = Wait-Until { Get-AdfsProperties -ErrorAction Stop } 300 'the AD FS service' 15
      $script:FarmReady = $true
      "farm $($p.HostName), identifier $($p.Identifier)"
    }

    Step "Token-signing certificate on the existing Key Vault key '$adfsName'; the gMSA may use it" {
      Assert $script:FarmReady 'skipped: no AD FS farm'
      $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json
      $callers = @(@($cfg.allowed_callers) | Where-Object { $_ }) + $script:GmsaSid | Select-Object -Unique
      $cfg | Add-Member -NotePropertyName allowed_callers -NotePropertyValue ([string[]]$callers) -Force
      $cfg | ConvertTo-Json -Depth 4 | Set-Content -Encoding ASCII $cfgFile
      # AD FS runs as the gMSA: it reads the provider config (read only) and must load the new
      # allowed_callers, which a provider reads once per process: restart AD FS now (event 207
      # otherwise, when AD FS reloads its certificates in the running process).
      & icacls.exe (Split-Path $cfgFile -Parent) /grant "*$($script:GmsaSid):(OI)(CI)RX" | Out-Null
      Assert ($LASTEXITCODE -eq 0) "icacls (gMSA read) failed ($LASTEXITCODE)"
      Restart-AdfsService
      $inf = Join-Path $pkg 'adfs.inf'; $cer = Join-Path $pkg 'adfs.cer'
      Remove-Item $cer -ErrorAction SilentlyContinue
      @"
[Version]
Signature = "`$Windows NT`$"
[NewRequest]
Subject = "CN=ADFS Signing - $fsName"
ProviderName = "$ProviderName"
KeyContainer = "$adfsName"
UseExistingKeySet = TRUE
MachineKeySet = TRUE
RequestType = Cert
HashAlgorithm = SHA256
KeyUsage = 0x80
ValidityPeriod = Years
ValidityPeriodUnits = 1
"@ | Set-Content -Encoding ASCII $inf
      $r = Invoke-Native 'certreq' @('-new', '-q', '-f', '-machine', $inf, $cer)
      Assert ($r.Code -eq 0 -and (Test-Path $cer)) "certreq -new (self-signed) failed: $($r.Output)"
      $made = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $cer
      $c = Get-Item "Cert:\LocalMachine\My\$($made.Thumbprint)"
      Assert-CertKeyIsVaultKey $c $keyUris[$adfsName]
      Assert-ChainSignatures $c $c 1
      $script:TokenCert = $c
      "token-signing certificate $($c.Thumbprint), valid to $($c.NotAfter)"
    }

    Step 'AD FS uses it as the primary token-signing certificate (AutoCertificateRollover off)' {
      Assert $script:TokenCert 'skipped: no token-signing certificate'
      $t = $script:TokenCert.Thumbprint
      # Certificate changes go through AD FS's key container in Active Directory (DKM), which
      # SYSTEM may not read (0x8007200A ERROR_DS_NO_ATTRIBUTE_OR_VALUE): run them as the PKI admin
      # who installed the farm, as an operator would.
      $ps1 = Join-Path $work 'adfs-token-signing.ps1'
      @"
`$ErrorActionPreference = 'Stop'
Set-AdfsProperties -AutoCertificateRollover `$false
if (-not (Get-AdfsCertificate -CertificateType Token-Signing | Where-Object Thumbprint -eq '$t')) {
  Add-AdfsCertificate -CertificateType Token-Signing -Thumbprint '$t'
}
Set-AdfsCertificate -CertificateType Token-Signing -Thumbprint '$t' -IsPrimary
Get-AdfsCertificate -CertificateType Token-Signing | Where-Object Thumbprint -ne '$t' |
  ForEach-Object { Remove-AdfsCertificate -CertificateType Token-Signing -Thumbprint `$_.Thumbprint }
'done'
"@ | Set-Content -Encoding ASCII $ps1
      $r = Invoke-NativeAs $cred "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ps1) 300
      Assert ($r.Code -eq 0 -and $r.Output -match 'done') "AD FS certificate change as $($cred.UserName) failed ($($r.Code)): $($r.Output)"
      Restart-AdfsService
      $primary = @(Get-AdfsCertificate -CertificateType Token-Signing | Where-Object IsPrimary)
      Assert ($primary.Count -eq 1 -and $primary[0].Thumbprint -eq $t) "primary token-signing certificate: $($primary.Thumbprint -join ', ')"
      "primary token-signing certificate $t"
    }

    Step 'The federation metadata is signed by the Key Vault key' {
      Assert $script:TokenCert 'skipped: AD FS does not use the Key Vault key'
      [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
      $url = "https://$fsName/FederationMetadata/2007-06/FederationMetadata.xml"
      $body = Wait-Until { (Invoke-WebRequest -UseBasicParsing -Uri $url -TimeoutSec 60 -ErrorAction Stop).Content } 300 'the federation metadata' 15
      Add-Type -AssemblyName System.Security
      $xml = New-Object System.Xml.XmlDocument
      $xml.PreserveWhitespace = $true
      $xml.LoadXml($body)
      $dsig = 'http://www.w3.org/2000/09/xmldsig#'
      $sigEl = $xml.GetElementsByTagName('Signature', $dsig)[0]
      Assert $sigEl 'the metadata is not signed'
      $sx = New-Object System.Security.Cryptography.Xml.SignedXml -ArgumentList $xml
      $sx.LoadXml($sigEl)
      Assert ($sx.CheckSignature((Get-VaultRsa $keyUris[$adfsName]))) 'the metadata signature does not verify with the Key Vault key'
      $x509 = $sigEl.GetElementsByTagName('X509Certificate', $dsig)[0]
      if ($x509) {
        $kc = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, [Convert]::FromBase64String($x509.InnerText.Trim()))
        Assert ($kc.Thumbprint -eq $script:TokenCert.Thumbprint) "metadata signed with certificate $($kc.Thumbprint)"
      }
      $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = 410 } -MaxEvents 200 -ErrorAction SilentlyContinue |
          Where-Object { $_.Message -match [regex]::Escape($adfsName) })
      "metadata signature verified ($($sx.SignatureMethod)); $($ev.Count) audit events for '$adfsName'"
    }
  } finally {
    Remove-Blob $secretBlob
    if ($results | Where-Object { -not $_.Ok }) {
      Say '--- recent SECOTRON-AKV-KSP / AD FS events ---'
      Show-RecentEvent @('SECOTRON-AKV-KSP') @('AD FS/Admin')
    }
  }
}

# ---- run -------------------------------------------------------------------------------

Say "phase $Phase on $env:COMPUTERNAME (run $RunId)"
try {
  switch ($Phase) {
    'dc-promote' { Invoke-DcPromote }
    'member-prep' { Invoke-MemberPrep }
    'dc-configure' { Invoke-DcConfigure }
    'member-join' { Invoke-MemberJoin }
    'ca' { Invoke-Ca }
    'dc-dnssec' { Invoke-DcDnssec }
    'adfs' { Invoke-Adfs }
  }
} catch {
  $results.Add([pscustomobject]@{ Name = "phase $Phase"; Ok = $false; Error = "$($_.Exception.Message)" })
  Say "FAIL phase $Phase :: $($_.Exception.Message)"
}

$failed = @($results | Where-Object { -not $_.Ok })
foreach ($line in (Format-FailureRecap $results)) { Say $line }
Say ("{0} steps, {1} passed, {2} failed" -f $results.Count, ($results.Count - $failed.Count), $failed.Count)
# A phase that ran no step proves nothing: never PASS.
Say $(if ($results.Count -gt 0 -and $failed.Count -eq 0) { 'AKVKSP-RESULT: PASS' } else { 'AKVKSP-RESULT: FAIL' })
try { Send-Blob "results/enterprise-$RunId-$Phase.log" ([Text.Encoding]::UTF8.GetBytes(($script:LogLines -join "`r`n") + "`r`n")) } catch { Write-Output "log upload failed: $($_.Exception.Message)" }
if ($script:Reboot -and $results.Count -gt 0 -and $failed.Count -eq 0) {
  # Delayed, so that run-command reports this phase before the VM goes down.
  & shutdown.exe /r /t 30 /d p:4:2 /c "AKV KSP enterprise test: $Phase" | Out-Null
  Write-Output 'AKVKSP-REBOOT: scheduled in 30 s'
}
