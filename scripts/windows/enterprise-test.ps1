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
                  checks, Machine certificate from a template, OCSP signing certificate bound to
                  a second Key Vault key (existing key, certreq UseExistingKeySet), Online
                  Responder that signs with it, OCSP good / revoked answers verified against
                  Key Vault's public key.

  Every phase prints PASS/FAIL per step and "AKVKSP-RESULT: PASS|FAIL"; the full log goes to
  results/enterprise-<RunId>-<Phase>.log in the run's container (run-command keeps ~4 KB).
#>
param(
  [Parameter(Mandatory)][ValidateSet('dc-promote', 'member-prep', 'dc-configure', 'member-join', 'ca')][string]$Phase,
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
function Send-Blob([string]$BlobName, [byte[]]$Bytes) {
  $h = (Get-BlobHeader) + @{ 'x-ms-blob-type' = 'BlockBlob' }
  [void](Invoke-RestMethod -Method Put -Headers $h -Uri "$base/$BlobName" -Body $Bytes -ContentType 'application/octet-stream' -TimeoutSec 60)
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
    $results.Add([pscustomobject]@{ Name = $StepTitle; Ok = $true })
    Say ("PASS $StepTitle ({0:N1}s)" -f $sw.Elapsed.TotalSeconds)
  } catch {
    $results.Add([pscustomobject]@{ Name = $StepTitle; Ok = $false })
    $msg = $_.Exception.Message
    $ex = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
    if ($ex.HResult) { $msg += (' [HRESULT 0x{0:X8}]' -f $ex.HResult) }
    Say ("FAIL $StepTitle ({0:N1}s) :: $msg" -f $sw.Elapsed.TotalSeconds)
  }
}

function Assert($Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
# Phases are chains: a step after a failed one would only time out.
function Assert-NoEarlierFailure { if (@($results | Where-Object { -not $_.Ok }).Count) { throw 'skipped: an earlier step failed' } }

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
  [byte[]]$b = $wc.UploadData($Url, 'POST', $req)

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

    Step 'The audit log names both Key Vault keys (CA and OCSP signing)' {
      $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Id = 410 } -MaxEvents 500 -ErrorAction SilentlyContinue)
      foreach ($n in $caName, $ocspName) {
        Assert (@($ev | Where-Object { $_.Message -match [regex]::Escape($n) }).Count -gt 0) "no audit event (410) for '$n'"
      }
      "$($ev.Count) audit events"
    }
  } finally {
    Remove-Blob $secretBlob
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

# ---- run -------------------------------------------------------------------------------

Say "phase $Phase on $env:COMPUTERNAME (run $RunId)"
try {
  switch ($Phase) {
    'dc-promote' { Invoke-DcPromote }
    'member-prep' { Invoke-MemberPrep }
    'dc-configure' { Invoke-DcConfigure }
    'member-join' { Invoke-MemberJoin }
    'ca' { Invoke-Ca }
  }
} catch {
  $results.Add([pscustomobject]@{ Name = "phase $Phase"; Ok = $false })
  Say "FAIL phase $Phase :: $($_.Exception.Message)"
}

$failed = @($results | Where-Object { -not $_.Ok })
Say ("{0} steps, {1} passed, {2} failed" -f $results.Count, ($results.Count - $failed.Count), $failed.Count)
Say $(if ($failed.Count -eq 0) { 'AKVKSP-RESULT: PASS' } else { 'AKVKSP-RESULT: FAIL' })
try { Send-Blob "results/enterprise-$RunId-$Phase.log" ([Text.Encoding]::UTF8.GetBytes(($script:LogLines -join "`r`n") + "`r`n")) } catch { Write-Output "log upload failed: $($_.Exception.Message)" }
if ($script:Reboot -and $failed.Count -eq 0) {
  # Delayed, so that run-command reports this phase before the VM goes down.
  & shutdown.exe /r /t 30 /d p:4:2 /c "AKV KSP enterprise test: $Phase" | Out-Null
  Write-Output 'AKVKSP-REBOOT: scheduled in 30 s'
}
