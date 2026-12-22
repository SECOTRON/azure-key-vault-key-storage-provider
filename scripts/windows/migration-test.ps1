<#
  Migration test, on the VM: runs the PowerShell blocks of docs/setups/adcs-migrate-existing-ca.md marked
  <!-- test: name --> exactly as written (only placeholders replaced) and checks the results with
  Key Vault's own public key. Run by bootstrap.ps1 for the suite "migration", twice:

    -Phase prepare   build a standalone root CA on a Microsoft Software KSP key, issue a
                     certificate and a CRL, then the guide's "find-key" and "backup" steps; upload
                     the backup .p12 (and its random password) for scripts/azure/migration-test.sh,
                     which runs the guide's bash steps (OpenSSL, key import, role assignment).
    -Phase convert   the guide's config, switch, verify, rollback, switch again and delete-local
                     steps, each checked against the imported Key Vault key.
#>
param(
  [Parameter(Mandatory)][string]$Root,
  [Parameter(Mandatory)][ValidateSet('prepare', 'convert')][string]$Phase,
  [string]$KeyUri = '',          # convert: the imported key, with version
  [string]$MigrationBlob = ''    # prepare: blob name for the backup .p12
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Provider = 'SECOTRON Azure Key Vault Key Storage Provider'
$MsKsp = 'Microsoft Software Key Storage Provider'
$CaName = 'SECOTRON Root CA R1'                     # the name the guide uses
$CaConfig = "$env:COMPUTERNAME\$CaName"
$Work = Join-Path $env:ProgramData 'akvksp\migration'   # survives between the two phases
$Backup = 'C:\CABackup'                              # the folder the guide uses
$script:Pass = 0; $script:Fail = 0

function Say([string]$Message) {
  Write-Output $Message
  if (-not $env:AKVKSP_PROGRESS_URL) { return }
  try {
    if (-not $script:ProgressHeaders) { $script:ProgressHeaders = Get-StorageHeaders }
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

function Get-StorageHeaders {
  $tok = (Invoke-RestMethod -Headers @{ Metadata = 'true' } -Uri 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F').access_token
  @{ Authorization = "Bearer $tok"; 'x-ms-version' = '2022-11-02' }
}

# Native command with a timeout and both streams captured (certreq can wait on a dialog nobody sees).
function Invoke-Native([string]$File, [string[]]$Arguments, [int]$TimeoutSec = 120) {
  $out = [IO.Path]::GetTempFileName(); $err = [IO.Path]::GetTempFileName()
  try {
    $argLine = ($Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $p = Start-Process -FilePath $File -ArgumentList $argLine -NoNewWindow -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
    $null = $p.Handle
    if ($p.WaitForExit($TimeoutSec * 1000)) { $p.WaitForExit(); $code = $p.ExitCode } else { try { $p.Kill() } catch { }; $code = -1 }
    $text = (Get-Content $out -Raw -ErrorAction SilentlyContinue) + (Get-Content $err -Raw -ErrorAction SilentlyContinue)
    [pscustomobject]@{ Code = $code; Output = "$text".Trim() }
  } finally { Remove-Item $out, $err -ErrorAction SilentlyContinue }
}

# ---- the guide's blocks ----------------------------------------------------------------------

# Blocks marked <!-- test: name --> in the migration guide, by name.
function Get-GuideBlocks([string]$File) {
  $text = [IO.File]::ReadAllText($File)
  $blocks = @{}
  foreach ($m in [regex]::Matches($text, '(?ms)^<!-- test: ([\w-]+) -->\r?\n```(\w+)\r?\n(.*?)\r?\n```')) {
    $blocks[$m.Groups[1].Value] = [pscustomobject]@{ Lang = $m.Groups[2].Value; Code = $m.Groups[3].Value }
  }
  $blocks
}

# Placeholders the guide's PowerShell uses. The password never appears in the log.
function Expand([string]$Code) {
  $Code.Replace("Read-Host -AsSecureString -Prompt 'Backup password'", 'ConvertTo-SecureString $env:AKVKSP_PFX_PASSWORD -AsPlainText -Force')
}

# Runs one guide block in this session and returns its output and last exit code.
function Invoke-Guide([string]$Name) {
  $b = $script:Guide[$Name]
  Assert ($null -ne $b) "the migration guide has no block marked '$Name'"
  $code = Expand $b.Code
  Say ('    > ' + (($code -split "`n") -join "`n    > ")) | Out-Host
  $global:LASTEXITCODE = 0
  $out = & ([scriptblock]::Create($code)) 2>&1 | Out-String -Width 220
  foreach ($l in ($out -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 30)) { Say "    | $l" | Out-Host }
  [pscustomobject]@{ Output = $out; ExitCode = $global:LASTEXITCODE }
}

# ---- independent checks: Key Vault's public key against what the CA signed ------------------

function ConvertFrom-B64Url([string]$s) {
  $s = $s.Replace('-', '+').Replace('_', '/')
  switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }
  , [Convert]::FromBase64String($s)
}

function Get-Jwk([string]$Uri) {
  $tok = (Invoke-RestMethod -Headers @{ Metadata = 'true' } -Uri 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net').access_token
  (Invoke-RestMethod -Headers @{ Authorization = "Bearer $tok" } -Uri "${Uri}?api-version=7.4").key
}

function Read-Der([byte[]]$B, [int]$At) {
  $len = [int]$B[$At + 1]; $hdr = 2
  if ($len -band 0x80) {
    $n = $len -band 0x7F; $len = 0
    for ($i = 0; $i -lt $n; $i++) { $len = ($len -shl 8) -bor $B[$At + 2 + $i] }
    $hdr += $n
  }
  [pscustomobject]@{ Start = $At; Content = $At + $hdr; Length = $len; End = $At + $hdr + $len }
}

function Get-Slice([byte[]]$B, [int]$From, [int]$Count) { $r = New-Object byte[] $Count; [Array]::Copy($B, $From, $r, 0, $Count); , $r }

# Whether a certificate or CRL (DER) was signed with SHA-256 / PKCS#1 by the RSA key $Jwk.
function Test-SignedBy([byte[]]$Der, $Jwk) {
  $outer = Read-Der $Der 0
  $tbs = Read-Der $Der $outer.Content
  $alg = Read-Der $Der $tbs.End
  $sig = Read-Der $Der $alg.End
  $p = New-Object System.Security.Cryptography.RSAParameters
  $p.Modulus = ConvertFrom-B64Url $Jwk.n
  $p.Exponent = ConvertFrom-B64Url $Jwk.e
  $rsa = [System.Security.Cryptography.RSA]::Create()
  $rsa.ImportParameters($p)
  try {
    $rsa.VerifyData((Get-Slice $Der $tbs.Start ($tbs.End - $tbs.Start)), (Get-Slice $Der ($sig.Content + 1) ($sig.Length - 1)),
      [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
  } finally { $rsa.Dispose() }
}

function Start-Ca([int]$TimeoutSec = 90) {
  if ((Get-Service CertSvc).Status -ne 'Running') { Start-Service CertSvc }
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  do { if ((Invoke-Native 'certutil' @('-ping') 20).Code -eq 0) { return }; Start-Sleep -Seconds 2 } while ((Get-Date) -lt $deadline)
  throw "the CA does not answer certutil -ping after ${TimeoutSec}s"
}

# Publishes a CRL and returns it (DER bytes).
function New-Crl {
  $r = Invoke-Native 'certutil' @('-crl')
  Assert ($r.Code -eq 0) "certutil -crl failed: $($r.Output)"
  $f = Join-Path $env:windir "System32\CertSrv\CertEnroll\$CaName.crl"
  Assert (Test-Path $f) "no CRL at $f"
  , [IO.File]::ReadAllBytes($f)
}

# certreq against the standalone CA: submit, issue the pending request, retrieve.
function Request-Certificate([string]$Base) {
  $inf = Join-Path $Work "$Base.inf"; $req = Join-Path $Work "$Base.req"; $cer = Join-Path $Work "$Base.cer"
  Remove-Item $req, $cer -ErrorAction SilentlyContinue
  @"
[NewRequest]
Subject = "CN=akvksp-migration-$Base"
KeyLength = 2048
Exportable = FALSE
MachineKeySet = TRUE
RequestType = PKCS10
"@ | Set-Content -Encoding ASCII $inf
  $r = Invoke-Native 'certreq' @('-new', '-f', $inf, $req); Assert ($r.Code -eq 0) "certreq -new: $($r.Output)"
  $r = Invoke-Native 'certreq' @('-submit', '-f', '-config', $CaConfig, $req, $cer)
  Assert ($r.Output -match 'RequestId:\s*(\d+)') "no request id: $($r.Output)"
  $id = $Matches[1]
  $r = Invoke-Native 'certutil' @('-config', $CaConfig, '-resubmit', $id); Assert ($r.Code -eq 0) "certutil -resubmit: $($r.Output)"
  $r = Invoke-Native 'certreq' @('-retrieve', '-f', '-config', $CaConfig, $id, $cer); Assert ($r.Code -eq 0) "certreq -retrieve: $($r.Output)"
  , (Get-CertDer $cer)
}

# certreq writes Base64; X509Certificate2 reads either form and gives the DER.
function Get-CertDer([string]$Path) { , (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $Path).RawData }

# The key provider the CA certificate in LocalMachine\My is bound to.
function Get-CertProvider {
  $c = Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=$CaName" | Sort-Object NotBefore | Select-Object -Last 1
  $o = (Invoke-Native 'certutil' @('-store', 'My', $c.Thumbprint)).Output
  if ($o -match 'Provider = (.+)') { $Matches[1].Trim() } else { '' }
}

# A guide switch block worked: repairstore succeeded and the certificate is bound to $Expected.
function Assert-Switched($Result, [string]$Expected) {
  Assert ($Result.Output -match '-repairstore command completed successfully') 'certutil -repairstore did not complete successfully'
  Start-Ca
  Assert ((Get-CaProvider) -eq $Expected) "CA\CSP\Provider is '$(Get-CaProvider)', expected '$Expected'"
  Assert ((Get-CertProvider) -eq $Expected) "the CA certificate is bound to '$(Get-CertProvider)', expected '$Expected'"
}

function Get-CaProvider { ((Invoke-Native 'certutil' @('-getreg', 'CA\CSP\Provider')).Output | Select-String 'Provider REG_SZ = (.*)').Matches.Groups[1].Value.Trim() }

function Test-LocalKeyExists {
  $p = New-Object System.Security.Cryptography.CngProvider -ArgumentList $MsKsp
  [System.Security.Cryptography.CngKey]::Exists($CaName, $p, [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey)
}

# ---- run -------------------------------------------------------------------------------------

$script:Guide = Get-GuideBlocks "$Root\adcs-migrate-existing-ca.md"
Say "migration guide: blocks $(($script:Guide.Keys | Sort-Object) -join ', ')"
. "$Root\msi.ps1"
$dir = $script:KspInstallDir
if ($env:Path -notlike "*$dir*") { $env:Path += ";$dir" }

if ($Phase -eq 'prepare') {
  Step 'Clean start: no CA, no old test key or backup, the provider installed' {
    try { Uninstall-AdcsCertificationAuthority -Force -ErrorAction Stop | Out-Null } catch { }
    Get-Service CertSvc -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running' | Stop-Service -Force
    if (Test-LocalKeyExists) {
      [System.Security.Cryptography.CngKey]::Open($CaName, (New-Object System.Security.Cryptography.CngProvider -ArgumentList $MsKsp),
        [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey).Delete()
    }
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store 'My', 'LocalMachine'
    $store.Open('ReadWrite')
    try { foreach ($c in @($store.Certificates | Where-Object Subject -eq "CN=$CaName")) { $store.Remove($c) } } finally { $store.Close() }
    Assert (-not (Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=$CaName")) "old CN=$CaName certificates are still in LocalMachine\My"
    Remove-Item $Backup, $Work -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $Work | Out-Null
    if (-not (Test-Path "$dir\secotron-akv-ksp.exe")) {
      $logDir = Join-Path (Split-Path $Root -Parent) 'logs'
      $msi = @(Get-KspMsi $Root) | Select-Object -Last 1
      if ($msi) { [void](Install-KspMsi $msi.FullName $logDir) }
      else {
        New-Item -ItemType Directory -Force $dir | Out-Null
        Copy-Item "$Root\secotron_akv_ksp.dll" "$env:windir\System32\" -Force
        Copy-Item "$Root\secotron-akv-ksp.exe" $dir -Force
        & "$dir\secotron-akv-ksp.exe" install | Out-Null
      }
    }
    Assert (Test-Path "$dir\secotron-akv-ksp.exe") 'the provider is not installed'
  }

  Step "Existing CA: standalone root '$CaName' on a Microsoft Software KSP key (RSA 2048)" {
    $r = Install-AdcsCertificationAuthority -CAType StandaloneRootCA -CACommonName $CaName `
      -CryptoProviderName "RSA#$MsKsp" -KeyLength 2048 -HashAlgorithmName SHA256 `
      -ValidityPeriod Years -ValidityPeriodUnits 2 -OverwriteExistingKey -OverwriteExistingDatabase -Force
    Assert ($r.ErrorId -eq 0) "Install-AdcsCertificationAuthority: $($r.ErrorId) $($r.ErrorString)"
    Start-Ca
    Assert ((Get-CaProvider) -eq $MsKsp) "CA provider is '$(Get-CaProvider)'"
    Assert (Test-LocalKeyExists) "no local key '$CaName' in the $MsKsp"
    # A reused CertLog database from an earlier CA with this name brings its certificates back.
    $n = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=$CaName").Count
    Assert ($n -eq 1) "$n CN=$CaName certificates in LocalMachine\My after setup, expected 1"
  }

  Step 'Existing CA: issues a certificate and a CRL with the local key' {
    [IO.File]::WriteAllBytes("$Work\before.cer", (Request-Certificate 'before'))
    [IO.File]::WriteAllBytes("$Work\before.crl", (New-Crl))
    $r = Invoke-Native 'certutil' @('-ca.cert', "$Work\ca.cer"); Assert ($r.Code -eq 0) "certutil -ca.cert: $($r.Output)"
  }

  Step 'Guide step 1: find the key (certutil -store)' {
    # Diagnostics: certutil has shown an extra CN=$CaName certificate bound to the Key Vault
    # provider here (left by the earlier StdRsa stage) that Cert:\LocalMachine\My did not list
    # right after setup. Log every one certutil sees and remove those not on $MsKsp.
    $all = (Invoke-Native 'certutil' @('-store', 'My', $CaName)).Output
    $ps = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=$CaName" | ForEach-Object Thumbprint)
    foreach ($blk in ($all -split '=+ Certificate \d+ =+' | Where-Object { $_ -match 'Cert Hash\(sha1\):\s*([0-9a-f ]+)' })) {
      $null = $blk -match 'Cert Hash\(sha1\):\s*([0-9a-f ]+)'; $th = ($Matches[1] -replace ' ', '').ToUpper()
      $prov = if ($blk -match 'Provider = (.+)') { $Matches[1].Trim() } else { '?' }
      $nb = if ($blk -match 'NotBefore: (.+)') { $Matches[1].Trim() } else { '?' }
      Say "  certutil sees $th NotBefore $nb provider '$prov' (PowerShell lists it: $($ps -contains $th))"
      if ($prov -ne $MsKsp) {
        $d = Invoke-Native 'certutil' @('-delstore', 'My', $th)
        Say "  WARNING: removed leftover $th ($prov): exit $($d.Code)"
      }
    }
    $r = Invoke-Guide 'find-key'
    Assert ($r.Output -match [regex]::Escape("Provider = $MsKsp")) 'the output does not name the Microsoft Software KSP'
    Assert ($r.Output -match [regex]::Escape("Key Container = $CaName")) "the key container is not '$CaName'"
    Assert (@([regex]::Matches($r.Output, 'Subject:')).Count -eq 1) 'more than one CA certificate in LocalMachine\My'

  }

  Step 'Guide step 1: back up the CA (Backup-CARoleService, registry export)' {
    $bytes = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $env:AKVKSP_PFX_PASSWORD = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('/', 'x').Replace('+', 'y')
    [void](Invoke-Guide 'backup')
    Assert (Test-Path "$Backup\$CaName.p12") "no $Backup\$CaName.p12"
    Assert (Test-Path "$Backup\CertSvc.reg") 'no registry export'
  }

  Step 'Hand the backup .p12 and its password to the workstation half (blob storage)' {
    Assert ($env:AKVKSP_BLOB_BASE -and $MigrationBlob) 'no blob location (AKVKSP_BLOB_BASE / -MigrationBlob)'
    $h = (Get-StorageHeaders) + @{ 'x-ms-blob-type' = 'BlockBlob' }
    Invoke-RestMethod -Method Put -Headers $h -Uri "$($env:AKVKSP_BLOB_BASE)/$MigrationBlob" -InFile "$Backup\$CaName.p12" | Out-Null
    Invoke-RestMethod -Method Put -Headers $h -Uri "$($env:AKVKSP_BLOB_BASE)/$MigrationBlob.pw" `
      -Body ([Text.Encoding]::ASCII.GetBytes($env:AKVKSP_PFX_PASSWORD)) | Out-Null
  }
} else {
  $script:ConvertStart = Get-Date
  $jwk = $null
  Step 'The imported Key Vault key is the CA key' {
    Assert $KeyUri 'no -KeyUri'
    $script:jwk = Get-Jwk $KeyUri
    $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList "$Work\ca.cer"
    $mod = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($ca).ExportParameters($false).Modulus
    Assert ([Convert]::ToBase64String($mod) -eq [Convert]::ToBase64String((ConvertFrom-B64Url $script:jwk.n))) 'Key Vault key differs from the CA certificate key'
    Assert (Test-SignedBy (Get-CertDer "$Work\before.cer") $script:jwk) 'the certificate issued before does not verify with the Key Vault key'
    Assert ($script:jwk.kty -in 'RSA', 'RSA-HSM') "key type $($script:jwk.kty)"
  }

  Step 'Guide step 4: config.json with the key container name and the imported key' {
    $json = $script:Guide['config'].Code.Replace('https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>', $KeyUri)
    $cfgDir = "$env:ProgramData\SECOTRON\AKV-KSP"
    Protect-KspConfigFolder $cfgDir
    Set-Content -Path "$cfgDir\config.json" -Value $json -Encoding UTF8
    $r = Invoke-Native "$dir\secotron-akv-ksp.exe" @('status')
    Say ($r.Output -split "`r?`n" | Select-Object -First 15 | ForEach-Object { "    | $_" }) -join "`n"
    Assert ($r.Code -eq 0) "secotron-akv-ksp status exit $($r.Code)"
  }

  Step 'Guide step 5: switch the CA to the provider (repairstore, CSP\Provider)' {
    Assert-Switched (Invoke-Guide 'switch') $Provider
  }

  Step 'Guide step 6: verify, and the new CRL and a new certificate verify with the Key Vault key' {
    $r = Invoke-Guide 'verify'
    Assert ($r.Output -match [regex]::Escape($Provider)) 'certutil -getreg does not show the provider'
    Assert ($r.Output -notmatch 'CertUtil: .*FAILED') 'a certutil command failed'
    Assert (Test-SignedBy (New-Crl) $script:jwk) 'CRL not signed by the Key Vault key'
    Assert (Test-SignedBy (Request-Certificate 'after') $script:jwk) 'new certificate not signed by the Key Vault key'
    $err = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Level = 2; StartTime = $script:ConvertStart } -ErrorAction SilentlyContinue)
    Assert ($err.Count -eq 0) "provider errors: $(($err | ForEach-Object { "$($_.Id) $($_.Message)" }) -join ' | ')"
  }

  Step 'Guide rollback: back to the local key, the CA still signs' {
    Assert-Switched (Invoke-Guide 'rollback') $MsKsp
    Assert (Test-SignedBy (New-Crl) $script:jwk) 'CRL after the rollback does not verify (same key material)'
    Assert (Test-SignedBy (Request-Certificate 'rollback') $script:jwk) 'certificate after the rollback does not verify'
  }

  Step 'Guide step 5 again: switch forward after the rollback' {
    Assert-Switched (Invoke-Guide 'switch') $Provider
  }

  Step 'Guide step 7: delete the local key; the CA signs through Key Vault only' {
    [void](Invoke-Guide 'delete-local')
    Assert (-not (Test-LocalKeyExists)) 'the local key still exists'
    Restart-Service CertSvc -Force; Start-Ca
    Assert (Test-SignedBy (New-Crl) $script:jwk) 'CRL not signed by the Key Vault key'
    Assert (Test-SignedBy (Request-Certificate 'final') $script:jwk) 'new certificate not signed by the Key Vault key'
  }

  Remove-Item $Backup -Recurse -Force -ErrorAction SilentlyContinue
}

Say ("{0} steps, {1} passed, {2} failed" -f ($script:Pass + $script:Fail), $script:Pass, $script:Fail)
if ($script:Fail -eq 0) { Say 'AKVKSP-RESULT: PASS'; exit 0 } else { Say 'AKVKSP-RESULT: FAIL'; exit 1 }
