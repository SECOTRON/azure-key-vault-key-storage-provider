<#
  Long-running (soak) test on a VM where integration.ps1 has set up the provider and a
  standalone root CA on the Key Vault key StdRsa. Runs as SYSTEM.

    start    (run-command) copies this script to %ProgramData%\akvksp\soak, registers two
             scheduled tasks and starts them:
               signer  ONE long-lived process that keeps the CNG key open and signs through .NET
                       every 5 minutes, verifying each signature against Key Vault's public key.
                       It outlives the ~24 h managed identity token and many expiries of the
                       provider's 5-minute public key cache.
               crl     every 10 minutes: certutil -CRL (the CA service signs with the Key Vault
                       key), then the new CRL's signature is verified against Key Vault's public
                       key. Once, an hour in (a quarter in for short runs), the CA service is restarted; the restarted service
                       then runs for the rest of the soak (> 24 h for the default 26 h).
    signer / crl  the task bodies
    collect  (run-command) stops the tasks, uploads the complete local record and prints the
             provider's warning/error events since the start.

  Every result is one JSON line in %ProgramData%\akvksp\soak\soak.jsonl, mirrored live to the
  append blob results/soak-<RunId>.jsonl of the run's container (best effort; the local file is
  uploaded in full by 'collect' and is what scripts/ci/soak.sh evaluates).
#>
param(
  [Parameter(Mandatory)][ValidateSet('start', 'signer', 'crl', 'collect')][string]$Action,
  [string]$StorageAccount = '',
  [string]$Container = '',
  [ValidatePattern('^[A-Za-z0-9-]{0,40}$')][string]$RunId = '',
  [ValidateRange(1, 72)][int]$Hours = 26,
  [string]$KeyName = 'StdRsa'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ProviderName = 'SECOTRON Azure Key Vault Key Storage Provider'
$Crypto = 'System.Security.Cryptography'
$dir = Join-Path $env:ProgramData 'akvksp\soak'
$settingsFile = Join-Path $dir 'settings.json'
$record = Join-Path $dir 'soak.jsonl'
$tasks = 'AKVKSP soak signer', 'AKVKSP soak CRL'

function Get-MiToken([string]$Resource) {
  $uri = 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=' + [uri]::EscapeDataString($Resource)
  (Invoke-RestMethod -Headers @{ Metadata = 'true' } -Uri $uri -TimeoutSec 30).access_token
}
function Get-BlobHeader { @{ Authorization = "Bearer $(Get-MiToken 'https://storage.azure.com/')"; 'x-ms-version' = '2022-11-02' } }

# One JSON line: local file (under a machine-wide mutex, two tasks write) + live append blob.
function Write-Record([hashtable]$Fields) {
  $Fields['t'] = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  $Fields['pid'] = $PID
  $line = ($Fields | ConvertTo-Json -Compress)
  $m = New-Object Threading.Mutex -ArgumentList $false, 'Global\AkvkspSoakRecord'
  [void]$m.WaitOne(30000)
  try { Add-Content -Path $record -Value $line -Encoding UTF8 } finally { $m.ReleaseMutex(); $m.Dispose() }
  try {
    $s = Get-Content $settingsFile -Raw | ConvertFrom-Json
    $url = "https://$($s.storage).blob.core.windows.net/$($s.container)/$($s.blob)?comp=appendblock"
    [void](Invoke-RestMethod -Method Put -Headers (Get-BlobHeader) -Uri $url -Body ([Text.Encoding]::UTF8.GetBytes("$line`n")) -TimeoutSec 20)
  } catch { Write-Verbose "live mirror failed: $($_.Exception.Message)" }
}

function ConvertFrom-B64Url([string]$s) {
  $s = $s.Replace('-', '+').Replace('_', '/')
  switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }
  , [Convert]::FromBase64String($s)
}

# Key Vault's public key for the soak key (URI from the provider's own config.json).
function Get-VaultRsa([string]$Name) {
  $cfg = Get-Content (Join-Path $env:ProgramData 'SECOTRON\AKV-KSP\config.json') -Raw | ConvertFrom-Json
  $uri = $cfg.keys.$Name
  if (-not $uri) { throw "key '$Name' is not in config.json" }
  $jwk = (Invoke-RestMethod -Headers @{ Authorization = "Bearer $(Get-MiToken 'https://vault.azure.net')" } -Uri "${uri}?api-version=7.4").key
  $p = New-Object "$Crypto.RSAParameters"
  $p.Modulus = ConvertFrom-B64Url $jwk.n
  $p.Exponent = ConvertFrom-B64Url $jwk.e
  $rsa = New-Object "$Crypto.RSACng"
  $rsa.ImportParameters($p)
  $rsa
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

# CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue BIT STRING }
function Test-CrlSignature([string]$Path, $Ref) {
  [byte[]]$b = [IO.File]::ReadAllBytes($Path)
  $outer = Read-Tlv $b 0
  $tbs = Read-Tlv $b $outer.Start
  $alg = Read-Tlv $b $tbs.End
  $oid = Read-Tlv $b $alg.Start
  $bits = Read-Tlv $b $alg.End
  $hash = switch ([BitConverter]::ToString($b, $oid.Start, $oid.End - $oid.Start)) {
    '2A-86-48-86-F7-0D-01-01-0B' { 'SHA256' }
    '2A-86-48-86-F7-0D-01-01-0C' { 'SHA384' }
    '2A-86-48-86-F7-0D-01-01-0D' { 'SHA512' }
    default { throw "unexpected CRL signature algorithm $_" }
  }
  $tbsBytes = New-Object byte[] ($tbs.End - $tbs.Offset); [Array]::Copy($b, $tbs.Offset, $tbsBytes, 0, $tbsBytes.Length)
  $sig = New-Object byte[] ($bits.End - $bits.Start - 1); [Array]::Copy($b, $bits.Start + 1, $sig, 0, $sig.Length)
  $Ref.VerifyData($tbsBytes, $sig, [System.Security.Cryptography.HashAlgorithmName]::new($hash), [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
}

function Get-CertSvcProcess {
  $svc = Get-CimInstance Win32_Service -Filter "Name='CertSvc'"
  if (-not $svc.ProcessId) { return $null }
  Get-Process -Id $svc.ProcessId
}

switch ($Action) {
  'start' {
    if (-not ($StorageAccount -and $Container -and $RunId)) { throw 'start needs StorageAccount, Container and RunId' }
    New-Item -ItemType Directory -Force $dir | Out-Null
    & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    foreach ($t in $tasks) { Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue }
    Remove-Item (Join-Path $dir '*') -Force -ErrorAction SilentlyContinue
    Copy-Item $PSCommandPath (Join-Path $dir 'soak.ps1') -Force
    $now = (Get-Date).ToUniversalTime()
    $s = [ordered]@{
      storage = $StorageAccount; container = $Container; run = $RunId; key = $KeyName; hours = $Hours
      blob = "results/soak-$RunId.jsonl"
      start = $now.ToString('o'); end = $now.AddHours($Hours).ToString('o'); restart_at = $now.AddHours([math]::Min(1.0, $Hours / 4.0)).ToString('o')
    }
    $s | ConvertTo-Json | Set-Content -Encoding ASCII $settingsFile
    $h = (Get-BlobHeader) + @{ 'x-ms-blob-type' = 'AppendBlob' }
    [void](Invoke-RestMethod -Method Put -Headers $h -Uri "https://$StorageAccount.blob.core.windows.net/$Container/$($s.blob)" -Body '' -TimeoutSec 30)

    if ((Get-Service CertSvc).Status -ne 'Running') { throw 'CertSvc is not running: set up the CA first (integration.ps1)' }
    $null = Get-VaultRsa $KeyName   # fail now, not in the task, if the key is not configured
    $ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path $dir 'soak.ps1'
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $signer = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`" -Action signer"
    $signerSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable `
      -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    [void](Register-ScheduledTask -TaskName $tasks[0] -Action $signer -Principal $principal -Settings $signerSettings `
        -Trigger (New-ScheduledTaskTrigger -AtStartup) -Description 'AKV KSP soak test: long-lived .NET signer')
    $crl = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`" -Action crl"
    $crlTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 10) -RepetitionDuration (New-TimeSpan -Hours ($Hours + 1))
    $crlSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 8) -MultipleInstances IgnoreNew -StartWhenAvailable `
      -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    [void](Register-ScheduledTask -TaskName $tasks[1] -Action $crl -Principal $principal -Settings $crlSettings -Trigger $crlTrigger `
        -Description 'AKV KSP soak test: CRL every 10 minutes')
    Start-ScheduledTask -TaskName $tasks[0]
    $cs = Get-CertSvcProcess
    Write-Record @{ op = 'start'; ok = $true; hours = $Hours; end = $s.end; certsvc_pid = $cs.Id }
    Start-Sleep -Seconds 20
    $info = Get-ScheduledTaskInfo -TaskName $tasks[0]
    Write-Output "signer task state: $((Get-ScheduledTask -TaskName $tasks[0]).State), last result $($info.LastTaskResult)"
    Write-Output "AKVKSP-SOAK: STARTED until $($s.end)"
  }

  'signer' {
    $s = Get-Content $settingsFile -Raw | ConvertFrom-Json
    $end = [DateTime]::Parse($s.end).ToUniversalTime()
    $provider = New-Object "$Crypto.CngProvider" -ArgumentList $ProviderName
    $cng = [System.Security.Cryptography.CngKey]::Open($s.key, $provider, [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey)
    $rsa = New-Object "$Crypto.RSACng" -ArgumentList $cng
    $ref = Get-VaultRsa $s.key
    $alg = [System.Security.Cryptography.HashAlgorithmName]::SHA256
    $pad = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    $started = Get-Date
    Write-Record @{ op = 'signer-start'; ok = $true }
    while ((Get-Date).ToUniversalTime() -lt $end) {
      $sw = [Diagnostics.Stopwatch]::StartNew()
      try {
        $data = [Text.Encoding]::UTF8.GetBytes("AKV KSP soak $($s.run) $((Get-Date).ToString('o'))")
        $sig = $rsa.SignData($data, $alg, $pad)
        if (-not $ref.VerifyData($data, $sig, $alg, $pad)) { throw 'signature does not verify with the Key Vault public key' }
        Write-Record @{ op = 'sign'; ok = $true; ms = $sw.ElapsedMilliseconds; process_hours = [math]::Round(((Get-Date) - $started).TotalHours, 2) }
      } catch {
        Write-Record @{ op = 'sign'; ok = $false; ms = $sw.ElapsedMilliseconds; err = $_.Exception.Message }
      }
      # Next 5-minute mark.
      $n = Get-Date; Start-Sleep -Seconds ([math]::Max(5, 300 - (($n.Minute % 5) * 60 + $n.Second)))
    }
    Write-Record @{ op = 'signer-end'; ok = $true; process_hours = [math]::Round(((Get-Date) - $started).TotalHours, 2) }
  }

  'crl' {
    $s = Get-Content $settingsFile -Raw | ConvertFrom-Json
    if ((Get-Date).ToUniversalTime() -gt [DateTime]::Parse($s.end).ToUniversalTime()) { return }
    $marker = Join-Path $dir 'restarted'
    if (-not (Test-Path $marker) -and (Get-Date).ToUniversalTime() -gt [DateTime]::Parse($s.restart_at).ToUniversalTime()) {
      Set-Content -Path $marker -Value (Get-Date).ToString('o')
      try {
        Restart-Service CertSvc -Force
        Start-Sleep -Seconds 10
        if ((Get-Service CertSvc).Status -ne 'Running') { throw 'CertSvc did not come back' }
        Write-Record @{ op = 'certsvc-restart'; ok = $true; certsvc_pid = (Get-CertSvcProcess).Id }
      } catch { Write-Record @{ op = 'certsvc-restart'; ok = $false; err = $_.Exception.Message } }
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
      $before = Get-Date
      $out = & certutil.exe -CRL 2>&1
      if ($LASTEXITCODE -ne 0) { throw "certutil -CRL exited $LASTEXITCODE`: $(($out | Select-Object -Last 3) -join ' ')" }
      $crl = Get-ChildItem (Join-Path $env:windir 'System32\CertSrv\CertEnroll\*.crl') | Sort-Object LastWriteTime | Select-Object -Last 1
      if (-not $crl -or $crl.LastWriteTime -lt $before.AddSeconds(-5)) { throw 'no new CRL file was written' }
      if (-not (Test-CrlSignature $crl.FullName (Get-VaultRsa $s.key))) { throw "CRL $($crl.Name) does not verify with the Key Vault public key" }
      $cs = Get-CertSvcProcess
      Write-Record @{ op = 'crl'; ok = $true; ms = $sw.ElapsedMilliseconds; certsvc_pid = $cs.Id
        certsvc_hours = [math]::Round(((Get-Date) - $cs.StartTime).TotalHours, 2) }
    } catch {
      Write-Record @{ op = 'crl'; ok = $false; ms = $sw.ElapsedMilliseconds; err = $_.Exception.Message }
    }
  }

  'collect' {
    $s = Get-Content $settingsFile -Raw | ConvertFrom-Json
    foreach ($t in $tasks) {
      Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
      Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
    }
    $since = [DateTime]::Parse($s.start)
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SECOTRON-AKV-KSP'; Level = 1, 2, 3; StartTime = $since } -ErrorAction SilentlyContinue)
    $byId = @{}; foreach ($e in $events) { $byId["$($e.Id)"] = 1 + [int]$byId["$($e.Id)"] }
    $sample = @($events | Select-Object -First 5 | ForEach-Object { $m = ($_.Message -replace '\s+', ' '); if ($m.Length -gt 200) { $m.Substring(0, 200) } else { $m } })
    $errors = @($events | Where-Object { $_.Level -le 2 }).Count
    $summary = @{ errors = $errors; warnings = $events.Count - $errors; by_id = $byId; sample = $sample } | ConvertTo-Json -Compress -Depth 4
    Write-Record @{ op = 'collect'; ok = $true; ksp_events = $events.Count }
    $h = (Get-BlobHeader) + @{ 'x-ms-blob-type' = 'BlockBlob' }
    $url = "https://$($s.storage).blob.core.windows.net/$($s.container)/results/soak-$($s.run)-record.jsonl"
    [void](Invoke-RestMethod -Method Put -Headers $h -Uri $url -InFile $record -ContentType 'application/x-ndjson' -TimeoutSec 120)
    Write-Output "AKVKSP-SOAK-EVENTS: $summary"
    Write-Output "AKVKSP-SOAK-RECORD: results/soak-$($s.run)-record.jsonl"
  }
}
