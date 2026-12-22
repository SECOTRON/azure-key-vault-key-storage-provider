<#
  MSI helpers for the on-VM suites (dot-source this file). CI ships the MSIs it built
  (secotron-akv-ksp-<version>-x64.msi) in the test package, so the suites install the
  provider exactly as users do. Local `make vm-test` packages (mingw builds) have no MSI;
  the suites then fall back to copying the binaries.
#>

$script:KspProductName = 'SECOTRON Azure Key Vault KSP'
$script:KspInstallDir = Join-Path $env:ProgramFiles 'SECOTRON\AKV-KSP'

# MSIs in the package, oldest version first.
function Get-KspMsi([string]$Root) {
  @(Get-ChildItem -Path $Root -Filter 'secotron-akv-ksp-*-x64.msi' -File -ErrorAction SilentlyContinue |
      Sort-Object { [version](($_.Name -replace '^secotron-akv-ksp-', '') -replace '-x64\.msi$', '') })
}

# Installed products of ours: ProductCode and version (64-bit uninstall view).
function Get-InstalledKsp {
  @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue |
      ForEach-Object { Get-ItemProperty $_.PSPath } |
      Where-Object { $_.DisplayName -eq $script:KspProductName } |
      ForEach-Object { [pscustomobject]@{ ProductCode = $_.PSChildName; Version = $_.DisplayVersion } })
}

# msiexec with a verbose log; retries while another installation is running (1618).
# 0 = done, 3010 = done but a reboot is pending (a file was in use): both count as success,
# the caller decides whether a pending replacement matters.
function Invoke-Msiexec([string[]]$MsiArgs, [string]$Log) {
  $argLine = (($MsiArgs + @('/qn', '/norestart', '/l*v', "`"$Log`"")) -join ' ')
  for ($i = 0; $i -lt 10; $i++) {
    $p = Start-Process -FilePath msiexec.exe -ArgumentList $argLine -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne 1618) { break }
    Start-Sleep -Seconds 30
  }
  if ($p.ExitCode -notin 0, 3010) {
    $tail = if (Test-Path $Log) {
      (Get-Content $Log -ErrorAction SilentlyContinue | Where-Object { $_ -match 'error|return value 3' } | Select-Object -Last 15) -join "`n"
    } else { '(no log)' }
    throw "msiexec $($MsiArgs -join ' ') exited $($p.ExitCode); log $Log`n$tail"
  }
  $p.ExitCode
}

function Install-KspMsi([string]$Path, [string]$LogDir) {
  $log = Join-Path $LogDir ("msi-install-{0}-{1}.log" -f [IO.Path]::GetFileNameWithoutExtension($Path), (Get-Date -Format 'HHmmss'))
  Invoke-Msiexec @('/i', "`"$Path`"") $log
}

# Removes every installed version of the product (clean slate for a run).
function Uninstall-KspMsi([string]$LogDir) {
  foreach ($p in Get-InstalledKsp) {
    $log = Join-Path $LogDir ("msi-uninstall-{0}.log" -f (Get-Date -Format 'HHmmss'))
    [void](Invoke-Msiexec @('/x', $p.ProductCode) $log)
  }
}

# The provider refuses a config.json that anyone but SYSTEM / Administrators / TrustedInstaller
# can modify. Same lock as the quick start (docs/get-started/quickstart.md): no inheritance, SYSTEM + Administrators.
function Protect-KspConfigFolder([string]$Dir = (Join-Path $env:ProgramData 'SECOTRON\AKV-KSP')) {
  New-Item -ItemType Directory -Force $Dir | Out-Null
  & icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls $Dir failed ($LASTEXITCODE)" }
  & icacls.exe $Dir /setowner '*S-1-5-32-544' /T | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls /setowner $Dir failed ($LASTEXITCODE)" }
}
