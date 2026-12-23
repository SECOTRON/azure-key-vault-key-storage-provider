<#
  Builds the Chocolatey package (secotron-akv-ksp) for a release MSI.
    ./New-ChocolateyPackage.ps1 -Version 0.2.1 -Msi msi/secotron-akv-ksp-0.2.1-x64.msi `
        -InstallerUrl https://github.com/SECOTRON/azure-key-vault-key-storage-provider/releases/download/v0.2.1/secotron-akv-ksp-0.2.1-x64.msi `
        -OutDir choco
  The package downloads the MSI from the release and checks its SHA-256; it embeds no binaries.
#>
param(
  [Parameter(Mandatory)][string]$Version,
  [Parameter(Mandatory)][string]$Msi,
  [Parameter(Mandatory)][string]$InstallerUrl,
  [Parameter(Mandatory)][string]$OutDir,
  # Chocolatey community account(s) maintaining the package.
  [string]$Owners = 'secotron'
)
$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "bad version '$Version'" }
if ($InstallerUrl -notmatch '^https://github\.com/') { throw "installer URL must be a GitHub release URL" }
$sha = (Get-FileHash $Msi -Algorithm SHA256).Hash

$src = $PSScriptRoot
$stage = Join-Path $OutDir 'stage'
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force (Join-Path $stage 'tools') | Out-Null

function Fill([string]$from, [string]$to, [hashtable]$values) {
  $text = Get-Content -Raw $from
  foreach ($k in $values.Keys) { $text = $text.Replace("{{$k}}", $values[$k]) }
  if ($text -match '\{\{[A-Z0-9]+\}\}') { throw "$from still has a placeholder: $($Matches[0])" }
  [IO.File]::WriteAllText($to, $text, (New-Object Text.UTF8Encoding $false))
}

Fill "$src/secotron-akv-ksp.nuspec" "$stage/secotron-akv-ksp.nuspec" @{ VERSION = $Version; OWNERS = [Security.SecurityElement]::Escape($Owners) }
Fill "$src/tools/chocolateyinstall.ps1" "$stage/tools/chocolateyinstall.ps1" @{ URL = $InstallerUrl; SHA256 = $sha }
Copy-Item "$src/tools/chocolateyuninstall.ps1" "$stage/tools/"

choco pack "$stage/secotron-akv-ksp.nuspec" --output-directory $OutDir --limit-output
if ($LASTEXITCODE -ne 0) { throw "choco pack failed ($LASTEXITCODE)" }
Remove-Item -Recurse -Force $stage
Write-Output "Chocolatey package: $OutDir/secotron-akv-ksp.$Version.nupkg (MSI SHA256 $sha)"
