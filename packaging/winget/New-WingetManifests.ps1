<#
  Generates winget manifests (schema 1.28) for a release MSI.
  Submit them to https://github.com/microsoft/winget-pkgs (manually or with wingetcreate).
    ./New-WingetManifests.ps1 -Version 0.2.0 -Msi dist/secotron-akv-ksp-0.2.0-x64.msi `
        -InstallerUrl https://github.com/secotron/azure-key-vault-key-storage-provider/releases/download/v0.2.0/secotron-akv-ksp-0.2.0-x64.msi `
        -OutDir dist/winget
#>
param(
  [Parameter(Mandatory)][string]$Version,
  [Parameter(Mandatory)][string]$Msi,
  [Parameter(Mandatory)][string]$InstallerUrl,
  [Parameter(Mandatory)][string]$OutDir
)
$ErrorActionPreference = 'Stop'
$id = 'SECOTRON.AzureKeyVaultKSP'
$sha = (Get-FileHash $Msi -Algorithm SHA256).Hash

# ProductCode straight from the MSI's Property table.
$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @((Resolve-Path $Msi).Path, 0))
$view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT Value FROM Property WHERE Property='ProductCode'"))
$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
$record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
$productCode = $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, 1)

$dir = Join-Path $OutDir "manifests/s/SECOTRON/AzureKeyVaultKSP/$Version"
New-Item -ItemType Directory -Force $dir | Out-Null
$header = '# yaml-language-server: $schema=https://aka.ms/winget-manifest.{0}.1.28.0.schema.json'

@"
$($header -f 'version')
PackageIdentifier: $id
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.28.0
"@ | Set-Content -Encoding utf8 (Join-Path $dir "$id.yaml")

@"
$($header -f 'installer')
PackageIdentifier: $id
PackageVersion: $Version
MinimumOSVersion: 10.0.17763.0
InstallerType: msi
Scope: machine
ElevationRequirement: elevatesSelf
UpgradeBehavior: install
Installers:
  - Architecture: x64
    InstallerUrl: $InstallerUrl
    InstallerSha256: $sha
    ProductCode: '$productCode'
ManifestType: installer
ManifestVersion: 1.28.0
"@ | Set-Content -Encoding utf8 (Join-Path $dir "$id.installer.yaml")

@"
$($header -f 'defaultLocale')
PackageIdentifier: $id
PackageVersion: $Version
PackageLocale: en-US
Publisher: SECOTRON
PublisherUrl: https://www.secotron.eu
PublisherSupportUrl: https://github.com/secotron/azure-key-vault-key-storage-provider/issues
Author: Thomas Geens
PackageName: SECOTRON Azure Key Vault KSP
PackageUrl: https://github.com/secotron/azure-key-vault-key-storage-provider
License: FSL-1.1-ALv2
LicenseUrl: https://github.com/secotron/azure-key-vault-key-storage-provider/blob/main/LICENSE
ShortDescription: Key Storage Provider that keeps Active Directory Certificate Services private keys in Azure Key Vault.
Description: A Windows CNG Key Storage Provider for AD CS. Every signature is an Azure Key Vault sign call; the private key never leaves Key Vault (Standard, or Premium with an HSM-backed key). Authenticates with the server's managed identity.
Moniker: secotron-akv-ksp
Tags:
  - adcs
  - azure
  - certificate-authority
  - cng
  - hsm
  - key-vault
  - pki
ReleaseNotesUrl: https://github.com/secotron/azure-key-vault-key-storage-provider/releases/tag/v$Version
ManifestType: defaultLocale
ManifestVersion: 1.28.0
"@ | Set-Content -Encoding utf8 (Join-Path $dir "$id.locale.en-US.yaml")

Write-Output "winget manifests: $dir (ProductCode $productCode, SHA256 $sha)"
