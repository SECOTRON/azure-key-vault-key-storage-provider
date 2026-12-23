# Installs the signed release MSI (x64, machine-wide). New-ChocolateyPackage.ps1 fills in the URL
# and SHA-256 of the exact MSI published on the GitHub release.
$ErrorActionPreference = 'Stop'

$packageArgs = @{
  packageName    = $env:ChocolateyPackageName
  fileType       = 'msi'
  url64bit       = '{{URL}}'
  checksum64     = '{{SHA256}}'
  checksumType64 = 'sha256'
  softwareName   = 'SECOTRON Azure Key Vault KSP*'
  silentArgs     = "/qn /norestart /l*v `"$($env:TEMP)\$($env:ChocolateyPackageName).$($env:ChocolateyPackageVersion).MsiInstall.log`""
  validExitCodes = @(0, 3010, 1641)
}

Install-ChocolateyPackage @packageArgs
