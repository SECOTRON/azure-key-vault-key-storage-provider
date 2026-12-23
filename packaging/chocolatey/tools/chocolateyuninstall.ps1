# Uninstalls by the MSI's own ProductCode, found under Apps & features.
$ErrorActionPreference = 'Stop'

$keys = @(Get-UninstallRegistryKey -SoftwareName 'SECOTRON Azure Key Vault KSP*')
if ($keys.Count -eq 0) {
  Write-Warning "$env:ChocolateyPackageName is not installed (no Apps & features entry); nothing to do."
  return
}
foreach ($key in $keys) {
  Uninstall-ChocolateyPackage -PackageName $env:ChocolateyPackageName -FileType 'msi' `
    -SilentArgs "$($key.PSChildName) /qn /norestart" -ValidExitCodes @(0, 3010, 1605, 1614, 1641) -File ''
}
