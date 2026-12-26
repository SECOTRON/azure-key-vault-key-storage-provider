---
title: "Install"
description: "Installing the provider: MSI, winget or Chocolatey."
---

Every method installs the same signed MSI from the
[GitHub release](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/releases):
x64, machine-wide, elevated. It registers the provider with CNG and creates the locked
configuration folder `C:\ProgramData\SECOTRON\AKV-KSP`.

| Method | Command (elevated) | Status |
| --- | --- | --- |
| MSI | `msiexec /i secotron-akv-ksp-<version>-x64.msi /qn` | Available |
| winget | `winget install SECOTRON.AzureKeyVaultKSP` | First version in review at Microsoft |
| Chocolatey | `choco install secotron-akv-ksp` | Available; a new release is listed after moderation |

To configure during installation (Azure VM user data, an answers file or `AKV_*` MSI properties,
also through winget and Chocolatey): [Unattended setup](unattended.md).

Until winget lists it, use the MSI or Chocolatey. Verify the MSI before installing it: see
[Quick start, step 3](quickstart.md). Package managers check the MSI's SHA-256
themselves.

**Upgrade:** stop CertSvc first (it keeps the DLL loaded), then the same command with `upgrade`:

```text
Stop-Service certsvc
winget upgrade SECOTRON.AzureKeyVaultKSP      # or: choco upgrade secotron-akv-ksp -y
Start-Service certsvc
```

More: [Upgrades](../operations/upgrades.md).

**Uninstall:** Apps & features, `winget uninstall SECOTRON.AzureKeyVaultKSP` or
`choco uninstall secotron-akv-ksp`. The configuration folder stays.

Homebrew does not apply: it runs on Windows only inside WSL (Linux), which cannot register a
Windows CNG provider.
