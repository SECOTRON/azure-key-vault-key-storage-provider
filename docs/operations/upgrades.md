---
title: "Upgrades"
description: "Upgrading the provider on a server that signs."
---

CertSvc keeps the provider DLL loaded, so stop it around an upgrade:

```text
Stop-Service certsvc
msiexec /i secotron-akv-ksp-<version>-x64.msi /qn
Start-Service certsvc
```

With a package manager, the middle line is `winget upgrade SECOTRON.AzureKeyVaultKSP` or
`choco upgrade secotron-akv-ksp -y` (see [Install](../get-started/install.md)).

The MSI re-registers the provider (also fixing its position in the provider list) and keeps the
configuration folder and file. After upgrading from an older version, check whether
`config.json` uses settings the new version replaced or ignores, and fix them (backup kept):

```powershell
secotron-akv-ksp configure --migrate --check   # exit 6: run configure --migrate
```

See [Migrating an older config.json](../reference/configure.md#migrating-an-older-configjson).
