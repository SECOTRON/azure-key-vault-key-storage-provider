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

The MSI re-registers the provider (also fixing its position in the provider list) and keeps the
configuration folder and file.
