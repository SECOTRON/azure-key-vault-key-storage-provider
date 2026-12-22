---
title: "Limitations"
description: "What the provider does not do, or does not do yet."
---

- Implemented but not yet validated on real infrastructure, see **[Testers wanted](../testers-wanted.md)**:
  Azure Arc-enabled servers, Managed HSM, sovereign clouds, on-premises service principals,
  user-assigned identities, private endpoints and proxies, Windows Server versions other than
  2022, clustered AD CS, enterprise CAs and OCSP in production forests, new HSM-backed keys at
  renewal, RSA 3072 / P-384 / P-521, very high signing volumes.
- Windows Server 2016: not supported.
- App Service managed identities: not supported; user-assigned identities on Azure Arc: not
  supported (Arc limitation).
- One identity per process: all keys in `config.json` use the same authentication.
- Key archival / KRA and any decryption: not supported (sign-only).
