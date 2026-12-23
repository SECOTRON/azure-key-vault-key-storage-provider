---
title: "Limitations"
description: "What the provider does not do, or does not do yet."
---

What the provider does not do, or does not do yet. Status per feature: [support matrix](support-matrix.md).

- **Not yet validated** on real infrastructure ([🧪 testers wanted](../testers-wanted.md)):
  Azure Arc-enabled servers, Managed HSM, sovereign clouds, on-premises service principals,
  user-assigned identities, private endpoints and proxies, Standard edition and non-Azure
  installations, clustered AD CS, enterprise CAs and OCSP in production forests, new HSM-backed keys at
  renewal, RSA 3072 / P-384 / P-521, very high signing volumes.
- **Not supported**: Windows Server 2016; App Service managed identities; user-assigned identities
  on Azure Arc (Arc limitation); key agreement (ECDH, `NCryptSecretAgreement`), which Key Vault
  has no operation for.
- **One identity per process**: all keys in `config.json` use the same authentication.
- **RSA decryption**: OAEP with SHA-1 or SHA-256 (no label) and PKCS#1 v1.5 only, as Key Vault
  offers; lab-tested with .NET `RSACng` only. Key archival / KRA: not tested.
