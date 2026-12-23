---
title: "Limitations"
description: "What the provider does not do, or does not do yet."
---

- Implemented but not yet validated on real infrastructure, see **[Testers wanted](../testers-wanted.md)**:
  Azure Arc-enabled servers, Managed HSM, sovereign clouds, on-premises service principals,
  user-assigned identities, private endpoints and proxies, Standard edition and non-Azure
  installations, clustered AD CS, enterprise CAs and OCSP in production forests, new HSM-backed keys at
  renewal, RSA 3072 / P-384 / P-521, very high signing volumes.
- Windows Server 2016: not supported.
- App Service managed identities: not supported; user-assigned identities on Azure Arc: not
  supported (Arc limitation).
- One identity per process: all keys in `config.json` use the same authentication.
- RSA decryption: OAEP with SHA-1 or SHA-256 (no label) and PKCS#1 v1.5 only, as Key Vault
  offers; lab-tested with .NET `RSACng` only. Key archival / KRA: not tested.
- Key agreement (ECDH, `NCryptSecretAgreement`): not supported, Key Vault has no such operation.
