---
title: "Limitations"
description: "What the provider does not do, or does not do yet."
---

What the provider does not do, or does not do yet. Status per feature: [support matrix](support-matrix.md).

- **Not yet validated** on real infrastructure ([🧪 testers wanted](../testers-wanted.md)):
  Azure Arc-enabled servers, Managed HSM, sovereign clouds, on-premises service principals,
  user-assigned identities, private endpoints and proxies, Standard edition and non-Azure
  installations, clustered AD CS, enterprise CAs and OCSP in production forests, new HSM-backed keys at
  renewal, P-521, very high signing volumes.
- **Not supported**: Windows Server 2016; App Service managed identities; user-assigned identities
  on Azure Arc (Arc limitation); key agreement (ECDH, `NCryptSecretAgreement`), which Key Vault
  has no operation for.
- **Post-quantum (ML-DSA)**: Key Vault and Managed HSM offer no ML-DSA keys yet, so an ML-DSA
  CA cannot use the provider today. AD CS needs a CNG key storage provider for ML-DSA, which this
  is: support follows once Key Vault offers the keys. Moving to ML-DSA means a new, parallel CA
  hierarchy, not a [renewal](../setups/adcs-ca-renewal.md#new-key).
- **One identity per process**: all keys in `config.json` use the same authentication.
- **RSA decryption**: OAEP with SHA-1 or SHA-256 (no label) and PKCS#1 v1.5 only, as Key Vault
  offers; lab-tested with .NET `RSACng` only. Key archival / KRA: not tested.
