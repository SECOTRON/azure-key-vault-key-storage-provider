---
title: "Requirements"
description: "Operating systems, vaults, key types, identities and network access the provider needs."
---

What a server needs before you install the provider. Status per item: [support matrix](../reference/support-matrix.md).

| Area | Requirement |
| --- | --- |
| OS | Windows Server 2019, 2022 and 2025 (x64), Desktop Experience or Server Core: all tested in the VM matrix (Datacenter, Azure images). Other editions and non-Azure installs: [testers wanted](../testers-wanted.md). 2016 is not supported |
| Role | AD CS Certification Authority (standalone root and standalone subordinate tested in the VM matrix; enterprise root lab-tested quarterly, production forests: [testers wanted](../testers-wanted.md)) |
| Vault | Azure Key Vault **Standard** or **Premium** (both tested); **Managed HSM** uses the same API but is not validated yet ([testers wanted](../testers-wanted.md)); RBAC permission model recommended |
| Key | RSA 2048 / 3072 / 4096 or EC P-256 / P-384 (tested; new CAs: RSA 3072+ or P-384); EC P-521 ([testers wanted](../testers-wanted.md)). `sign` operation enabled, created in Key Vault |
| Identity | Managed identity of the Azure VM / scale set (recommended; system-assigned tested), of an Azure Arc-enabled server ([testers wanted](../testers-wanted.md)), or an Entra ID service principal |
| Role assignment | On **the key**, never the vault (exception: a vault dedicated to [`create`](../security/vault-setup.md#vault-for-keys-the-provider-creates)): the [`CA Key Signer`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/roles) custom role (`keys/read` + `keys/sign/action` only) or **Key Vault Crypto User** (also allows encrypt, decrypt, wrap, unwrap) |
| Network | HTTPS (443) to `*.vault.azure.net` / `*.managedhsm.azure.net` (or your private endpoint), and to `login.microsoftonline.com` for a service principal; IMDS `169.254.169.254` for an Azure VM managed identity, the Arc agent on `localhost:40342` for an Azure Arc-enabled server. Sovereign clouds ([testers wanted](../testers-wanted.md)): `vault.usgovcloudapi.net`, `vault.azure.cn` and their Managed HSM and sign-in hosts; other hosts are refused |
| Not supported | App Service managed identities; user-assigned identities on Azure Arc |
