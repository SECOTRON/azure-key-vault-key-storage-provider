---
title: "Setups"
description: "Step-by-step guides for every service that signs with a Key Vault key through the provider: AD CS, Online Responder, AD FS, DNSSEC and more."
---

One guide per Windows service that signs (or RSA-decrypts) through the provider. Start with the
[quick start](../get-started/quickstart.md) if you have not installed it yet.

| Setup | Key in Key Vault | Status |
| --- | --- | --- |
| [New AD CS root or issuing CA](adcs-new-ca.md) | CA signing key | ✅ tested in the VM matrix |
| [Migrate an existing CA](adcs-migrate-existing-ca.md) | existing CA key, moved in place | ✅ tested in the VM matrix |
| [CA certificate renewal](adcs-ca-renewal.md) | same key, or a new Key Vault key | ✅ tested in the VM matrix (new HSM key: [testers wanted](../testers-wanted.md)) |
| [Online Responder (OCSP)](online-responder.md) | OCSP response signing key | ✅ lab-tested quarterly |
| [AD FS token signing](adfs-token-signing.md) | token-signing key | 🧪 lab-tested (one node), [testers wanted](../testers-wanted.md) |
| [DNSSEC key signing key](dnssec-ksk.md) | KSK only, created by the provider | 🧪 lab-tested, [testers wanted](../testers-wanted.md) |
| [Machine and user certificates](machine-user-certificates.md) | TLS, client authentication, S/MIME keys | 🔜 coming, [testers wanted](../testers-wanted.md) |
| [Code signing](code-signing.md) | Authenticode signing key | 🔜 coming, [testers wanted](../testers-wanted.md) |
| [RSA decryption](rsa-decryption.md) | RSA key with `decrypt` in its `key_ops` | 🧪 lab-tested (.NET `RSACng`), [testers wanted](../testers-wanted.md) |

## Rules for every setup

| Rule | Detail |
| --- | --- |
| **You create the key in Key Vault** | `--ops sign` (or [import](adcs-migrate-existing-ca.md)), then name it in [`config.json`](../reference/configuration.md). A create request for a configured name *adopts* that key ([how](adcs-ca-renewal.md#new-key)); other creates are refused unless the process is listed under [`create`](../reference/configuration.md#key-creation) (e.g. [DNSSEC](dnssec-ksk.md)). |
| **Role on the key, never the vault** | **Key Vault Crypto User** or the narrower [`CA Key Signer`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/roles) ([vault setup](../security/vault-setup.md)). Exception: a vault dedicated to [`create`](../security/vault-setup.md#vault-for-keys-the-provider-creates). |
| **Manual key rollover** | The provider generates new keys only for processes under `create`: create the next key in Key Vault, then switch as each guide says. |
| **Allow the service account** | LocalSystem and elevated Administrators are allowed; others (NETWORK SERVICE for OCSP, the AD FS gMSA) go into `allowed_callers` by SID, with read access to the configuration folder. |
| **Mind the volume** | One Key Vault call per signature: ~2,000 HSM RSA-2048 or EC (P-256 / P-384) signatures per 10 s per vault ([limits](../concepts/key-vault-limits.md)). |
