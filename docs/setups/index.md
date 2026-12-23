---
title: "Setups"
description: "Step-by-step guides for every service that signs with a Key Vault key through the provider: AD CS, Online Responder, AD FS, DNSSEC and more."
---

Any Windows service that signs through a CNG key storage provider can use a Key Vault key, as
long as it signs, or decrypts with RSA, with a key in Key Vault: one you created, or (for
processes listed under [`create`](../reference/configuration.md#key-creation)) one the provider
creates. Each guide follows the
same outline: prerequisites, Key Vault and roles, configuration, steps, verify, rollback.

| Setup | Key in Key Vault | Status |
| --- | --- | --- |
| [New AD CS root or issuing CA](adcs-new-ca.md) | CA signing key | ✅ tested in the VM matrix |
| [Migrate an existing CA](adcs-migrate-existing-ca.md) | existing CA key, moved in place | ✅ tested in the VM matrix |
| [CA certificate renewal](adcs-ca-renewal.md) | same key, or a new Key Vault key | ✅ tested in the VM matrix (new HSM key: [testers wanted](../testers-wanted.md)) |
| [Online Responder (OCSP)](online-responder.md) | OCSP response signing key | ✅ lab-tested quarterly (Enterprise CA test) |
| [AD FS token signing](adfs-token-signing.md) | token-signing key | 🧪 lab-tested (Enterprise CA lab, one node), [testers wanted](../testers-wanted.md) |
| [DNSSEC key signing key](dnssec-ksk.md) | key signing key (KSK) only, created by the provider | 🧪 lab-tested (Enterprise CA lab), [testers wanted](../testers-wanted.md) |
| [Machine and user certificates](machine-user-certificates.md) | TLS, client authentication, S/MIME keys | 🔜 coming, [testers wanted](../testers-wanted.md) |
| [Code signing](code-signing.md) | Authenticode signing key | 🔜 coming, [testers wanted](../testers-wanted.md) |
| [RSA decryption](rsa-decryption.md) | RSA key with `decrypt` in its `key_ops` | 🧪 lab-tested (.NET `RSACng`), [testers wanted](../testers-wanted.md) |

## Rules for every setup

- **You create the key in Key Vault.** Create it (`--ops sign`), or
  [import](adcs-migrate-existing-ca.md) it, then name it in
  [`config.json`](../reference/configuration.md). A create request for a configured name
  *adopts* that key ([how](adcs-ca-renewal.md#new-key)); any other create request is refused,
  except from a process listed under [`create`](../reference/configuration.md#key-creation)
  (software that generates its own keys, such as [DNSSEC](dnssec-ksk.md)).
- **Role on the key, never the vault** (exception: a vault dedicated to
  [`create`](../security/vault-setup.md#vault-for-keys-the-provider-creates)). The server's identity gets **Key Vault Crypto User**, or
  the narrower [`CA Key Signer`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/roles)
  custom role, on the key scope. See [vault setup](../security/vault-setup.md).
- **Manual key rollover.** Automatic rollover asks the provider to generate a new key, which it
  only does for processes listed under `create`. Create the next key in Key Vault, then switch to it as each guide describes.
- **The service account must be allowed.** LocalSystem and elevated Administrators are; anything
  else (NETWORK SERVICE for OCSP, the AD FS gMSA) goes into `allowed_callers` by SID, and needs
  read access to the configuration folder.
- **Mind the volume.** Every signature is a Key Vault call: about 2,000 HSM RSA-2048 signatures
  per 10 seconds per vault. See [Key Vault limits](../concepts/key-vault-limits.md).
