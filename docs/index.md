---
title: "Azure Key Vault KSP"
description: "A Windows CNG Key Storage Provider that keeps private keys in Azure Key Vault: AD CS, Online Responder, AD FS and more sign without the key ever leaving Key Vault."
---

**SECOTRON Azure Key Vault KSP** is a Windows **CNG Key Storage Provider** whose private keys live
in **Azure Key Vault** (Standard or Premium HSM; Managed HSM:
[testers wanted](testers-wanted.md)). Windows services that sign through CNG keep working as
usual; every signature becomes a Key Vault `sign` call, and the private key **never leaves Key
Vault**.

![Architecture: AD CS and other CNG callers call Windows CNG (NCryptSignHash, NCryptDecrypt), which routes to the SECOTRON KSP; the KSP reads config.json once, records created keys in HKLM and writes the Event Log; it gets a token from the managed identity (IMDS), sends sign or decrypt to Azure Key Vault kv-pki (CA Key Signer, sign-only, on the key) and gets the signature or plaintext back; optionally it creates keys in a dedicated kv-dnssec vault (KSP Key Creator) and sends events to Application Insights. The private key never leaves Key Vault](diagrams/architecture.light.svg#gh-light-mode-only)
![Architecture: AD CS and other CNG callers call Windows CNG (NCryptSignHash, NCryptDecrypt), which routes to the SECOTRON KSP; the KSP reads config.json once, records created keys in HKLM and writes the Event Log; it gets a token from the managed identity (IMDS), sends sign or decrypt to Azure Key Vault kv-pki (CA Key Signer, sign-only, on the key) and gets the signature or plaintext back; optionally it creates keys in a dedicated kv-dnssec vault (KSP Key Creator) and sends events to Application Insights. The private key never leaves Key Vault](diagrams/architecture.dark.svg#gh-dark-mode-only)

## What you can do with it

Any Windows software that signs with a CNG key can use a Key Vault key through this provider;
software that generates its own keys can have them created in Key Vault. Proven setups and the ones in progress:

| Setup | Key in Key Vault | Status |
| --- | --- | --- |
| [New AD CS root or issuing CA](setups/adcs-new-ca.md) | CA signing key | ✅ tested in the VM matrix |
| [Migrate an existing CA](setups/adcs-migrate-existing-ca.md) | existing CA key, moved in place | ✅ tested in the VM matrix |
| [CA certificate renewal](setups/adcs-ca-renewal.md) | same key, or a new Key Vault key | ✅ tested in the VM matrix |
| [Online Responder (OCSP)](setups/online-responder.md) | OCSP response signing key | ✅ lab-tested quarterly |
| [AD FS token signing](setups/adfs-token-signing.md) | token-signing key | 🧪 lab-tested, [testers wanted](testers-wanted.md) |
| [DNSSEC key signing key](setups/dnssec-ksk.md) | KSK, created in Key Vault by the provider | 🧪 lab-tested, [testers wanted](testers-wanted.md) |
| [Machine and user certificates](setups/machine-user-certificates.md) | TLS client / server, S/MIME keys | 🔜 coming, testers wanted |
| [Code signing](setups/code-signing.md) | Authenticode signing key | 🔜 coming, testers wanted |

See the [support matrix](reference/support-matrix.md) for vaults, key types, identities and
Windows versions.

## Why

| | Key on the server | Network HSM appliance | **This KSP + Key Vault** |
| --- | :---: | :---: | :---: |
| Private key can be copied off the server | ⚠️ yes (admin, backup, malware) | ✅ no | ✅ no |
| FIPS 140 Level 3 hardware | ❌ | ✅ | ✅ Premium HSM |
| Upfront cost | none | €€€€ (pair + support) | **none** |
| Running cost | none | support + rack + people | **≈ $1–$5 per key per month** |
| Central RBAC, audit log, private endpoint | ❌ | vendor-specific | ✅ Azure native |

Prices: see [the cost comparison](concepts/cost.md).

## How a signature flows

![Signing flow: AD CS opens the provider and the key through CNG once; the KSP looks the name up in config.json or GeneratedKeys, gets a token from IMDS and the public key from Key Vault (cached); then every NCryptSignHash becomes SignHash in the KSP and a POST {key}/sign to Key Vault, and the signature goes back to AD CS](diagrams/signing-flow.light.svg#gh-light-mode-only)
![Signing flow: AD CS opens the provider and the key through CNG once; the KSP looks the name up in config.json or GeneratedKeys, gets a token from IMDS and the public key from Key Vault (cached); then every NCryptSignHash becomes SignHash in the KSP and a POST {key}/sign to Key Vault, and the signature goes back to AD CS](diagrams/signing-flow.dark.svg#gh-dark-mode-only)

The provider signs, and decrypts with RSA keys whose Key Vault `key_ops` allow it; it never
imports or exports Key Vault keys.
You create (or [import](setups/adcs-migrate-existing-ca.md)) the key in Key Vault, name it in
`config.json`, and grant the server's identity the signing role on that key. Only for software
that generates its own keys, and only when you turn it on
([`create`](reference/configuration.md#key-creation)), does the provider create keys, in a
vault dedicated to them.
Read the [security model](security/security-model.md) before going to production.

## Where to start

- New here: the [quick start](get-started/quickstart.md) builds a working root CA in five steps.
- Planning: [requirements](get-started/requirements.md), [authentication](concepts/authentication.md),
  [Key Vault limits](concepts/key-vault-limits.md), [vault setup](security/vault-setup.md).
- Running it: [troubleshooting](operations/troubleshooting.md), [events](reference/events.md),
  [upgrades](operations/upgrades.md).

## Support

The provider is free to use, including commercially
([FSL-1.1-ALv2](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/blob/main/LICENSE)).
SECOTRON offers support with a response time, setup and migration help, and priority fixes:
mail [support@secotron.eu](mailto:support@secotron.eu). Source, issues and releases are on
[GitHub](https://github.com/SECOTRON/azure-key-vault-key-storage-provider).
