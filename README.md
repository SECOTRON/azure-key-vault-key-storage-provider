<div align="center">

<img src="docs/assets/secotron-logo.png" alt="SECOTRON" width="96">

# SECOTRON Azure Key Vault KSP

**Keep your Windows private keys in Azure Key Vault, not on the server: AD CS, OCSP, AD FS and more.**

[![CI](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/actions/workflows/ci.yml/badge.svg)](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/actions/workflows/ci.yml)
[![VM tests](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/actions/workflows/vm-tests.yml/badge.svg)](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/actions/workflows/vm-tests.yml)
[![Azure CI cost](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FSECOTRON%2Fazure-key-vault-key-storage-provider%2Fbadges%2Fci-cost-badge.json)](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/actions/workflows/ci-costs.yml)
[![Release](https://img.shields.io/github/v/release/SECOTRON/azure-key-vault-key-storage-provider?sort=semver)](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/releases)
[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue)](LICENSE)
[![Sponsor](https://img.shields.io/badge/sponsor-%E2%9D%A4-ea4aaa)](https://github.com/sponsors/thomasgeens)

</div>

A Windows **CNG Key Storage Provider** that keeps private keys in **Azure Key Vault** (Standard
or Premium HSM; Managed HSM [testers wanted](https://docs.secotron.eu/ksp/testers-wanted/)). Windows services sign as
usual through CNG; every signature is a Key Vault `sign` call, and the private key **never
leaves Key Vault**. AD CS certificate authorities are the main use; Online Responder, AD FS and
other signers use the same provider.

📚 **Full documentation: [docs.secotron.eu/ksp](https://docs.secotron.eu/ksp/)** (sources in [`docs/`](docs)).

![Architecture: AD CS and other CNG callers call Windows CNG (NCryptSignHash, NCryptDecrypt), which routes to the SECOTRON KSP; the KSP reads config.json once, records created keys in HKLM and writes the Event Log; it gets a token from the managed identity (IMDS), sends sign or decrypt to Azure Key Vault kv-pki (CA Key Signer, sign-only, on the key) and gets the signature or plaintext back; optionally it creates keys in a dedicated kv-dnssec vault (KSP Key Creator) and sends events to Application Insights. The private key never leaves Key Vault](docs/diagrams/architecture.light.svg#gh-light-mode-only)
![Architecture: AD CS and other CNG callers call Windows CNG (NCryptSignHash, NCryptDecrypt), which routes to the SECOTRON KSP; the KSP reads config.json once, records created keys in HKLM and writes the Event Log; it gets a token from the managed identity (IMDS), sends sign or decrypt to Azure Key Vault kv-pki (CA Key Signer, sign-only, on the key) and gets the signature or plaintext back; optionally it creates keys in a dedicated kv-dnssec vault (KSP Key Creator) and sends events to Application Insights. The private key never leaves Key Vault](docs/diagrams/architecture.dark.svg#gh-dark-mode-only)

## ✨ Why

| | Key on the server | Network HSM appliance | **This KSP + Key Vault** |
| --- | :---: | :---: | :---: |
| Private key can be copied off the server | ⚠️ yes (admin, backup, malware) | ✅ no | ✅ no |
| FIPS 140 Level 3 hardware | ❌ | ✅ | ✅ Premium HSM |
| Upfront cost | none | €€€€ (pair + support) | **none** |
| Running cost | none | support + rack + people | **≈ $1–$5 per key per month** ¹ |
| Central RBAC, audit log, private endpoint | ❌ | vendor-specific | ✅ Azure native |

¹ Premium HSM key; Standard keys are cheaper. See [the cost comparison](https://docs.secotron.eu/ksp/concepts/cost/).

## 🧩 What it does

| Setup | Status |
| --- | --- |
| [New AD CS root or issuing CA](https://docs.secotron.eu/ksp/setups/adcs-new-ca/) (standalone root and subordinate) | ✅ tested in the VM matrix ² |
| [Moving an existing CA to Key Vault in place](https://docs.secotron.eu/ksp/setups/adcs-migrate-existing-ca/) | ✅ tested in the VM matrix ² |
| [CA certificate renewal](https://docs.secotron.eu/ksp/setups/adcs-ca-renewal/), same key or a new Key Vault key | ✅ tested in the VM matrix ² |
| Enterprise CA, [Online Responder (OCSP)](https://docs.secotron.eu/ksp/setups/online-responder/) | ✅ lab-tested quarterly; production forests: [🧪 testers wanted](https://docs.secotron.eu/ksp/testers-wanted/) |
| [AD FS token signing](https://docs.secotron.eu/ksp/setups/adfs-token-signing/) | 🧪 passes the lab test, [testers wanted](https://docs.secotron.eu/ksp/testers-wanted/) |
| [DNSSEC key signing key](https://docs.secotron.eu/ksp/setups/dnssec-ksk/) | 🧪 passes the lab test (key created in Key Vault by the provider) |
| [Machine / user certificates](https://docs.secotron.eu/ksp/setups/machine-user-certificates/), [code signing](https://docs.secotron.eu/ksp/setups/code-signing/) | 🔜 coming, testers wanted |
| Key Vault Standard and Premium; RSA 2048 / 4096, ECDSA P-256; system-assigned managed identity | ✅ tested |
| Windows Server 2019 / 2022 / 2025 Datacenter, Desktop Experience and Server Core | ✅ all six tested in the VM matrix ² |
| Managed HSM, Azure Arc, user-assigned identities, private endpoints, sovereign clouds | [🧪 testers wanted](https://docs.secotron.eu/ksp/testers-wanted/) |
| Creating keys | opt-in for listed processes, in a dedicated vault ([`create`](https://docs.secotron.eu/ksp/reference/configuration/#key-creation)) |
| RSA decryption | 🧪 passes the lab test; through Key Vault when the key's `key_ops` and the role allow it |
| Exporting keys; key agreement (ECDH) | ❌ by design / not offered by Key Vault |

Everything, row by row: the [support matrix](https://docs.secotron.eu/ksp/reference/support-matrix/).
² Tested on real Azure VMs weekly, on demand and on pull requests labelled `run-vm-tests`, see [how it is tested](https://docs.secotron.eu/ksp/reference/how-it-is-tested/).

## 🚀 Quick start

Five steps, every command tested in the weekly VM matrix: **[quick start](https://docs.secotron.eu/ksp/get-started/quickstart/)**.

1. **Create the key** in Key Vault: `az keyvault key create … --kty RSA-HSM --size 4096 --ops sign`.
2. **Give the server access**: its managed identity gets *Key Vault Crypto User* on **that key**.
3. **Install** the MSI from the [releases](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/releases)
   (verify `SHA256SUMS` and `gh attestation verify`) and write `config.json`: CA name → key URI.
4. **Check** it: `secotron-akv-ksp status` returns 0 (registration and provider order; it does not contact Key Vault).
5. **Install the CA** with `-CryptoProviderName "RSA#SECOTRON Azure Key Vault Key Storage Provider"`.

> **Security.** Anything that can run code on the server, or Azure roles that can run code on the
> VM, can sign with the key: treat the VM, its resource group and its identity as **Tier 0**.
> Read the [security model](https://docs.secotron.eu/ksp/security/security-model/) before going to production.

## 📚 Documentation

| | |
| --- | --- |
| [docs.secotron.eu/ksp](https://docs.secotron.eu/ksp/) | Get started, setups, concepts, operations, security, reference |
| [Troubleshooting](https://docs.secotron.eu/ksp/operations/troubleshooting/) | Symptoms, event IDs, debug tracing, support bundle |
| [samples/](samples) | Config examples, custom role, Datadog, Azure Monitor workbook / alerts / KQL |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Build, test, VM tests, release process, docs site |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |

Updates: `secotron-akv-ksp check-update` tells you when a newer release exists (exit code 4).

## 🏢 Commercial support

The provider is free to use, including commercially. If you run it in production and want
someone to call, SECOTRON offers:

- **Support with a response time**, for the provider and the AD CS setup around it
- **Setup and migration help**: moving an existing CA key to Key Vault, renewals, Enterprise CA,
  Online Responder, AD FS
- **Priority fixes** and features for your environment

Mail [support@secotron.eu](mailto:support@secotron.eu).

**Using it?** Please [tell us](https://github.com/secotron/azure-key-vault-key-storage-provider/issues/new?template=adopter.yml)
(or mail us if you would rather not say so in public). It tells us what to test and build next.

## 💖 Support the project

A pair of network HSMs plus support easily costs tens of thousands of euros. If this provider
saves you that, please consider giving back a fraction of it:

- [**GitHub Sponsors**](https://github.com/sponsors/thomasgeens) (monthly or one-time)
- [**Buy Me a Coffee**](https://www.buymeacoffee.com/thomas.geens)

Companies that need an **invoice** for their sponsorship: mail
[support@secotron.eu](mailto:support@secotron.eu) and one will be issued by SECOTRON.

## ⚖️ License

[Functional Source License 1.1, ALv2 Future License](LICENSE) (`FSL-1.1-ALv2`): use, modify and run
it for your own CAs, including commercially; you may not offer it as a competing product or
service. Each release becomes Apache 2.0 two years after publication. (Summary, not legal advice.)
See [NOTICE](NOTICE) for third-party notices. The SECOTRON name and logo are not licensed.

<div align="center">

<a href="https://www.secotron.eu"><img src="docs/assets/secotron-logo.png" alt="SECOTRON" width="40"></a>

Made by [SECOTRON](https://www.secotron.eu) · Thomas Geens

</div>
