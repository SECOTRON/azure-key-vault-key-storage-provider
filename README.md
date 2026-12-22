<div align="center">

<img src="docs/assets/secotron-logo.png" alt="SECOTRON" width="96">

# SECOTRON Azure Key Vault KSP

**Keep your AD CS certificate authority keys in Azure Key Vault, not on the server.**

[![CI](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/actions/workflows/ci.yml/badge.svg)](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/actions/workflows/ci.yml)
[![VM tests](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/actions/workflows/vm-tests.yml/badge.svg)](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/actions/workflows/vm-tests.yml)
[![Azure CI cost](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FSECOTRON%2Fazure-key-vault-key-storage-provider%2Fbadges%2Fci-cost-badge.json)](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/actions/workflows/ci-costs.yml)
[![Release](https://img.shields.io/github/v/release/SECOTRON/azure-key-vault-key-storage-provider?sort=semver)](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/releases)
[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue)](LICENSE)
[![Sponsor](https://img.shields.io/badge/sponsor-%E2%9D%A4-ea4aaa)](https://github.com/sponsors/thomasgeens)

</div>

A Windows **CNG Key Storage Provider** for Active Directory Certificate Services. AD CS signs
certificates and CRLs as usual; every signature is an Azure Key Vault `sign` call. The private
key **never leaves Key Vault** (Standard or Premium HSM; Managed HSM [testers wanted](docs/TESTERS-WANTED.md)).

![Architecture](docs/diagrams/architecture.png)

## ✨ Why

| | Key on the CA server | Network HSM appliance | **This KSP + Key Vault** |
| --- | :---: | :---: | :---: |
| Private key can be copied off the server | ⚠️ yes (admin, backup, malware) | ✅ no | ✅ no |
| FIPS 140 Level 3 hardware | ❌ | ✅ | ✅ Premium HSM |
| Upfront cost | none | €€€€ (pair + support) | **none** |
| Running cost | none | support + rack + people | **≈ $1–$5 per key per month** ¹ |
| Central RBAC, audit log, private endpoint | ❌ | vendor-specific | ✅ Azure native |

¹ Premium HSM key; Standard keys are cheaper. See [the cost comparison](docs/TECHNICAL.md#-cost-hsm-appliance-vs-key-vault).

![Which vault tier](docs/diagrams/vault-tiers.png)

*Which vault tier for a CA key: Standard, Premium or Managed HSM (Managed HSM: [testers wanted](docs/TESTERS-WANTED.md)).*

## 🧩 What is supported

| Feature | Status |
| --- | --- |
| Standalone root CA (install, issue, CRL, restart) | ✅ tested on every build ² |
| CA certificate renewal with the same key, or with a [new Key Vault key](docs/TECHNICAL.md#-renewing-the-ca-certificate) | ✅ tested on every build ² (new key: software keys; new HSM key: [🧪 testers wanted](docs/TESTERS-WANTED.md)) |
| Standalone subordinate CA | ✅ tested on every build ² |
| Moving an existing CA (exportable software key) to Key Vault **in place**: [migration guide](docs/MIGRATION.md) | ✅ tested on every build ² (HSM import via BYOK, new root with cross-certification: [🧪 testers wanted](docs/TESTERS-WANTED.md)) |
| RSA 2048 / 4096 — PKCS#1 v1.5, SHA-256/384/512 | ✅ tested |
| RSA 3072, ECDSA P-384 / P-521 | [🧪 testers wanted](docs/TESTERS-WANTED.md) |
| ECDSA P-256 | ✅ tested (software and HSM) |
| Key Vault **Standard** (software) and **Premium** (HSM) | ✅ both tested |
| **Managed HSM** | [🧪 testers wanted](docs/TESTERS-WANTED.md) (same API, never run) |
| **Managed identity**, Azure VM, system-assigned | ✅ tested, recommended |
| Managed identity, user-assigned; **Azure Arc-enabled servers** (new) | [🧪 testers wanted](docs/TESTERS-WANTED.md) |
| **Service principal** (certificate, or secret in LSA private data) | ✅ tested on an Azure VM, [discouraged](docs/TECHNICAL.md#service-principal-discouraged); on-premises: [🧪 testers wanted](docs/TESTERS-WANTED.md) |
| Sovereign clouds (US Government, China) | [🧪 testers wanted](docs/TESTERS-WANTED.md) |
| **Private endpoints**, firewalled vaults, HTTPS proxy, TLS inspection | [🧪 testers wanted](docs/TESTERS-WANTED.md) |
| Event Log, optional Application Insights | ✅ |
| Datadog / Azure Monitor samples | samples, not tested end to end |
| Windows Server 2019 / 2022 / 2025 Datacenter (Azure images), Desktop Experience and Server Core | ✅ all six tested in the VM matrix ² |
| Standard edition, non-Azure installations | [🧪 testers wanted](docs/TESTERS-WANTED.md) |
| Enterprise CA, OCSP responder signing | [🧪 testers wanted](docs/TESTERS-WANTED.md) (lab-tested quarterly; real-forest reports welcome) |
| **AD FS token signing** ([how](docs/TECHNICAL.md#ad-fs-token-signing)) | [🧪 testers wanted](docs/TESTERS-WANTED.md) (passes the lab test) |
| **DNSSEC key signing key** ([why](docs/TECHNICAL.md#dnssec-key-signing-key)) | ❌ not working yet (random key names) |
| Clustered / failover AD CS, very high signing volumes | [🧪 testers wanted](docs/TESTERS-WANTED.md) |
| Windows Server 2016 | ❌ not supported |
| Creating, importing or exporting private keys | ❌ by design: create (or [import](docs/MIGRATION.md)) keys in Key Vault itself (a create request for a configured name [adopts that key](docs/TECHNICAL.md#new-key)) |
| Decryption / key archival (KRA) | ❌ sign-only provider |

² Every build is tested on real Azure VMs with the full AD CS suite, see [the test setup](docs/TECHNICAL.md#-how-it-is-tested).
Implemented but not yet validated on real infrastructure? It says **🧪 testers wanted**: please
[try it and tell us](docs/TESTERS-WANTED.md).

## 🚀 Quick start (5 steps)

![Quick start](docs/diagrams/setup-quickstart.png)

**1. Create the key** (HSM-backed, in a Premium vault):

```bash
az keyvault key create --vault-name kv-pki --name secotron-root-ca-r1 --kty RSA-HSM --size 4096 --ops sign
```

**2. Give the CA server access**: its managed identity gets **Key Vault Crypto User** on **that key**
(never on the vault; for least privilege use the [`CA Key Signer` custom role](samples/roles)).

```bash
az role assignment create --role "Key Vault Crypto User" --assignee-object-id <vm-identity-principal-id> \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show -n kv-pki --query id -o tsv)/keys/secotron-root-ca-r1"
```

**3. Install** the MSI from the [releases](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/releases)
(winget: `SECOTRON.AzureKeyVaultKSP`, once listed). Verify it first: compare it with `SHA256SUMS`
and check its build provenance:

```shell
gh attestation verify secotron-akv-ksp-<version>-x64.msi --repo SECOTRON/azure-key-vault-key-storage-provider \
  --signer-workflow SECOTRON/azure-key-vault-key-storage-provider/.github/workflows/release.yml
```

From v0.1.1 on the MSI is also Authenticode-signed by SECOTRON:
`(Get-AuthenticodeSignature .\secotron-akv-ksp-<version>-x64.msi).Status` is `Valid`, signer
`CN=SECOTRON`.

The MSI creates the configuration folder so that only SYSTEM and Administrators can change it; the
provider refuses a `config.json` anyone else could have written. Writing the folder yourself (or
unsure)? Lock it (elevated):

```powershell
$dir = "$env:ProgramData\SECOTRON\AKV-KSP"
New-Item -ItemType Directory -Force $dir | Out-Null
icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
icacls $dir /setowner '*S-1-5-32-544' /T
```

Then write the config:

```json
// %ProgramData%\SECOTRON\AKV-KSP\config.json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" } }
```

**4. Check** it (elevated):

```powershell
secotron-akv-ksp status     # 0 = healthy
```

**5. Install the CA** on the Key Vault key:

```powershell
Install-AdcsCertificationAuthority -CAType StandaloneRootCA `
  -CryptoProviderName "RSA#SECOTRON Azure Key Vault Key Storage Provider" `
  -KeyContainerName "SECOTRON Root CA R1" -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 20 -Force
```

Done. Every certificate and CRL the CA signs is now signed inside Key Vault.

> **Security.** Anything that can run code on the CA server, or Azure roles that can run code on
> the VM, can sign with the CA key: treat the CA VM, its resource group and its identity as
> **Tier 0**. Read the [security model](docs/TECHNICAL.md#-security-model) and the
> [vault checklist](docs/TECHNICAL.md#-vault-setup-for-a-ca-key) before going to production.
>
> **Upgrades.** `Stop-Service certsvc`, install the new MSI, `Start-Service certsvc`.

> **Naming.** The key container name is the CA name AD CS shows. We use the common
> `<Org> <Role> CA <Generation>` scheme (**SECOTRON Root CA R1**, **SECOTRON IM SSL CA X1**, …);
> see [CA naming](docs/TECHNICAL.md#ca-naming-convention).

## 🔄 How a signature flows

![Signing flow](docs/diagrams/signing-flow.png)

## 📚 Documentation

| Document | For |
| --- | --- |
| [docs/TECHNICAL.md](docs/TECHNICAL.md) | Requirements, full configuration reference with examples, authentication, private endpoints and proxies, Key Vault limits and retry behaviour, events, security model, cost comparison |
| [docs/MIGRATION.md](docs/MIGRATION.md) | Moving an existing CA to Key Vault in place, rollback, or a new root with cross-certification |
| [docs/COMPLIANCE.md](docs/COMPLIANCE.md) | Standard vs Premium vs Managed HSM, and mapping to ISO 27001, NIS2, CIS, CSA CCM, CA/B Forum, PCI DSS, NIST |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | Symptoms, event IDs, debug tracing, support bundle |
| [docs/TESTERS-WANTED.md](docs/TESTERS-WANTED.md) | Implemented but not yet validated: what we would like you to test, and how to report |
| [samples/](samples) | Config examples, Datadog, Azure Monitor workbook / alerts / KQL |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Build, test, VM tests, release process |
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
