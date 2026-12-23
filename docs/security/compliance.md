---
title: "Compliance"
description: "Standard vs Premium vs Managed HSM, and mapping to ISO 27001, NIS2, CIS, CSA CCM, CA/B Forum, PCI DSS and NIST."
---

> **Not legal or audit advice.** This maps the provider and Azure Key Vault to common
> controls so you can build your own evidence. Your auditor decides. Microsoft's current Key Vault
> documentation states **FIPS 140-3 Level 3** for HSM-protected keys (Premium and Managed HSM;
> see [About keys](https://learn.microsoft.com/azure/key-vault/keys/about-keys)); confirm the
> current validation and certificate with Microsoft and the
> [Service Trust Portal](https://servicetrust.microsoft.com/) before relying on it.

## 🏷️ Which vault tier for which CA?

![Key Vault tiers: Standard (software, FIPS 140 Level 1, cents per year), Premium (multi-tenant HSM, Level 3, about $12 to $60 per key per year, recommended for production CAs) and Managed HSM (single-tenant HSM pool, Level 3, your security domain, about $28k per pool); publicly trusted or exclusive HSM control leads to Managed HSM, other production CAs to Premium, the rest to Standard](../diagrams/vault-tiers.light.svg#gh-light-mode-only)
![Key Vault tiers: Standard (software, FIPS 140 Level 1, cents per year), Premium (multi-tenant HSM, Level 3, about $12 to $60 per key per year, recommended for production CAs) and Managed HSM (single-tenant HSM pool, Level 3, your security domain, about $28k per pool); publicly trusted or exclusive HSM control leads to Managed HSM, other production CAs to Premium, the rest to Standard](../diagrams/vault-tiers.dark.svg#gh-dark-mode-only)

*Standard, Premium or Managed HSM at a glance, with a two-question decision flow.*

> **Managed HSM: testers wanted.** The provider uses the same Key Vault keys API for Managed HSM,
> but we have not validated it on a real Managed HSM yet. Standard and Premium are tested in
> the VM matrix. See [Testers wanted](../testers-wanted.md) before planning a Managed HSM deployment.

| | **Standard** | **Premium** | **Managed HSM** |
| --- | --- | --- | --- |
| Key protection | Software, inside Key Vault | **HSM** (`RSA-HSM` / `EC-HSM` keys) | **HSM**, single-tenant pool |
| FIPS 140 validation | Level 1 (software module) | **FIPS 140-3 Level 3** HSM (per Microsoft's current Key Vault docs) | **FIPS 140-3 Level 3** HSM (per Microsoft's current docs) |
| Key exportable via API | No, unless created exportable with a release policy (Secure Key Release) | No, unless created exportable | No, unless created exportable |
| Who controls the HSM security domain | Microsoft | Microsoft (multi-tenant) | **You** (security domain + quorum) |
| Typical cost per CA key / year | cents | ≈ $12–$60 | ≈ $28k per pool |
| Fits | Lab, test, internal low-assurance CAs | **Most enterprise PKIs**: root and issuing CAs | Regulated CAs and sovereignty demands; **may** support publicly trusted issuing CAs (confirm with your auditor) |

**Rule of thumb**: production roots and issuing CAs → **Premium HSM key** at minimum. When a
requirement says "FIPS 140 Level 3" or "certified HSM under the CA's exclusive control", read
it carefully: Premium meets the *Level 3* part; *exclusive control* of the HSM is what Managed
HSM adds. **Create CA keys non-exportable** (no `--exportable`, no release policy): an exportable
key with a Secure Key Release policy can leave the HSM. **Offline roots** generally cannot depend
on a cloud API: a root that must be air-gapped (as most CA/Browser Forum and network-security
requirements expect for publicly trusted roots) stays on an offline HSM.

## 🗺️ Framework mapping

![Compliance map: ISO 27001, NIS2, CIS, CSA CCM, CA/B Forum, ETSI EN 319 411, PCI DSS v4.0.1 and NIST controls by capability (key protection, access control, authentication, logging, backup, supply chain), each marked met, helps, or check the tier](../diagrams/compliance-map.light.svg#gh-light-mode-only)
![Compliance map: ISO 27001, NIS2, CIS, CSA CCM, CA/B Forum, ETSI EN 319 411, PCI DSS v4.0.1 and NIST controls by capability (key protection, access control, authentication, logging, backup, supply chain), each marked met, helps, or check the tier](../diagrams/compliance-map.dark.svg#gh-dark-mode-only)

*Frameworks × capabilities at a glance, with the shared-responsibility split. Not legal or audit advice.*

Legend: ✅ the provider + Key Vault help you meet it · 🟡 helps, your process completes it ·
⚠️ check the tier.

### ISO/IEC 27001:2022 (Annex A) / ISO 27002

| Control | How this setup supports it | |
| --- | --- | --- |
| A.8.24 Use of cryptography | Key lifecycle in Key Vault; CA key generated in HSM, non-exportable; algorithm/size policy enforced by key type | ✅ |
| A.5.15 / A.8.2 / A.8.3 Access control, privileged access | Azure RBAC: only *Key Vault Crypto User* to the CA identity; *Crypto Officer* for key admins, separated from CA admins | ✅ |
| A.5.17 Authentication information | Managed identity: no stored credential. Service principal: certificate with a non-exportable / TPM key (preferred), or a secret in LSA private data | ✅ / 🟡 |
| A.8.15 Logging, A.8.16 Monitoring | Key Vault `AuditEvent` per signature (off-host), Event Log ids, App Insights / Datadog samples | ✅ |
| A.8.13 Backup | Key Vault soft delete + purge protection; HSM key backup only within the same geography | 🟡 enable purge protection |
| A.5.23 Cloud services | Key Vault SLA, region choice, Microsoft's ISO 27001/27017/27018 certificates | 🟡 |
| A.8.32 Change management | Signed, attested, immutable releases; SBOM | 🟡 |

### NIS2 (Directive (EU) 2022/2555), Article 21(2)

| Measure | Support | |
| --- | --- | --- |
| (h) Policies and procedures on cryptography and, where appropriate, encryption | HSM-protected CA keys, documented key ownership, algorithm control | ✅ |
| (i) Access control policies and asset management | RBAC least privilege; keys are inventoried assets in Key Vault | ✅ |
| (j) MFA / secured authentication | Managed identity (no password); Entra ID PIM + MFA for key administrators | 🟡 |
| (b) Incident handling | Event ids + alert samples (including misuse detection); Key Vault audit log for forensics; disabling the key stops signing at once (role removal takes minutes) | ✅ |
| (c) Business continuity | Key Vault zone/region redundancy; CA DR = rebuild server, same key | 🟡 |
| (d) Supply chain security | SBOM, provenance attestations, pinned dependencies, open source code | ✅ |
| (e) Security in development and maintenance | CI with CodeQL, cargo-deny, secret scanning; VM integration tests | ✅ |

Member-state transpositions (e.g. Belgium's CyberFundamentals) map onto the same measures.
**DORA** (financial entities): Art. 9 ICT security and the cryptographic controls of the RTS on
ICT risk management (Commission Delegated Regulation (EU) 2024/1774, Art. 6-7) are **supported by**
the same evidence; your own key management policy completes it.

### CIS

| Benchmark / control | Support | |
| --- | --- | --- |
| CIS Controls v8 — 3.11 Encrypt sensitive data at rest; 3.10 in transit | CA key in HSM; TLS 1.2+ to Key Vault | ✅ |
| CIS Controls v8 — 5 & 6 Account / access control management | No local key admins needed; RBAC on the key | ✅ |
| CIS Controls v8 — 8 Audit log management | Key Vault `AuditEvent`, Event Log, central forwarding samples | ✅ |
| CIS Microsoft Azure Foundations Benchmark — Key Vault section | Enable: RBAC permission model, diagnostic logging, purge protection, private endpoint / no public access, key expiration dates. All compatible with this provider | 🟡 configure |
| CIS Windows Server Benchmark | Provider needs no weakened setting (no inbound ports, no services) | ✅ |

### CSA Cloud Controls Matrix v4 (CCM)

| Domain / control | Support | |
| --- | --- | --- |
| CEK — Cryptography, Encryption & Key Management (CEK-03 data encryption, CEK-10 key generation, CEK-11 key purpose, CEK-12 key rotation, CEK-13/14 revocation and destruction, CEK-21 key inventory) | Keys generated in HSM, one purpose (CA signing), rotation = CA renewal with a new Key Vault key, or a new CA generation (R1 → R2), revocation by disabling the key or removing the role, inventory in Key Vault | ✅ |
| IAM — Identity & Access Management (IAM-04 separation of duties, IAM-05 least privilege, IAM-16 authorisation) | Crypto User vs Crypto Officer vs CA admin roles | ✅ |
| LOG — Logging and Monitoring (LOG-03, LOG-08, LOG-10 encryption monitoring) | Off-host Key Vault audit trail + local events | ✅ |
| STA — Supply chain transparency | SBOM, provenance, shared-responsibility: Microsoft runs the HSM, you own keys and access | 🟡 |

### PKI-specific

| Standard | Requirement | |
| --- | --- | --- |
| **CA/Browser Forum Baseline Requirements** §6.2.7 (publicly trusted TLS CAs) | Private keys in systems meeting **FIPS 140 Level 3** or Common Criteria EAL 4+; plus a witnessed key ceremony (§6.1.1.1) and the CA/B Forum network security requirements (offline roots) | ⚠️ Managed HSM may support an issuing CA; confirm with your auditor; ceremony is your process |
| **ETSI EN 319 411-1** (eIDAS, non-qualified certificates) | CA key in a device meeting **FIPS 140 Level 3** or **CC EAL 4+** | ⚠️ Premium or Managed HSM; confirm with your auditor |
| **ETSI EN 319 411-2** (eIDAS, qualified certificates) | CA key in a device certified to **EN 419 221-5** (or equivalent CC protection profile) | ⚠️ confirm the HSM's certification with Microsoft before relying on it |
| **WebTrust for CAs** | Key generation, storage, usage, audit trail | 🟡 Key Vault evidence + your ceremony |
| **NIST SP 800-57 / SP 800-53** SC-12, SC-13 | Key establishment and management, FIPS-validated cryptography | ✅ (⚠️ Level 3 needs Premium/Managed HSM) |
| **PCI DSS v4.0.1** 3.6 / 3.7 (only if the CA key is in scope of the cardholder data environment) | Key management procedures, keys in secure cryptographic devices, split responsibilities | 🟡 HSM tier + your procedures |

## 🤝 Shared responsibility

| You | Microsoft | This provider |
| --- | --- | --- |
| Vault tier, RBAC, purge protection, network isolation, key ceremony, CA policy (CP/CPS), monitoring, CA server and VM access (Tier 0) | HSM operation, FIPS validation, availability, physical security | Never exports or caches private keys, never stores tokens on disk, signs and decrypts only with configured or provider-created keys, for allowed callers, refuses an unprotected configuration, logs every failure |

## ✅ Hardening checklist for audits

- [ ] Premium vault (or Managed HSM, [testers wanted](../testers-wanted.md)), `RSA-HSM` / `EC-HSM` key, non-exportable, **purge protection on**, `CanNotDelete` lock
- [ ] RBAC permission model; CA identity has *CA Key Signer* (or *Key Vault Crypto User*) on **the key** only; system-assigned identity
- [ ] No key expiry before the CA's end of life; no automatic key rotation
- [ ] CA VM, its resource group and identity treated as Tier 0; IMDS restricted to SYSTEM; no other roles on the CA server
- [ ] Key administrators use PIM + MFA; nobody holds standing *Crypto Officer*
- [ ] Private endpoint; public network access disabled
- [ ] Key Vault diagnostic settings (`AuditEvent`) → Log Analytics / SIEM, retention per your policy; misuse-detection alerts
- [ ] Event ids 101/202/203/205/207/211/300/400/401/900 alerted ([samples](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/monitoring))
- [ ] `config.json` folder owned by Administrators, writable only by SYSTEM and Administrators
- [ ] Key version pinned in `config.json`; CA naming with generations (`R1`, `X1`, …)
- [ ] Release verified: SHA256SUMS and `gh attestation verify <msi> --repo SECOTRON/azure-key-vault-key-storage-provider --signer-workflow SECOTRON/azure-key-vault-key-storage-provider/.github/workflows/release.yml`
