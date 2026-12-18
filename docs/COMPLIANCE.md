# Compliance: Standard vs Premium, and framework mapping

> **Not legal or audit advice.** This maps the provider and Azure Key Vault to common
> controls so you can build your own evidence. Your auditor decides. Verify current FIPS
> certificates on Microsoft's [Key Vault compliance page](https://learn.microsoft.com/azure/key-vault/general/about-keys-secrets-certificates#compliance)
> and [Service Trust Portal](https://servicetrust.microsoft.com/).

## 🏷️ Which vault tier for which CA?

![Vault tiers: Standard vs Premium vs Managed HSM](diagrams/vault-tiers.png)

*Standard, Premium or Managed HSM at a glance, with a two-question decision flow.*

| | **Standard** | **Premium** | **Managed HSM** |
| --- | --- | --- | --- |
| Key protection | Software, inside Key Vault | **HSM** (`RSA-HSM` / `EC-HSM` keys) | **HSM**, single-tenant pool |
| FIPS 140 validation | Level 1 (software module) | **Level 3** HSM | **Level 3** HSM |
| Key exportable via API | No (non-exportable either way) | No | No |
| Who controls the HSM security domain | Microsoft | Microsoft (multi-tenant) | **You** (security domain + quorum) |
| Typical cost per CA key / year | cents | ≈ $12–$60 | ≈ $28k per pool |
| Fits | Lab, test, internal low-assurance CAs | **Most enterprise PKIs**: root and issuing CAs | Regulated / publicly trusted CAs, sovereignty demands |

**Rule of thumb**: production roots and issuing CAs → **Premium HSM key** at minimum. When a
requirement says "FIPS 140 Level 3" or "certified HSM under the CA's exclusive control", read
it carefully: Premium meets the *Level 3* part; *exclusive control* of the HSM is what Managed
HSM adds.

## 🗺️ Framework mapping

![Compliance map: frameworks by capability](diagrams/compliance-map.png)

*Frameworks × capabilities at a glance, with the shared-responsibility split. Not legal or audit advice.*

Legend: ✅ the provider + Key Vault help you meet it · 🟡 helps, your process completes it ·
⚠️ check the tier.

### ISO/IEC 27001:2022 (Annex A) / ISO 27002

| Control | How this setup supports it | |
| --- | --- | --- |
| A.8.24 Use of cryptography | Key lifecycle in Key Vault; CA key generated in HSM, non-exportable; algorithm/size policy enforced by key type | ✅ |
| A.5.15 / A.8.2 / A.8.3 Access control, privileged access | Azure RBAC: only *Key Vault Crypto User* to the CA identity; *Crypto Officer* for key admins, separated from CA admins | ✅ |
| A.5.17 Authentication information | Managed identity: no stored credential. Service principal: certificate in non-exportable key / DPAPI | ✅ / 🟡 |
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
| (b) Incident handling | Event ids + alert samples; Key Vault audit log for forensics; instant revocation of the identity's role | ✅ |
| (c) Business continuity | Key Vault zone/region redundancy; CA DR = rebuild server, same key | 🟡 |
| (d) Supply chain security | SBOM, provenance attestations, pinned dependencies, open source code | ✅ |
| (e) Security in development and maintenance | CI with CodeQL, cargo-deny, secret scanning; VM integration tests | ✅ |

Member-state transpositions (e.g. Belgium's CyberFundamentals) map onto the same measures.
**DORA** (financial entities, Art. 9 ICT security, cryptographic controls in the RTS on ICT risk
management) is covered by the same evidence.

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
| CEK — Cryptography, Encryption & Key Management (CEK-03 data encryption, CEK-10 key generation, CEK-11 key purpose, CEK-12 key rotation, CEK-13/14 revocation and destruction, CEK-21 key inventory) | Keys generated in HSM, one purpose (CA signing), rotation = new version / new CA generation (R1 → R2), revocation by disabling the key or removing the role, inventory in Key Vault | ✅ |
| IAM — Identity & Access Management (IAM-04 separation of duties, IAM-05 least privilege, IAM-16 authorisation) | Crypto User vs Crypto Officer vs CA admin roles | ✅ |
| LOG — Logging and Monitoring (LOG-03, LOG-08, LOG-10 encryption monitoring) | Off-host Key Vault audit trail + local events | ✅ |
| STA — Supply chain transparency | SBOM, provenance, shared-responsibility: Microsoft runs the HSM, you own keys and access | 🟡 |

### PKI-specific

| Standard | Requirement | |
| --- | --- | --- |
| **CA/Browser Forum Baseline Requirements** §6.2.7 (publicly trusted TLS CAs) | Private keys in systems meeting **FIPS 140 Level 3** or Common Criteria EAL 4+; plus a witnessed key ceremony (§6.1.1.1) | ⚠️ Premium or Managed HSM only; ceremony is your process |
| **ETSI EN 319 411-1/-2** (eIDAS, qualified) | Key in a device certified per EN 419 221-5 / CC | ⚠️ confirm the HSM's certification with Microsoft before relying on it |
| **WebTrust for CAs** | Key generation, storage, usage, audit trail | 🟡 Key Vault evidence + your ceremony |
| **NIST SP 800-57 / SP 800-53** SC-12, SC-13 | Key establishment and management, FIPS-validated cryptography | ✅ (⚠️ Level 3 needs Premium/Managed HSM) |
| **PCI DSS v4.0** 3.6 / 3.7 | Key management procedures, keys in secure cryptographic devices, split responsibilities | ✅ HSM tier + your procedures |

## 🤝 Shared responsibility

| You | Microsoft | This provider |
| --- | --- | --- |
| Vault tier, RBAC, purge protection, network isolation, key ceremony, CA policy (CP/CPS), monitoring | HSM operation, FIPS validation, availability, physical security | Never exports or caches private keys, never stores tokens on disk, signs only configured keys, logs every failure |

## ✅ Hardening checklist for audits

- [ ] Premium vault (or Managed HSM), `RSA-HSM` / `EC-HSM` key, **purge protection on**
- [ ] RBAC permission model; CA identity has *Key Vault Crypto User* on **the key** only
- [ ] Key administrators use PIM + MFA; nobody holds standing *Crypto Officer*
- [ ] Private endpoint; public network access disabled
- [ ] Key Vault diagnostic logs → Log Analytics / SIEM, retention per your policy
- [ ] Event ids 101/202/203/300/400/900 alerted ([samples](../samples/monitoring))
- [ ] Key version pinned in `config.json`; CA naming with generations (`R1`, `X1`, …)
- [ ] Release verified: `gh attestation verify <msi> --repo SECOTRON/azure-key-vault-key-storage-provider`
