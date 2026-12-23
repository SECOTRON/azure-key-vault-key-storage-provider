---
title: "Compliance"
description: "Standard vs Premium vs Managed HSM, and mapping to ISO 27001, NIS2, CIS, CSA CCM, CA/B Forum, PCI DSS and NIST."
---

Which Key Vault tier fits which CA, and how provider plus Key Vault map to common controls.

> **Note** Not legal or audit advice: your auditor decides. Microsoft states **FIPS 140-3 Level 3**
> for HSM keys (Premium, Managed HSM: [About keys](https://learn.microsoft.com/azure/key-vault/keys/about-keys));
> confirm the current certificate in the [Service Trust Portal](https://servicetrust.microsoft.com/).

## 🏷️ Which vault tier for which CA?

![Key Vault tiers: Standard (software, FIPS 140 Level 1, cents per year), Premium (multi-tenant HSM, Level 3, about $12 to $60 per key per year, recommended for production CAs) and Managed HSM (single-tenant HSM pool, Level 3, your security domain, about $28k per pool); publicly trusted or exclusive HSM control leads to Managed HSM, other production CAs to Premium, the rest to Standard](../diagrams/vault-tiers.light.svg#gh-light-mode-only)
![Key Vault tiers: Standard (software, FIPS 140 Level 1, cents per year), Premium (multi-tenant HSM, Level 3, about $12 to $60 per key per year, recommended for production CAs) and Managed HSM (single-tenant HSM pool, Level 3, your security domain, about $28k per pool); publicly trusted or exclusive HSM control leads to Managed HSM, other production CAs to Premium, the rest to Standard](../diagrams/vault-tiers.dark.svg#gh-dark-mode-only)


| | **Standard** ✅ | **Premium** ✅ | **Managed HSM** 🧪 testers wanted |
| --- | --- | --- | --- |
| Key protection | Software | **HSM** (`RSA-HSM` / `EC-HSM`) | **HSM**, single-tenant pool |
| FIPS 140 | Level 1 | **140-3 Level 3** | **140-3 Level 3** |
| HSM security domain | Microsoft | Microsoft (multi-tenant) | **You** (security domain + quorum) |
| Cost per CA key / year | cents | ≈ $12–$60 | ≈ $28k per pool |
| Fits | Lab, test, low-assurance CAs | **Most enterprise PKIs** | Regulated CAs, sovereignty; **may** fit public issuing CAs (ask your auditor) |

✅ tested in the VM matrix; Managed HSM uses the same keys API ([testers wanted](../testers-wanted.md)).

- Production CAs: **Premium HSM key** at minimum; Managed HSM adds *exclusive HSM control*.
- **Create CA keys non-exportable**: no `--exportable`, no Secure Key Release policy (it lets the
  key leave the HSM).
- **Air-gapped roots** (expected for publicly trusted roots by the CA/B Forum) cannot depend on a
  cloud API: keep them on an offline HSM.

## 🗺️ Framework mapping

![Compliance map: ISO 27001, NIS2, CIS, CSA CCM, CA/B Forum, ETSI EN 319 411, PCI DSS v4.0.1 and NIST controls by capability (key protection, access control, authentication, logging, backup, supply chain), each marked met, helps, or check the tier](../diagrams/compliance-map.light.svg#gh-light-mode-only)
![Compliance map: ISO 27001, NIS2, CIS, CSA CCM, CA/B Forum, ETSI EN 319 411, PCI DSS v4.0.1 and NIST controls by capability (key protection, access control, authentication, logging, backup, supply chain), each marked met, helps, or check the tier](../diagrams/compliance-map.dark.svg#gh-dark-mode-only)


✅ provider + Key Vault help you meet it · 🟡 helps, your process completes it · ⚠️ check the tier

| | Capability | Evidence |
| --- | --- | --- |
| **K** | Key protection | Generated in the HSM, non-exportable, single purpose; inventory in Key Vault |
| **A** | Access control | RBAC on the key: CA identity *CA Key Signer* (or *Key Vault Crypto User*); key admins *Crypto Officer* via PIM + MFA, separate from CA admins |
| **I** | Authentication | Managed identity: no stored credential. Service principal: certificate with non-exportable / TPM key (✅) or secret in LSA private data (🟡) |
| **L** | Logging | Key Vault `AuditEvent` per signature (off-host), Event Log ids, alert samples |
| **R** | Revocation, continuity | Disabling the key stops signing at once; purge protection; backup within the geography; CA DR = rebuild the server, same key; rotation = [renewal](../setups/adcs-ca-renewal.md) or a new generation (R1 → R2) |
| **S** | Supply chain | Signed, attested, immutable releases; SBOM; pinned dependencies; open source; CodeQL, cargo-deny, secret scanning ([details](security-model.md)) |

Control by control (letters = the evidence above):

<details>
<summary>ISO/IEC 27001:2022 (Annex A) / ISO 27002</summary>

| Control | Via | |
| --- | --- | --- |
| A.8.24 Use of cryptography | K | ✅ |
| A.5.15 / A.8.2 / A.8.3 Access control, privileged access | A | ✅ |
| A.5.17 Authentication information | I | ✅ / 🟡 |
| A.8.15 Logging, A.8.16 Monitoring | L | ✅ |
| A.8.13 Backup | R | 🟡 enable purge protection |
| A.5.23 Cloud services | Key Vault SLA, region, Microsoft's ISO 27001/27017/27018 | 🟡 |
| A.8.32 Change management | S | 🟡 |

</details>

<details>
<summary>NIS2 (Directive (EU) 2022/2555) Article 21(2), national transpositions, DORA</summary>

| Measure | Via | |
| --- | --- | --- |
| (h) Cryptography policies | K, documented key ownership | ✅ |
| (i) Access control, asset management | A, K (inventory) | ✅ |
| (j) MFA / secured authentication | I; PIM + MFA for key admins | 🟡 |
| (b) Incident handling | L (forensics), R (disable the key) | ✅ |
| (c) Business continuity | R | 🟡 |
| (d) Supply chain, (e) secure development | S | ✅ |

Transpositions (e.g. Belgium's CyberFundamentals) map onto the same measures. **DORA**: Art. 9 and
the cryptographic controls of the RTS on ICT risk management (Delegated Regulation (EU) 2024/1774,
Art. 6-7) are **supported by** the same evidence; your key management policy completes it.

</details>

<details>
<summary>CIS Controls and Benchmarks, CSA Cloud Controls Matrix v4</summary>

| CIS benchmark / control | Via | |
| --- | --- | --- |
| Controls v8 — 3.11 data at rest; 3.10 in transit | K; TLS 1.2+ to Key Vault | ✅ |
| Controls v8 — 5 & 6 Account / access control | A | ✅ |
| Controls v8 — 8 Audit log management | L | ✅ |
| Azure Foundations Benchmark — Key Vault | RBAC, logging, purge protection, private endpoint, key expiry: all compatible | 🟡 configure |
| Windows Server Benchmark | No weakened setting (no inbound ports, no services) | ✅ |

| CSA CCM v4 domain / control | Via | |
| --- | --- | --- |
| CEK-03 data encryption, CEK-10 key generation, CEK-11 key purpose, CEK-12 rotation, CEK-13/14 revocation and destruction, CEK-21 inventory | K, R | ✅ |
| IAM-04 separation of duties, IAM-05 least privilege, IAM-16 authorisation | A | ✅ |
| LOG-03, LOG-08, LOG-10 encryption monitoring | L | ✅ |
| STA Supply chain transparency | S; shared responsibility below | 🟡 |

</details>

### PKI-specific

| Standard | Requirement | |
| --- | --- | --- |
| **CA/B Forum Baseline Requirements** §6.2.7 (public TLS CAs) | **FIPS 140 Level 3** or CC EAL 4+; witnessed ceremony (§6.1.1.1); offline roots | ⚠️ Managed HSM may fit an issuing CA (ask your auditor); ceremony is yours |
| **ETSI EN 319 411-1** (eIDAS, non-qualified) | **FIPS 140 Level 3** or **CC EAL 4+** | ⚠️ Premium or Managed HSM; ask your auditor |
| **ETSI EN 319 411-2** (eIDAS, qualified) | **EN 419 221-5** (or equivalent CC profile) | ⚠️ confirm the HSM's certification with Microsoft |
| **WebTrust for CAs** | Key generation, storage, usage, audit trail | 🟡 K + L + your ceremony |
| **NIST SP 800-57 / SP 800-53** SC-12, SC-13 | Key management, FIPS-validated cryptography | ✅ (⚠️ Level 3 needs Premium/Managed HSM) |
| **PCI DSS v4.0.1** 3.6 / 3.7 (CA key in cardholder-data scope) | Key procedures, secure cryptographic devices, split responsibilities | 🟡 HSM tier + your procedures |

## 🤝 Shared responsibility

| You | Microsoft | This provider |
| --- | --- | --- |
| Vault tier, RBAC, purge protection, network isolation, key ceremony, CP/CPS, monitoring, Tier 0 CA server and VM | HSM operation, FIPS validation, availability, physical security | Never exports or caches private keys, no tokens on disk; only configured or created keys, allowed callers; refuses an unprotected config; logs every failure |

## ✅ Hardening checklist for audits

Why and how: [vault setup](vault-setup.md), [security model](security-model.md).

- [ ] Premium vault (or Managed HSM, [testers wanted](../testers-wanted.md)); `RSA-HSM` / `EC-HSM` key, non-exportable; **purge protection**; `CanNotDelete` lock
- [ ] RBAC; system-assigned CA identity with *CA Key Signer* (or *Key Vault Crypto User*) on **the key** only
- [ ] No key expiry before the CA's end of life; no automatic rotation
- [ ] CA VM, resource group and identity are Tier 0; IMDS restricted to SYSTEM; no other roles on the CA server
- [ ] Key admins via PIM + MFA; no standing *Crypto Officer*
- [ ] Private endpoint, public network access disabled
- [ ] `AuditEvent` → Log Analytics / SIEM; misuse-detection alerts
- [ ] Event ids 101/202/203/205/207/211/300/400/401/900 alerted ([samples](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/monitoring))
- [ ] `config.json` folder owned by Administrators, writable only by SYSTEM and Administrators
- [ ] Key version pinned in `config.json`; CA names with generations (`R1`, `X1`, …)
- [ ] Release verified: `SHA256SUMS` and `gh attestation verify` ([quick start](../get-started/quickstart.md))
