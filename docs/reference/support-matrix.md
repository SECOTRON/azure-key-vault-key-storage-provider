---
title: "Support matrix"
description: "Which AD CS scenarios, vaults, key types, identities, networks and Windows versions are tested, and which need testers."
---

What is tested, and what still needs testers.

| Label | Meaning |
| --- | --- |
| ✅ tested in the VM matrix | real Azure VMs, weekly, on demand and on PRs labelled `run-vm-tests` ([how](how-it-is-tested.md)) |
| ✅ lab-tested quarterly | throwaway Enterprise CA forest |
| 🧪 lab-tested | passes in the lab, no production reports yet |
| 🧪 testers wanted | implemented and unit-tested, not yet run on real infrastructure: [try it](../testers-wanted.md) |

## AD CS and other scenarios

| Feature | Status |
| --- | --- |
| Standalone root CA (install, issue, CRL, restart), standalone subordinate CA | ✅ tested in the VM matrix |
| CA renewal, same key or [new key](../setups/adcs-ca-renewal.md#new-key) | ✅ tested in the VM matrix (new key: software keys); new HSM key: [🧪 testers wanted](../testers-wanted.md) |
| [Existing CA](../setups/adcs-migrate-existing-ca.md), exportable software key, **in place** | ✅ tested in the VM matrix; BYOK import, cross-certification: [🧪 testers wanted](../testers-wanted.md) |
| Enterprise CA, OCSP responder signing | ✅ lab-tested quarterly; production forests: [🧪 testers wanted](../testers-wanted.md) |
| [AD FS token signing](../setups/adfs-token-signing.md) | 🧪 lab-tested (one-node farm), [🧪 testers wanted](../testers-wanted.md) |
| [DNSSEC KSK](../setups/dnssec-ksk.md), created by the provider (`create`) | 🧪 lab-tested |
| [RSA decryption](../setups/rsa-decryption.md): `RSA-OAEP-256`, `RSA-OAEP`, `RSA1_5`; no OAEP label | 🧪 lab-tested (round trips); needs `decrypt` in `key_ops` and the role |
| Creating keys | ✅ opt-in per process, dedicated vault ([`create`](configuration.md#key-creation)); a create for a configured name [adopts that key](../setups/adcs-ca-renewal.md#new-key) |
| Clustered AD CS, very high signing volumes | [🧪 testers wanted](../testers-wanted.md) |
| Importing / exporting private keys | ❌ by design |
| Key agreement (ECDH) | ❌ not offered by Key Vault |
| Key archival (KRA) | ❌ not tested |

## Keys, vaults, identities, platforms

| Feature | Status |
| --- | --- |
| RSA 2048 / 4096 (PKCS#1 v1.5, SHA-256/384/512); ECDSA P-256 (software and HSM) | ✅ tested |
| RSA 3072, ECDSA P-384 with SHA-384 (software keys; HSM: same provider path) | ✅ tested |
| ECDSA P-521 | [🧪 testers wanted](../testers-wanted.md) |
| Post-quantum keys (ML-DSA) | ❌ Key Vault offers none yet ([limitations](limitations.md)) |
| Key Vault **Standard** and **Premium** | ✅ tested |
| **Managed HSM** (same API) | [🧪 testers wanted](../testers-wanted.md) |
| **Managed identity**, Azure VM, system-assigned | ✅ tested, recommended |
| User-assigned identity; **Azure Arc-enabled servers** | [🧪 testers wanted](../testers-wanted.md) |
| **Service principal** (certificate, or secret in LSA private data) | ✅ tested on an Azure VM by a manual script (`scripts/azure/sp-test.sh`), [discouraged](../concepts/authentication.md#service-principal-discouraged); on-premises: [🧪 testers wanted](../testers-wanted.md) |
| Sovereign clouds (US Government, China) | [🧪 testers wanted](../testers-wanted.md) |
| **Private endpoints**, firewalled vaults, HTTPS proxy, TLS inspection | [🧪 testers wanted](../testers-wanted.md) |
| Windows Server 2019 / 2022 / 2025 Datacenter (Azure images), Desktop Experience and Server Core | ✅ all six tested in the VM matrix |
| Standard edition, non-Azure installations | [🧪 testers wanted](../testers-wanted.md) |
| Windows Server 2016 | ❌ not supported |
| Event Log, optional Application Insights | ✅ |
| Datadog / Azure Monitor samples | samples, not tested end to end |
