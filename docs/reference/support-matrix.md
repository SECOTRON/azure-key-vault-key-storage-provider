---
title: "Support matrix"
description: "Which AD CS scenarios, vaults, key types, identities, networks and Windows versions are tested, and which need testers."
---

**✅ tested** means it passes on real Azure infrastructure (see [how it is tested](how-it-is-tested.md)).
**🧪 lab-tested** means it passes our quarterly Enterprise CA lab (a throwaway forest), but has no
production reports yet. **🧪 testers wanted** means implemented and unit-tested, not yet validated
on real infrastructure: please [try it and tell us](../testers-wanted.md).

| Feature | Status |
| --- | --- |
| Standalone root CA (install, issue, CRL, restart) | ✅ tested in the VM matrix ² |
| CA certificate renewal with the same key, or with a [new Key Vault key](../setups/adcs-ca-renewal.md#new-key) | ✅ tested in the VM matrix ² (new key: software keys; new HSM key: [🧪 testers wanted](../testers-wanted.md)) |
| Standalone subordinate CA | ✅ tested in the VM matrix ² |
| Moving an existing CA (exportable software key) to Key Vault **in place**: [migration guide](../setups/adcs-migrate-existing-ca.md) | ✅ tested in the VM matrix ² (HSM import via BYOK, new root with cross-certification: [🧪 testers wanted](../testers-wanted.md)) |
| RSA 2048 / 4096 — PKCS#1 v1.5, SHA-256/384/512 | ✅ tested |
| RSA 3072, ECDSA P-384 / P-521 | [🧪 testers wanted](../testers-wanted.md) |
| ECDSA P-256 | ✅ tested (software and HSM) |
| Key Vault **Standard** (software) and **Premium** (HSM) | ✅ both tested |
| **Managed HSM** | [🧪 testers wanted](../testers-wanted.md) (same API, never run) |
| **Managed identity**, Azure VM, system-assigned | ✅ tested, recommended |
| Managed identity, user-assigned; **Azure Arc-enabled servers** (new) | [🧪 testers wanted](../testers-wanted.md) |
| **Service principal** (certificate, or secret in LSA private data) | ✅ tested on an Azure VM with a manual script (`scripts/azure/sp-test.sh`), [discouraged](../concepts/authentication.md#service-principal-discouraged); on-premises: [🧪 testers wanted](../testers-wanted.md) |
| Sovereign clouds (US Government, China) | [🧪 testers wanted](../testers-wanted.md) |
| **Private endpoints**, firewalled vaults, HTTPS proxy, TLS inspection | [🧪 testers wanted](../testers-wanted.md) |
| Event Log, optional Application Insights | ✅ |
| Datadog / Azure Monitor samples | samples, not tested end to end |
| Windows Server 2019 / 2022 / 2025 Datacenter (Azure images), Desktop Experience and Server Core | ✅ all six tested in the VM matrix ² |
| Standard edition, non-Azure installations | [🧪 testers wanted](../testers-wanted.md) |
| Enterprise CA, OCSP responder signing | ✅ lab-tested quarterly (throwaway forest); production forests: [🧪 testers wanted](../testers-wanted.md) |
| **AD FS token signing** ([how](../setups/adfs-token-signing.md)) | 🧪 lab-tested (one-node farm), [testers wanted](../testers-wanted.md) |
| **DNSSEC key signing key** ([how](../setups/dnssec-ksk.md)) | 🧪 lab-tested: the provider creates the KSK in a dedicated vault (`create`) |
| Clustered / failover AD CS, very high signing volumes | [🧪 testers wanted](../testers-wanted.md) |
| Windows Server 2016 | ❌ not supported |
| Creating keys | ✅ opt-in for listed processes ([`create`](configuration.md#key-creation)), in a dedicated vault; otherwise create (or [import](../setups/adcs-migrate-existing-ca.md)) keys in Key Vault itself (a create request for a configured name [adopts that key](../setups/adcs-ca-renewal.md#new-key)) |
| Importing or exporting private keys | ❌ by design |
| RSA decryption (`RSA-OAEP-256`, `RSA-OAEP`, `RSA1_5`) | 🧪 lab-tested (OAEP-SHA256, OAEP-SHA1, PKCS#1 round trips; [how](../setups/rsa-decryption.md)): through Key Vault when the key's `key_ops` and the identity's role allow `decrypt`; encryption locally. No OAEP label |
| Key agreement (ECDH) | ❌ Key Vault has no key agreement operation |
| Key archival (KRA) | ❌ not tested |

² Tested on real Azure VMs weekly, on demand and on pull requests labelled `run-vm-tests`, with the full AD CS suite, see [the test setup](how-it-is-tested.md).
Implemented but not yet validated on real infrastructure? It says **🧪 testers wanted**: please
[try it and tell us](../testers-wanted.md).
