---
title: "Testers wanted"
description: "Implemented but not yet validated on real infrastructure: what we would like you to test, and how to report."
---

Implemented and unit-tested, but not yet run on real infrastructure, or only in our quarterly lab
(**🧪 lab-tested**). Something is **supported** only once it passed on real servers: if you can
try one, even in a lab, please tell us.

**Report:** open a
[**Test report**](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/issues/new?template=test_report.yml)
issue ("it worked on X" helps too) with:

- `secotron-akv-ksp version` and `secotron-akv-ksp status` output
- Windows Server version and edition, CA type, vault tier, key type and size, authentication
- what you did, what happened, whether it matches the docs
- relevant `SECOTRON-AKV-KSP` events ([troubleshooting](operations/troubleshooting.md)), with
  secrets, tokens, tenant and internal host names removed

Each report moves a scenario into the [support matrix](reference/support-matrix.md), which lists
what passes in the VM test matrix (weekly, on demand and on labelled PRs; e.g. all six Windows
Server 2019 / 2022 / 2025 images, Desktop and Core, matrix run 50230553657, 2026-12-18).

## 🙋 What we would like you to test

| Scenario | Status today | Tell us about |
| --- | --- | --- |
| **Azure Arc-enabled servers** (`"source": "arc"`) | 🆕 unit-tested | Token from the agent; CA install, issuance, CRLs; agent version, proxy or Arc private link |
| **Managed HSM** | same REST API, never run | CA install, issuance, CRL, restart; Managed HSM roles; error codes |
| **Sovereign clouds** (US Government, 21Vianet) | host and sign-in allowlists only | Either identity with `authority_host` (`login.microsoftonline.us`, `login.chinacloudapi.cn`, `login.partner.microsoftonline.cn`); vault and Managed HSM hosts |
| **On-premises CA with a service principal** | tested on an Azure VM only | Proxy or TLS inspection, TPM certificate, certificate rotation |
| **User-assigned managed identity** (`auth.client_id`) | unit-tested | One or several on a VM |
| **Private endpoints, firewalls, HTTPS proxy, TLS inspection** | unit-tested | Network setup, private DNS, proxy product |
| **Other Windows Server editions** | Datacenter (Azure images) tested | Standard, non-Azure installs. **2016 is not supported** |
| **Clustered / failover AD CS** | never run | Same key map on both nodes; failover while signing; CRL after failover |
| **Enterprise CA in production, OCSP at scale** | lab-tested quarterly (throwaway forest) | Templates, auto-enrolment, Online Responder under load |
| **AD FS token signing** ([how](setups/adfs-token-signing.md)) | 🆕 passes the lab test (one-node farm, WID, 2022) | Multi-node farm on 2019 / 2022 / 2025 (2016 out of scope), WAP; volume, latency |
| **DNSSEC KSK** ([how](setups/dnssec-ksk.md)) | 🆕 passes the lab test (2022, file-backed zone, KSK created by the provider) | Real zones with a parent DS record, KSK rollover, 2019 / 2025, `RSA-HSM` |
| **RSA decryption** (S/MIME, CMS, key exchange) | 🆕 passes the lab test (RSACng, all three paddings, 2022) | `Unprotect-CmsMessage`, Outlook S/MIME, other decryptors: which padding? |
| **Key creation** ([`create`](reference/configuration.md#key-creation)) | 🆕 VM tests (RSA via CNG: create, sign, decrypt, delete), DNSSEC in the lab | certreq, auto-enrolment, code signing tools: which process, which names? |
| **CA renewal with a new HSM key** | new-key renewal tested with software keys | `RSA-HSM` / `EC-HSM` in Premium or Managed HSM |
| **Migrating an HSM-held CA key** (BYOK, then [in-place](setups/adcs-migrate-existing-ca.md#-in-place-conversion)) | never run | Which HSM and BYOK tool; do `certutil -repairstore` and the CA accept the key? |
| **New root with cross-certification** ([guide](setups/adcs-migrate-existing-ca.md#-new-root-with-cross-certification)) | documented, not in CI | Request on our provider (`UseExistingKeySet`), chains on clients trusting only the old root, AD publication |
| **ECDSA P-521; RSA 3072 / P-384 HSM keys** | RSA 3072 and P-384 software keys tested in the VM matrix | P-521 CA install and issuance; `RSA-HSM` 3072, `EC-HSM` P-384 |
| **High signing volumes, throttling** | retry logic unit-tested | Peak signatures/s, HTTP 429 (event 201), AD CS queues, RSA-4096 HSM keys |

Thank you!
