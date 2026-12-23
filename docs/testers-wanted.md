---
title: "Testers wanted"
description: "Implemented but not yet validated on real infrastructure: what we would like you to test, and how to report."
---

Some features are implemented and unit-tested, but we have not yet run them on real
infrastructure, or only in our quarterly lab (**🧪 lab-tested**). We only call something **supported** once it has passed on real servers. Until
then it is listed here. If you can try one of these, even in a lab, please tell us how it went.

**How to report:** open a
[**Test report**](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/issues/new?template=test_report.yml)
issue. A short "it worked on X" helps too. Remove secrets, tokens, tenant names and internal
host names before you paste logs.

## ✅ What is tested today

Every scenario below runs on real Azure VMs in our VM tests, weekly and on labelled pull requests, except the service principal (a manual script) ([how it is tested](reference/how-it-is-tested.md)):

| Area | Tested |
| --- | --- |
| Vaults | Key Vault **Standard** (software keys) and **Premium** (HSM keys) |
| Keys | RSA 2048 and 4096 (HSM RSA 4096 through the quick start), ECDSA P-256 (software and HSM) |
| Identity | System-assigned managed identity of an Azure VM. Service principal (certificate and LSA secret), with a manual script on an Azure VM |
| AD CS | Standalone root CA, standalone subordinate CA (signed by a test root on the same VM), CA certificate renewal with the same key and with a new key (software keys), in-place migration of an existing software-key CA with rollback ([guide](setups/adcs-migrate-existing-ca.md)) |
| OS | Windows Server 2019, 2022 and 2025 Datacenter (Azure images), Desktop Experience and Server Core: all six pass the full VM suite (matrix run 50230553657, 2026-12-18) |

## 🙋 What we would like you to test

| Scenario | Status | What we would like to know |
| --- | --- | --- |
| **Azure Arc-enabled servers** (`"source": "arc"`, on-premises or other clouds) | 🆕 implemented, unit-tested only | Does the provider get a token from the Connected Machine agent on your server, and do CA install, issuance and CRLs work? Agent version, Windows version, proxy or Arc private link in use? |
| **Managed HSM** | same REST API, never run | CA install, issuance, CRL and restart on a Managed HSM key; RBAC (local Managed HSM roles) you used; any error codes |
| **Sovereign clouds** (Azure US Government, Azure operated by 21Vianet) | host and sign-in allowlists only | Managed identity or service principal with `authority_host` (`login.microsoftonline.us`, `login.chinacloudapi.cn`, `login.partner.microsoftonline.cn`); vault and Managed HSM hosts |
| **On-premises CA with a service principal** (certificate or LSA secret) | tested on an Azure VM only | A real on-premises server, with a proxy or TLS inspection, a TPM-backed certificate, certificate rotation |
| **User-assigned managed identity** (`auth.client_id`) | unit-tested only | A VM with one or several user-assigned identities |
| **Private endpoints, firewalled vaults, HTTPS proxy, TLS inspection** | unit-tested only | Your network setup, DNS (private DNS zones / resolvers), proxy product |
| **Other Windows Server editions** | 2019 / 2022 / 2025 Datacenter (Azure images), Desktop and Core: tested | Results on Standard edition and non-Azure (on-premises, other hypervisors) installations. **2016 is not supported** (and not tested) |
| **Clustered / failover AD CS** | never run | Both nodes configured with the same key map; failover while signing; CRL publication after failover |
| **Enterprise CA in a production AD forest, OCSP at scale** | lab-tested quarterly in a throwaway forest | Enterprise CA with templates and auto-enrolment in a real forest; Online Responder with many requests |
| **AD FS token signing** ([how](setups/adfs-token-signing.md)) | 🆕 passes in the Enterprise CA lab test (one-node farm, WID, Windows Server 2022) | A real farm (Windows Server 2016 is out of scope; 2019 / 2022 / 2025), several nodes, WAP in front; sign-in volume and latency; does AD FS accept the CNG key on your version? |
| **DNSSEC key signing key** ([how](setups/dnssec-ksk.md)) | 🆕 the provider creates the KSK in a dedicated vault; passes the Enterprise CA lab test (Windows Server 2022, file-backed zone, RRSIG over DNSKEY through Key Vault) | Real zones with a DS record at the parent, KSK rollover, Windows Server 2019 / 2025, HSM keys (`RSA-HSM`) |
| **RSA decryption** (S/MIME, EFS-style, CMS, key-exchange certificates) | 🆕 passes the Enterprise CA lab test (RSACng round trips with all three paddings, Windows Server 2022) | `Unprotect-CmsMessage`, S/MIME in Outlook, any software that decrypts with a CNG key: which padding it uses, does it work through Key Vault? |
| **Key creation for other software** ([`create`](reference/configuration.md#key-creation)) | 🆕 unit-tested, DNSSEC in the lab | Certificate enrolment that generates new keys (certreq, auto-enrolment), code signing tools: which process, which names, does it work? |
| **HSM-backed key, CA renewal with a new key** | new-key renewal is tested with software keys only | Renewal with a new `RSA-HSM` / `EC-HSM` key in a Premium vault or Managed HSM |
| **Migrating an HSM-held CA key** (vendor BYOK into Key Vault, then the [in-place conversion](setups/adcs-migrate-existing-ca.md#-in-place-conversion)) | never run | Which HSM and BYOK tool, whether `certutil -repairstore` and the CA accept the imported key |
| **New root with cross-certification** ([guide](setups/adcs-migrate-existing-ca.md#-new-root-with-cross-certification)) | documented, not run in CI | The cross-certificate request on our provider (`UseExistingKeySet`), chain building on clients that trust only the old root, AD publication |
| **Other key sizes and curves** (RSA 3072, ECDSA P-384 / P-521) | unit-tested only | CA install and issuance on such a key |
| **Very high signing volumes, throttling** | retry logic unit-tested | Peak signatures per second, HTTP 429 (event 201) behaviour, impact on AD CS queues, RSA-4096 HSM keys under load |

## 📝 What to include in a report

- Provider version (`secotron-akv-ksp version`) and the output of `secotron-akv-ksp status`
- Windows Server version and edition, CA type, vault tier, key type and size, authentication
- What you did, what happened, and whether it matches the docs
- Relevant events from source `SECOTRON-AKV-KSP` (see [Troubleshooting](operations/troubleshooting.md)),
  with secrets and internal names removed

Thank you! Each report moves a scenario from this page into the
[support table](reference/support-matrix.md).
