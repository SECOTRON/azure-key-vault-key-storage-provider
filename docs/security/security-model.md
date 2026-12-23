---
title: "Security model"
description: "What the provider protects, and what it does not."
---

What the provider enforces on the server, and what you must protect yourself in Azure and on the VM.

## What the provider does

| Area | Behaviour |
| --- | --- |
| **Operations** | Sign, and RSA-decrypt (`RSA-OAEP-256`, `RSA-OAEP`, `RSA1_5`) when the key's `key_ops` allow; Azure RBAC decides (`keys/sign/action`, `keys/decrypt/action`): give AD CS a sign-only role. Encryption and verification (`NCryptVerifySignature`, `certutil -verifykeys`) run locally with the public key. No ECDH, no key import or export |
| **Who may open a key** | LocalSystem, **elevated** Administrators and `allowed_callers` SIDs (caller's token). Others: `NTE_PERM`, event 207. Listing keys stays open (enrollment needs it) |
| **Key creation** | Opt-in via [`create`](../reference/configuration.md#key-creation), else unknown names are refused (event 206). Created keys are non-exportable, recorded in HKLM; nothing existing is replaced. Real boundary: `KSP Key Creator` on a [dedicated vault](vault-setup.md#vault-for-keys-the-provider-creates) |
| **Deletion** | Never deletes a configured key. A created key is soft-deleted only if the role allows, by any allowed caller |
| **Configuration** | Used only if just SYSTEM and administrators can change it ([reference](../reference/configuration.md)). Key, sign-in and telemetry hosts are allowlisted: a token only ever goes to Key Vault / Managed HSM or Entra ID of an Azure cloud |
| **Secrets** | Managed identity: none. Service principal secret: LSA private data, never a file |

![RSA decryption: an application calls NCryptDecrypt with a padding; the KSP checks that the key is RSA and its key_ops include decrypt, then POSTs to Key Vault decrypt with RSA-OAEP-256, RSA-OAEP or RSA1_5 and returns the plaintext, logging event 420 with audit; encryption and verification run locally with the public key; no ECDH key agreement and no key import or export](../diagrams/rsa-decryption.light.svg#gh-light-mode-only)
![RSA decryption: an application calls NCryptDecrypt with a padding; the KSP checks that the key is RSA and its key_ops include decrypt, then POSTs to Key Vault decrypt with RSA-OAEP-256, RSA-OAEP or RSA1_5 and returns the plaintext, logging event 420 with audit; encryption and verification run locally with the public key; no ECDH key agreement and no key import or export](../diagrams/rsa-decryption.dark.svg#gh-dark-mode-only)

*RSA decryption through Key Vault.*

<details>
<summary>Supply chain and code signing</summary>

SHA-pinned Actions, `cargo-deny`, CodeQL, gitleaks, SBOM (SPDX), build-provenance attestations
(`gh attestation verify`), immutable releases, static C runtime. From v0.1.1, DLL, EXE and MSI are
Authenticode-signed by `CN=SECOTRON, O=SECOTRON, C=BE` (Microsoft ID Verified CS EOC CA, RFC 3161
timestamp) via Azure Artifact Signing with GitHub OIDC; no signing key outside Microsoft's HSMs.
v0.1.0 is unsigned.

</details>

<details>
<summary>CreatePersistedKey for configured names (adoption)</summary>

Unnamed: a template object (CertEnroll probes with it) that can never be finalised. Named in
`keys` or `new_keys`: *adopts* that key (same caller check as opening). Finalising succeeds only if
algorithm and length match; idempotent (`NCRYPT_OVERWRITE_KEY_FLAG` changes nothing). A `new_keys`
adoption is recorded in HKLM (writable by SYSTEM and administrators only).

</details>

<details>
<summary>Application control (App Control for Business / WDAC, AppLocker)</summary>

A **publisher** rule on `CN=SECOTRON` covers every signed release. Keep a **file hash** rule as
fallback (`secotron_akv_ksp.dll` in `System32`, `secotron-akv-ksp.exe` in
`%ProgramFiles%\SECOTRON\AKV-KSP`; changes every release): if the signing certificate were revoked,
a publisher-only policy would stop the CA signing.
See [file rule levels](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create).

</details>

## What it does not protect against

The caller check guards the key *through the provider* only, not against admins of the server or of
the VM in Azure.

| Risk | Mitigation |
| --- | --- |
| Any process on the server can get the identity's token from IMDS and call Key Vault directly | Restrict IMDS to SYSTEM: [Metadata Security Protocol](https://learn.microsoft.com/azure/virtual-machines/metadata-security-protocol/overview) allowlist, or at least the firewall rule below |
| Azure roles that run code on the VM sign too: Owner, Contributor, Virtual Machine Contributor (Run Command, extensions, disks), or attaching a user-assigned identity | **CA VM, resource group, identity and vault are Tier 0**; system-assigned identity; no other services (Web Enrollment, CES/CEP) on the CA server |
| Stolen tokens stay valid up to ~24 hours | Disable public network access on the vault |
| Role removal takes minutes | Stop signing **now**: `az keyvault key set-attributes --enabled false` |
| A CA server admin can sign while in control (as with a network HSM) | They cannot take the key with them |

```text
New-NetFirewallRule -DisplayName "IMDS: SYSTEM only" -Direction Outbound -Action Block `
  -Protocol TCP -RemoteAddress 169.254.169.254 -LocalUser "O:LSD:(D;;CC;;;S-1-5-18)(A;;CC;;;S-1-1-0)"
```

The guest agent (SYSTEM) keeps working; agents using IMDS under another account need an exception:
test first.
