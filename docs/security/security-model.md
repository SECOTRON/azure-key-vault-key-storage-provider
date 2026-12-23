---
title: "Security model"
description: "What the provider protects, and what it does not."
---

**What the provider does**

- **Signing and RSA decryption, as the key allows.** What a key may do follows its Key Vault
  `key_ops` (`sign`, `decrypt`), and whether the identity may do it is Azure RBAC's decision
  (`keys/sign/action`, `keys/decrypt/action`): give AD CS a sign-only role. Decryption runs in Key
  Vault (`RSA-OAEP-256`, `RSA-OAEP`, `RSA1_5`); encryption and verification run locally with the
  public key. Key agreement (ECDH) is not available: Key Vault has no such operation. No import
  or export of Key Vault keys. Unnamed
  `CreatePersistedKey` returns a template object (CertEnroll probes with it) that can never be
  finalised. A named `CreatePersistedKey` for a name listed in `config.json` (`keys` or
  `new_keys`) *adopts* that existing Key Vault key: same caller check as opening it; finalising
  only succeeds when the requested algorithm and length match; it is idempotent and
  `NCRYPT_OVERWRITE_KEY_FLAG` changes nothing, as nothing is ever generated or replaced; a
  `new_keys` adoption is recorded in HKLM (writable by SYSTEM and administrators only).
  `DeleteKey` never deletes a configured key.

  ![RSA decryption: an application calls NCryptDecrypt with a padding; the KSP checks that the key is RSA and its key_ops include decrypt, then POSTs to Key Vault decrypt with RSA-OAEP-256, RSA-OAEP or RSA1_5 and returns the plaintext, logging event 420 with audit; encryption and verification run locally with the public key; no ECDH key agreement and no key import or export](../diagrams/rsa-decryption.light.svg#gh-light-mode-only)
  ![RSA decryption: an application calls NCryptDecrypt with a padding; the KSP checks that the key is RSA and its key_ops include decrypt, then POSTs to Key Vault decrypt with RSA-OAEP-256, RSA-OAEP or RSA1_5 and returns the plaintext, logging event 420 with audit; encryption and verification run locally with the public key; no ECDH key agreement and no key import or export](../diagrams/rsa-decryption.dark.svg#gh-dark-mode-only)

  *RSA decryption through Key Vault.*
- **Key creation is opt-in.** Any other name is refused (event 206), unless the process is listed
  under [`create`](../reference/configuration.md#key-creation): then finalising creates a
  non-exportable key in that entry's dedicated vault (signing, plus RSA decryption only when the caller asks for it) and records it in HKLM. Nothing
  existing is replaced or taken over. Deleting such a key deletes it in Key Vault (soft delete)
  only if the identity's role allows it; any allowed caller may delete it, not only its creator. The real boundary is Azure RBAC: give the identity the
  `KSP Key Creator` role on a vault that holds nothing else, see
  [vault setup](vault-setup.md#vault-for-keys-the-provider-creates).
- **Who may open a key.** `OpenKey` checks the caller's token (the thread's impersonation token,
  else the process token): LocalSystem, **elevated** members of Administrators and the SIDs in
  `allowed_callers` are allowed; everyone else gets `NTE_PERM` and event 207. Listing the provider
  and its key names stays open, as certificate enrollment needs it.
- **Protected configuration.** Only a configuration that just SYSTEM and administrators can change
  is used, and its path comes from machine settings only (see
  [Configuration reference](../reference/configuration.md)). Key URIs, sign-in and telemetry hosts
  are checked against allowlists, so a token is only ever sent to Key Vault / Managed HSM or
  Entra ID of an Azure cloud.
- Signature **verification** (`NCryptVerifySignature`, e.g. .NET `VerifyData`, `certutil
  -verifykeys`) runs locally with BCrypt and the public key; it never calls Key Vault.
- With a managed identity the provider holds no secret; a service principal secret lives in LSA
  private data, never in a file.
- Supply chain: SHA-pinned GitHub Actions, `cargo-deny` (licences, advisories), CodeQL, gitleaks,
  SBOM (SPDX) and build-provenance attestations on every release (`gh attestation verify`),
  immutable releases, statically linked C runtime.
- **Code signing.** From v0.1.1 on, the DLL, the EXE and the MSI are Authenticode-signed by
  **SECOTRON** (`CN=SECOTRON, O=SECOTRON, C=BE`, issued by Microsoft ID Verified CS EOC CA,
  RFC 3161 timestamp) through Azure Artifact Signing, from the release workflow with GitHub
  OIDC; no signing key exists outside Microsoft's HSMs. v0.1.0 is not signed.
- **Application control (App Control for Business / WDAC, AppLocker).** A **publisher** rule on
  `CN=SECOTRON` covers every signed release. Keep a **file hash** rule as a fallback
  (`secotron_akv_ksp.dll` in `System32`, `secotron-akv-ksp.exe` in
  `%ProgramFiles%\SECOTRON\AKV-KSP`; it changes with every release): if the signing certificate
  were ever revoked, a publisher-only policy stops `certsvc` from loading the provider and the CA
  stops signing. See Microsoft's
  [file rule levels](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create).

**What it does not protect against**

The provider's caller check keeps other users and services on the CA server away from the key
*through the provider*. It is not a boundary against code that runs on the server with enough
rights, or against people who control the VM in Azure:

- **Any process on the CA server can ask IMDS for the managed identity's token** and call Key
  Vault directly, without the provider. Restrict IMDS to SYSTEM: the Azure
  [Metadata Security Protocol](https://learn.microsoft.com/azure/virtual-machines/metadata-security-protocol/overview)
  (Guest Proxy Agent) with an allowlist, or at least a Windows Firewall rule, for example:

  ```text
  New-NetFirewallRule -DisplayName "IMDS: SYSTEM only" -Direction Outbound -Action Block `
    -Protocol TCP -RemoteAddress 169.254.169.254 -LocalUser "O:LSD:(D;;CC;;;S-1-5-18)(A;;CC;;;S-1-1-0)"
  ```

  (Blocks everyone, with SYSTEM as the exception; the Azure guest agent runs as SYSTEM and keeps
  working. Other agents that use IMDS, such as monitoring agents running as another account, need
  their own exception: test before rolling out.)
- **Azure roles that can run code on the VM are signing rights**: Owner, Contributor and Virtual
  Machine Contributor (Run Command, extensions, disk access), and anyone who can attach a
  user-assigned identity with the signing role to another resource. Treat the **CA VM, its
  resource group, its identity and the vault as Tier 0**: same admins and controls as your
  domain controllers, and a system-assigned identity. Do not co-host Web Enrollment, CES/CEP or
  other services on the CA server.
- **Stolen tokens** stay valid for up to ~24 hours (managed identity tokens are long-lived).
  Disable public network access on the vault so they are useless off the virtual network.
- **Revocation is not instant.** Removing a role assignment takes effect within minutes, and
  tokens already issued keep working until they expire. To stop signing **immediately**, disable
  the key (`az keyvault key set-attributes --enabled false`).
- An administrator of the CA server can sign while they control it, exactly like with a network
  HSM. They cannot take the key with them.
