---
title: "How it is tested"
description: "Unit tests, static checks, VM tests, the Enterprise CA lab and the soak test."
---

What runs, when, and against what. Results per feature: [support matrix](support-matrix.md).

| Suite | When | What |
| --- | --- | --- |
| Unit tests | Every PR and push to main | CNG functions on a fake backend; HTTP clients on a mock server |
| Static checks | Every PR and push to main | rustfmt, clippy (Linux, MSVC, mingw), cargo-deny, CodeQL, PSScriptAnalyzer + Pester, ShellCheck, actionlint + zizmor, OpenTofu validate, gitleaks, MSI build |
| VM tests | Weekly, on demand, PR label `run-vm-tests` | Windows Server 2019 / 2022 / 2025, Desktop and Core; per-run Standard and Premium vaults |
| Enterprise CA lab | Quarterly, on demand | Throwaway Active Directory forest |
| Soak test | Quarterly, on demand | 26 h, across the ~24 h managed identity token lifetime |
| Service principal | Manual: `scripts/azure/sp-test.sh` | The service principal path |

![Test infrastructure: GitHub Actions builds, provisions with OpenTofu, uploads, runs and collects through run-command, then destroys; VM tests run on Windows Server 2019, 2022 and 2025 with Standard and Premium vaults; the quarterly Enterprise CA lab (DC VM and CA VM) runs the phases dc-promote, dc-configure, member-join, ca, dc-dnssec (DNSSEC KSK through create, RSA decryption) and adfs](../diagrams/test-infrastructure.light.svg#gh-light-mode-only)
![Test infrastructure: GitHub Actions builds, provisions with OpenTofu, uploads, runs and collects through run-command, then destroys; VM tests run on Windows Server 2019, 2022 and 2025 with Standard and Premium vaults; the quarterly Enterprise CA lab (DC VM and CA VM) runs the phases dc-promote, dc-configure, member-join, ca, dc-dnssec (DNSSEC KSK through create, RSA decryption) and adfs](../diagrams/test-infrastructure.dark.svg#gh-dark-mode-only)

**VM tests**: a standalone root CA on each key (software and HSM, RSA and ECDSA) issues a
certificate and a CRL, survives a restart and is renewed (same key; new key for software keys);
every signature is checked against Key Vault's public key. Each image also creates an RSA key
through CNG in a per-run vault (`create`), signs and decrypts with it, and deletes it. One run also builds a standalone
subordinate CA and runs the quick start, troubleshooting and in-place migration guides verbatim.

**Enterprise CA lab**: an Enterprise root CA issues from the *Machine* template, and an Online
Responder signs *good* and *revoked* OCSP answers with a second key.

**Soak test**, last run 19–21 December 2026 (Windows Server 2022): 313 signatures, 156 CRLs, one
service restart, 0 failures, 0 provider warnings or errors.

<details>
<summary>Details: VM test steps, lab phases, soak test</summary>

- **VM tests**: CI-built binaries; the subordinate CA sits under a throwaway local root; the
  migration guide runs with rollback. Everything is destroyed afterwards; a cleanup removes
  leftovers every 6 hours.
- **Lab**: DC VM + CA VM. The CA exchange key moves to `EncryptionCSP`, the CA certificate is
  renewed with the same key. The Online Responder (NETWORK SERVICE) gets read access to the
  configuration folder and `S-1-5-20` in `allowed_callers`.
- **DNSSEC phase** (fails the run like the others): a DNSSEC KSK the provider creates for the
  DC's DNS server in a per-run vault (`create`, `KSP Key Creator`; the CI copy of the role adds
  `keys/encrypt`/`decrypt`), opened by name from another process; CNG create / sign / delete and
  RSA decryption round trips (OAEP-SHA256, OAEP-SHA1, PKCS#1).
- **Experimental AD FS phase** (reported, not blocking): an AD FS farm signing tokens with a
  fourth key, metadata signature checked against Key Vault.
- **Soak**: a .NET signature every 5 minutes from one process and a CRL every 10 minutes (one
  restart), 26 h; pass = no failures, no provider error events.

</details>

## Releases

![Release pipeline: a pull request passes the CI gate; merging the release PR tags and builds the release, signs the binaries and the MSI with Azure Artifact Signing, packages MSI, zip and SBOM, writes winget manifests and publishes with checksums and provenance; users verify with gh attestation verify and install with winget or the MSI](../diagrams/release-pipeline.light.svg#gh-light-mode-only)
![Release pipeline: a pull request passes the CI gate; merging the release PR tags and builds the release, signs the binaries and the MSI with Azure Artifact Signing, packages MSI, zip and SBOM, writes winget manifests and publishes with checksums and provenance; users verify with gh attestation verify and install with winget or the MSI](../diagrams/release-pipeline.dark.svg#gh-dark-mode-only)

*From a Conventional Commit pull request to a verified, immutable release.*
