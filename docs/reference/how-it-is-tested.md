---
title: "How it is tested"
description: "Unit tests, static checks, VM tests, the Enterprise CA lab and the soak test."
---

![Test infrastructure: GitHub Actions builds, provisions with OpenTofu, uploads, runs and collects through run-command, then destroys; VM tests run on Windows Server 2019, 2022 and 2025 with Standard and Premium vaults; the quarterly Enterprise CA lab (DC VM and CA VM) runs the phases dc-promote, dc-configure, member-join, ca, dc-dnssec (DNSSEC KSK through create, RSA decryption) and adfs](../diagrams/test-infrastructure.light.svg#gh-light-mode-only)
![Test infrastructure: GitHub Actions builds, provisions with OpenTofu, uploads, runs and collects through run-command, then destroys; VM tests run on Windows Server 2019, 2022 and 2025 with Standard and Premium vaults; the quarterly Enterprise CA lab (DC VM and CA VM) runs the phases dc-promote, dc-configure, member-join, ca, dc-dnssec (DNSSEC KSK through create, RSA decryption) and adfs](../diagrams/test-infrastructure.dark.svg#gh-dark-mode-only)

- **Unit tests** (every push): the CNG function table against a fake backend, the Key Vault and
  Entra ID clients against a local mock HTTP server (retries, throttling, token refresh, errors).
- **Static checks**: rustfmt, clippy (Linux, MSVC and mingw targets), cargo-deny, CodeQL,
  PSScriptAnalyzer + Pester, ShellCheck, actionlint + zizmor, OpenTofu validate, gitleaks, MSI build.
- **VM tests** (weekly, on demand, `run-vm-tests` PR label) run the CI-built binaries: OpenTofu creates per-run Standard and
  Premium vaults with RSA / EC / HSM keys and a Windows Server VM per image (2019, 2022, 2025;
  Desktop and Core). The suite registers the provider, signs via .NET, installs a standalone root
  CA on each key (software and HSM, RSA and ECDSA), issues a certificate, publishes a CRL,
  restarts the service, renews the CA certificate with the same key and (software keys) with a
  new key, and checks every certificate and CRL against Key Vault's public key. One run also
  replaces the root by a standalone subordinate CA on a Key Vault key, signed by a throwaway
  local test root. The same run executes the quick start and troubleshooting commands from these
  docs verbatim, and the in-place migration guide (`<!-- test: -->` blocks) with its rollback.
  Then everything is destroyed. The service principal path is checked by a manual script
  (`scripts/azure/sp-test.sh`).
  A scheduled cleanup removes leftovers of crashed runs every 6 hours.
- **Enterprise CA test** (quarterly, on demand): a throwaway Active Directory forest (domain
  controller VM + CA VM). Enterprise root CA on a Key Vault key, a certificate from the
  *Machine* template, and an Online Responder signing OCSP responses with a second Key Vault
  key; *good* and *revoked* answers are verified against Key Vault's public key. The Online
  Responder runs as NETWORK SERVICE, so the test grants it read access to the configuration
  folder and lists `S-1-5-20` in `allowed_callers`. It also moves the CA exchange key to the
  Microsoft software provider (`EncryptionCSP`), renews the CA certificate with the same key and enrolls
  under the renewed certificate. Two **experimental** phases follow, reported but not yet
  blocking: a DNSSEC KSK that the provider creates for the domain controller's DNS server in a
  dedicated per-run vault (`create`, with the `KSP Key Creator` role), checked in Key Vault and
  opened by name from another process, a CNG create / sign / delete round trip and RSA
  decryption round trips (OAEP-SHA256, OAEP-SHA1, PKCS#1; the CI copy of the key creator role
  adds `keys/encrypt`/`decrypt` for it); and an
  AD FS farm whose token-signing certificate is on a fourth key, with the federation metadata
  signature verified against Key Vault's public key.
- **Soak test** (quarterly, on demand): 26 hours of .NET signatures from one long-lived process
  (every 5 minutes) and CRLs from the CA service (every 10 minutes, one service restart),
  across the ~24 h managed identity token lifetime; zero failures and no provider error events.
  Last run: 19–21 December 2026, Windows Server 2022: 313 signatures, 156 CRLs, one service
  restart, 0 failures, 0 provider warnings or errors.

![Release pipeline: a pull request passes the CI gate; merging the release PR tags and builds the release, signs the binaries and the MSI with Azure Artifact Signing, packages MSI, zip and SBOM, writes winget manifests and publishes with checksums and provenance; users verify with gh attestation verify and install with winget or the MSI](../diagrams/release-pipeline.light.svg#gh-light-mode-only)
![Release pipeline: a pull request passes the CI gate; merging the release PR tags and builds the release, signs the binaries and the MSI with Azure Artifact Signing, packages MSI, zip and SBOM, writes winget manifests and publishes with checksums and provenance; users verify with gh attestation verify and install with winget or the MSI](../diagrams/release-pipeline.dark.svg#gh-dark-mode-only)

*From a Conventional Commit pull request to a verified, immutable release.*
