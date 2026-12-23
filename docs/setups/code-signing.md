---
title: "Code signing"
description: "Authenticode signing with a Key Vault key through signtool and CNG: coming, testers wanted."
---

Authenticode-sign with a Key Vault key: `signtool` signs with a CNG key in any key storage
provider.

**Status: 🔜 coming, [testers wanted](../testers-wanted.md).** Not validated on real
infrastructure yet.

1. Create the key in Key Vault and list it under `keys` in `config.json`.
2. Enroll the code-signing certificate with `UseExistingKeySet = TRUE` on that key (or have it
   issued from a request created on it).
3. Point `signtool` at the provider and key container (sketch, untested):

```text
signtool sign /fd SHA256 /tr http://timestamp.example /td SHA256 /f codesign.cer `
  /csp "SECOTRON Azure Key Vault Key Storage Provider" /kc "SECOTRON Code Signing C1" app.exe
```

- **Volume:** each signed file (and each timestamp countersignature you request with the key) is
  one Key Vault call; pipelines signing thousands of files should check the
  [Key Vault limits](../concepts/key-vault-limits.md).
- **Public CAs** require the key in a FIPS 140-2 Level 2 (or higher) HSM: a Premium vault HSM key
  qualifies, but the CA decides what evidence it accepts (key attestation).
- **No Windows server in the loop?** Azure Artifact Signing (which signs this provider's own
  releases) may fit better.

## What we would like to know

- Your signtool or build tool version, the certificate's issuer, and whether signing and
  timestamping work.
- The build account (it goes into `allowed_callers` unless it is an elevated administrator or
  SYSTEM).
