---
title: "Code signing"
description: "Authenticode signing with a Key Vault key through signtool and CNG: coming, testers wanted."
---

**Status: 🔜 coming, [testers wanted](../testers-wanted.md).** Not validated on real
infrastructure yet.

`signtool` can sign with a CNG key in any key storage provider, so a code-signing certificate on
a Key Vault key works the same way as the other setups: create the key in Key Vault, list it
under `keys` in `config.json`, enroll the certificate with `UseExistingKeySet = TRUE` on that
key (or have it issued from a request created on it), and point `signtool` at the provider and
key container. A sketch, untested:

```text
signtool sign /fd SHA256 /tr http://timestamp.example /td SHA256 /f codesign.cer `
  /csp "SECOTRON Azure Key Vault Key Storage Provider" /kc "SECOTRON Code Signing C1" app.exe
```

Each file signed (and each timestamp countersignature you request with the key) is one Key Vault
call; build pipelines that sign thousands of files should check the
[Key Vault limits](../concepts/key-vault-limits.md).

Code signing certificates from public CAs require the key in a FIPS 140-2 Level 2 (or higher)
HSM: a Premium vault HSM key qualifies, but the CA decides what evidence it accepts (key
attestation). For signing without a Windows server in the loop, Azure Artifact Signing (which
signs this provider's own releases) may fit better.

## What we would like to know

- Your signtool or build tool version, the certificate's issuer, and whether signing and
  timestamping work.
- The account the build runs as (it goes into `allowed_callers` unless it is an elevated
  administrator or SYSTEM).
