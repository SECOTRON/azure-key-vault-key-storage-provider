---
title: "Online Responder (OCSP)"
description: "Sign OCSP responses with a Key Vault key: a manually assigned signing certificate on an existing key, for every array member."
---

Sign OCSP responses with a Key Vault key through a **manually assigned** signing certificate on an
existing key (auto-enrollment would need a new key every two weeks).

**Status: ✅ lab-tested quarterly** (*good* and *revoked* answers verified). At scale in a
production forest: [🧪 testers wanted](../testers-wanted.md).

## Prerequisites

- An Online Responder (`ADCS-Online-Cert`) fed by a CA; the provider on **every** array member.
- Key: `--ops sign`, P-384 (or RSA 3072; RSA 2048 / P-256 only for legacy clients), signing role for each responder's identity, as for a
  [CA key](adcs-new-ca.md#key-vault-and-roles). Volume: [Throughput](#throughput).

## Configuration

The responder runs as **NETWORK SERVICE**: allow `S-1-5-20` and give it read access to the folder.

```json
{ "keys": { "SECOTRON OCSP Signer O1": "https://kv-pki.vault.azure.net/keys/secotron-ocsp-signer-o1/<version>" },
  "allowed_callers": [ "S-1-5-20" ] }
```

```text
icacls "$env:ProgramData\SECOTRON\AKV-KSP" /grant "*S-1-5-20:(OI)(CI)RX"
```

## Steps

1. Duplicate the *OCSP Response Signing* template with a validity of months and enroll with `certreq`: `UseExistingKeySet = TRUE`, `ProviderName = "SECOTRON Azure Key
   Vault Key Storage Provider"`, `KeyContainer = "<name>"`, `MachineKeySet = TRUE`.
2. Revocation configuration: **Manually select a signing certificate**, on **every** array member.
   Renew the same way.

## Verify

Check a good and a revoked certificate (`certutil -url <cert>`, *OCSP*). Event 207: the
NETWORK SERVICE SID or folder access is missing.

### Throughput

Each uncached response (always, with a nonce) is one `sign` call. Busy responder: **P-384**
(2,000 HSM signatures per 10 s per vault, like P-256; RSA 3072: 500, RSA 4096: 250), its own vault or Managed HSM,
watch event 201 (throttled).

## Rollback

Assign a certificate on a software key (or re-enable auto-enrollment) on every array member;
then remove the `keys` entry.
