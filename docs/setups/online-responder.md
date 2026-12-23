---
title: "Online Responder (OCSP)"
description: "Sign OCSP responses with a Key Vault key: a manually assigned signing certificate on an existing key, for every array member."
---

The default OCSP setup auto-enrolls a signing certificate from the *OCSP Response Signing*
template every two weeks, with a **new key** each time, which this provider does not create
unless the process is listed under [`create`](../reference/configuration.md#key-creation); prefer a
manually assigned certificate on an existing key.
Use a manually assigned certificate on an existing Key Vault key instead. Lab-tested quarterly
in the Enterprise CA test (*good* and *revoked* answers verified against Key Vault's public key);
OCSP at scale in a production forest: [testers wanted](../testers-wanted.md).

## Prerequisites

- An Online Responder (`ADCS-Online-Cert`) and a CA that publishes to it.
- The provider installed on **every** array member.
- A plan for volume: one OCSP response is one Key Vault `sign` call (see below).

## Key Vault and roles

Create the key (`--ops sign`; RSA 2048 or P-256 for a busy responder) and give each responder
server's identity the signing role on that key, as for a [CA key](adcs-new-ca.md#key-vault-and-roles).

## Configuration

List the key under `keys`, for example `"SECOTRON OCSP Signer O1"`. The Online Responder runs as
**NETWORK SERVICE**, so add `S-1-5-20` to `allowed_callers` and give NETWORK SERVICE read access
to the configuration folder:

```json
{ "keys": { "SECOTRON OCSP Signer O1": "https://kv-pki.vault.azure.net/keys/secotron-ocsp-signer-o1/<version>" },
  "allowed_callers": [ "S-1-5-20" ] }
```

```text
icacls "$env:ProgramData\SECOTRON\AKV-KSP" /grant "*S-1-5-20:(OI)(CI)RX"
```

## Steps

1. Duplicate the *OCSP Response Signing* template with a longer validity (months, not two weeks)
   and enroll with `certreq` and `UseExistingKeySet = TRUE`, `ProviderName = "SECOTRON Azure Key
   Vault Key Storage Provider"`, `KeyContainer = "<name>"`, `MachineKeySet = TRUE`.
2. In the revocation configuration choose **Manually select a signing certificate** and assign
   it, on **every** array member. Renew it before it expires with the same steps.

## Verify

Request status for a good and a revoked certificate (`certutil -url <cert>`, *OCSP*), and verify
the response signature against the signing certificate. The provider's events show no 207
(caller not allowed): if they do, the NETWORK SERVICE SID or folder access is missing.

**Throughput.** One OCSP response is one Key Vault `sign` call, except responses the responder
serves from its cache. Requests with a nonce are signed every time. For a busy responder (TLS
inspection, many clients) use **RSA 2048 or P-256** (2,000 HSM signatures per 10 s per vault)
rather than RSA 4096 (250), keep the OCSP key in its own vault, or use Managed HSM. Watch event
201 (throttled).

## Rollback

Enroll a signing certificate on a software key (or re-enable auto-enrollment from the default
template) and assign it in the revocation configuration on every array member. The Key Vault key
stays; remove its `keys` entry once nothing uses it.
