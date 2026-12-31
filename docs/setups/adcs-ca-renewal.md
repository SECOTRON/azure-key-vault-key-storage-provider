---
title: "CA certificate renewal"
description: "Renew an AD CS CA certificate with the same Key Vault key, or with a new Key Vault key that the provider adopts."
---

Renew an AD CS CA certificate on the provider:

- **[Same key](#same-key):** only a new certificate; nothing changes in Key Vault.
- **[New key](#new-key):** a new Key Vault key for new certificates; the old key keeps signing CRLs
  for the old certificate until it expires.

**Status: ✅ tested** in the VM matrix, both ways, on software keys. HSM keys take the same
provider path: [🧪 testers wanted](../testers-wanted.md).

![CA renewal: with the same key (certutil -renewCert ReuseKeys) only a new certificate is issued; with a new key you 1 create the key in Key Vault, 2 grant CA Key Signer on it, 3 list it under new_keys as the CA name plus the index, 4 restart certsvc and renew, and the provider adopts it (event 208); the old key keeps signing CRLs until the old certificate expires, the new key signs everything new](../diagrams/ca-renewal.light.svg#gh-light-mode-only)
![CA renewal: with the same key (certutil -renewCert ReuseKeys) only a new certificate is issued; with a new key you 1 create the key in Key Vault, 2 grant CA Key Signer on it, 3 list it under new_keys as the CA name plus the index, 4 restart certsvc and renew, and the provider adopts it (event 208); the old key keeps signing CRLs until the old certificate expires, the new key signs everything new](../diagrams/ca-renewal.dark.svg#gh-dark-mode-only)

## Prerequisites

- A CA on the provider: [new](adcs-new-ca.md) or [migrated](adcs-migrate-existing-ca.md).
- **Enterprise CA:** renew as **Enterprise Admin**, as it publishes to AD (otherwise
  `0x80070005 ERROR_ACCESS_DENIED`).
- **Subordinate CA:** the renewal writes a request for the parent CA; install its answer with
  `certutil -installcert <file>`.
- **Same algorithm only.** A renewal cannot change the key algorithm (RSA to ECDSA, or to ML-DSA).
  AD CS may accept it, then fail to publish CRLs for the old key once the current CRL expires
  (Application log: "could not create a certificate revocation list"). The provider refuses a
  mismatch (event 206). A new algorithm means a new, parallel CA.

## Same key

Nothing changes in Key Vault or `config.json`:

```text
certutil -renewCert ReuseKeys
Restart-Service certsvc
```

Console: *All Tasks → Renew CA Certificate*, answer **No** to "generate a new public and private key pair".

## New key

1. Create a **new key** (not a new version of the current one), same type and size, named after
   the CA plus index ([CA naming](../concepts/ca-naming.md)), and grant the CA identity the signing
   role on it:

   ```text
   # role: CA Key Signer (samples/roles/ca-key-signer.json), or the built-in Key Vault Crypto User
   az keyvault key create --vault-name kv-pki --name secotron-root-ca-r1-k1 --kty RSA-HSM --size 4096 --ops sign
   az role assignment create --assignee-object-id <CA identity object id> --assignee-principal-type ServicePrincipal \
     --role "CA Key Signer" --scope "$(az keyvault show -n kv-pki --query id -o tsv)/keys/secotron-root-ca-r1-k1"
   ```

2. Add it to `config.json` under `new_keys` as `<CA name>(<n>)`, with `n` = `certutil -cainfo certcount`
   before the renewal (`1` if never renewed). Keep the old entry under `keys`:

   ```json
   { "keys":     { "SECOTRON Root CA R1":    "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" },
     "new_keys": { "SECOTRON Root CA R1(1)": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1-k1/<version>" } }
   ```

3. Restart, renew without `ReuseKeys` (console: answer **Yes** to a new key pair), restart:

   ```text
   Restart-Service certsvc
   certutil -renewCert
   Restart-Service certsvc
   ```

Event 208 (*KeyAdopted*) confirms the adoption. The entry can stay under `new_keys` or move to
`keys` at a later restart.

<details>
<summary>How adoption works</summary>

AD CS asks the provider to *create* a key named `<CA name>(<n>)`. The provider never generates
keys for AD CS: it **adopts** the `new_keys` entry, binding the request to that Key Vault key;
nothing is generated, overwritten or deleted. The entry stays invisible until then (AD CS first
checks the key does not exist). It succeeds only if the requested algorithm and size match the key
(otherwise event 206 names both). The adoption is recorded in
`HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys` (key name → key URI) so the CA finds the key later.

Do not list `certsvc.exe` or `"*"` under [`create`](../reference/configuration.md#key-creation):
a renewal would then create a fresh key instead of adopting yours.

</details>

## Verify

```text
certutil -ca.cert new-ca.cer        # the newest CA certificate: its public key is the new Key Vault key
certutil -verifykeys                # every CA certificate matches its key
certutil -CRL                       # one CRL per key: "SECOTRON Root CA R1.crl" and "SECOTRON Root CA R1(1).crl"
```

Optionally compare `az keyvault key show --id <new key URI> --query key.n` with the certificate's
public key. Publish the new CA certificate and CRL locations as before.

## Rollback

- **Before `certutil -renewCert`:** remove the `new_keys` entry, restart `certsvc`.
- **After:** AD CS cannot un-renew. Keep both keys configured and enabled.
- **Failed new-key renewal** (event 206, algorithm or size mismatch): the CA stays on its current
  certificate; fix the key or entry and renew again.
