---
title: "CA certificate renewal"
description: "Renew an AD CS CA certificate with the same Key Vault key, or with a new Key Vault key that the provider adopts."
---

Every CA certificate expires; AD CS renews it in place, with the same key or with a new one.
The VM matrix runs both (new key: Standard vault software keys; HSM keys take the
same path in the provider, only Key Vault differs, [testers wanted](../testers-wanted.md)), and
check that each CRL is signed by its own key and that new certificates are signed by the new key.

## Prerequisites

- A CA already running on the provider ([new CA](adcs-new-ca.md) or
  [migrated](adcs-migrate-existing-ca.md)).
- For an **Enterprise CA**: run the renewal as an **Enterprise Admin**. Renewing publishes the
  new certificate in Active Directory; as SYSTEM or a local administrator it fails with
  `0x80070005 ERROR_ACCESS_DENIED`.
- A **subordinate CA** writes a request file for its parent CA instead of signing itself;
  install the parent's answer with `certutil -installcert <file>`.

## Same key

Works out of the box. The CA keeps signing with the same Key Vault key; only a new certificate is
issued (self-signed for a root, by the parent for a subordinate). Nothing changes in Key Vault or
`config.json`.

```text
certutil -renewCert ReuseKeys
Restart-Service certsvc
```

In the Certification Authority console: *All Tasks → Renew CA Certificate*, and answer **No** to
"generate a new public and private key pair".

## New key

![CA renewal: with the same key (certutil -renewCert ReuseKeys) only a new certificate is issued; with a new key you 1 create the key in Key Vault, 2 grant CA Key Signer on it, 3 list it under new_keys as the CA name plus the index, 4 restart certsvc and renew, and the provider adopts it (event 208); the old key keeps signing CRLs until the old certificate expires, the new key signs everything new](../diagrams/ca-renewal.light.svg#gh-light-mode-only)
![CA renewal: with the same key (certutil -renewCert ReuseKeys) only a new certificate is issued; with a new key you 1 create the key in Key Vault, 2 grant CA Key Signer on it, 3 list it under new_keys as the CA name plus the index, 4 restart certsvc and renew, and the provider adopts it (event 208); the old key keeps signing CRLs until the old certificate expires, the new key signs everything new](../diagrams/ca-renewal.dark.svg#gh-dark-mode-only)

*Same key or new key: the new key is adopted, and the old key keeps signing CRLs.*

AD CS asks the provider to *create* a key named `<CA name>(<n>)`, where `n` is the index of the
CA certificate the renewal creates, i.e. the number of CA certificates the CA has so far
(`certutil -cainfo certcount`): `(1)` for a CA that was never renewed, `(2)` for one renewed once
with the same key, and so on.

This provider does not generate a key for AD CS (only processes listed under
[`create`](../reference/configuration.md#key-creation) get new keys; do not list `certsvc.exe`
or `"*"` there, or a renewal would create a fresh key instead of adopting yours): you create the key in Key Vault first and list it in
`config.json` under `new_keys` with exactly that name. AD CS first checks that the key does not
exist yet (it offers to delete it otherwise), so a `new_keys` entry stays invisible until AD CS
creates it. The provider then **adopts** it: the create request is bound to the configured Key
Vault key, nothing is generated, overwritten or deleted, and it only succeeds when the algorithm
and size AD CS asks for match the key (otherwise event 206 names both). The adoption is recorded
in `HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys` (value: key name, data: key URI), so the CA
service finds the key from then on.

Use a **new key**, not a new version of the existing key: the old key must keep signing CRLs for
the certificates issued under the old CA certificate, so both keys stay configured until that
certificate has expired. Name the new key after the CA plus the index, see
[CA naming](../concepts/ca-naming.md): `secotron-root-ca-r1-k1`.

### Key Vault and roles

Create the key, same type and size as the CA asks for (by default those of the current key), and
give the CA identity the signing role on **the new key** (as for the first key):

```text
az keyvault key create --vault-name kv-pki --name secotron-root-ca-r1-k1 --kty RSA-HSM --size 4096 --ops sign
az role assignment create --assignee-object-id <CA identity object id> --assignee-principal-type ServicePrincipal \
  --role "Key Vault Crypto User" --scope "$(az keyvault show -n kv-pki --query id -o tsv)/keys/secotron-root-ca-r1-k1"
```

### Configuration

Add it to `config.json` under `new_keys`, named after the CA plus the index, with the version,
and keep the old entry under `keys`:

```json
{ "keys":     { "SECOTRON Root CA R1":    "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" },
  "new_keys": { "SECOTRON Root CA R1(1)": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1-k1/<version>" } }
```

The index is the CA certificate count before the renewal: `certutil -cainfo certcount`
(`1` for a CA that was never renewed).

### Steps

Restart the CA service so it reads the new configuration, then renew without `ReuseKeys` (in the
console: answer **Yes** to a new key pair):

```text
Restart-Service certsvc
certutil -renewCert
Restart-Service certsvc
```

Event 208 (*KeyAdopted*) records that the create request was bound to the Key Vault key. The
entry can stay under `new_keys` (or move to `keys` at a later restart: same effect).

## Verify

```text
certutil -ca.cert new-ca.cer        # the newest CA certificate: its public key is the new Key Vault key
certutil -verifykeys                # every CA certificate matches its key
certutil -CRL                       # one CRL per key: "SECOTRON Root CA R1.crl" and "SECOTRON Root CA R1(1).crl"
```

Compare `az keyvault key show --id <new key URI> --query key.n` with the certificate's public
key, and publish the new CA certificate and CRL locations as you did for the first ones.

## Rollback

Before running `certutil -renewCert`, remove the `new_keys` entry and restart `certsvc`:
nothing has changed yet. After a renewal the new CA certificate exists and clients may already
have it; AD CS cannot un-renew. Keep both keys configured and enabled: the old key still signs
the CRLs for certificates issued under the old CA certificate. A failed new-key renewal (event
206: algorithm or size mismatch) leaves the CA on its current certificate; fix the key or the
entry and renew again.
