---
title: "RSA decryption"
description: "Decrypt with an RSA key that stays in Key Vault: key operations, roles, paddings, events and a .NET round trip."
---

Decrypt with an RSA key that never leaves Key Vault: `NCryptDecrypt` becomes a Key Vault
`decrypt` call; encryption runs locally.

**Status: 🧪 lab-tested** (.NET `RSACng`). S/MIME, CMS, AD FS: [🧪 testers wanted](../testers-wanted.md).

![RSA decryption: an application calls NCryptDecrypt with a padding; the KSP checks that the key is RSA and its key_ops include decrypt, then POSTs to Key Vault decrypt with RSA-OAEP-256, RSA-OAEP or RSA1_5 and returns the plaintext, logging event 420 with audit; encryption and verification run locally with the public key; no ECDH key agreement and no key import or export](../diagrams/rsa-decryption.light.svg#gh-light-mode-only)
![RSA decryption: an application calls NCryptDecrypt with a padding; the KSP checks that the key is RSA and its key_ops include decrypt, then POSTs to Key Vault decrypt with RSA-OAEP-256, RSA-OAEP or RSA1_5 and returns the plaintext, logging event 420 with audit; encryption and verification run locally with the public key; no ECDH key agreement and no key import or export](../diagrams/rsa-decryption.dark.svg#gh-dark-mode-only)

| | Supported |
| --- | --- |
| Paddings | `RSA-OAEP-256` (OAEP SHA-256, recommended), `RSA-OAEP` (OAEP SHA-1), `RSA1_5` (PKCS#1 v1.5) |
| OAEP label | No (refused locally) |
| Ciphertext | Exactly one key length (256 bytes for RSA 2048), else `NTE_INVALID_PARAMETER` |
| Key types | RSA and RSA-HSM, 2048 / 3072 / 4096; never EC |
| ECDH key agreement | No |

## Key Vault and roles

A key decrypts only if both gates allow it:

1. its **`key_ops`** include `decrypt` (`--ops decrypt`, or `sign decrypt` for both);
2. the identity has **`keys/decrypt/action`** on the key:
   [`KSP Key Decryptor`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/blob/main/samples/roles/key-decryptor.json)
   (`keys/read` + `keys/decrypt/action`), plus `CA Key Signer` if it also signs.
   `Key Vault Crypto User` works but also signs, wraps, unwraps. Keep AD CS sign-only.

```bash
az keyvault key create --vault-name kv-apps --name app-decrypt-d1 --kty RSA-HSM --size 2048 --ops decrypt
# AssignableScopes in the role file: put your subscription id there first
az role definition create --role-definition samples/roles/key-decryptor.json
az role assignment create --role "KSP Key Decryptor" --assignee-object-id <identity principal id> \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show -n kv-apps --query id -o tsv)/keys/app-decrypt-d1"
```

<details><summary>Created keys; key usage flags</summary>

A key the provider [creates](../reference/configuration.md#key-creation) gets `encrypt` and
`decrypt` only if the application requests decryption (`NCRYPT_KEY_USAGE_PROPERTY`); the
identity then needs `keys/decrypt/action` on that vault. A listed key reports
`NCRYPT_ALLOW_DECRYPT_FLAG` (plus `NCRYPT_ALLOW_SIGNING_FLAG` with `sign`).

</details>

## Configuration

List the key under `keys`:

```json
{
  "keys": {
    "App Decrypt D1": "https://kv-apps.vault.azure.net/keys/app-decrypt-d1/0123456789abcdef0123456789abcdef"
  }
}
```

## Verify

Elevated PowerShell on the server; prints `hello`:

```powershell
$p = [System.Security.Cryptography.CngProvider]::new('SECOTRON Azure Key Vault Key Storage Provider')
$key = [System.Security.Cryptography.CngKey]::Open('App Decrypt D1', $p, [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey)
$rsa = [System.Security.Cryptography.RSACng]::new($key)
$ct = $rsa.Encrypt([Text.Encoding]::UTF8.GetBytes('hello'), [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
[Text.Encoding]::UTF8.GetString($rsa.Decrypt($ct, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256))
```

Event 420 (with `diagnostics.audit`) logs each decryption; Key Vault's `AuditEvent` shows `KeyDecrypt`.

## Troubleshooting

<details><summary>Errors and causes</summary>

| Symptom | Cause |
| --- | --- |
| `NTE_NOT_SUPPORTED`, "the Key Vault key does not allow decrypt" | `key_ops` lack `decrypt` (`az keyvault key set-attributes --ops ...`) |
| Event 202 / 401, HTTP 403 | the identity lacks `keys/decrypt/action` on the key |
| `NTE_NOT_SUPPORTED` for an OAEP label or SHA-384/512 OAEP | Key Vault offers neither |
| Event 401 without 403 | wrong padding, or ciphertext for another key |

</details>

## Rollback

Remove the key from `config.json` and restart the app, or drop `decrypt` from `key_ops`.
