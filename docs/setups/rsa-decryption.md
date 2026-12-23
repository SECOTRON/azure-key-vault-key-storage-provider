---
title: "RSA decryption"
description: "Decrypt with an RSA key that stays in Key Vault: key operations, roles, paddings, events and a .NET round trip."
---

**Status: 🧪 lab-tested.** The Enterprise CA lab decrypts through Key Vault with .NET `RSACng`
(OAEP-SHA256, OAEP-SHA1 and PKCS#1 v1.5 round trips). Real applications (S/MIME, CMS, AD FS
token decryption): [testers wanted](../testers-wanted.md).

![RSA decryption: an application calls NCryptDecrypt with a padding; the KSP checks that the key is RSA and its key_ops include decrypt, then POSTs to Key Vault decrypt with RSA-OAEP-256, RSA-OAEP or RSA1_5 and returns the plaintext, logging event 420 with audit; encryption and verification run locally with the public key; no ECDH key agreement and no key import or export](../diagrams/rsa-decryption.light.svg#gh-light-mode-only)
![RSA decryption: an application calls NCryptDecrypt with a padding; the KSP checks that the key is RSA and its key_ops include decrypt, then POSTs to Key Vault decrypt with RSA-OAEP-256, RSA-OAEP or RSA1_5 and returns the plaintext, logging event 420 with audit; encryption and verification run locally with the public key; no ECDH key agreement and no key import or export](../diagrams/rsa-decryption.dark.svg#gh-dark-mode-only)

*Decryption runs in Key Vault; encryption and verification run locally.*

`NCryptDecrypt` on a key of this provider becomes a Key Vault `decrypt` call: the ciphertext goes
to Key Vault, the plaintext comes back, the private key stays there. `NCryptEncrypt` needs only
the public key, so it runs locally (BCrypt), with the same paddings, so Key Vault can always
decrypt what it produces. Two gates decide whether a key decrypts: the key's **`key_ops`** in Key
Vault must include `decrypt`, and the server's identity needs **`keys/decrypt/action`** on the key
(Azure RBAC). Give AD CS a sign-only role; give decryption only to the identities that need it.

| | Supported |
| --- | --- |
| Paddings | OAEP with SHA-256 (`RSA-OAEP-256`), OAEP with SHA-1 (`RSA-OAEP`), PKCS#1 v1.5 (`RSA1_5`). Microsoft recommends `RSA-OAEP-256`; the other two exist for older callers |
| OAEP label | Not supported (Key Vault has none): a request with a label is refused before any Key Vault call |
| Ciphertext | Exactly one key length (256 bytes for RSA 2048), else `NTE_INVALID_PARAMETER` |
| Key types | RSA and RSA-HSM, 2048 / 3072 / 4096. EC keys never decrypt |
| Key agreement (ECDH) | Not available: Key Vault offers no key agreement operation |

## Key Vault and roles

Create the key with the operations it needs (`decrypt` only, or `sign decrypt` for a key that
does both) and give the identity the [`KSP Key Decryptor`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/blob/main/samples/roles/key-decryptor.json)
custom role (`keys/read` + `keys/decrypt/action`) on the key; add `CA Key Signer` on the same key
if it also signs. `Key Vault Crypto User` works too but also allows signing, wrapping and
unwrapping.

```bash
az keyvault key create --vault-name kv-apps --name app-decrypt-d1 --kty RSA-HSM --size 2048 --ops decrypt
# AssignableScopes in the role file: put your subscription id there first
az role definition create --role-definition samples/roles/key-decryptor.json
az role assignment create --role "KSP Key Decryptor" --assignee-object-id <identity principal id> \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show -n kv-apps --query id -o tsv)/keys/app-decrypt-d1"
```

A key the provider [creates](../reference/configuration.md#key-creation) gets `encrypt` and
`decrypt` only when the application asks for decryption (`NCRYPT_KEY_USAGE_PROPERTY`); the
identity then also needs `keys/decrypt/action` on that vault.

## Configuration

Nothing special: list the key under `keys` like any other.

```json
{
  "keys": {
    "App Decrypt D1": "https://kv-apps.vault.azure.net/keys/app-decrypt-d1/0123456789abcdef0123456789abcdef"
  }
}
```

The key reports `NCRYPT_ALLOW_DECRYPT_FLAG` (and `NCRYPT_ALLOW_SIGNING_FLAG` if `key_ops`
include `sign`) in its key usage property.

## Verify

A round trip from an elevated PowerShell on the server:

```powershell
$p = [System.Security.Cryptography.CngProvider]::new('SECOTRON Azure Key Vault Key Storage Provider')
$key = [System.Security.Cryptography.CngKey]::Open('App Decrypt D1', $p, [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey)
$rsa = [System.Security.Cryptography.RSACng]::new($key)
$ct = $rsa.Encrypt([Text.Encoding]::UTF8.GetBytes('hello'), [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
[Text.Encoding]::UTF8.GetString($rsa.Decrypt($ct, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256))
```

It prints `hello`. With `diagnostics.audit` on, event 420 records each decryption (key name and
padding); Key Vault's `AuditEvent` log records it as `KeyDecrypt`.

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| `NTE_NOT_SUPPORTED`, "the Key Vault key does not allow decrypt" | the key's `key_ops` lack `decrypt` (`az keyvault key set-attributes --ops ...`) |
| Event 202 / 401, HTTP 403 | the identity lacks `keys/decrypt/action` on the key |
| `NTE_NOT_SUPPORTED` for an OAEP label or SHA-384/512 OAEP | Key Vault offers neither |
| Event 401 without 403 | wrong padding, or a ciphertext made for another key: Key Vault cannot tell them apart |

## Rollback

Remove the key from `config.json` (and restart the application), or remove `decrypt` from the
key's `key_ops` in Key Vault: the provider then refuses decryption locally.
