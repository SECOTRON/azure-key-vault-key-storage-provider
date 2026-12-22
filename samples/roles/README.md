# Custom role: CA Key Signer

The built-in **Key Vault Crypto User** role lets its holder sign, but also encrypt, decrypt, wrap
and unwrap with every key in its scope. A CA identity needs only two data actions:

| Data action | Why |
| --- | --- |
| `Microsoft.KeyVault/vaults/keys/read` | the public key (and the key version to pin) |
| `Microsoft.KeyVault/vaults/keys/sign/action` | the signature |

Put your subscription id in `AssignableScopes` of [`ca-key-signer.json`](ca-key-signer.json), then:

```text
az role definition create --role-definition ca-key-signer.json
az role assignment create --role "CA Key Signer" --assignee-object-id <identity principal id> \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show -n <vault> --query id -o tsv)/keys/<key>"
```

Assign it **on the key**, never on the vault or resource group. Managed HSM uses its own local
RBAC: there, create the equivalent role with `az keyvault role definition create --hsm-name ...`
(data actions `Microsoft.KeyVault/managedHsm/keys/read/action` and
`Microsoft.KeyVault/managedHsm/keys/sign/action`) and assign it with scope `/keys/<key>`.

# Custom role: KSP Key Creator

For a vault **dedicated** to keys the provider creates (`create` in config.json, such as the
[DNSSEC KSK](https://docs.secotron.eu/ksp/setups/dnssec-ksk/)). Creating keys can only be granted
on a whole vault, so never assign it on a vault with CA keys.

| Data action | Why |
| --- | --- |
| `Microsoft.KeyVault/vaults/keys/create/action` | create the key the application asks for |
| `Microsoft.KeyVault/vaults/keys/read` | find a key an earlier attempt created; the public key |
| `Microsoft.KeyVault/vaults/keys/sign/action`, `.../verify/action` | sign with it |
| `Microsoft.KeyVault/vaults/keys/delete` | optional: when the application deletes its key, delete it in Key Vault too (soft delete). Remove it to keep every key; deletes then fail |

No purge, backup, restore, import, update, encrypt or decrypt. Turn on purge protection.

```text
az role definition create --role-definition key-creator.json
az role assignment create --role "KSP Key Creator" --assignee-object-id <identity principal id> \
  --assignee-principal-type ServicePrincipal --scope "$(az keyvault show -n <dedicated vault> --query id -o tsv)"
```
