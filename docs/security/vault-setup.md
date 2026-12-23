---
title: "Vault setup for a signing key"
description: "How to protect the Key Vault, the key and the role assignment behind a signing key."
---

How well a key is protected is decided in Azure, not by the provider. Baseline for the vault, the
key and the role:

![Vaults and roles: the CA VM identity gets CA Key Signer on each CA key in kv-pki, an application identity gets KSP Key Decryptor on a decrypt key, the DNS server identity gets KSP Key Creator on the dedicated kv-dnssec vault; the provider refuses a create vault that holds configured keys; Owner, Contributor and Virtual Machine Contributor on the CA VM are signing rights](../diagrams/vault-roles.light.svg#gh-light-mode-only)
![Vaults and roles: the CA VM identity gets CA Key Signer on each CA key in kv-pki, an application identity gets KSP Key Decryptor on a decrypt key, the DNS server identity gets KSP Key Creator on the dedicated kv-dnssec vault; the provider refuses a create vault that holds configured keys; Owner, Contributor and Virtual Machine Contributor on the CA VM are signing rights](../diagrams/vault-roles.dark.svg#gh-dark-mode-only)

*Which role on which scope, per vault and identity.*

## Vault for a CA key

| | Setting |
| --- | --- |
| **Vault** | Premium or Managed HSM ([testers wanted](../testers-wanted.md)); **RBAC**; **purge protection**; **public access disabled** (private endpoint); `CanNotDelete` lock |
| **Key** | `RSA-HSM` / `EC-HSM`, `--ops sign` only, **not exportable** |
| **Expiry** | None before the CA's end of life: after `exp` every signature fails |
| **Rotation** | Off; a new CA key comes only with a [CA renewal](../setups/adcs-ca-renewal.md) |
| **Role** | On the key only: [`CA Key Signer`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/roles) (`keys/read`, `keys/sign/action`). `Key Vault Crypto User` also allows encrypt, decrypt, wrap, unwrap |
| **Admins** | `Key Vault Crypto Officer` via PIM, time-bound |
| **Logging** | `AuditEvent` → Log Analytics, or there is no audit trail; [alert samples](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/monitoring/azure-monitor) |
| **Backups** | `az keyvault key backup` restores only in the same geography (Managed HSM: same security domain) |

```bash
az keyvault create -n kv-pki -g rg-pki -l westeurope --sku premium --enable-rbac-authorization true \
  --enable-purge-protection true --retention-days 90 --public-network-access Disabled
az lock create -n kv-pki-nodelete -g rg-pki --lock-type CanNotDelete \
  --resource kv-pki --resource-type Microsoft.KeyVault/vaults
# AssignableScopes in the role file: put your subscription id there first
az role definition create --role-definition samples/roles/ca-key-signer.json
```

## Vault for keys the provider creates

For [DNSSEC](../setups/dnssec-ksk.md) and [`create`](../reference/configuration.md#key-creation).
The right to create keys exists only on a whole vault, so:

- **One dedicated vault per use case**, same baseline as above, never shared with CA keys (the
  provider refuses a `create` vault that holds configured keys).
- **Role** on that vault: [`KSP Key Creator`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/blob/main/samples/roles/key-creator.json)
  (`keys/create/action`, `keys/read`, `keys/sign/action`, `keys/delete`). Add `keys/decrypt/action`
  only where created RSA keys must decrypt.
- **Deleted keys stay recoverable**: a CNG delete is a soft delete; with purge protection on, the key
  can be recovered during the retention period and nobody can purge it early.
- **To keep every key**, remove `keys/delete`: a CNG delete then fails and changes nothing.
- **Cost**: a Premium HSM key is billed per key version, and every rollover adds one
  ([cost](../concepts/cost.md)).

```bash
az keyvault create -n kv-dnssec -g rg-dns -l westeurope --sku premium --enable-rbac-authorization true \
  --enable-purge-protection true --retention-days 90 --public-network-access Disabled
# AssignableScopes in the role file: put your subscription id there first
az role definition create --role-definition samples/roles/key-creator.json
az role assignment create --role "KSP Key Creator" --assignee-object-id <identity principal id> \
  --assignee-principal-type ServicePrincipal --scope "$(az keyvault show -n kv-dnssec --query id -o tsv)"
```
