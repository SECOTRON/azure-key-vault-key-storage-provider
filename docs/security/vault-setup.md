---
title: "Vault setup for a signing key"
description: "How to protect the Key Vault, the key and the role assignment behind a signing key."
---

![Vaults and roles: the CA VM identity gets CA Key Signer on each CA key in kv-pki, an application identity gets KSP Key Decryptor on a decrypt key, the DNS server identity gets KSP Key Creator on the dedicated kv-dnssec vault; the provider refuses a create vault that holds configured keys; Owner, Contributor and Virtual Machine Contributor on the CA VM are signing rights](../diagrams/vault-roles.light.svg#gh-light-mode-only)
![Vaults and roles: the CA VM identity gets CA Key Signer on each CA key in kv-pki, an application identity gets KSP Key Decryptor on a decrypt key, the DNS server identity gets KSP Key Creator on the dedicated kv-dnssec vault; the provider refuses a create vault that holds configured keys; Owner, Contributor and Virtual Machine Contributor on the CA VM are signing rights](../diagrams/vault-roles.dark.svg#gh-dark-mode-only)

*Which role on which scope, per vault and identity.*

The provider signs with whatever key the configuration names; how well that key is protected is
decided in Azure. For a CA key:

- **Vault**: Premium (HSM keys) or Managed HSM ([testers wanted](../testers-wanted.md)), **RBAC** permission model, soft delete and
  **purge protection** on, **public network access disabled** (private endpoint only), and a
  `CanNotDelete` resource lock on the vault.
- **Key**: created in Key Vault (`RSA-HSM` / `EC-HSM`), `--ops sign` only, **not exportable**
  (no release policy). Set no expiry (`exp`) shorter than the CA's life: Key Vault refuses to
  sign after `exp`, and every certificate and CRL fails from that moment. Do **not** enable
  automatic key rotation: a CA key changes only with a CA renewal with a new key (a new Key
  Vault key, see [Renewing the CA certificate](../setups/adcs-ca-renewal.md)).
- **Role**: on the key scope, never the vault or resource group. `Key Vault Crypto User` also
  allows encrypt, decrypt, wrap and unwrap; the [`CA Key Signer`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/roles) custom role
  allows only `keys/read` and `keys/sign/action`.
- **Admins**: key administrators via PIM (`Key Vault Crypto Officer`, time-bound); nobody holds a
  standing assignment.
- **Logging**: enable the vault's diagnostic settings (`AuditEvent` to Log Analytics); without
  them Key Vault keeps no audit trail. Alert on unusual signing, see
  [`samples/monitoring`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/monitoring/azure-monitor).
- **Backups** (`az keyvault key backup`) restore only into a vault in the same Azure geography
  (and, for HSM keys, the same security domain for Managed HSM).

```bash
az keyvault create -n kv-pki -g rg-pki -l westeurope --sku premium --enable-rbac-authorization true \
  --enable-purge-protection true --retention-days 90 --public-network-access Disabled
az lock create -n kv-pki-nodelete -g rg-pki --lock-type CanNotDelete \
  --resource kv-pki --resource-type Microsoft.KeyVault/vaults
# AssignableScopes in the role file: put your subscription id there first
az role definition create --role-definition samples/roles/ca-key-signer.json
```

## Vault for keys the provider creates

For software that generates its own keys ([DNSSEC](../setups/dnssec-ksk.md), the
[`create`](../reference/configuration.md#key-creation) setting), the identity needs to *create*
keys, a right that can only be granted on a whole vault. So:

- **A vault only for those keys**, one per use case, never shared with CA keys (the provider
  refuses a `create` vault that also holds configured keys). RBAC, soft delete and **purge
  protection** on, private endpoint, diagnostic settings, as above.
- **Role** on that vault: the [`KSP Key Creator`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/blob/main/samples/roles/key-creator.json)
  custom role, with only `keys/create/action`, `keys/read`, `keys/sign/action` and
  `keys/delete` (verification runs locally). No purge, backup, restore, import, update, encrypt or
  decrypt (add `keys/decrypt/action` only where created RSA keys must decrypt). Remove
  `keys/delete` to keep every created key: deleting through CNG then fails and
  changes nothing. With purge protection on, a deleted key stays recoverable for the retention
  period.
- **Cost**: Standard (software keys) only bills operations, about $0.03 per 10,000; a Premium HSM
  RSA 2048 key costs about $1 per month per key version, and every rollover adds a key. See
  [Key Vault pricing](https://azure.microsoft.com/pricing/details/key-vault/).

```bash
az keyvault create -n kv-dnssec -g rg-dns -l westeurope --sku premium --enable-rbac-authorization true \
  --enable-purge-protection true --retention-days 90 --public-network-access Disabled
# AssignableScopes in the role file: put your subscription id there first
az role definition create --role-definition samples/roles/key-creator.json
az role assignment create --role "KSP Key Creator" --assignee-object-id <identity principal id> \
  --assignee-principal-type ServicePrincipal --scope "$(az keyvault show -n kv-dnssec --query id -o tsv)"
```
