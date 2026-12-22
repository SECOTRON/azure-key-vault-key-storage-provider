---
title: "Vault setup for a signing key"
description: "How to protect the Key Vault, the key and the role assignment behind a signing key."
---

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
az role definition create --role-definition samples/roles/ca-key-signer.json
```
