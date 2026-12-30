---
title: "New AD CS root or issuing CA"
description: "Install a standalone or enterprise, root or subordinate AD CS certification authority on a Key Vault key."
---

A new AD CS CA (root or subordinate, standalone or enterprise) whose signing key lives in Key Vault.
For a standalone root, the [quick start](../get-started/quickstart.md) is shorter.

## Prerequisites

| Need | See |
| --- | --- |
| Windows Server 2019/2022/2025, `Install-WindowsFeature ADCS-Cert-Authority` | [requirements](../get-started/requirements.md) |
| Identity: managed identity (recommended), Arc or service principal | [authentication](../concepts/authentication.md) |
| Premium vault: RBAC, purge protection, private endpoint | [vault setup](../security/vault-setup.md) |
| CA name, e.g. **SECOTRON Root CA R1** (key `secotron-root-ca-r1`) | [naming](../concepts/ca-naming.md) |
| Provider installed | [quick start step 3](../get-started/quickstart.md) |

## Key Vault and roles

Key with only `sign`; role **on the key**:

```bash
az keyvault key create --vault-name kv-pki --name secotron-root-ca-r1 --kty RSA-HSM --size 4096 --ops sign
az role assignment create --role "Key Vault Crypto User" --assignee-object-id <vm-identity-principal-id> \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show -n kv-pki --query id -o tsv)/keys/secotron-root-ca-r1"
```

Tested: RSA 2048 / 3072 / 4096, EC P-256 / P-384 (P-521: [🧪 testers wanted](../testers-wanted.md)).
New CAs: **P-384** (with SHA-384) or **RSA 3072+**, as NSA and NIST guidance now treats RSA 2048
and P-256 as legacy. Busy issuing CA: P-384 has the same [Key Vault limit](../concepts/key-vault-limits.md)
as P-256 (2,000 HSM signatures per 10 s per vault); RSA 3072 has a quarter of it.

## Configuration

Map the CA name (the key container name) to the versioned key URI in
`%ProgramData%\SECOTRON\AKV-KSP\config.json` ([settings](../reference/configuration.md)):

```json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" } }
```

`secotron-akv-ksp status` must return 0.

## Steps

**Standalone root CA.** EC key: `ECDSA_P384#` (or `ECDSA_P256#`, `ECDSA_P521#`) instead of `RSA#`,
with `-HashAlgorithmName SHA384` for P-384.

```powershell
Install-AdcsCertificationAuthority -CAType StandaloneRootCA `
  -CryptoProviderName "RSA#SECOTRON Azure Key Vault Key Storage Provider" `
  -KeyContainerName "SECOTRON Root CA R1" -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 20 -Force
```

**Standalone subordinate CA.** Setup writes a request; error 398 ("installation is incomplete")
is expected until you install the answer.

```powershell
Install-AdcsCertificationAuthority -CAType StandaloneSubordinateCA `
  -CryptoProviderName "RSA#SECOTRON Azure Key Vault Key Storage Provider" `
  -KeyContainerName "SECOTRON IM SSL CA X1" -HashAlgorithmName SHA256 `
  -OutputCertRequestFile C:\ca-request.req -Force
```

Have the parent CA sign `C:\ca-request.req`, then:

```powershell
certutil -installcert C:\ca-certificate.cer
Start-Service certsvc
```

**Enterprise CA** (`-CAType EnterpriseRootCA` / `EnterpriseSubordinateCA`, as Enterprise Admin;
✅ lab-tested quarterly; production forests: [🧪 testers wanted](../testers-wanted.md)). Right
after setup, move the CA exchange key to the software provider:

```powershell
certutil -setreg ca\EncryptionCSP\Provider "Microsoft Software Key Storage Provider"
Restart-Service certsvc
certutil -CAInfo xchg              # the CA exchange certificate, signed by the Key Vault CA key
```

<details>
<summary>Why the exchange key move</summary>

AD CS creates the CA exchange key on the `EncryptionCSP` provider, which setup sets to the signing
provider. This provider refuses (event 206): the CA service is not listed under `create`.

</details>

## Verify

```powershell
certutil -crl                      # publishes a CRL: one Key Vault sign call
certutil -verifykeys               # every CA certificate matches its key
```

Issue a test certificate; [events](../reference/events.md): 100 on load, no 2xx/3xx/4xx.

## Rollback

- Nothing issued yet: `Uninstall-AdcsCertificationAuthority -Force`, reinstall on another provider.
- Certificates issued: the CA keeps its non-exportable Key Vault key (never deleted by the provider).

> **Note**
> Compromise: stop all signing **immediately** by disabling the key:
> `az keyvault key set-attributes --vault-name kv-pki --name secotron-root-ca-r1 --enabled false`.
