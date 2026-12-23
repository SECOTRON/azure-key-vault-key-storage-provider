---
title: "New AD CS root or issuing CA"
description: "Install a standalone or enterprise, root or subordinate AD CS certification authority on a Key Vault key."
---

Install a new certification authority whose signing key lives in Key Vault. The
[quick start](../get-started/quickstart.md) is the shortest version of this guide (a standalone
root CA); this page adds subordinate and enterprise CAs.

## Prerequisites

- Windows Server 2019, 2022 or 2025 with the AD CS role binaries
  (`Install-WindowsFeature ADCS-Cert-Authority`), see [requirements](../get-started/requirements.md).
- An Azure identity for the server: the VM's **system-assigned managed identity** (recommended),
  an Azure Arc-enabled server's identity, or a service principal, see
  [authentication](../concepts/authentication.md).
- A vault set up as in [vault setup](../security/vault-setup.md): Premium (HSM keys), RBAC,
  purge protection, private endpoint.
- A CA name following the [naming convention](../concepts/ca-naming.md), for example
  **SECOTRON Root CA R1** (key `secotron-root-ca-r1`) or **SECOTRON IM SSL CA X1**.
- The provider installed from the MSI ([quick start step 3](../get-started/quickstart.md)).

## Key Vault and roles

Create the key in Key Vault, with only the `sign` operation, and give the server's identity the
signing role **on that key**:

```bash
az keyvault key create --vault-name kv-pki --name secotron-root-ca-r1 --kty RSA-HSM --size 4096 --ops sign
az role assignment create --role "Key Vault Crypto User" --assignee-object-id <vm-identity-principal-id> \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show -n kv-pki --query id -o tsv)/keys/secotron-root-ca-r1"
```

Key types: RSA 2048 / 4096 and EC P-256 are tested; RSA 3072, P-384 and P-521
[need testers](../testers-wanted.md). A busy issuing CA is better off with RSA 2048 or P-256
than RSA 4096, see [Key Vault limits](../concepts/key-vault-limits.md).

## Configuration

Map the CA name (the key container name AD CS uses) to the Key Vault key, **with its version**,
in `%ProgramData%\SECOTRON\AKV-KSP\config.json`:

```json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" } }
```

Then check it: `secotron-akv-ksp status` returns 0 (registration and provider order; it does not contact Key Vault). All settings:
[configuration reference](../reference/configuration.md).

## Steps

**Standalone root CA**, as in the quick start:

```powershell
Install-AdcsCertificationAuthority -CAType StandaloneRootCA `
  -CryptoProviderName "RSA#SECOTRON Azure Key Vault Key Storage Provider" `
  -KeyContainerName "SECOTRON Root CA R1" -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 20 -Force
```

For an EC key the provider prefix is `ECDSA_P256#` (or `ECDSA_P384#`, `ECDSA_P521#`) instead of
`RSA#`.

**Standalone subordinate (issuing) CA**: setup writes a request for the parent CA instead of a
certificate. Error 398 ("installation is incomplete") is expected until you install the answer:

```powershell
Install-AdcsCertificationAuthority -CAType StandaloneSubordinateCA `
  -CryptoProviderName "RSA#SECOTRON Azure Key Vault Key Storage Provider" `
  -KeyContainerName "SECOTRON IM SSL CA X1" -HashAlgorithmName SHA256 `
  -OutputCertRequestFile C:\ca-request.req -Force
```

Have the parent CA sign `C:\ca-request.req`, then install its answer and start the CA:

```powershell
certutil -installcert C:\ca-certificate.cer
Start-Service certsvc
```

**Enterprise CA** (`-CAType EnterpriseRootCA` or `EnterpriseSubordinateCA`, run as an
Enterprise Admin). The CA exchange key (key archival, CA exchange certificate) is created by the
provider under `EncryptionCSP`. CA setup puts the CA signing provider there too, so with this
provider AD CS would ask it to create the exchange key, which it refuses with event 206 (the CA
service is not listed under `create`). Right after setup, move the exchange key to the Microsoft software provider:

```powershell
certutil -setreg ca\EncryptionCSP\Provider "Microsoft Software Key Storage Provider"
Restart-Service certsvc
certutil -CAInfo xchg              # the CA exchange certificate, signed by the Key Vault CA key
```

Enterprise CAs are lab-tested quarterly in a throwaway forest; production forests:
[testers wanted](../testers-wanted.md).

## Verify

```powershell
certutil -crl                      # publishes a CRL: one Key Vault sign call
certutil -verifykeys               # every CA certificate matches its key
```

Compare the CA certificate's public key with `az keyvault key show --id <key URI> --query key.n`,
issue a test certificate, and check the provider's events
([events](../reference/events.md)): event 100 on load, no 2xx/3xx/4xx errors.

## Rollback

Nothing is lost in Key Vault: the provider never deletes keys listed in `config.json`. To take a CA off the provider
before it has issued anything, uninstall it (`Uninstall-AdcsCertificationAuthority -Force`)
and reinstall on another provider. A CA that has issued certificates keeps its key: it cannot
move to a software key without exporting it, which Key Vault does not allow for a
non-exportable key. Plan the key's home before production use; to move an existing CA the other
way, see [migrate an existing CA](adcs-migrate-existing-ca.md).

To stop all signing **immediately** (compromise), disable the key:
`az keyvault key set-attributes --vault-name kv-pki --name secotron-root-ca-r1 --enabled false`.
