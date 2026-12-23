---
title: "Quick start"
description: "Five steps from an empty Key Vault to an AD CS root CA that signs every certificate and CRL inside Key Vault."
---

The shortest path to a working setup: a standalone root CA whose key lives in a Premium vault.
Every block on this page runs on every VM test build, exactly as written (only the vault name and
key version replaced). Other setups, such as AD FS or an Online Responder, start the same way: see
[Setups](../setups/index.md).

![Quick start: 1 create the key in Key Vault, 2 grant the CA server's identity CA Key Signer on the key, 3 install the KSP and map the key name to the key URI, 4 verify with secotron-akv-ksp status, 5 build the CA on the SECOTRON provider](../diagrams/setup-quickstart.light.svg#gh-light-mode-only)
![Quick start: 1 create the key in Key Vault, 2 grant the CA server's identity CA Key Signer on the key, 3 install the KSP and map the key name to the key URI, 4 verify with secotron-akv-ksp status, 5 build the CA on the SECOTRON provider](../diagrams/setup-quickstart.dark.svg#gh-dark-mode-only)

**1. Create the key** (HSM-backed, in a Premium vault):

```bash
az keyvault key create --vault-name kv-pki --name secotron-root-ca-r1 --kty RSA-HSM --size 4096 --ops sign
```

**2. Give the CA server access**: its managed identity gets **Key Vault Crypto User** on **that key**
(never on the vault; for least privilege use the [`CA Key Signer` custom role](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/roles)).

```bash
az role assignment create --role "Key Vault Crypto User" --assignee-object-id <vm-identity-principal-id> \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show -n kv-pki --query id -o tsv)/keys/secotron-root-ca-r1"
```

**3. Install** the MSI from the [releases](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/releases)
(winget: `SECOTRON.AzureKeyVaultKSP`, once listed). Verify it first: compare it with `SHA256SUMS`
and check its build provenance:

```shell
gh attestation verify secotron-akv-ksp-<version>-x64.msi --repo SECOTRON/azure-key-vault-key-storage-provider \
  --signer-workflow SECOTRON/azure-key-vault-key-storage-provider/.github/workflows/release.yml
```

From v0.1.1 on the MSI is also Authenticode-signed by SECOTRON:
`(Get-AuthenticodeSignature .\secotron-akv-ksp-<version>-x64.msi).Status` is `Valid`, signer
`CN=SECOTRON`.

The MSI creates the configuration folder so that only SYSTEM and Administrators can change it; the
provider refuses a `config.json` anyone else could have written. Writing the folder yourself (or
unsure)? Lock it (elevated):

```powershell
$dir = "$env:ProgramData\SECOTRON\AKV-KSP"
New-Item -ItemType Directory -Force $dir | Out-Null
icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
icacls $dir /setowner '*S-1-5-32-544' /T
```

Then write the config:

```json
// %ProgramData%\SECOTRON\AKV-KSP\config.json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" } }
```

**4. Check** it (elevated):

```powershell
secotron-akv-ksp status     # 0 = registered and reachable by AD CS setup (it does not contact Key Vault)
```

**5. Install the CA** on the Key Vault key:

```powershell
Install-AdcsCertificationAuthority -CAType StandaloneRootCA `
  -CryptoProviderName "RSA#SECOTRON Azure Key Vault Key Storage Provider" `
  -KeyContainerName "SECOTRON Root CA R1" -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 20 -Force
```

Done. Every certificate and CRL the CA signs is now signed inside Key Vault.

> **Security.** Anything that can run code on the CA server, or Azure roles that can run code on
> the VM, can sign with the CA key: treat the CA VM, its resource group and its identity as
> **Tier 0**. Read the [security model](../security/security-model.md) and the
> [vault checklist](../security/vault-setup.md) before going to production.
>
> **Upgrades.** `Stop-Service certsvc`, install the new MSI, `Start-Service certsvc`.

> **Naming.** The key container name is the CA name AD CS shows. We use the common
> `<Org> <Role> CA <Generation>` scheme (**SECOTRON Root CA R1**, **SECOTRON IM SSL CA X1**, …);
> see [CA naming](../concepts/ca-naming.md).
