---
title: "Quick start"
description: "Five steps from an empty Key Vault to an AD CS root CA that signs every certificate and CRL inside Key Vault."
---

Five steps to a standalone root CA whose key lives in a Premium vault. Every block runs verbatim in
every run of the VM test matrix (weekly and on labelled PRs; only vault name and key version
replaced). Other setups start the
same way: see [Setups](../setups/index.md).

![Quick start: 1 create the key in Key Vault, 2 grant the CA server's identity CA Key Signer on the key, 3 install the KSP and map the key name to the key URI, 4 verify with secotron-akv-ksp status, 5 build the CA on the SECOTRON provider](../diagrams/setup-quickstart.light.svg#gh-light-mode-only)
![Quick start: 1 create the key in Key Vault, 2 grant the CA server's identity CA Key Signer on the key, 3 install the KSP and map the key name to the key URI, 4 verify with secotron-akv-ksp status, 5 build the CA on the SECOTRON provider](../diagrams/setup-quickstart.dark.svg#gh-dark-mode-only)

**1. Create the key** (HSM-backed, in a Premium vault):

```bash
az keyvault key create --vault-name kv-pki --name secotron-root-ca-r1 --kty RSA-HSM --size 4096 --ops sign
```

**2. Grant access**: the CA server's managed identity gets **Key Vault Crypto User** on **that key**
(never the vault; least privilege: the [`CA Key Signer` custom role](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/roles)).

```bash
az role assignment create --role "Key Vault Crypto User" --assignee-object-id <vm-identity-principal-id> \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show -n kv-pki --query id -o tsv)/keys/secotron-root-ca-r1"
```

**3. Install** the MSI from the [releases](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/releases)
(winget and Chocolatey: see [Install](install.md)). Verify it first against `SHA256SUMS` and its
build provenance:

```shell
gh attestation verify secotron-akv-ksp-<version>-x64.msi --repo SECOTRON/azure-key-vault-key-storage-provider \
  --signer-workflow SECOTRON/azure-key-vault-key-storage-provider/.github/workflows/release.yml
```

Since v0.1.1 the MSI is Authenticode-signed:
`(Get-AuthenticodeSignature .\secotron-akv-ksp-<version>-x64.msi).Status` is `Valid`, signer
`CN=SECOTRON`.

The provider refuses a `config.json` anyone but SYSTEM and Administrators could have written. The
MSI creates the folder that way; created it yourself (or unsure)? Lock it (elevated):

```powershell
$dir = "$env:ProgramData\SECOTRON\AKV-KSP"
New-Item -ItemType Directory -Force $dir | Out-Null
icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
icacls $dir /setowner '*S-1-5-32-544' /T
```

Then map the key name to the key (elevated). [`configure`](../reference/configure.md) checks it
against Key Vault first (token, key, a test signature) and writes `config.json`:

```powershell
secotron-akv-ksp configure --key "SECOTRON Root CA R1=https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" --yes
```

Exit 5: a check failed and nothing was written (a new role assignment can take a few minutes to
apply). Without options `configure` asks its questions instead; for many servers see
[unattended setup](unattended.md). Or write the file by hand:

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

Done: every certificate and CRL the CA signs is signed inside Key Vault.

> **Note** Anything that can run code on the CA server (including Azure roles that run code on the
> VM) can sign with the CA key: treat the CA VM, its resource group and identity as **Tier 0**.
> Read the [security model](../security/security-model.md) and
> [vault checklist](../security/vault-setup.md) before production.

- **Upgrades:** `Stop-Service certsvc`, install the new MSI, `Start-Service certsvc`
  ([upgrades](../operations/upgrades.md)).
- **Naming:** the key container name is the CA name, here `<Org> <Role> CA <Generation>`
  (**SECOTRON Root CA R1**, **SECOTRON IM SSL CA X1**); see [CA naming](../concepts/ca-naming.md).
