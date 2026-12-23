---
title: "Unattended setup"
description: "Configure the KSP without anyone at the server: Azure VM user data, an answers file, or MSI properties for Intune, GPO, winget and Chocolatey."
---

The same [`configure`](../reference/configure.md) that asks questions also takes the whole
configuration from a file or from the Azure VM, and the MSI runs it during installation. Every
path checks the keys against Key Vault before writing, as LocalSystem, with the server's identity.
So assign the role (quick start step 2) before the server installs the KSP.

Never put secrets in any of these: user data and MSI properties are readable far beyond the
server's administrators. None is needed: a managed identity has no credential, and a service
principal's secret goes into LSA with [`set-secret`](../reference/cli.md) (stdin).

## Azure VM user data

Put the configuration in the VM's user data, alone or under `secotron_akv_ksp` beside other
tools' settings. Terraform:

```hcl
user_data = base64encode(jsonencode({
  secotron_akv_ksp = {
    keys = { "SECOTRON Root CA R1" = azurerm_key_vault_key.root.id }
  }
}))
```

Bicep: `userData: base64(string({ secotron_akv_ksp: { keys: { 'SECOTRON Root CA R1': rootKey.properties.keyUriWithVersion } } }))`.

Then, on the VM (or through the MSI property below):

```powershell
secotron-akv-ksp configure --from azure-user-data --yes
```

User data can be changed on a running VM; run the command again to apply it. Custom data (set
only when the VM is created) works the same with `--from azure-custom-data`. Azure Arc servers
have neither: use an answers file.

> **Note** Any process on the VM can read user data from the metadata service, and anyone who may
> read the VM in Azure sees it. Key URIs and SIDs are not secrets; an Application Insights
> connection string is a write-only ingestion key, but leave it out if that matters to you.

## Answers file

A `config.json` anywhere (a share, the Intune package):

```json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" } }
```

```powershell
secotron-akv-ksp configure --from \\deploy\pki\akv-ksp.json --yes
```

`--from` replaces the whole configuration; options given with it (`--audit on`) apply on top.

## MSI properties

| Property | Becomes |
| --- | --- |
| `AKV_CONFIG_SOURCE` | `--from`: a file path, `azure-user-data` or `azure-custom-data` |
| `AKV_KEY_NAME`, `AKV_KEY_URI` | `--key NAME=URI` (both needed) |
| `AKV_AUTH`, `AKV_CLIENT_ID`, `AKV_SOURCE` | `--auth`, `--client-id`, `--source` |
| `AKV_VALIDATE=0` | `--no-validate` |
| `AKV_STRICT=1` | a failed check writes nothing and fails the installation. By default it is logged, the configuration is written anyway (a role assignment may still be propagating) and the installation succeeds |

Nothing runs unless one of the first six is set. Without `AKV_CONFIG_SOURCE` the values merge into
an existing `config.json`. `configure`'s output is in the MSI log (`/l*v`).

```text
msiexec /i secotron-akv-ksp-<version>-x64.msi /qn AKV_CONFIG_SOURCE=azure-user-data
msiexec /i secotron-akv-ksp-<version>-x64.msi /qn AKV_KEY_NAME="SECOTRON Root CA R1" AKV_KEY_URI=https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>
winget install --id SECOTRON.AzureKeyVaultKSP --override "/qn AKV_CONFIG_SOURCE=azure-user-data"
choco install secotron-akv-ksp --install-arguments "AKV_CONFIG_SOURCE=azure-user-data"
```

Intune (Win32 app) and GPO software installation take the same `msiexec` line. winget and
Chocolatey: once the package is listed.
