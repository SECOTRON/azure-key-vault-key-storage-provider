---
title: "Troubleshooting"
description: "Symptoms, event ids, debug tracing and the support bundle."
---

Find the symptom or event id, run the check, apply the fix. Run everything in an **elevated**
PowerShell on the CA server.

## ⏱️ 60-second check

```powershell
secotron-akv-ksp status                    # 0 healthy · 1 not registered · 3 hidden from AD CS setup
certutil -csplist | Select-String SECOTRON # the provider is registered with CNG
certutil -csp "SECOTRON Azure Key Vault Key Storage Provider" -key   # lists the keys from config.json
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='SECOTRON-AKV-KSP'} -MaxEvents 20 |
  Format-Table TimeCreated, Id, LevelDisplayName, Message -Wrap
```

The event id points to a section below ([all event ids](../reference/events.md)).

## 🩺 By symptom

### AD CS setup does not list the provider

Symptom: `The parameter is incorrect. 0x80070057`, or Server Manager does not show the provider.
AD CS setup stops at the first CNG provider that fails (on Azure VMs usually the *Microsoft Azure
Integrated HSM Key Storage Provider*); another installer may have moved ours down.

```powershell
secotron-akv-ksp status      # exit 3 + names the failing provider ahead of us
secotron-akv-ksp install     # moves us back to position 1; nothing of Microsoft's is touched
```

### Event 101 — configuration error

`config.json` is missing or invalid (e.g. a key URI host other than Key Vault / Managed HSM, a
malformed tenant or client id, an unknown `authority_host`), **writable by anyone but SYSTEM and
Administrators**, or the service principal credential cannot be loaded. The event text says which.

```powershell
Get-Content "$env:ProgramData\SECOTRON\AKV-KSP\config.json" -Raw | ConvertFrom-Json
[Environment]::GetEnvironmentVariable('SECOTRON_AKV_CONFIG','Machine')   # override in use?
icacls "$env:ProgramData\SECOTRON\AKV-KSP"; icacls "$env:ProgramData\SECOTRON\AKV-KSP\config.json"
```

Allowed owners and writers: `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`,
`NT SERVICE\TrustedInstaller`. Fix: rerun the `icacls` lines of
[quick start](../get-started/quickstart.md) step 3, remove other write entries,
`Restart-Service certsvc`.

### Event 202 — access denied (403)

The identity lacks **CA Key Signer** or **Key Vault Crypto User** on the key (access policies:
`get` + `sign`, or `decrypt`). New assignments take a few minutes.

```bash
az role assignment list --scope "$(az keyvault show -n <vault> --query id -o tsv)/keys/<key>" \
  --query "[].{role:roleDefinitionName, principal:principalName, type:principalType, scope:scope}" -o table
```

### Event 203 — key not found

Wrong vault, name or version in `config.json`, or the key is disabled or deleted
(`az keyvault key recover`). `ops` must include `sign` (or `decrypt`).

```bash
az keyvault key show --id "<the URI from config.json>" --query "{kid:key.kid, enabled:attributes.enabled, ops:key.keyOps}"
```

### Event 204 — key not configured

The requested name is not in `config.json` (shown with `diagnostics.audit`). Names are
**case-sensitive** and equal the CA's key container name, normally the CA name:

```powershell
certutil -getreg CA\CommonName
```

### Event 200 / 300 — Key Vault or token endpoint unreachable

```powershell
# DNS: with a private endpoint this must be a private IP (privatelink.vaultcore.azure.net)
Resolve-DnsName <vault>.vault.azure.net
Test-NetConnection <vault>.vault.azure.net -Port 443

# Managed identity (IMDS is never proxied)
Invoke-RestMethod -Headers @{Metadata='true'} -NoProxy `
  -Uri 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net' |
  Select-Object expires_on, resource

# Proxy settings the provider uses (system environment, not WinHTTP)
[Environment]::GetEnvironmentVariable('HTTPS_PROXY','Machine'); [Environment]::GetEnvironmentVariable('NO_PROXY','Machine')
```

`-NoProxy` needs PowerShell 7; omit it on 5.1. Each operation gives up after 45 s in total; AD CS
then fails the request or retries the CRL later.

<details>
<summary>Azure Arc-enabled server</summary>

Tokens come from the Connected Machine agent ([testers wanted](../testers-wanted.md)):

```text
azcmagent show                                                       # Agent status: Connected
[Environment]::GetEnvironmentVariable('IDENTITY_ENDPOINT','Machine') # http://localhost:40342/metadata/identity/oauth2/token
Get-Service himds                                                    # Running
```

Event 300 says what failed: agent unreachable, challenge file outside
`%ProgramData%\AzureConnectedMachineAgent\Tokens` (refused), or file unreadable (caller not
SYSTEM, an administrator or in *Hybrid agent extension applications*). `"source": "arc"` with a
`client_id` is event 101: Arc has no user-assigned identities.

</details>

<details>
<summary>Service principal errors</summary>

| Message | Cause |
| --- | --- |
| 300 `AADSTS7000215` | Wrong secret |
| 300 `AADSTS700027` | Certificate not registered on the app |
| 300 `AADSTS700016` | Wrong client id or tenant |
| 101 "No usable CNG private key" | No private key, or a legacy CSP key: re-import into the *Microsoft Software Key Storage Provider* (or TPM) |
| 101 "No client secret is stored" | Run `secotron-akv-ksp set-secret <client id>` (elevated) |

</details>

### Other events

| Id | Cause | Fix |
| --- | --- | --- |
| 201 | Throttled (429), retried | Per-vault limit: see [limits](../concepts/key-vault-limits.md); RSA-2048/EC or a dedicated vault |
| 205 | Key URI without version | Append the version from the event |
| 206 | CA renewal with a new key not under `new_keys` | See below |
| 207 | Caller not allowed (NTE_PERM): not LocalSystem, an **elevated** admin or in `allowed_callers`; event names SID and process | Run as administrator, or add a legitimate service account's SID to `allowed_callers`; otherwise investigate |
| 209 | Audit: [created key](../reference/configuration.md#key-creation) created or deleted, with `keyVaultKey` | None |
| 210 | Create outside the `create` entry (type, size, usage, exportable, existing name), or delete refused (no `keys/delete`) | Widen `kty`, or grant `keys/delete` ([vault setup](../security/vault-setup.md#vault-for-keys-the-provider-creates)) |
| 211 | Create/delete failed: missing `keys/create/action`, soft-deleted key of that name (recover or purge), name owned by another CNG name or computer, or HKLM record not written | Fix the role or name; run as LocalSystem or elevated |
| 400 | Signing failed; follows a 200–203/300 event. Alone: algorithm does not match the key | Match the key type |
| 401 | RSA decryption failed (also wrong padding or ciphertext) | `key_ops` with `decrypt`, `keys/decrypt/action` ([RSA decryption](../setups/rsa-decryption.md)) |
| 900 | *KeyCreationNotRecorded*: key bound, HKLM record failed. Otherwise a bug | Run elevated / LocalSystem; else [report it](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/issues) with a support bundle |

<details>
<summary>Event 206: CA renewal with a new key</summary>

AD CS asks for the CA name plus the new certificate index (current
`certutil -cainfo certcount`), e.g. `SECOTRON Root CA R1(1)`; with `diagnostics.audit` the event
names it. Create that key, grant the CA identity, add it under `new_keys` (keep the old entry),
restart `certsvc`, renew again: see [CA renewal](../setups/adcs-ca-renewal.md#new-key). End a
`certutil -renewCert` stuck on an error dialog first.

- *Private key already exists*: the name is under `keys`, or a half-failed renewal recorded it.
  Move it to `new_keys` or delete its value under `HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys`.
  Keys in `config.json` are never deleted.
- *Does not match*: AD CS wants another algorithm or size. Create a matching key, or reuse the
  current one:

```text
certutil -renewCert ReuseKeys       # renew with the same key: nothing to configure
```

</details>

### Certificates fail to verify / "the signature is invalid"

The CA certificate no longer matches the key, usually after rotating it in Key Vault. Pin the
version; change CA keys only by [renewing with a new key](../setups/adcs-ca-renewal.md#new-key).

```powershell
certutil -verify -urlfetch <issued.cer>
```

## 🔬 Debug tracing

Set `"verbose": true` (optionally `"audit": true`) under `diagnostics`, restart `certsvc`,
reproduce, read event 500, then **turn it off again**:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='SECOTRON-AKV-KSP'; Id=500} -MaxEvents 200 |
  Sort-Object TimeCreated | Format-Table TimeCreated, Message -Wrap
```

No config change: [DebugView](https://learn.microsoft.com/sysinternals/downloads/debugview)
(*Capture Global Win32*) shows every event live.

Sign outside AD CS (elevated). It is a real Key Vault `KeySign`, visible in the audit log:

```powershell
$p = [Security.Cryptography.CngProvider]::new('SECOTRON Azure Key Vault Key Storage Provider')
$k = [Security.Cryptography.CngKey]::Open('SECOTRON Root CA R1', $p)
$rsa = [Security.Cryptography.RSACng]::new($k)
$sig = $rsa.SignData([byte[]](1..32), 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)
# Verify with the exported public key, independent of the provider (as any relying party does)
$pub = [Security.Cryptography.RSA]::Create(); $pub.ImportParameters($rsa.ExportParameters($false))
$pub.VerifyData([byte[]](1..32), $sig, 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)   # True
```

EC keys: `ECDsaCng` and `SignData($data, 'SHA256')`.

## 📦 Support bundle

No keys or credentials; ids, thumbprints and connection string removed. It still names the
server, vault and keys: review it, and mail [support@secotron.eu](mailto:support@secotron.eu)
rather than a public issue if sensitive.

```powershell
$out = "$env:TEMP\secotron-akv-ksp-support"; New-Item -ItemType Directory -Force $out | Out-Null
secotron-akv-ksp version > "$out\version.txt"; secotron-akv-ksp status > "$out\status.txt" 2>&1
certutil -csplist > "$out\csplist.txt"
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='SECOTRON-AKV-KSP'} -MaxEvents 500 |
  Select-Object TimeCreated, Id, LevelDisplayName, Message | Export-Csv "$out\events.csv" -NoTypeInformation
$cfg = Get-Content "$env:ProgramData\SECOTRON\AKV-KSP\config.json" -Raw
foreach ($k in 'app_insights_connection_string', 'tenant_id', 'client_id', 'managed_identity_client_id', 'certificate_thumbprint') {
  $cfg = $cfg -replace "(`"$k`"\s*:\s*)`"[^`"]*`"", '$1"<removed>"'
}
Set-Content "$out\config.json" $cfg
Get-ComputerInfo -Property OsName, OsVersion, OsBuildNumber > "$out\os.txt"
Compress-Archive "$out\*" "$out.zip" -Force; "Bundle: $out.zip"
```

Then open an [issue](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/issues/new/choose).
Security problems: [SECURITY.md](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/blob/main/SECURITY.md).
