---
title: "Troubleshooting"
description: "Symptoms, event ids, debug tracing and the support bundle."
---

Run everything in an **elevated** PowerShell on the CA server. Start with the 60-second check.

## ⏱️ 60-second check

```powershell
secotron-akv-ksp status                    # 0 healthy · 1 not registered · 3 hidden from AD CS setup
certutil -csplist | Select-String SECOTRON # the provider is registered with CNG
certutil -csp "SECOTRON Azure Key Vault Key Storage Provider" -key   # lists the keys from config.json
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='SECOTRON-AKV-KSP'} -MaxEvents 20 |
  Format-Table TimeCreated, Id, LevelDisplayName, Message -Wrap
```

The event id tells you which section below applies ([full list](../reference/events.md)).

## 🩺 By symptom

### AD CS setup does not list the provider

`Install-AdcsCertificationAuthority` fails with `The parameter is incorrect. 0x80070057`, or the
Server Manager wizard does not show the provider.

AD CS setup walks the CNG provider list in order and **stops at the first provider that fails**.
On Azure VMs the built-in *Microsoft Azure Integrated HSM Key Storage Provider* fails on most VM
sizes. `secotron-akv-ksp install` registers our provider ahead of it, but another installer can
reorder the list.

```powershell
secotron-akv-ksp status      # exit 3 + names the failing provider ahead of us
secotron-akv-ksp install     # moves us back to position 1; nothing of Microsoft's is touched
```

### Event 101 — configuration error

`config.json` is missing, not valid JSON or has an invalid value (a key URI on a host other than
Key Vault / Managed HSM, a malformed tenant or client id, an unknown `authority_host`, a
`client_id` with `"source": "arc"`), **the file
or its folder can be changed by someone other than SYSTEM and Administrators**, or the service
principal credential cannot be loaded (certificate not found, no usable private key, no secret
stored with `set-secret`). The event text says which. Check:

```powershell
Get-Content "$env:ProgramData\SECOTRON\AKV-KSP\config.json" -Raw | ConvertFrom-Json
[Environment]::GetEnvironmentVariable('SECOTRON_AKV_CONFIG','Machine')   # override in use?
icacls "$env:ProgramData\SECOTRON\AKV-KSP"; icacls "$env:ProgramData\SECOTRON\AKV-KSP\config.json"
```

Owner and every entry that can write must be `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators` or
`NT SERVICE\TrustedInstaller`. To repair, run the two `icacls` lines from the
[quick start](../get-started/quickstart.md) (step 3), remove any other entry that grants
write access, then `Restart-Service certsvc` (the configuration is read once per process).

### Event 202 — access denied (403)

The identity lacks **CA Key Signer** or **Key Vault Crypto User** on the key, or the vault uses access policies
instead of RBAC (then grant the `get` and `sign` key permissions, or `decrypt` for decryption). Role assignments can take a
few minutes to apply.

```bash
az role assignment list --scope "$(az keyvault show -n <vault> --query id -o tsv)/keys/<key>" \
  --query "[].{role:roleDefinitionName, principal:principalName, type:principalType, scope:scope}" -o table
```

### Event 203 — key not found

Wrong vault host, key name or version in `config.json`, or the key/version is disabled or
deleted (soft-deleted keys can be recovered with `az keyvault key recover`).

```bash
az keyvault key show --id "<the URI from config.json>" --query "{kid:key.kid, enabled:attributes.enabled, ops:key.keyOps}"
```

`ops` must include `sign` (or `decrypt` for a decryption key).

### Event 204 — key not configured

Something asked for a key name that is not in `config.json` (the name is in the event only with
`diagnostics.audit` on). Names are **case-sensitive** and must equal the CA's key container name
(normally the CA name, e.g. `SECOTRON Root CA R1`):

```powershell
certutil -getreg CA\CommonName
```

### Event 205 — key version not pinned

A key URI in `config.json` has no version. The provider uses the version that was current when
the process first used the key, until it restarts. Pin it: append the version shown in the event
to the URI.

### Event 206 — key creation refused (CA renewal with a new key)

The provider does not generate a key for AD CS. When AD CS renews the CA certificate with a **new key** it
asks for a key named after the CA plus the index of the new CA certificate (the current
`certutil -cainfo certcount`), for example `SECOTRON Root CA R1(1)`, and that name must be in
`config.json` under `new_keys`, pointing at a key you created in Key Vault. With
`diagnostics.audit` on, the event names the exact key to add. Follow
[Renewing the CA certificate](../setups/adcs-ca-renewal.md#new-key): create the Key Vault key, grant the
CA identity the signing role on it, add it to `config.json` (keep the old entry), restart
`certsvc`, renew again. A refused create can leave `certutil -renewCert` waiting on an error dialog in a
non-interactive session: end it and renew again once `config.json` is fixed.

If AD CS says the private key *already exists* and offers to delete it, the name is listed under
`keys` instead of `new_keys`, or a renewal that failed half-way already created it: move it to
`new_keys`, or remove the stale record (`HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys`, the value
named after the key) and renew again. The provider never deletes keys listed in `config.json`.

If the event says the request *does not match* the configured key, AD CS asked for another
algorithm or size than the Key Vault key has: create a key of the requested type and size, or
renew with the same key instead.

```text
certutil -renewCert ReuseKeys       # renew with the same key: nothing to configure
```

### Event 207 — caller not allowed (NTE_PERM)

A process opened a key but runs as an identity that may not use the provider's keys: only
LocalSystem (the CA service), **elevated** members of Administrators and the SIDs in
`allowed_callers` may. The event names the caller's SID and process. A PowerShell or `certutil`
session that is not "Run as administrator" is the usual cause. For a service account that
legitimately signs, add its SID (or its group's) to `allowed_callers`. Anything else is worth
investigating.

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

`Invoke-RestMethod -NoProxy` needs PowerShell 7; on Windows PowerShell 5.1 omit it.

On an **Azure Arc-enabled server** ([testers wanted](../testers-wanted.md)) the token comes
from the Connected Machine agent instead. Check the agent and its machine variable (elevated):

```text
azcmagent show                                                       # Agent status: Connected
[Environment]::GetEnvironmentVariable('IDENTITY_ENDPOINT','Machine') # http://localhost:40342/metadata/identity/oauth2/token
Get-Service himds                                                    # Running
```

Event 300 then says which check failed: the agent is unreachable, its challenge names a file
outside `%ProgramData%\AzureConnectedMachineAgent\Tokens` (refused), or the file cannot be read
(the calling account is not SYSTEM, an administrator or a member of *Hybrid agent extension
applications*). `"source": "arc"` with a `client_id` is a configuration error (event 101):
Arc has no user-assigned identities.
For a **service principal**, event 300 contains the Entra ID `AADSTS…` code: `AADSTS7000215`
wrong secret, `AADSTS700027` certificate not registered on the app, `AADSTS700016` wrong
client id or tenant. Event 101 "No usable CNG private key" means the certificate has no private key
or it is a legacy CSP key: re-import it into the *Microsoft Software Key Storage Provider* (or the
TPM). "No client secret is stored" means `secotron-akv-ksp set-secret <client id>` has not been
run (elevated) on this server.

Each operation is given up after 45 s in total (token, retries and backoff included); AD CS then
fails that request or retries the CRL later.

### Event 201 — throttled

Key Vault returned 429; the provider retried. Persistent throttling during mass issuance: see
[limits](../concepts/key-vault-limits.md). Check whether other workloads
share the vault (the limit is per vault) and consider RSA-2048/EC keys or a dedicated vault.

### Events 209–211 — keys the provider creates

Only for processes listed under [`create`](../reference/configuration.md#key-creation).

- **209** (*KeyCreated*, *KeyDeleted*) is the audit trail: the event carries the Key Vault key id
  (`keyVaultKey`). Nothing to do.
- **210** (*KeyCreateRefused*, *KeyDeleteRefused*): the caller asked for a key type, size or
  usage its `create` entry does not allow (or an exportable key, or to replace an existing name),
  or Key Vault refused a delete because the role has no `keys/delete`. Widen `kty`, or grant
  `keys/delete` if deletes through CNG should remove keys (see
  [vault setup](../security/vault-setup.md#vault-for-keys-the-provider-creates)).
- **211** (*KeyCreateFailed*, *KeyDeleteFailed*): Key Vault refused or failed the create
  (missing `keys/create/action`, a soft-deleted key with the same name: recover or purge it in
  Key Vault), a Key Vault key of that name belongs to another CNG name or computer (never taken
  over), or the HKLM record could not be written (run the service as LocalSystem or elevated).

### Event 401 — decryption failed

Key Vault refused or failed an RSA decryption. Check that the key's `key_ops` include `decrypt`
and that the identity has `keys/decrypt/action` on the key ([RSA decryption](../setups/rsa-decryption.md)).
A wrong padding or a ciphertext for another key also ends here: Key Vault cannot tell.

### Event 900 — internal error

Includes *KeyCreationNotRecorded*: a new key was bound in Key Vault but the HKLM record failed.
Run the operation elevated or as LocalSystem. Any other 900 is a bug: please
[report it](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/issues) with the event
text and a support bundle.

### Event 400 — signing failed

Follows a 200/201/202/203/300 event with the cause. On its own: a mismatch between the
algorithm AD CS asked for and the key type (for example an RSA CA configured on an EC key).

### Certificates fail to verify / "the signature is invalid"

The CA certificate must match the Key Vault key. After rotating the key in Key Vault without
renewing the CA, the CA signs with a key its certificate does not contain. Pin the key version
in `config.json`; to change the CA key, [renew the CA certificate with a new
key](../setups/adcs-ca-renewal.md#new-key) instead of pointing the existing entry at another key or version.

```powershell
certutil -verify -urlfetch <issued.cer>
```

## 🔬 Debug tracing

Add `"verbose": true` (and optionally `"audit": true`) under `diagnostics`, restart `certsvc`,
reproduce, then **turn it off again**:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='SECOTRON-AKV-KSP'; Id=500} -MaxEvents 200 |
  Sort-Object TimeCreated | Format-Table TimeCreated, Message -Wrap
```

Event 500 traces each CNG call (open, properties, sign, enumeration) with its result.
Without touching the config, [DebugView](https://learn.microsoft.com/sysinternals/downloads/debugview)
(*Capture Global Win32*) shows every event live through `OutputDebugString`.

Test signing outside AD CS (.NET, Windows PowerShell 5.1 or 7; elevated, since only SYSTEM and
administrators may open the key). It is a real Key Vault signature and appears as a `KeySign`
entry in the vault's audit log, so tell whoever watches that log:

```powershell
$p = [Security.Cryptography.CngProvider]::new('SECOTRON Azure Key Vault Key Storage Provider')
$k = [Security.Cryptography.CngKey]::Open('SECOTRON Root CA R1', $p)
$rsa = [Security.Cryptography.RSACng]::new($k)
$sig = $rsa.SignData([byte[]](1..32), 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)
# Verify with the exported public key, independent of the provider (as any relying party does)
$pub = [Security.Cryptography.RSA]::Create(); $pub.ImportParameters($rsa.ExportParameters($false))
$pub.VerifyData([byte[]](1..32), $sig, 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)   # True
```

(For an EC key use `ECDsaCng`, `SignData($data, 'SHA256')` and verify with an `ECDsa` built from
`ExportParameters($false)`.)

## 📦 Support bundle

The bundle contains no private keys or credentials, but it does contain identifiers (server name,
vault and key names, event texts); ids, thumbprints and the telemetry connection string are
removed. Review it before sharing, and send it to [support@secotron.eu](mailto:support@secotron.eu)
rather than attaching it to a public issue if any of that is sensitive.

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

Then open an [issue](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/issues/new/choose)
(or mail it, see above).
Security problems: see [SECURITY.md](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/blob/main/SECURITY.md), not a public issue.
