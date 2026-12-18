# Troubleshooting

Run everything in an **elevated** PowerShell on the CA server. Start with the 60-second check.

## ⏱️ 60-second check

```powershell
secotron-akv-ksp status                    # 0 healthy · 1 not registered · 3 hidden from AD CS setup
certutil -csplist | Select-String SECOTRON # the provider is registered with CNG
certutil -csp "SECOTRON Azure Key Vault Key Storage Provider" -key   # lists the keys from config.json
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='SECOTRON-AKV-KSP'} -MaxEvents 20 |
  Format-Table TimeCreated, Id, LevelDisplayName, Message -Wrap
```

The event id tells you which section below applies ([full list](docs/TECHNICAL.md#-events-and-telemetry)).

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

`config.json` is missing or not valid JSON, the `auth` block is invalid, or the service principal
credential cannot be loaded (certificate not found, no usable private key, DPAPI secret made on
another machine). The event text says which. Validate:

```powershell
Get-Content "$env:ProgramData\SECOTRON\AKV-KSP\config.json" -Raw | ConvertFrom-Json
[Environment]::GetEnvironmentVariable('SECOTRON_AKV_CONFIG','Machine')   # override in use?
Restart-Service certsvc      # the config is read once per process
```

### Event 202 — access denied (403)

The identity lacks **Key Vault Crypto User** on the key, or the vault uses access policies
instead of RBAC (then grant the `get` and `sign` key permissions). Role assignments can take a
few minutes to apply.

```bash
az role assignment list --scope "$(az keyvault show -n <vault> --query id -o tsv)/keys/<key>" -o table
```

### Event 203 — key not found

Wrong vault host, key name or version in `config.json`, or the key/version is disabled or
deleted (soft-deleted keys can be recovered with `az keyvault key recover`).

```bash
az keyvault key show --id "<the URI from config.json>" --query "{kid:key.kid, enabled:attributes.enabled, ops:key.keyOps}"
```

`ops` must include `sign`.

### Event 204 — key not configured

Something asked for a key name that is not in `config.json`. Names are **case-sensitive** and
must equal the CA's key container name (normally the CA name, e.g. `SECOTRON Root CA R1`):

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

`Invoke-RestMethod -NoProxy` needs PowerShell 7; on Windows PowerShell 5.1 omit it.
For a **service principal**, event 300 contains the Entra ID `AADSTS…` code: `AADSTS7000215`
wrong secret, `AADSTS700027` certificate not registered on the app, `AADSTS700016` wrong
client id or tenant. Event 101 "No usable CNG private key" means the certificate has no private key, it
is a legacy CSP key, or the CA service account cannot read it
(`certlm.msc` → certificate → *All Tasks* → *Manage Private Keys*).

### Event 201 — throttled

Key Vault returned 429; the provider retried. Persistent throttling during mass issuance: see
[limits](docs/TECHNICAL.md#-key-vault-limits-retries-and-queueing). Check whether other workloads
share the vault (the limit is per vault) and consider RSA-2048/EC keys or a dedicated vault.

### Event 400 — signing failed

Follows a 200/201/202/203/300 event with the cause. On its own: a mismatch between the
algorithm AD CS asked for and the key type (for example an RSA CA configured on an EC key).

### Certificates fail to verify / "the signature is invalid"

The CA certificate must match the Key Vault key. After rotating the key in Key Vault without
renewing the CA, the CA signs with a key its certificate does not contain. Pin the key version
in `config.json` and renew the CA certificate when you move to a new version.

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

Test signing outside AD CS (.NET, Windows PowerShell 5.1 or 7):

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

Attach this to an issue (it contains no secrets; review before sharing):

```powershell
$out = "$env:TEMP\secotron-akv-ksp-support"; New-Item -ItemType Directory -Force $out | Out-Null
secotron-akv-ksp version > "$out\version.txt"; secotron-akv-ksp status > "$out\status.txt" 2>&1
certutil -csplist > "$out\csplist.txt"
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='SECOTRON-AKV-KSP'} -MaxEvents 500 |
  Select-Object TimeCreated, Id, LevelDisplayName, Message | Export-Csv "$out\events.csv" -NoTypeInformation
(Get-Content "$env:ProgramData\SECOTRON\AKV-KSP\config.json" -Raw) -replace '"client_secret_dpapi"\s*:\s*"[^"]*"', '"client_secret_dpapi":"<removed>"' |
  Set-Content "$out\config.json"
Get-ComputerInfo -Property OsName, OsVersion, OsBuildNumber > "$out\os.txt"
Compress-Archive "$out\*" "$out.zip" -Force; "Bundle: $out.zip"
```

Then open an [issue](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/issues/new/choose).
Security problems: see [SECURITY.md](SECURITY.md), not a public issue.
