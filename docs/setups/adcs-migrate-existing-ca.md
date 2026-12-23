---
title: "Migrate an existing CA"
description: "Move an existing AD CS CA key to Azure Key Vault in place, roll back, or roll over to a new root with cross-certification."
---

You already run an AD CS certificate authority, maybe an offline root, and want its key in Azure Key
Vault. This page explains which path fits your key, how to convert a CA **in place** (same CA, same
certificate, same name), how to go back, and how to roll over to a new root with
**cross-certification** when the old key cannot move.

> The in-place conversion below runs on every VM test build, exactly as written here (only the
> names replaced, and `--protection software` into a Standard vault, so test runs leave no
> billable HSM keys behind): `scripts/azure/migration-test.sh`. The cross-certification steps are not
> run in CI yet: [🧪 testers wanted](../testers-wanted.md).

## 🧭 Which path?

![Which path: an exportable software key gets an in-place conversion; a non-exportable software key gets a new root with cross-certification; an HSM key goes through BYOK import and in-place conversion if the vendor supports Key Vault BYOK and policy allows export, else a new root; no CA yet: the quick start](../diagrams/migration-paths.light.svg#gh-light-mode-only)
![Which path: an exportable software key gets an in-place conversion; a non-exportable software key gets a new root with cross-certification; an HSM key goes through BYOK import and in-place conversion if the vendor supports Key Vault BYOK and policy allows export, else a new root; no CA yet: the quick start](../diagrams/migration-paths.dark.svg#gh-dark-mode-only)

| Your CA key today | Path | Result |
| --- | --- | --- |
| Software key (Microsoft Software KSP or a legacy CSP), **exportable**; your CA backup contains it | [In-place conversion](#-in-place-conversion) | Same CA, same certificate; clients notice nothing |
| Software key, **not exportable** | [New root with cross-certification](#-new-root-with-cross-certification) | New key generated inside Key Vault; old root retires at its own pace |
| Key in an **HSM** | Your HSM vendor's [Key Vault BYOK](https://learn.microsoft.com/azure/key-vault/keys/hsm-protected-keys-byok) process if it supports one, then steps 4 to 7 below; otherwise the new root path | Depends on the vendor; not tested by us |
| No CA yet | [Quick start](../get-started/quickstart.md) | New CA on a Key Vault key |

> **Non-exportable keys are officially not supported.** "Not exportable" is the point of the
> flag, and neither Microsoft nor we offer a supported way around it. There are certain ways to
> get such a key out of a software key store anyway, but they work around Windows' key
> protection, so they are outside the scope of this guide and we do not describe them. If one of
> them works on your CA key, that key was never well protected, and moving it does not fix its
> past. The supported path is a new root with cross-certification.

## ⚠️ Before you start

- **History.** An imported key existed outside an HSM before. Key Vault keeps it in an HSM from
  then on (Premium, `--protection hsm`), but it can never claim *"generated in an HSM and never
  exported"*. For an internal PKI that is usually fine. A publicly trusted or eIDAS CA needs the
  new root path and a witnessed key ceremony; your auditor decides
  ([compliance notes](../security/compliance.md)).
- **Offline becomes online.** The CA server must reach Key Vault over HTTPS and needs an identity
  (managed identity on an Azure VM, [Azure Arc](../concepts/authentication.md#azure-arc-enabled-servers-testers-wanted) on premises, or a
  [service principal](../concepts/authentication.md#service-principal-discouraged)). An offline root is no longer air-gapped:
  the key sits behind Entra ID and Key Vault RBAC instead. Compensate:
  - keep the CA VM deallocated, and start it only to sign CRLs or a subordinate CA;
  - give the CA's identity *Key Vault Crypto User* on its key only, ideally through PIM;
  - restrict the vault network (private endpoint or firewall), keep purge protection on;
  - alert on Key Vault sign operations outside your CRL schedule (diagnostic logs).
- **Maintenance window.** The CA service stops for a minute or two. Plan it before the next CRL is
  due.
- **One key per CA certificate.** A CA renewed with a new key has one key per CA certificate
  (`CA\CertCount` > 1). Repeat steps 2 to 5 for each key that still signs, oldest first, or move
  only the current one and keep the older keys local until their CRLs are no longer needed.

## 🔁 In-place conversion

The CA keeps its name, certificate, database and configuration. Only the place of the private key
changes, which AD CS reads from two settings: the certificate's key provider (in the
`LocalMachine\My` store) and `CA\CSP\Provider` in the registry. This is the same procedure as
moving a CA key from software into an HSM.

![In-place conversion: before, AD CS signs with a software key on the CA's disk; after backup, export, import, configure and switch, AD CS signs through the SECOTRON KSP with the same key material in Key Vault](../diagrams/migration-in-place.light.svg#gh-light-mode-only)
![In-place conversion: before, AD CS signs with a software key on the CA's disk; after backup, export, import, configure and switch, AD CS signs through the SECOTRON KSP with the same key material in Key Vault](../diagrams/migration-in-place.dark.svg#gh-dark-mode-only)

Run the PowerShell steps elevated on the CA server, the `bash` steps on an admin workstation with
OpenSSL and the Azure CLI (or Cloud Shell). Replace `SECOTRON Root CA R1`, `kv-pki` and
`secotron-root-ca-r1` with your CA name, vault and key name.

### 1. Find the key and back up the CA

The CA certificate and the provider holding its key:

<!-- test: find-key -->
```powershell
certutil -store My "SECOTRON Root CA R1" | Select-String 'Subject:|Provider =|Key Container ='
```

`Provider = Microsoft Software Key Storage Provider` (or a CSP name) and the key container name,
usually the CA name. A full backup (database, key and registry) is your way back:

<!-- test: backup -->
```powershell
$backup = 'C:\CABackup'
$password = Read-Host -AsSecureString -Prompt 'Backup password'
Backup-CARoleService -Path $backup -Password $password
reg export 'HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' "$backup\CertSvc.reg" /y
Get-ChildItem $backup
```

`<CA name>.p12` holds the certificate and private key. If `Backup-CARoleService` says the key
cannot be exported, your key is not exportable: take the [new root path](#-new-root-with-cross-certification).

### 2. Convert the key on an admin workstation

Copy `<CA name>.p12` to a trusted workstation (ideally offline, never a file share) as `ca.p12`
and extract the private key as PKCS#8 PEM:

<!-- test: convert -->
```bash
read -rs -p 'Backup password: ' PFX_PASSWORD && export PFX_PASSWORD; echo
umask 077
openssl pkcs12 -in ca.p12 -nocerts -nodes -passin env:PFX_PASSWORD -out ca-bag.pem 2>/dev/null ||
  openssl pkcs12 -legacy -in ca.p12 -nocerts -nodes -passin env:PFX_PASSWORD -out ca-bag.pem
openssl pkey -in ca-bag.pem -out ca-key.pem && rm -f ca-bag.pem
head -1 ca-key.pem
```

The output is `-----BEGIN PRIVATE KEY-----`. (`-legacy` is for backups encrypted with RC2/3DES by
older Windows versions; OpenSSL 3 needs it to read them.)

### 3. Import the key into Key Vault

Premium vault, kept in an HSM from now on, allowed to sign and verify only, not exportable:

<!-- test: import -->
```bash
az keyvault key import --vault-name kv-pki --name secotron-root-ca-r1 \
  --pem-file ca-key.pem --protection hsm --ops sign verify --query key.kid -o tsv
shred -u ca-key.pem 2>/dev/null || rm -P ca-key.pem 2>/dev/null || rm -f ca-key.pem
```

The output is the key URI with its version; you need it in step 4. A Standard vault takes
`--protection software` instead. Importing needs *Key Vault Crypto Officer* (or *Administrator*)
on the vault, for the import only; remove it afterwards.

Give the CA server's identity *Key Vault Crypto User* on this key only (as in the
[quick start](../get-started/quickstart.md)):

<!-- test: role -->
```bash
az role assignment create --assignee-object-id "<vm-identity-principal-id>" \
  --assignee-principal-type ServicePrincipal --role "Key Vault Crypto User" \
  --scope "$(az keyvault show -n kv-pki --query id -o tsv)/keys/secotron-root-ca-r1"
```

Then destroy the PEM and every copy of `ca.p12` outside your backup, or escrow the backup offline
as your key policy demands. The backup now contains a key that also lives in Key Vault.

### 4. Install and configure the provider on the CA server

Install the provider and lock its configuration folder exactly as in quick start steps
[2 and 3](../get-started/quickstart.md). The key name in `config.json` is the **key container name**
from step 1, and the URI is the one step 3 printed, with its version:

<!-- test: config -->
```json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" } }
```

`secotron-akv-ksp status` must return 0 and show no `config.json:` error before you switch; then check
the key with `certutil -csp "SECOTRON Azure Key Vault Key Storage Provider" -key` (elevated).

### 5. Switch the CA to the provider

<!-- test: switch -->
```powershell
$ca = 'SECOTRON Root CA R1'
$ksp = 'SECOTRON Azure Key Vault Key Storage Provider'
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=$ca" |
  Sort-Object NotBefore | Select-Object -Last 1
Export-Certificate -Cert $cert -FilePath "$env:TEMP\ca.cer" | Out-Null
Stop-Service certsvc
certutil -delstore My $cert.Thumbprint          # the certificate only; the key stays
Import-Certificate -FilePath "$env:TEMP\ca.cer" -CertStoreLocation Cert:\LocalMachine\My | Out-Null
certutil -f -repairstore -csp $ksp My $cert.Thumbprint
certutil -setreg CA\CSP\Provider $ksp
Start-Service certsvc
```

`-repairstore` only rebinds a certificate that has no working key yet, hence the remove and re-add
with `Import-Certificate`, which adds it without a key binding (`certutil -addstore` would bind
the local key again), and `-f`: without it `-repairstore` stops with `CRYPT_E_EXISTS` while the
local key still exists (HSM vendors' AD CS guides use the same `-f -repairstore -csp`). It then
finds the key in the provider by its public key and checks it (*"Signature test passed"*,
*"-repairstore command completed successfully"*). If it fails, the URI in `config.json` points at
another key: fix that, run the last three `certutil` lines again, then start the service.

### 6. Verify

<!-- test: verify -->
```powershell
certutil -getreg CA\CSP\Provider
certutil -crl
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='SECOTRON-AKV-KSP'} -MaxEvents 10 |
  Format-Table TimeCreated, Id, Message -Wrap
```

The provider is the SECOTRON KSP, `certutil -crl` succeeds (the new CRL was signed in Key Vault)
and the event log shows no errors. Then issue a test certificate as you normally do. Certificates
issued before the switch stay valid: the CA certificate and key are the same.

### 7. Remove the local key (after a few days)

Keep the old local key until you trust the new setup, then delete it, so the CA can only sign
through Key Vault:

<!-- test: delete-local -->
```powershell
certutil -csp "Microsoft Software Key Storage Provider" -delkey "SECOTRON Root CA R1"
```

From then on, going back means restoring the key from your backup.

### ↩️ Rollback

As long as the local key still exists (step 7 not done), going back is the same switch in
reverse:

<!-- test: rollback -->
```powershell
$ca = 'SECOTRON Root CA R1'
$ksp = 'Microsoft Software Key Storage Provider'
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=$ca" |
  Sort-Object NotBefore | Select-Object -Last 1
Export-Certificate -Cert $cert -FilePath "$env:TEMP\ca.cer" | Out-Null
Stop-Service certsvc
certutil -delstore My $cert.Thumbprint
Import-Certificate -FilePath "$env:TEMP\ca.cer" -CertStoreLocation Cert:\LocalMachine\My | Out-Null
certutil -f -repairstore -csp $ksp My $cert.Thumbprint
certutil -setreg CA\CSP\Provider $ksp
Start-Service certsvc
```

After step 7, restore the key first: `certutil -importPFX -csp "Microsoft Software Key Storage
Provider" My "C:\CABackup\<CA name>.p12"`, then run the rollback.

## 🔁 New root with cross-certification

When the old key cannot move, or you want a key that was **generated inside Key Vault** from day
one, build a new root CA on a Key Vault key ([quick start](../get-started/quickstart.md)) and move
over gradually. Cross-certification makes that move painless.

### What a cross-certificate is

A certificate binds a name to a public key and is signed by an issuer. A root certificate signs
itself. A **cross-certificate** is a second certificate for the *new* root's name and public key,
signed by the *old* root.

![Cross-certification: the old root R1 signs a cross-certificate with the new root R2's name and key; R2 signs the issuing CA; clients build leaf, issuing CA, R2 once R2 is trusted, or leaf, issuing CA, R2 cross-certificate, R1 on every client that trusts R1](../diagrams/cross-certification.light.svg#gh-light-mode-only)
![Cross-certification: the old root R1 signs a cross-certificate with the new root R2's name and key; R2 signs the issuing CA; clients build leaf, issuing CA, R2 once R2 is trusted, or leaf, issuing CA, R2 cross-certificate, R1 on every client that trusts R1](../diagrams/cross-certification.dark.svg#gh-dark-mode-only)

A client building a chain for a certificate issued under R2 finds two ways up:

- `leaf → issuing CA → R2 (self-signed)`, which works once R2 is in the client's trusted roots;
- `leaf → issuing CA → R2 (cross-certificate) → R1`, which works on every client that already
  trusts R1.

Windows picks whichever chain ends in a trusted root, so certificates under the new root work on
day one, even on machines that have never heard of R2.

### Why use it

- **No flag day.** You do not have to put R2 in every trust store (GPO, Intune, Linux, appliances,
  partners) before issuing from it.
- **Time to distribute.** Roll R2 out to trust stores at your own pace; the cross-certificate
  bridges the gap.
- **Old root retires naturally.** Stop issuing from R1, keep publishing its CRLs until its last
  certificates expire, then decommission it. The cross-certificate's own validity should not
  outlast R1.
- **Optional reverse cross-certificate** (R2 signs R1's key): devices that only trust the new root
  can still validate old certificates.

### How, in short (not CI-tested yet)

1. Build R2 on a Key Vault key with the [quick start](../get-started/quickstart.md).
2. On R2, create a request for R2's **existing** key and name, for the old root to sign:

   ```ini
   ; cross.inf
   [NewRequest]
   Subject = "CN=SECOTRON Root CA R2"
   ProviderName = "SECOTRON Azure Key Vault Key Storage Provider"
   KeyContainer = "SECOTRON Root CA R2"
   UseExistingKeySet = TRUE
   MachineKeySet = TRUE
   RequestType = PKCS10
   [Extensions]
   2.5.29.19 = "{text}ca=1"
   ```

   `certreq -new cross.inf cross.req`
3. On R1, issue it as a CA certificate (standalone: `certreq -submit`, then approve and retrieve),
   with a validity that ends before R1 does, and with policy or name constraints if you want to
   limit what R2 can vouch for through R1.
4. Publish the cross-certificate where clients look for intermediates: Active Directory
   (`certutil -dspublish -f cross.cer CrossCA`), the *Intermediate Certification Authorities* store
   via GPO, and the AIA location of the issuing CAs.
5. Move issuance to R2, distribute R2 as a trusted root, retire R1 when its last certificates
   expire.

Report how this went for you in a [test report](../testers-wanted.md): we want to move it into the CI
suite.
