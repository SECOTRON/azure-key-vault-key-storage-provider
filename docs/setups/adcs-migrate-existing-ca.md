---
title: "Migrate an existing CA"
description: "Move an existing AD CS CA key to Azure Key Vault in place, roll back, or roll over to a new root with cross-certification."
---

Move the key of an existing AD CS CA into Azure Key Vault: in place when it is exportable,
otherwise via a new root with cross-certification.

> The in-place conversion runs verbatim in every run of the VM test matrix (weekly and on
> labelled PRs; Standard vault, `--protection software`). Cross-certification:
> [🧪 testers wanted](../testers-wanted.md).

## 🧭 Which path?

![Which path: an exportable software key gets an in-place conversion; a non-exportable software key gets a new root with cross-certification; an HSM key goes through BYOK import and in-place conversion if the vendor supports Key Vault BYOK and policy allows export, else a new root; no CA yet: the quick start](../diagrams/migration-paths.light.svg#gh-light-mode-only)
![Which path: an exportable software key gets an in-place conversion; a non-exportable software key gets a new root with cross-certification; an HSM key goes through BYOK import and in-place conversion if the vendor supports Key Vault BYOK and policy allows export, else a new root; no CA yet: the quick start](../diagrams/migration-paths.dark.svg#gh-dark-mode-only)

| Your CA key today | Path | Result |
| --- | --- | --- |
| Software key (KSP or legacy CSP), **exportable** | [In-place conversion](#-in-place-conversion) | Same CA and certificate |
| Software key, **not exportable** | [New root with cross-certification](#-new-root-with-cross-certification) | Key generated in Key Vault |
| Key in an **HSM** | Vendor's [Key Vault BYOK](https://learn.microsoft.com/azure/key-vault/keys/hsm-protected-keys-byok), then steps 4 to 7; else new root | Not tested by us |
| No CA yet | [Quick start](../get-started/quickstart.md) | New CA on a Key Vault key |

> **Note** Extracting a non-exportable key is unsupported; take the new root path.

## ⚠️ Before you start

- **Window:** the CA service stops for a minute or two; finish before the next CRL is due.
- **Key history:** an imported key never counts as *"generated in an HSM"*. Publicly trusted or
  eIDAS CA: new root path with a witnessed ceremony ([compliance](../security/compliance.md)).
- **Offline becomes online:** HTTPS to Key Vault and an [identity](../concepts/authentication.md).

<details>
<summary>Compensating controls for a formerly offline root</summary>

- Keep the CA VM deallocated; start it only to sign CRLs or a subordinate CA.
- *Key Vault Crypto User* on the key only, ideally through PIM.
- Private endpoint or firewall; purge protection on.
- Alert on sign operations outside your CRL schedule.

</details>

<details>
<summary>CA renewed with a new key before (<code>CA\CertCount</code> &gt; 1)</summary>

One key per CA certificate: repeat steps 2 to 5 per key that still signs, oldest first, or move
only the current one and keep older keys local while their CRLs are needed.

</details>

## 🔁 In-place conversion

Only the private key moves; name, certificate, database and configuration stay.

![In-place conversion: before, AD CS signs with a software key on the CA's disk; after backup, export, import, configure and switch, AD CS signs through the SECOTRON KSP with the same key material in Key Vault](../diagrams/migration-in-place.light.svg#gh-light-mode-only)
![In-place conversion: before, AD CS signs with a software key on the CA's disk; after backup, export, import, configure and switch, AD CS signs through the SECOTRON KSP with the same key material in Key Vault](../diagrams/migration-in-place.dark.svg#gh-dark-mode-only)

PowerShell: elevated on the CA server. `bash`: admin workstation with OpenSSL and Azure CLI.
Replace `SECOTRON Root CA R1`, `kv-pki`, `secotron-root-ca-r1` with your names.

### 1. Find the key and back up the CA

<!-- test: find-key -->
```powershell
certutil -store My "SECOTRON Root CA R1" | Select-String 'Subject:|Provider =|Key Container ='
```

Note the provider and key container name. Back up database, key and registry:

<!-- test: backup -->
```powershell
$backup = 'C:\CABackup'
$password = Read-Host -AsSecureString -Prompt 'Backup password'
Backup-CARoleService -Path $backup -Password $password
reg export 'HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' "$backup\CertSvc.reg" /y
Get-ChildItem $backup
```

Key cannot be exported? Take the [new root path](#-new-root-with-cross-certification).

### 2. Convert the key on an admin workstation

Copy `<CA name>.p12` to a trusted workstation (never a file share) as `ca.p12`:

<!-- test: convert -->
```bash
read -rs -p 'Backup password: ' PFX_PASSWORD && export PFX_PASSWORD; echo
umask 077
openssl pkcs12 -in ca.p12 -nocerts -nodes -passin env:PFX_PASSWORD -out ca-bag.pem 2>/dev/null ||
  openssl pkcs12 -legacy -in ca.p12 -nocerts -nodes -passin env:PFX_PASSWORD -out ca-bag.pem
openssl pkey -in ca-bag.pem -out ca-key.pem && rm -f ca-bag.pem
head -1 ca-key.pem
```

Expect `-----BEGIN PRIVATE KEY-----` (`-legacy` covers older RC2/3DES backups).

### 3. Import the key into Key Vault

Needs *Key Vault Crypto Officer* for the import only. Standard vault: `--protection software`.

<!-- test: import -->
```bash
az keyvault key import --vault-name kv-pki --name secotron-root-ca-r1 \
  --pem-file ca-key.pem --protection hsm --ops sign verify --query key.kid -o tsv
shred -u ca-key.pem 2>/dev/null || rm -P ca-key.pem 2>/dev/null || rm -f ca-key.pem
```

Keep the printed URI. Grant the CA's identity *Key Vault Crypto User* on this key:

<!-- test: role -->
```bash
az role assignment create --assignee-object-id "<vm-identity-principal-id>" \
  --assignee-principal-type ServicePrincipal --role "Key Vault Crypto User" \
  --scope "$(az keyvault show -n kv-pki --query id -o tsv)/keys/secotron-root-ca-r1"
```

Destroy every copy of `ca.p12` outside your backup (or escrow it per your key policy).

### 4. Install and configure the provider on the CA server

Install as in [quick start](../get-started/quickstart.md) steps 2 and 3; map the **key container
name** from step 1 to the URI from step 3:

<!-- test: config -->
```json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" } }
```

`secotron-akv-ksp status` must return 0; `certutil -csp "SECOTRON Azure Key Vault Key Storage
Provider" -key` (elevated) must list the key.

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

Expect *"Signature test passed"* and *"-repairstore command completed successfully"*. Otherwise the
URI points at another key: fix it, rerun the last three `certutil` lines, start the service.

<details>
<summary>Why remove and re-import the certificate, and why <code>-f</code></summary>

`-repairstore` only rebinds a certificate without a working key; `Import-Certificate` re-adds it
unbound (`certutil -addstore` would rebind the local key). Without `-f` it stops with
`CRYPT_E_EXISTS` (HSM vendors use the same `-f -repairstore -csp`). AD CS reads the key location
from the certificate in `LocalMachine\My` and from `CA\CSP\Provider`; the block changes both.

</details>

### 6. Verify

<!-- test: verify -->
```powershell
certutil -getreg CA\CSP\Provider
certutil -crl
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='SECOTRON-AKV-KSP'} -MaxEvents 10 |
  Format-Table TimeCreated, Id, Message -Wrap
```

Expect the SECOTRON KSP, a successful `certutil -crl`, no errors. Issue a test certificate.

### 7. Remove the local key (after a few days)

From now on the CA signs only through Key Vault:

<!-- test: delete-local -->
```powershell
certutil -csp "Microsoft Software Key Storage Provider" -delkey "SECOTRON Root CA R1"
```

### ↩️ Rollback

Before step 7, run the switch in reverse:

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

After step 7, first restore the key: `certutil -importPFX -csp "Microsoft Software Key Storage
Provider" My "C:\CABackup\<CA name>.p12"`, then run the rollback.

## 🔁 New root with cross-certification

For keys that cannot move, or a key **generated in Key Vault**: new root R2, cross-certified by
the old root R1, so clients trusting only R1 accept R2's certificates from day one.

![Cross-certification: the old root R1 signs a cross-certificate with the new root R2's name and key; R2 signs the issuing CA; clients build leaf, issuing CA, R2 once R2 is trusted, or leaf, issuing CA, R2 cross-certificate, R1 on every client that trusts R1](../diagrams/cross-certification.light.svg#gh-light-mode-only)
![Cross-certification: the old root R1 signs a cross-certificate with the new root R2's name and key; R2 signs the issuing CA; clients build leaf, issuing CA, R2 once R2 is trusted, or leaf, issuing CA, R2 cross-certificate, R1 on every client that trusts R1](../diagrams/cross-certification.dark.svg#gh-dark-mode-only)

<details>
<summary>How clients use the cross-certificate, and why it helps</summary>

Windows picks whichever chain ends in a trusted root:

- `leaf → issuing CA → R2 (self-signed)`, once R2 is a trusted root;
- `leaf → issuing CA → R2 (cross-certificate) → R1`, on every client that trusts R1.

No flag day: distribute R2 to trust stores at your own pace; keep R1's CRLs until its last
certificates expire. The cross-certificate should not outlast R1. Optional reverse
cross-certificate (R2 signs R1's key) for devices that trust only R2.

</details>

### Steps (not CI-tested yet)

1. Build R2 on a Key Vault key with the [quick start](../get-started/quickstart.md).
2. On R2, create a request for R2's **existing** key and name:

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
3. On R1, issue it as a CA certificate (`certreq -submit`, approve, retrieve), expiring before R1,
   optionally with policy or name constraints.
4. Publish it: `certutil -dspublish -f cross.cer CrossCA`, the *Intermediate Certification
   Authorities* store via GPO, and the issuing CAs' AIA location.
5. Issue from R2, distribute R2 as a trusted root, retire R1 when its last certificates expire.

Report back: [testers wanted](../testers-wanted.md).
