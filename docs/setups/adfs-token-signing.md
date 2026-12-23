---
title: "AD FS token signing"
description: "Keep the AD FS token-signing key in Key Vault: no Golden SAML key to steal, one key for every farm node."
---

Put the AD FS token-signing key in Key Vault: no Golden SAML key on the servers, one key for every
farm node.

**Status: 🧪 lab-tested** (one-node WID farm, 2022). Real farms: [🧪 testers wanted](../testers-wanted.md).

## Prerequisites

- AD FS farm (2019/2022/2025) running as a **gMSA**; the provider on **every** node.
- A **Domain Admin** session on the primary node (as SYSTEM the cmdlets fail with `0x8007200A`).
- Highly available Key Vault ([Caveats](#caveats)).

## Key Vault and roles

An RSA key (`--ops sign`; RSA 2048 for busy farms: [limits](../concepts/key-vault-limits.md));
each node's identity gets the signing role on it, as for a [CA key](adcs-new-ca.md#key-vault-and-roles).

## Configuration

On **every** node:

1. Key plus the gMSA's SID (`(Get-ADServiceAccount <name>).SID`) in `allowed_callers`:

```json
{ "keys": { "ADFS Token Signing T1": "https://kv-pki.vault.azure.net/keys/adfs-token-signing-t1/<version>" },
  "allowed_callers": [ "<gMSA SID>" ] }
```

2. Grant the gMSA read on the folder: `icacls "$env:ProgramData\SECOTRON\AKV-KSP" /grant "*<SID>:(OI)(CI)RX"`.
3. `Restart-Service adfssrv` (until then it refuses the gMSA with event 207).

## Steps

1. On one node, `certreq -new -machine adfs.inf adfs.cer`; import `adfs.cer` on the other nodes:

   ```text
   [NewRequest]
   Subject = "CN=ADFS Signing - <federation service name>"
   ProviderName = "SECOTRON Azure Key Vault Key Storage Provider"
   KeyContainer = "ADFS Token Signing T1"
   UseExistingKeySet = TRUE
   MachineKeySet = TRUE
   RequestType = Cert
   HashAlgorithm = SHA256
   KeyUsage = 0x80
   ValidityPeriod = Years
   ValidityPeriodUnits = 1
   ```

2. On the primary node, as Domain Admin (tell relying parties first, or let them read the metadata):

   ```powershell
   Set-AdfsProperties -AutoCertificateRollover $false
   Add-AdfsCertificate -CertificateType Token-Signing -Thumbprint <thumbprint>
   Set-AdfsCertificate -CertificateType Token-Signing -Thumbprint <thumbprint> -IsPrimary
   ```

The **token-decrypting** certificate stays on a software key (AD FS with
[RSA decryption](rsa-decryption.md): untested).

## Verify

- `Get-AdfsCertificate -CertificateType Token-Signing`: the new certificate is primary.
- `https://<federation service name>/FederationMetadata/2007-06/FederationMetadata.xml` verifies
  with the key's public key.
- Relying-party sign-in works; no events 207, 2xx, 4xx.

## Rollback

<details><summary>Old certificate back to primary</summary>

`Set-AdfsCertificate -CertificateType Token-Signing -Thumbprint <old thumbprint> -IsPrimary` (or
`Set-AdfsProperties -AutoCertificateRollover $true`), tell relying parties, then
`Remove-AdfsCertificate` the Key Vault certificate.

</details>

## Caveats

- **Availability:** Key Vault down = no sign-ins. Private endpoint; alert on events 200, 201.
- **Experimental** until proven on real farms.

<details><summary>Why experimental; SYSTEM</summary>

Microsoft's [KeySpec article](https://learn.microsoft.com/windows-server/identity/ad-fs/technical-reference/ad-fs-and-keyspec-property)
lists CNG keys for the SSL certificate only (HSM vendors document CNG token-signing keys).
SYSTEM on a node can *use* the key while there, never take it away.

</details>
