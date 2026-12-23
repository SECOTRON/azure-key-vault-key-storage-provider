---
title: "AD FS token signing"
description: "Keep the AD FS token-signing key in Key Vault: no Golden SAML key to steal, one key for every farm node."
---

A stolen token-signing key lets an attacker sign tokens for any user (Golden SAML). With the key
in Key Vault there is nothing to steal from the AD FS servers' DPAPI store, and every farm node
uses the same key without copying it.

**Status: 🧪 testers wanted.** Passes in the Enterprise CA lab test (one-node farm, WID, Windows
Server 2022), with the federation metadata signature verified against Key Vault's public key.
Real farms: [please report](../testers-wanted.md).

## Prerequisites

- An AD FS farm (Windows Server 2019, 2022 or 2025) running as a **gMSA**.
- The provider installed on **every** farm node.
- A **Domain Admin** session on the primary node for the AD FS cmdlets (they read AD FS's key
  container in Active Directory; as SYSTEM they fail with `0x8007200A`).
- A plan for availability: every sign-in needs Key Vault (see the caveats below).

## Key Vault and roles

Create an RSA key (`--ops sign`; RSA 2048 for busy farms, see
[Key Vault limits](../concepts/key-vault-limits.md)) and give each node's identity the signing
role on that key, as for a [CA key](adcs-new-ca.md#key-vault-and-roles).

## Configuration

List the key under `keys`, for example `"ADFS Token Signing T1"`, and add the SID of the AD FS
service account (the gMSA: `(Get-ADServiceAccount <name>).SID`) to `allowed_callers`:

```json
{ "keys": { "ADFS Token Signing T1": "https://kv-pki.vault.azure.net/keys/adfs-token-signing-t1/<version>" },
  "allowed_callers": [ "<gMSA SID>" ] }
```

Give the gMSA read access to the configuration folder
(`icacls "$env:ProgramData\SECOTRON\AKV-KSP" /grant "*<SID>:(OI)(CI)RX"`) and restart AD FS
(`Restart-Service adfssrv`): a running process keeps the configuration it loaded, and refuses
the gMSA with event 207. Do this on every farm node.

## Steps

1. On one node, create a self-signed token-signing certificate on that key:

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

   `certreq -new -machine adfs.inf adfs.cer` (create it once, then import the same certificate
   on the other nodes: the key is the same Key Vault key).
2. On the primary node, as a Domain Admin:

   ```powershell
   Set-AdfsProperties -AutoCertificateRollover $false
   Add-AdfsCertificate -CertificateType Token-Signing -Thumbprint <thumbprint>
   Set-AdfsCertificate -CertificateType Token-Signing -Thumbprint <thumbprint> -IsPrimary
   ```

   Tell your relying parties about the new certificate (or let them read the federation
   metadata) before you make it primary.

The **token-decrypting** certificate stays on a software key: [RSA decryption](rsa-decryption.md)
through Key Vault works (lab-tested with .NET `RSACng`) but is not tested with AD FS yet,
[testers wanted](../testers-wanted.md).

## Verify

`Get-AdfsCertificate -CertificateType Token-Signing` shows the new certificate as primary. Fetch
`https://<federation service name>/FederationMetadata/2007-06/FederationMetadata.xml`: its
signature must verify with the Key Vault key's public key. Sign in to a relying party, and check
the provider's events on each node (no 207, 2xx or 4xx).

## Rollback

Make the previous token-signing certificate primary again
(`Set-AdfsCertificate -CertificateType Token-Signing -Thumbprint <old thumbprint> -IsPrimary`),
or turn automatic rollover back on (`Set-AdfsProperties -AutoCertificateRollover $true`), and
tell your relying parties. Then remove the Key Vault certificate with `Remove-AdfsCertificate`.

## Caveats

Microsoft's [KeySpec article](https://learn.microsoft.com/windows-server/identity/ad-fs/technical-reference/ad-fs-and-keyspec-property)
lists CNG keys for the SSL certificate only, while HSM vendors document CNG token-signing keys:
this is why AD FS is experimental here until it has passed on real farms. Every sign-in needs
Key Vault: if the vault is unreachable, nobody can sign in, so use a private endpoint and alert
on events 200 and 201. An attacker with SYSTEM on an AD FS server can still *use* the key while
they are there; they just cannot take it with them.
