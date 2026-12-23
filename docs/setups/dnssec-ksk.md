---
title: "DNSSEC key signing key"
description: "Keep a Windows DNS server's DNSSEC key signing key (KSK) in Key Vault: the provider creates it there when the DNS server generates it."
---

Keep a Windows DNS server's DNSSEC **KSK** in Key Vault. You don't pre-create it: list `dns.exe`
under [`create`](../reference/configuration.md#key-creation) and the provider creates the key the
DNS server generates in a dedicated vault (sign/verify only, not exportable).

**Status: 🧪 lab-tested** (Windows Server 2022, file-backed zone). [🧪 Testers wanted](../testers-wanted.md):
real zones, 2019/2025, rollover.

![DNSSEC KSK sequence: dns.exe calls NCryptCreatePersistedKey with a new GUID; the KSP finds the name in neither keys nor new_keys and checks that dns.exe is listed under create (else event 206); on NCryptFinalizeKey it checks key type, size and usage (else event 210), creates the key in Key Vault kv-dnssec with tags, records the name in HKLM GeneratedKeys and logs event 209; then every NCryptSignHash becomes a Key Vault sign call. Two keys per KSK, active and standby; the ZSK stays on the software provider](../diagrams/dnssec-ksk.light.svg#gh-light-mode-only)
![DNSSEC KSK sequence: dns.exe calls NCryptCreatePersistedKey with a new GUID; the KSP finds the name in neither keys nor new_keys and checks that dns.exe is listed under create (else event 206); on NCryptFinalizeKey it checks key type, size and usage (else event 210), creates the key in Key Vault kv-dnssec with tags, records the name in HKLM GeneratedKeys and logs event 209; then every NCryptSignHash becomes a Key Vault sign call. Two keys per KSK, active and standby; the ZSK stays on the software provider](../diagrams/dnssec-ksk.dark.svg#gh-dark-mode-only)

## Prerequisites

- The provider on the zone's Key Master DNS server.
- The DNS Server service runs as LocalSystem: it passes the caller check without `allowed_callers`; the
  DC's machine identity needs the Key Vault role.
- A file-backed zone, or AD-integrated with the provider and the same configuration on every
  signing DNS server.
- Only the KSK goes to Key Vault (the ZSK signs far too often for a remote key).

<details><summary>Why every signing server for AD-integrated zones</summary>

`StoreKeysInAD` only replicates Microsoft software-provider keys.

</details>

## Key Vault and roles

A vault **only for DNSSEC keys**; the DNS server's identity is
[`KSP Key Creator`](../security/vault-setup.md#vault-for-keys-the-provider-creates) on it:

```bash
az keyvault create -n kv-dnssec -g rg-dns -l westeurope --sku premium --enable-rbac-authorization true \
  --enable-purge-protection true --retention-days 90
# AssignableScopes in the role file: put your subscription id there first
az role definition create --role-definition samples/roles/key-creator.json
az role assignment create --role "KSP Key Creator" --assignee-object-id <DNS server identity> \
  --assignee-principal-type ServicePrincipal --scope "$(az keyvault show -n kv-dnssec --query id -o tsv)"
```


## Configuration

```json
{
  "keys": {},
  "create": {
    "dns.exe": {
      "vault": "https://kv-dnssec.vault.azure.net",
      "kty": ["RSA-HSM"],
      "prefix": "dnssec-",
      "tags": { "purpose": "dnssec-ksk" }
    }
  }
}
```


Then `Restart-Service DNS`; `secotron-akv-ksp status` shows the create section.

## Steps

1. KSK on this provider, ZSK on the default provider, then sign:

   ```powershell
   Add-DnsServerSigningKey -ZoneName contoso.com -Type KeySigningKey -CryptoAlgorithm RsaSha256 -KeyLength 2048 `
     -KeyStorageProvider 'SECOTRON Azure Key Vault Key Storage Provider'
   Add-DnsServerSigningKey -ZoneName contoso.com -Type ZoneSigningKey -CryptoAlgorithm RsaSha256 -KeyLength 1024
   Invoke-DnsServerZoneSign -ZoneName contoso.com -Force
   ```


2. Expect event 209 (*KeyCreated*) **twice** per KSK (active + standby), keys named
   `dnssec-<GUID>-<hash>`, tagged with `cng-name`, the computer and `dns.exe`.
3. Publish the DS record at the parent zone.
4. Disable automatic KSK rollover, or watch events 209–211 (each rollover creates a key, and
   deletes the old one if the role allows `keys/delete`).

## Verify

| Check | Expect |
| --- | --- |
| `Get-DnsServerSigningKey -ZoneName contoso.com` | the KSK on this provider |
| `Resolve-DnsName contoso.com -Type DNSKEY -DnssecOk` | DNSKEY set with RRSIG (lab: 4 DNSKEY for one KSK + one ZSK) |
| event 410 (`diagnostics.audit` on) | KSK signatures via Key Vault |
| `az keyvault key list --vault-name kv-dnssec` | the keys with tags |

## Rollback

Unsign (`Invoke-DnsServerZoneUnsign`) or replace the KSK with one on the default provider; update
the DS record before removing the old KSK.

<details><summary>What happens to a deleted KSK</summary>

Soft-deleted in Key Vault if the role allows `keys/delete`; otherwise the delete fails and the key
stays (event 210).

</details>
