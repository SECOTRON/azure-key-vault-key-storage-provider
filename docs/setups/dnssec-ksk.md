---
title: "DNSSEC key signing key"
description: "Keep a Windows DNS server's DNSSEC key signing key (KSK) in Key Vault: the provider creates it there when the DNS server generates it."
---

**Status: 🧪 passes the lab test.** The Enterprise CA lab test signs a file-backed zone this way
on Windows Server 2022: the DNSKEY set carries an RRSIG made through Key Vault.
[Testers wanted](../testers-wanted.md) for real zones, Windows Server 2019 and 2025, and KSK
rollover.

The DNS server's Key Master generates its signing keys itself (`Add-DnsServerSigningKey
-KeyStorageProvider`) and names them: a new random GUID such as `{EE60E711-…}` on every attempt.
So the key cannot be created in Key Vault ahead of time. Instead, list `dns.exe` under
[`create`](../reference/configuration.md#key-creation) in `config.json`: when the DNS server
finalizes a new key, the provider creates it in a **dedicated vault** (Key Vault `keys/create`,
sign/verify only, not exportable) and records the name, so the DNS server finds it again after a
restart.

Keep only the **KSK** in Key Vault: the zone signing key signs every record set of the zone on
every DNS server, far too many signatures for a remote key.

![DNSSEC KSK sequence: dns.exe calls NCryptCreatePersistedKey with a new GUID; the KSP finds the name in neither keys nor new_keys and checks that dns.exe is listed under create (else event 206); on NCryptFinalizeKey it checks key type, size and usage (else event 210), creates the key in Key Vault kv-dnssec with tags, records the name in HKLM GeneratedKeys and logs event 209; then every NCryptSignHash becomes a Key Vault sign call. Two keys per KSK, active and standby; the ZSK stays on the software provider](../diagrams/dnssec-ksk.light.svg#gh-light-mode-only)
![DNSSEC KSK sequence: dns.exe calls NCryptCreatePersistedKey with a new GUID; the KSP finds the name in neither keys nor new_keys and checks that dns.exe is listed under create (else event 206); on NCryptFinalizeKey it checks key type, size and usage (else event 210), creates the key in Key Vault kv-dnssec with tags, records the name in HKLM GeneratedKeys and logs event 209; then every NCryptSignHash becomes a Key Vault sign call. Two keys per KSK, active and standby; the ZSK stays on the software provider](../diagrams/dnssec-ksk.dark.svg#gh-dark-mode-only)

*The DNS server generates the KSK; the provider creates it in Key Vault and records its name.*

## Prerequisites

- A Windows DNS server that is the zone's Key Master, with the provider installed. The DNS
  service runs as LocalSystem, which the provider allows.
- A file-backed zone, or an AD-integrated zone where every DNS server that signs has the
  provider and the same configuration: `StoreKeysInAD` only replicates keys of the Microsoft
  software provider.

## Key Vault and roles

A vault **only for DNSSEC keys**: creating keys needs a vault-wide right, so never use the vault
of your CA keys (the provider refuses a `create` vault that also holds `keys` / `new_keys`).
Premium for HSM keys (`RSA-HSM`, about $1 per key per month), or Standard for software keys
(operations only). Purge protection on. Give the DNS server's identity the
[`KSP Key Creator`](../security/vault-setup.md#vault-for-keys-the-provider-creates) custom role
**on that vault**: create, read, sign, verify and (optionally) delete, nothing else.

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

Restart the DNS service after changing it (`Restart-Service DNS`): each process reads the
configuration once. `secotron-akv-ksp status` shows the create section and how many created keys
are recorded.

## Steps

1. Add the KSK on this provider and the ZSK on the default (software) provider, then sign:

   ```powershell
   Add-DnsServerSigningKey -ZoneName contoso.com -Type KeySigningKey -CryptoAlgorithm RsaSha256 -KeyLength 2048 `
     -KeyStorageProvider 'SECOTRON Azure Key Vault Key Storage Provider'
   Add-DnsServerSigningKey -ZoneName contoso.com -Type ZoneSigningKey -CryptoAlgorithm RsaSha256 -KeyLength 1024
   Invoke-DnsServerZoneSign -ZoneName contoso.com -Force
   ```

2. Event 209 (*KeyCreated*) names each new Key Vault key, `dnssec-<GUID>-<hash>`, tagged with
   the CNG name (`cng-name`), the computer and `dns.exe`. Expect **two** keys per KSK: the DNS
   server creates the active KSK and a pre-published standby KSK for the next rollover (seen in
   the lab: 4 DNSKEY records for one KSK and one ZSK).
3. Publish the DS record at the parent zone. Disable automatic KSK rollover, or roll over while
   watching events 209-211: each rollover creates one more key in the vault (and deletes the old
   one if the role allows `keys/delete`).

## Verify

- `Get-DnsServerSigningKey -ZoneName contoso.com` lists the KSK on this provider.
- `Resolve-DnsName contoso.com -Type DNSKEY -DnssecOk` returns the DNSKEY set with its RRSIG.
- With `diagnostics.audit` on, event 410 shows the KSK's signatures through Key Vault.
- `az keyvault key list --vault-name kv-dnssec` shows the key with its tags.

## Rollback

Unsign the zone (`Invoke-DnsServerZoneUnsign`) or replace the KSK with one on the default
provider, and update the DS record at the parent zone before removing the old KSK. When the DNS
server deletes a KSK, the provider deletes it in Key Vault (soft delete, recoverable during the
retention period) if the role allows `keys/delete`; without it the delete fails and the key
stays (event 210).
