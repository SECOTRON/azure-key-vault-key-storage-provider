---
title: "DNSSEC key signing key"
description: "Keep a Windows DNS server's DNSSEC key signing key (KSK) in Key Vault. Not working yet."
---

**Status: ❌ not working yet.** The experimental lab test shows that the DNS server (Windows
Server 2022) asks for a new random key name, a GUID such as `{EE60E711-…}`, on every signing
attempt, so a `new_keys` entry with a fixed name can never match. Adopting a DNSSEC KSK needs
provider support for key creation in Key Vault, which is being built. This page describes the
intended setup.

The DNS server's Key Master generates signing keys itself (`Add-DnsServerSigningKey
-KeyStorageProvider`) and names them. Keep only the **KSK** in Key Vault: the zone signing key
signs every record set of the zone on every DNS server, far too many signatures for a remote key.

## Prerequisites

- A Windows DNS server that is the zone's Key Master, with the provider installed.
- A file-backed zone, or an AD-integrated zone where every DNS server that signs has the
  provider: `StoreKeysInAD` only replicates keys of the Microsoft software provider.

## Key Vault and roles

Create an RSA 2048 key (`--ops sign`) and give the DNS server's identity **Key Vault Crypto
User** on it.

## Configuration

The KSK goes under `new_keys`, with the name the DNS server asks for (see the steps), mapped to
the Key Vault key.

## Steps

1. While `new_keys` is empty, add the KSK with this provider and a software ZSK (default
   provider), then sign the zone (`Invoke-DnsServerZoneSign`). Adding only records the key
   settings; the DNS server creates the keys when it signs, so signing is refused and event 206
   names the key the DNS server tried to create.
2. List that name under `new_keys`, mapped to the Key Vault key, restart the DNS service and sign
   the zone again. Disable automatic KSK rollover and roll the KSK by hand with a new Key Vault
   key.

## Verify

`Get-DnsServerSigningKey -ZoneName <zone>` lists the KSK on this provider, and
`Resolve-DnsName <zone> -Type DNSKEY -DnssecOk` returns the KSK whose public key matches the Key
Vault key.

## Rollback

Unsign the zone (`Invoke-DnsServerZoneUnsign`) or replace the KSK with one on the default
provider, and update the DS record at the parent zone before removing the old KSK.
