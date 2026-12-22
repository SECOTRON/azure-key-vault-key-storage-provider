---
title: "Machine and user certificates"
description: "TLS server, client authentication and S/MIME keys in Key Vault: coming, testers wanted. Read the TLS volume caveat first."
---

**Status: 🔜 coming, [testers wanted](../testers-wanted.md).** Not validated on real
infrastructure yet. If you try it, please [report how it goes](../testers-wanted.md).

Any certificate whose private key Windows uses through CNG can, in principle, sit on a Key Vault
key: a TLS server certificate (IIS, RDP, WinRM, LDAPS), a machine's client-authentication
certificate (802.1X, VPN), or a user's S/MIME signing certificate. The certificate is enrolled
with `UseExistingKeySet = TRUE` on a key listed in `config.json`, as for the
[Online Responder](online-responder.md).

## The TLS volume caveat

A TLS server signs **once per full handshake**: each one becomes **one Key Vault call**, a
network round trip added to the handshake. Key Vault allows about **2,000 HSM RSA-2048
signatures per 10 seconds per vault** (less for RSA 4096, see
[Key Vault limits](../concepts/key-vault-limits.md)), shared by everything that signs with keys
in that vault. A web server with many new connections per second will be throttled, and a vault
outage takes the service down.

This fits low-volume, high-value keys (an admin portal, LDAPS on a few domain controllers, a
VPN gateway's machine certificate), not a busy public web site. Session resumption avoids
re-signing; ECDSA P-256 keys are as cheap as RSA 2048.

## What we would like to know

- Which service, Windows version and key type you used, and how enrollment went
  (`certreq` with `UseExistingKeySet`, or a template with the provider).
- Whether the service accepts the CNG key (some legacy services insist on a CryptoAPI key or a
  specific KeySpec), and which account it runs as (it goes into `allowed_callers`).
- Handshakes or signatures per second at peak, latency, and any event 201 (throttled).

User certificates add a twist: the key is opened by the user's processes, so the user (or a
group) must be in `allowed_callers`, and `config.json` maps a machine-wide name. Per-user keys
are not supported.
