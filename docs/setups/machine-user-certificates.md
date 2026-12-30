---
title: "Machine and user certificates"
description: "TLS server, client authentication and S/MIME keys in Key Vault: coming, testers wanted. Read the TLS volume caveat first."
---

Put TLS server (IIS, RDP, WinRM, LDAPS), machine client authentication (802.1X, VPN) or user
S/MIME keys in Key Vault: enroll with `UseExistingKeySet = TRUE` on a key listed in `config.json`,
as for the [Online Responder](online-responder.md).

**Status: 🔜 coming, [🧪 testers wanted](../testers-wanted.md).**

## The TLS volume caveat

> **Note**
> Each full TLS handshake is **one Key Vault sign call** (a network round trip). A vault allows
> about **2,000 HSM RSA-2048 or EC signatures per 10 seconds**, shared by all its keys
> ([limits](../concepts/key-vault-limits.md)). A busy web server gets throttled; a vault outage
> takes it down.

Good fits: low-volume, high-value keys (admin portal, LDAPS on a few DCs, VPN gateway).

**User certificates:** the user (or a group) goes in `allowed_callers`; the key name is
machine-wide (no per-user keys).

<details><summary>Tuning; what to report</summary>

Session resumption avoids re-signing; ECDSA P-256 / P-384 cost the same as RSA 2048.

Report: service, Windows version, key type, enrollment method (`certreq` with
`UseExistingKeySet`, or a template with the provider); whether the service accepts a CNG key (some
insist on CryptoAPI or a KeySpec) and its account; peak signatures per second, latency, any event
201 (throttled).

</details>
