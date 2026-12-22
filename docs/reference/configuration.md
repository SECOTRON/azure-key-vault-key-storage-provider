---
title: "Configuration reference"
description: "Every setting of config.json, where it lives, how it is protected and when it is read."
---

Path: `%ProgramData%\SECOTRON\AKV-KSP\config.json`, or the absolute path in the **machine**
environment variable `SECOTRON_AKV_CONFIG` (read from
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`; the environment of the
process that loads the provider is ignored, and so is a user variable). UTF-8 with or without BOM.

**Protection.** The provider only reads a file whose folder **and** file are owned by SYSTEM,
Administrators or TrustedInstaller and that grant write, delete, permission or ownership changes
to nobody else; otherwise it refuses to start and logs event 101 with the fix. The MSI creates
the default folder that way. For another folder (or to repair one):

```text
icacls "<folder>" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F
icacls "<folder>" /setowner *S-1-5-32-544 /T
```

Standard users cannot read the file. For them the provider still opens (certificate enrollment
lists every provider) but shows no keys.

**When it is read.** Each process reads and validates the file once, at the first use of the
provider, and keeps that version: restart `certsvc` (and any other long-running CNG client) after
a change. Invalid content (unknown key host, malformed ids) is refused as a whole, with event 101.

```jsonc
{
  // Key container name (what AD CS calls the key, normally the CA name) -> Key Vault key id.
  "keys": {
    "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/0123456789abcdef0123456789abcdef"
  },

  // Optional. Keys a caller will create: AD CS renewing a CA certificate with a new key.
  "new_keys": {
    "SECOTRON Root CA R1(1)": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1-k1/fedcba9876543210fedcba9876543210"
  },

  // Optional. Omit for the system-assigned managed identity.
  // "source": "auto" (default), "imds" (Azure VM) or "arc" (Azure Arc-enabled server).
  "auth": { "method": "managed_identity", "client_id": "<user-assigned identity client id>" },

  // Optional. Who may open the keys besides LocalSystem and (elevated) Administrators.
  "allowed_callers": [ "S-1-5-21-1004336348-1177238915-682003330-1105" ],

  // Optional. Defaults shown.
  "diagnostics": {
    "event_log": true,           // warnings/errors + load event to the Application log
    "audit": false,              // one event (410) per signature, with the key name
    "verbose": false,            // trace events (500): every CNG call, for troubleshooting only
    "app_insights_connection_string": null   // set to send events + latency to Application Insights
  }
}
```

| Setting | Notes |
| --- | --- |
| `keys` | Names are case-sensitive, up to 255 characters, spaces allowed. Key Vault key names allow only `a-z A-Z 0-9 -`, so the two names usually differ (`SECOTRON Root CA R1` → `secotron-root-ca-r1`) |
| `new_keys` | Same form as `keys`, for a key a caller is going to *create*, such as AD CS renewing the CA certificate with a new key. Such a key does not exist for CNG until the caller creates it; creating it binds the name to the Key Vault key (nothing is generated) and records that in `HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys`, so every process finds it from then on. A name cannot be in both lists. See [Renewing the CA certificate](../setups/adcs-ca-renewal.md#new-key) |
| key URI | `https://<vault>.vault.azure.net/keys/<name>/<version>` or `https://<hsm>.managedhsm.azure.net/keys/...` (sovereign-cloud equivalents allowed). No other hosts, ports or query strings |
| key version | **Pin it.** Without a version, the version current at first use is pinned for the life of the process (event 205 warns), so a new version in Key Vault never silently becomes the CA key; after a restart, though, the then-current version would be used. A CA renewal with a *new* key uses a new Key Vault key and a new config entry, see [Renewing the CA certificate](../setups/adcs-ca-renewal.md) |
| `auth` | `managed_identity` (default) or `service_principal`, see [Authentication](../concepts/authentication.md). A managed identity's `source` is `auto` (default: the Azure Arc agent if it is installed, else the Azure VM metadata service), `imds` or `arc`. The older top-level `managed_identity_client_id` still works |
| `allowed_callers` | SIDs (users, groups, gMSAs) allowed to open keys in addition to LocalSystem and Administrators. Everyone else gets `NTE_PERM` and event 207. See [Security model](../security/security-model.md) |
| `diagnostics.*` | See [Events and telemetry](events.md) |

More examples in [`samples/config/`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/config): user-assigned identity, Azure Arc,
Managed HSM, a CA renewed with a new key, service principal with certificate or secret,
sovereign cloud, full telemetry (see [samples/README](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/blob/main/samples/README.md) for which are
validated on real infrastructure).

**Why several keys?** One server hosts one CA, but `config.json` can list several key containers:

- **A CA renewed with a new key** has one key per key index: `SECOTRON Root CA R1` and
  `SECOTRON Root CA R1(1)`. AD CS keeps signing CRLs with the old key for the certificates issued
  under it, so both stay configured (and signable) until the old CA certificate has expired.
- Other software on the same server that signs with its own Key Vault key, such as an Online
  Responder (OCSP) signing key.
- Migration and testing: a second CA built on the server temporarily, a key under evaluation.
