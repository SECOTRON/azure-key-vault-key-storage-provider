---
title: "Configuration reference"
description: "Every setting of config.json, where it lives, how it is protected and when it is read."
---

`config.json` maps CNG key names to Key Vault keys and sets authentication, key creation, access
and diagnostics. [`secotron-akv-ksp configure`](configure.md) writes it for you, checked against
Key Vault.

- **Path**: `%ProgramData%\SECOTRON\AKV-KSP\config.json`, or the absolute path in the
  **machine** environment variable `SECOTRON_AKV_CONFIG`. UTF-8, BOM optional.
- **Read** once per process, at first use: restart `certsvc` (and other long-running CNG clients)
  after a change. Invalid content is refused as a whole (event 101).
- **Protected**: folder and file owned by SYSTEM, Administrators or TrustedInstaller, writable by
  nobody else; otherwise event 101. The MSI sets up the default folder; for another folder:

```text
icacls "<folder>" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F
icacls "<folder>" /setowner *S-1-5-32-544 /T
```

<details>
<summary>Details: environment variable, standard users</summary>

- `SECOTRON_AKV_CONFIG` is read from
  `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment` only (not the process
  environment, not a user variable).
- Invalid: e.g. an unknown key host or malformed ids. Writable: write, delete, permission or
  ownership changes.
- Standard users cannot read the file: for them the provider opens but shows no keys.

</details>

## Example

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

  // Optional. Processes that may create keys in Key Vault ("*": any allowed process).
  "create": {
    "dns.exe": { "vault": "https://kv-dnssec.vault.azure.net", "kty": ["RSA-HSM"], "prefix": "dnssec-" }
  },

  // Optional. Who may open the keys besides LocalSystem and (elevated) Administrators.
  "allowed_callers": [ "S-1-5-21-1004336348-1177238915-682003330-1105" ],

  // Optional. Defaults shown.
  "diagnostics": {
    "event_log": true,           // warnings/errors + load event to the Application log
    "audit": false,              // one event per signature (410) and decryption (420), with the key name
    "verbose": false,            // trace events (500): every CNG call, for troubleshooting only
    "app_insights_connection_string": null   // set to send events + latency to Application Insights
  }
}
```

| Setting | Notes |
| --- | --- |
| `keys` | CNG key name → Key Vault key URI. Signs if the key's `key_ops` include `sign`; RSA-decrypts if they include `decrypt` and the identity has `keys/decrypt/action` ([RSA decryption](../setups/rsa-decryption.md)). Names: case-sensitive, ≤ 255 characters, spaces allowed |
| `new_keys` | Same form, for a key a caller will *create* (AD CS renewing with a new key): the name is bound to the existing Key Vault key and recorded in `HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys`. Not also in `keys`. See [renewal](../setups/adcs-ca-renewal.md#new-key) |
| key URI | `https://<vault>.vault.azure.net/keys/<name>/<version>` or `https://<hsm>.managedhsm.azure.net/keys/...` (sovereign-cloud equivalents allowed). No other hosts, ports or query strings |
| key version | **Pin it.** Unpinned: the version current at first use is used until the process restarts (event 205) |
| `auth` | `managed_identity` (default) or `service_principal` ([Authentication](../concepts/authentication.md)). `source`: `auto` (default: Arc agent if installed, else VM metadata service), `imds` or `arc`. Legacy top-level `managed_identity_client_id` still works |
| `create` | Off by default. Listed processes may create keys: [Key creation](#key-creation) |
| `allowed_callers` | SIDs (users, groups, gMSAs) that may open keys besides LocalSystem and Administrators; others get `NTE_PERM`, event 207 ([Security model](../security/security-model.md)) |
| `diagnostics.*` | [Events and telemetry](events.md) |

More examples (user-assigned identity, Arc, Managed HSM, renewed CA, service principal, sovereign
cloud, telemetry): [`samples/config/`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/config)
([which are validated](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/blob/main/samples/README.md)).

Several keys are normal: a [CA renewed with a new key](../setups/adcs-ca-renewal.md#new-key) has
one per key index, and other signers (OCSP) have their own. Key Vault names allow only
`a-z A-Z 0-9 -` ([naming](../concepts/ca-naming.md)).

## Key creation

For software that names its own keys (the [DNSSEC key master](../setups/dnssec-ksk.md) uses a GUID
per key): a new name from a process listed under `create` is **created in Key Vault** at
`NCryptFinalizeKey`.

```json
"create": {
  "dns.exe": {
    "vault": "https://kv-dnssec.vault.azure.net",
    "kty": ["RSA-HSM", "EC-HSM"],
    "prefix": "dnssec-",
    "tags": { "purpose": "dnssec-ksk" }
  }
}
```

| Field | Notes |
| --- | --- |
| process (the key) | Executable name, case-insensitive (`dns.exe`; ≤ 260 characters, no `\ / : * ?`), or `"*"` for any allowed process not named. The caller check (LocalSystem, elevated Administrators, `allowed_callers`) still applies |
| `vault` | `https://<vault>.vault.azure.net` (or Managed HSM / sovereign host), no path. **Dedicated** to created keys: a vault holding a `keys` / `new_keys` key is refused ([vault setup](../security/vault-setup.md#vault-for-keys-the-provider-creates)) |
| `kty` | Allowed types: `RSA`, `RSA-HSM`, `EC`, `EC-HSM` (Managed HSM: `-HSM` only). The caller picks algorithm and size (RSA 2048 / 3072 / 4096, P-256 / P-384 / P-521); the first allowed type of that family is used |
| `prefix` | Optional, ≤ 40 of `a-z A-Z 0-9 -`, before every Key Vault key name |
| `tags` | Optional, ≤ 11 extra tags (names 1-512 characters, values ≤ 256; `cng-name`, `host`, `process`, `created-by` reserved) |

> **Note**
> With `"*"`, `certsvc.exe` or `certreq.exe` listed, a CA renewal whose new key is not under
> `new_keys` gets a fresh key in the `create` vault instead of failing (event 206). Keep CA keys
> on `new_keys`; list only the processes that need creation.

![Key creation decision flow: a caller that is not allowed gets NTE_PERM and event 207; a name in keys opens the configured key; a name in new_keys is adopted on create (event 208); a name recorded in GeneratedKeys opens the created key; a process listed under create or "*" gets a new key in the dedicated vault on NCryptFinalizeKey (event 209); anything else is refused (event 206). The Key Vault name is the prefix, the sanitised CNG name and, if sanitising changed it, 8 hex digits of its SHA-256](../diagrams/key-creation.light.svg#gh-light-mode-only)
![Key creation decision flow: a caller that is not allowed gets NTE_PERM and event 207; a name in keys opens the configured key; a name in new_keys is adopted on create (event 208); a name recorded in GeneratedKeys opens the created key; a process listed under create or "*" gets a new key in the dedicated vault on NCryptFinalizeKey (event 209); anything else is refused (event 206). The Key Vault name is the prefix, the sanitised CNG name and, if sanitising changed it, 8 hex digits of its SHA-256](../diagrams/key-creation.dark.svg#gh-dark-mode-only)

*Which key a CNG name opens, and when one is created.*

Created keys are logged as event 209, refusals as 210, failures as 211 ([Events](events.md)).

<details>
<summary>Naming, usage, registry, retries and deletion of created keys</summary>

- **Name in Key Vault**: prefix + CNG name with each run of other characters replaced by `-`; if
  that changed it, 8 hex digits of its SHA-256 are appended (`{EE60E711-…}` →
  `dnssec-EE60E711-…-1a2b3c4d`). Tags `cng-name`, `host`, `process`, `created-by` record the origin.
- **Usage** follows `NCRYPT_KEY_USAGE_PROPERTY`: `sign`, `verify` when unset; RSA decryption adds
  `encrypt`, `decrypt` (only those if only decryption is requested); EC keys only sign. Never
  exportable. RSA size defaults to 2048.
- **Recorded** in `HKLM\SOFTWARE\SECOTRON\AKV-KSP\GeneratedKeys` (CNG name → key id), so every
  process opens it by name; removing the vault from `create` hides its keys.
- **Retries are safe**: a key created for the same CNG name on this computer is reused; any other
  is never taken over (event 211). An existing CNG name is never replaced (`NTE_EXISTS`; with
  `NCRYPT_OVERWRITE_KEY_FLAG`, `NTE_NOT_SUPPORTED`, event 210).
- **Deleting** (diagram below): soft-delete in Key Vault, never purged. Any caller passing the
  caller check may delete; the role's `keys/delete` is the gate.

</details>

![NCryptDeleteKey: a template or unfinished create is discarded without a Key Vault call; a configured key returns NTE_NOT_SUPPORTED and nothing is deleted; a created key is deleted in Key Vault: 200 or 404 soft-deletes it, forgets the name and logs event 209 KeyDeleted; 403 (no keys/delete) returns NTE_PERM, changes nothing and logs event 210; an outage or error changes nothing and logs event 211](../diagrams/key-deletion.light.svg#gh-light-mode-only)
![NCryptDeleteKey: a template or unfinished create is discarded without a Key Vault call; a configured key returns NTE_NOT_SUPPORTED and nothing is deleted; a created key is deleted in Key Vault: 200 or 404 soft-deletes it, forgets the name and logs event 209 KeyDeleted; 403 (no keys/delete) returns NTE_PERM, changes nothing and logs event 210; an outage or error changes nothing and logs event 211](../diagrams/key-deletion.dark.svg#gh-dark-mode-only)

*NCryptDeleteKey per kind of key.*
