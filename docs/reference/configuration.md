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
| `keys` | A key signs when its Key Vault `key_ops` include `sign`, and decrypts (RSA) when they include `decrypt` and the identity has `keys/decrypt/action` ([RSA decryption](../setups/rsa-decryption.md)). Names are case-sensitive, up to 255 characters, spaces allowed. Key Vault key names allow only `a-z A-Z 0-9 -`, so the two names usually differ (`SECOTRON Root CA R1` → `secotron-root-ca-r1`) |
| `new_keys` | Same form as `keys`, for a key a caller is going to *create*, such as AD CS renewing the CA certificate with a new key. Such a key does not exist for CNG until the caller creates it; creating it binds the name to the Key Vault key (nothing is generated) and records that in `HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys`, so every process finds it from then on. A name cannot be in both lists. See [Renewing the CA certificate](../setups/adcs-ca-renewal.md#new-key) |
| key URI | `https://<vault>.vault.azure.net/keys/<name>/<version>` or `https://<hsm>.managedhsm.azure.net/keys/...` (sovereign-cloud equivalents allowed). No other hosts, ports or query strings |
| key version | **Pin it.** Without a version, the version current at first use is pinned for the life of the process (event 205 warns), so a new version in Key Vault never silently becomes the CA key; after a restart, though, the then-current version would be used. A CA renewal with a *new* key uses a new Key Vault key and a new config entry, see [Renewing the CA certificate](../setups/adcs-ca-renewal.md) |
| `auth` | `managed_identity` (default) or `service_principal`, see [Authentication](../concepts/authentication.md). A managed identity's `source` is `auto` (default: the Azure Arc agent if it is installed, else the Azure VM metadata service), `imds` or `arc`. The older top-level `managed_identity_client_id` still works |
| `create` | Optional, off by default. Lets the listed processes create new keys in Key Vault, see [Key creation](#key-creation) |
| `allowed_callers` | SIDs (users, groups, gMSAs) allowed to open keys in addition to LocalSystem and Administrators. Everyone else gets `NTE_PERM` and event 207. See [Security model](../security/security-model.md) |
| `diagnostics.*` | See [Events and telemetry](events.md) |

More examples in [`samples/config/`](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/config): user-assigned identity, Azure Arc,
Managed HSM, a CA renewed with a new key, service principal with certificate or secret,
sovereign cloud, full telemetry (see [samples/README](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/blob/main/samples/README.md) for which are
validated on real infrastructure).

## Key creation

Some software generates its keys itself under names it picks, such as the Windows DNS server's
[DNSSEC key master](../setups/dnssec-ksk.md) (a new random GUID per key). For a process listed
under `create`, a new key under a name that is not in `keys` / `new_keys` is **created in Key
Vault** when the caller finalizes it (`NCryptFinalizeKey`).

![Key creation decision flow: a caller that is not allowed gets NTE_PERM and event 207; a name in keys opens the configured key; a name in new_keys is adopted on create (event 208); a name recorded in GeneratedKeys opens the created key; a process listed under create or "*" gets a new key in the dedicated vault on NCryptFinalizeKey (event 209); anything else is refused (event 206). The Key Vault name is the prefix, the sanitised CNG name and, if sanitising changed it, 8 hex digits of its SHA-256](../diagrams/key-creation.light.svg#gh-light-mode-only)
![Key creation decision flow: a caller that is not allowed gets NTE_PERM and event 207; a name in keys opens the configured key; a name in new_keys is adopted on create (event 208); a name recorded in GeneratedKeys opens the created key; a process listed under create or "*" gets a new key in the dedicated vault on NCryptFinalizeKey (event 209); anything else is refused (event 206). The Key Vault name is the prefix, the sanitised CNG name and, if sanitising changed it, 8 hex digits of its SHA-256](../diagrams/key-creation.dark.svg#gh-dark-mode-only)

*Which key a CNG name opens, when one is created, and its name in Key Vault.*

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
| process (the key) | Executable file name, case-insensitive (`dns.exe`; up to 260 characters, no `\ / : * ?`), or `"*"` for any process the caller check allows, used when no entry names the process. Listing processes is recommended. The caller check (LocalSystem, elevated Administrators, `allowed_callers`) applies either way |
| `vault` | `https://<vault>.vault.azure.net` (or Managed HSM / sovereign cloud host), no path. A vault **dedicated** to created keys: one that holds a `keys` / `new_keys` key is refused, because creating needs a vault-wide role. See [vault setup](../security/vault-setup.md#vault-for-keys-the-provider-creates) |
| `kty` | Key types the process may create: `RSA`, `RSA-HSM`, `EC`, `EC-HSM` (Managed HSM: `-HSM` only). Algorithm and size come from the caller (RSA 2048 / 3072 / 4096, P-256 / P-384 / P-521); the first allowed type of that family is used |
| `prefix` | Optional, up to 40 of `a-z A-Z 0-9 -`, in front of every Key Vault key name |
| `tags` | Optional, up to 11 extra tags on every created key (names 1-512 characters, values up to 256; `cng-name`, `host`, `process` and `created-by` are reserved) |

- **Name in Key Vault**: the prefix plus the CNG name with every run of other characters replaced
  by `-`; when that changed the name, the first 8 hex digits of its SHA-256 are appended so
  different names never collide (`{EE60E711-…}` → `dnssec-EE60E711-…-1a2b3c4d`). Tags `cng-name`,
  `host`, `process` and `created-by` record where it came from.
- **Usage** follows the caller's `NCRYPT_KEY_USAGE_PROPERTY`: signing (`sign`, `verify`) when it is
  not set; RSA decryption adds `encrypt`, `decrypt` (or, if only decryption is requested, is
  limited to them); EC keys only sign. Never exportable. RSA size defaults to 2048 when the caller
  sets none.
- **Recorded** in `HKLM\SOFTWARE\SECOTRON\AKV-KSP\GeneratedKeys` (value: CNG name, data:
  versioned key id), so every process opens it by name from then on. Removing the vault from
  `create` hides its keys again.
- **Retries are safe**: a Key Vault key of that name created for the same CNG name on the same
  computer is reused; one created for anything else is never taken over (event 211). An existing
  CNG name is never replaced (`NTE_EXISTS`; with `NCRYPT_OVERWRITE_KEY_FLAG`, `NTE_NOT_SUPPORTED`
  and event 210).
- **Deleting** (`NCryptDeleteKey`) a created key deletes it in Key Vault (soft delete,
  recoverable during the retention period; the provider never purges) and forgets the name. If
  the role has no `keys/delete`, the delete fails with `NTE_PERM` and nothing changes (event 210).
  Keys listed under `keys` / `new_keys` are never deleted through CNG (`NTE_NOT_SUPPORTED`). Any
  caller that passes the caller check may delete a created key, not only the process that created
  it: the role's `keys/delete` is the gate.
- **Mind `"*"` and AD CS.** With `"*"` (or `certsvc.exe` / `certreq.exe`) listed, a CA renewal with
  a new key whose name is not under `new_keys` gets a fresh key created in the `create` vault
  instead of failing with event 206. Keep CA keys on `new_keys` and list only the processes that
  need creation.
- Events 209 (created, deleted), 210 (refused), 211 (failed), see [Events](events.md).

![NCryptDeleteKey: a template or unfinished create is discarded without a Key Vault call; a configured key returns NTE_NOT_SUPPORTED and nothing is deleted; a created key is deleted in Key Vault: 200 or 404 soft-deletes it, forgets the name and logs event 209 KeyDeleted; 403 (no keys/delete) returns NTE_PERM, changes nothing and logs event 210; an outage or error changes nothing and logs event 211](../diagrams/key-deletion.light.svg#gh-light-mode-only)
![NCryptDeleteKey: a template or unfinished create is discarded without a Key Vault call; a configured key returns NTE_NOT_SUPPORTED and nothing is deleted; a created key is deleted in Key Vault: 200 or 404 soft-deletes it, forgets the name and logs event 209 KeyDeleted; 403 (no keys/delete) returns NTE_PERM, changes nothing and logs event 210; an outage or error changes nothing and logs event 211](../diagrams/key-deletion.dark.svg#gh-dark-mode-only)

*What NCryptDeleteKey does to each kind of key.*

**Why several keys?** One server hosts one CA, but `config.json` can list several key containers:

- **A CA renewed with a new key** has one key per key index: `SECOTRON Root CA R1` and
  `SECOTRON Root CA R1(1)`. AD CS keeps signing CRLs with the old key for the certificates issued
  under it, so both stay configured (and signable) until the old CA certificate has expired.
- Other software on the same server that signs with its own Key Vault key, such as an Online
  Responder (OCSP) signing key.
- Migration and testing: a second CA built on the server temporarily, a key under evaluation.
