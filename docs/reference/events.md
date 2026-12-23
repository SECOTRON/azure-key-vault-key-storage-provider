---
title: "Events and telemetry"
description: "Event Log ids, levels and alerts, Application Insights and the Key Vault audit log."
---

Event Log source **`SECOTRON-AKV-KSP`** (Application log): ids, and which to alert on. Fixes per
id: [troubleshooting](../operations/troubleshooting.md).

| Id | Level | Meaning | Alert? |
| --- | --- | --- | --- |
| 100 | Info | Provider loaded (key count, process) | |
| 101 | Error (Warning: Application Insights setting unusable) | Configuration missing, invalid or not protected (includes the icacls fix) | ✅ |
| 200 | Warning/Error | Key Vault unreachable, transient errors | ✅ if repeated |
| 201 | Warning | Throttled by Key Vault (retrying) | ✅ if > 10 / 30 min |
| 202 | Error | Access denied: needs `keys/read` + `keys/sign/action` (or `keys/decrypt/action`) on the key | ✅ |
| 203 | Error | Configured key not found in Key Vault | ✅ |
| 204 | Warning | Requested key not in `config.json` | |
| 205 | Warning | Key URI without version; current one pinned until restart | ✅ |
| 206 | Warning | Key creation refused: name not configured and process not under `create`, or request does not match the configured key | |
| 207 | Warning | Caller not allowed opened a key (SID, process) | ✅ |
| 208 | Info | Key creation bound to the configured key (CA renewal with a new key) | |
| 209 | Info | [Created key](configuration.md#key-creation) made (*KeyCreated*, key id) or deleted (*KeyDeleted*) | |
| 210 | Warning | Create refused by the `create` entry (type, size, usage, exportable, existing name), or Key Vault refused a delete (no `keys/delete`) | |
| 211 | Error | Creating, recording or deleting a key failed (Key Vault error, name made for something else) | ✅ |
| 300 | Error | No token (managed identity / service principal) | ✅ |
| 400 | Error | Signing failed | ✅ |
| 401 | Error | RSA decryption failed | ✅ |
| 410 | Info | Signature created (Event Log only with `audit`; always to Application Insights, key name only with `audit`) | |
| 420 | Info | Decryption completed (as 410) | |
| 500 | Verbose | Trace of each CNG call (`verbose` only) | |
| 900 | Error | Unexpected internal error, failed safely | ✅ |

- Warnings and errors: at most once per id per minute in the Event Log.
- Never key material, digests or signatures; key names only with `audit` or `verbose`.
- Optional **Application Insights** (`app_insights_connection_string`): every event plus signing
  latency.
- **Key Vault `AuditEvent`** records every `sign` server-side, out of the CA server's reach, once
  the vault's diagnostic settings send it somewhere (off by default).

<details>
<summary>Details: content rules, Application Insights, DebugView</summary>

- Key names appear only with `audit` (204–211, 400, 401, 410, 420) or `verbose` (500).
  Created-key events (209, 210 on delete, 211) always carry the Key Vault key id
  (`keyVaultKey`). Caller-supplied names lose control characters and are cut at 128 characters.
- Application Insights gets every event (no rate limit) as `customEvents`, from a background
  thread that never blocks or fails a signature.
- Every event also goes to `OutputDebugString` (DebugView).

</details>

![From event to alert: the KSP writes the Event Log (warnings and errors at most once per id per 60 seconds, 410 and 420 only with audit); the Datadog agent feeds monitors, the Azure Monitor agent and a DCR feed Log Analytics with KQL alerts and a workbook, Application Insights optionally gets every event; Key Vault AuditEvent goes to Log Analytics through diagnostic settings, off by default; OutputDebugString for DebugView](../diagrams/events-pipeline.light.svg#gh-light-mode-only)
![From event to alert: the KSP writes the Event Log (warnings and errors at most once per id per 60 seconds, 410 and 420 only with audit); the Datadog agent feeds monitors, the Azure Monitor agent and a DCR feed Log Analytics with KQL alerts and a workbook, Application Insights optionally gets every event; Key Vault AuditEvent goes to Log Analytics through diagnostic settings, off by default; OutputDebugString for DebugView](../diagrams/events-pipeline.dark.svg#gh-dark-mode-only)

*From the Event Log and Key Vault's own audit log to alerts.*

Ready-made: [Datadog agent config + monitors](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/monitoring/datadog),
[Azure Monitor DCR, KQL, alert rules and workbook](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/monitoring/azure-monitor).
