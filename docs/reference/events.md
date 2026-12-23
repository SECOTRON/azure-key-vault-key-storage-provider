---
title: "Events and telemetry"
description: "Event Log ids, levels and alerts, Application Insights and the Key Vault audit log."
---

Application log, source **`SECOTRON-AKV-KSP`**. Warnings and errors are limited to one per id per
minute **in the Event Log** (Application Insights gets every event). Events never contain key material, digests or signatures; key names appear only with
`audit` (204–211, 400, 401, 410, 420) or `verbose` (500). Events about created keys (209, 210 on
delete, 211) always include the Key Vault key id (`keyVaultKey`), whose name is derived from the
CNG name. Names supplied by callers are stripped of
control characters and cut at 128 characters.

![From event to alert: the KSP writes the Event Log (warnings and errors at most once per id per 60 seconds, 410 and 420 only with audit); the Datadog agent feeds monitors, the Azure Monitor agent and a DCR feed Log Analytics with KQL alerts and a workbook, Application Insights optionally gets every event; Key Vault AuditEvent goes to Log Analytics through diagnostic settings, off by default; OutputDebugString for DebugView](../diagrams/events-pipeline.light.svg#gh-light-mode-only)
![From event to alert: the KSP writes the Event Log (warnings and errors at most once per id per 60 seconds, 410 and 420 only with audit); the Datadog agent feeds monitors, the Azure Monitor agent and a DCR feed Log Analytics with KQL alerts and a workbook, Application Insights optionally gets every event; Key Vault AuditEvent goes to Log Analytics through diagnostic settings, off by default; OutputDebugString for DebugView](../diagrams/events-pipeline.dark.svg#gh-dark-mode-only)

*From the Event Log and Key Vault's own audit log to alerts.*

| Id | Level | Meaning | Alert? |
| --- | --- | --- | --- |
| 100 | Info | Provider loaded (number of configured keys, process name) | |
| 101 | Error (Warning: Application Insights setting unusable) | Configuration missing, invalid or not protected (the text includes the icacls fix) | ✅ |
| 200 | Warning/Error | Key Vault unreachable or transient errors | ✅ if repeated |
| 201 | Warning | Throttled by Key Vault (retrying) | ✅ if > 10 / 30 min |
| 202 | Error | Access denied: the identity needs `keys/read` plus `keys/sign/action` (or `keys/decrypt/action` for decryption) on the key | ✅ |
| 203 | Error | Configured key not found in Key Vault | ✅ |
| 204 | Warning | A key was requested that is not in `config.json` | |
| 205 | Warning | A key URI has no version; the current one is pinned until restart | ✅ |
| 206 | Warning | Key creation refused: the name is not in `config.json` and the process (named in the event) is not listed under `create`, or the request does not match the configured key | |
| 207 | Warning | A process whose identity is not allowed tried to open a key (caller SID, process) | ✅ |
| 208 | Info | A key creation request was bound to the configured Key Vault key (CA renewal with a new key) | |
| 209 | Info | [Key creation](configuration.md#key-creation): a key was created in Key Vault (*KeyCreated*, with its key id), or a created key was deleted through CNG and in Key Vault (*KeyDeleted*) | |
| 210 | Warning | A listed process asked for a key its `create` entry does not allow (key type, size, usage, an exportable key, replacing an existing name), or Key Vault refused to delete a created key (no `keys/delete`) | |
| 211 | Error | Creating a key in Key Vault, recording it, or deleting it failed (Key Vault error, a key of that name made for something else) | ✅ |
| 300 | Error | Could not get a token (managed identity / service principal) | ✅ |
| 400 | Error | A signing operation failed | ✅ |
| 401 | Error | An RSA decryption through Key Vault failed | ✅ |
| 410 | Info | Signature created (Event Log: `audit` only; always sent to Application Insights, without the key name unless `audit`) | |
| 420 | Info | Decryption completed (same rules as 410) | |
| 500 | Verbose | Trace of each CNG call (`verbose` only) | |
| 900 | Error | Unexpected internal error, failed safely | ✅ |

**Application Insights** (optional, off by default): set `app_insights_connection_string`; the
same events plus signing latency go out as `customEvents` from a background thread that can
never block or fail a signature. **Debugger channel**: events also go to `OutputDebugString`
(Sysinternals DebugView).

Ready-made: [Datadog agent config + monitors](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/monitoring/datadog),
[Azure Monitor DCR, KQL, alert rules and workbook](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/tree/main/samples/monitoring/azure-monitor).
Key Vault's own `AuditEvent` log records every `sign` call server-side, **if** the vault's
diagnostic settings send it somewhere (Log Analytics): it is off by default. That is the audit
trail the CA server cannot tamper with.
