# Monitoring samples

Ready-to-adapt samples for monitoring the SECOTRON Azure Key Vault KSP. The KSP
writes to the Windows **Application** event log (source `SECOTRON-AKV-KSP`) and,
optionally, to **Application Insights** as `customEvents` (cloud role
`secotron-akv-ksp`).

| File | What it is |
|---|---|
| [`azure-monitor/dcr-windows-events.json`](azure-monitor/dcr-windows-events.json) | ARM template: data collection rule that ships KSP events to a Log Analytics workspace |
| [`azure-monitor/queries.kql`](azure-monitor/queries.kql) | KQL queries: errors by event ID, latency percentiles, throttling, failures, volume |
| [`azure-monitor/misuse-detection.kql`](azure-monitor/misuse-detection.kql) | KQL on Key Vault's audit log and the Activity log: signing by other identities or addresses, unusual volume, key, role and VM changes |
| [`azure-monitor/workbook.json`](azure-monitor/workbook.json) | Azure Monitor workbook (dashboard) on top of Application Insights |
| [`azure-monitor/alerts.md`](azure-monitor/alerts.md) | Log search alert rules to create from the queries |
| [`datadog/conf.d/win32_event_log.d/conf.yaml`](datadog/conf.d/win32_event_log.d/conf.yaml) | Datadog Agent config that collects KSP events from the Event Log |
| [`datadog/monitors.json`](datadog/monitors.json) | Five Datadog log monitors |

## Which events to alert on

| Event ID | Name | Level | Action |
|---|---|---|---|
| 101 | ConfigError | Error | **Alert** - config.json invalid, KSP cannot work |
| 200 | KeyVaultUnavailable | Error | **Alert** - gave up after retries |
| 202 | KeyVaultAccessDenied | Error | **Alert** - missing role on the key (`keys/read` + `keys/sign/action`, or `keys/decrypt/action` for decryption) |
| 203 | KeyNotFound | Error | **Alert** - configured key missing in Key Vault |
| 300 | TokenFailure | Error | **Alert** - managed identity token could not be obtained |
| 400 | SignFailed | Error | **Alert** - a signature failed |
| 401 | DecryptFailed | Error | **Alert** - an RSA decryption through Key Vault failed |
| 211 | KeyCreateFailed / KeyDeleteFailed | Error | **Alert** - creating, recording or deleting a created key failed |
| 900 | InternalError / KeyCreationNotRecorded | Error | **Alert** - please report it |
| 200 | KeyVaultUnavailable | Warning | Warn if sustained - transient 5xx, retrying |
| 201 | KeyVaultThrottled | Warning | Warn if sustained - HTTP 429, retrying |
| 207 | CallerNotAllowed | Warning | **Alert** - a process whose identity is not allowed tried to open a key |
| 205 | KeyVersionNotPinned | Warning | Fix - pin the key version in config.json |
| 204 | KeyNotConfigured | Warning | Config hygiene - an application asked for a key not in config.json |
| 206 | KeyCreationRefused | Warning | Config hygiene - an application tried to create a key that is not in config.json (or that differs from it) |
| 208 | KeyAdopted | Information | A create request was bound to a configured key: expected only during a CA renewal with a new key |
| 210 | KeyCreateRefused / KeyDeleteRefused | Warning | Review - a listed process asked for a key its `create` entry does not allow, or Key Vault refused a delete (no `keys/delete`) |
| 209 | KeyCreated / KeyDeleted | Information | Audit trail of keys the provider created or deleted (`keyVaultKey` property) |
| 100, 410, 420, 500 | ProviderLoaded, SignCompleted, DecryptCompleted, Trace | Info | No alert (410/420 in the Event Log only with `audit=true`, always sent to Application Insights; 500 only with `diagnostics.verbose=true`) |

Warnings and errors are rate-limited in the Event Log to one per event ID per
60 s (the message then says `(N similar events suppressed in the last 60s)`).
Alert on the presence of an event, not on its count. Application Insights
receives every `SignCompleted`/`SignFailed` and `DecryptCompleted`/`DecryptFailed`
(not rate-limited), so use it for volume and latency.

## Azure Monitor

**Event Log to Log Analytics.** The machine needs the Azure Monitor Agent
(Azure VM extension, or Azure Arc for on-premises servers). Deploy the rule and
associate it with each server:

```bash
az deployment group create -g rg-monitoring \
  --template-file azure-monitor/dcr-windows-events.json \
  --parameters workspaceResourceId=/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<ws>

az monitor data-collection rule association create --name secotron-akv-ksp \
  --rule-id /subscriptions/<sub>/resourceGroups/rg-monitoring/providers/Microsoft.Insights/dataCollectionRules/dcr-secotron-akv-ksp \
  --resource /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Compute/virtualMachines/<vm>
```

For an Arc server, use the `Microsoft.HybridCompute/machines/<name>` resource ID.
Events land in the `Event` table.

**Queries.** Open `queries.kql` in *Logs* on the workspace (query a) or the
Application Insights resource (queries b-e) and run one query at a time.

**Workbook.** In the Application Insights resource: *Workbooks → New → Advanced
editor (`</>`) → Gallery template*, paste `workbook.json`, *Apply*, then *Save*.
It shows tiles (signatures, failures, throttling events, p95 latency), latency
by scheme, signature volume, failures and throttling by vault.

**Alerts.** See [`azure-monitor/alerts.md`](azure-monitor/alerts.md).

## Datadog

**Collect events.** On each server with the Datadog Agent: set
`logs_enabled: true` in `datadog.yaml`, copy
`datadog/conf.d/win32_event_log.d/conf.yaml` to
`C:\ProgramData\Datadog\conf.d\win32_event_log.d\conf.yaml`, and restart the
Agent. Events arrive with `source:secotron-akv-ksp service:secotron-akv-ksp`.

**Monitors.** Each array element is one monitor definition. Create them with
the API (one call per element) or paste each into *Monitors → New Monitor →
Import from JSON*:

```bash
jq -c '.[]' datadog/monitors.json | while read -r m; do
  curl -sS -X POST "https://api.datadoghq.eu/api/v1/monitor" \
    -H "Content-Type: application/json" \
    -H "DD-API-KEY: ${DD_API_KEY}" -H "DD-APPLICATION-KEY: ${DD_APP_KEY}" \
    -d "$m"
done
```

Use your Datadog site (`api.datadoghq.com`, `api.datadoghq.eu`, ...) and
replace `@your-oncall-handle` in the messages.

The monitor queries filter on the event ID attribute. Windows classic event
sources render the ID as `Event.System.EventID` with a `Qualifiers` attribute,
which the Agent may turn into `@Event.System.EventID.value`; the queries
accept both forms. Open one KSP log in the Log Explorer, check which attribute
holds the ID and **create a facet for it** (log monitors need a facet to filter
on an attribute). Then simplify the query to the single form you see.

| Monitor | Matches | Threshold |
|---|---|---|
| Access denied / token failure / key not found | IDs 202, 203, 300 | > 0 in 5 min, per host |
| Sustained throttling | ID 201 | warning > 10, critical > 20 in 30 min, per host (one event per minute max) |
| Signing failures | IDs 400, 900 | > 0 in 5 min, per host |
