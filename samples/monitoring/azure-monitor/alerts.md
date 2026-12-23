# Azure Monitor alert rules (log search alerts)

Create these as **log search alert rules** (Azure portal: *Monitor → Alerts →
Create → Alert rule*, signal type *Custom log search*). Use the Log Analytics
workspace (for `Event`) or the Application Insights resource (for
`customEvents`) as the scope. Attach an action group to send the notification.

| Alert | Scope | Query | Condition | Frequency / window | Severity |
|---|---|---|---|---|---|
| KSP cannot reach or use Key Vault | Workspace | see 1 | Number of results > 0 | 5 min / 5 min | 1 (Error) |
| Signing, decryption and key failures | App Insights | see 2 | Number of results > 0 | 5 min / 5 min | 1 (Error) |
| Sustained throttling | App Insights | see 3 | Number of results > 0 | 15 min / 30 min | 2 (Warning) |
| KSP not signing anymore (optional) | App Insights | see 4 | Number of results > 0 | 1 h / 1 h | 2 (Warning) |
| CA key used by another identity or address | Workspace | [`misuse-detection.kql`](misuse-detection.kql) m1 | Number of results > 0 | 5 min / 5 min | 0 (Critical) |
| Unusual signing volume | Workspace | `misuse-detection.kql` m2 | Number of results > 0 | 1 h / 1 h | 1 (Error) |
| CA key changed, backed up, deleted or rotated | Workspace | `misuse-detection.kql` m3 | Number of results > 0 | 5 min / 5 min | 0 (Critical) |
| Role assignment changes | Workspace | `misuse-detection.kql` m4 | Number of results > 0 | 5 min / 5 min | 1 (Error) |
| Vault changes or Run Command / extensions on the CA VM | Workspace | `misuse-detection.kql` m5 | Number of results > 0 | 5 min / 5 min | 1 (Error) |
| Caller refused by the provider | Workspace | `misuse-detection.kql` m6 | Number of results > 0 | 5 min / 5 min | 1 (Error) |

Split by `Computer` / `cloud_RoleInstance` (*dimensions* in the rule) to get
one alert per server.

## 1. Critical Event Log errors (from the DCR)

```kusto
Event
| where Source == "SECOTRON-AKV-KSP"
| where EventID in (101, 202, 203, 205, 207, 211, 300, 400, 401, 900)
    or (EventID == 200 and EventLevelName == "Error")
| project TimeGenerated, Computer, EventID, RenderedDescription
```

Event Log entries are rate-limited to one per event ID per 60 s, so count the
*presence* of an event, not its volume.

## 2. Signing, decryption and key failures (App Insights, every failure)

```kusto
customEvents
| where cloud_RoleName == "secotron-akv-ksp"
| where tostring(customDimensions.level) == "Error"
| summarize failures = count() by cloud_RoleInstance, name, eventId = tostring(customDimensions.eventId)
```

## 3. Sustained throttling

```kusto
customEvents
| where cloud_RoleName == "secotron-akv-ksp" and name == "KeyVaultThrottled"
| summarize throttled = count() by cloud_RoleInstance, vault = tostring(customDimensions.vault)
| where throttled > 50
```

Tune the threshold to your signing volume. Occasional 429s are retried
automatically and are harmless; sustained throttling means the vault is near
its limit (HSM RSA-2048/ECC: 2,000 sign ops per 10 s per vault per region,
RSA-3072: 500, RSA-4096: 250; software keys double).

## 4. No signatures (optional heartbeat)

Only useful on a CA that signs continuously (for example CRL publication on a
schedule). Set the window longer than your CRL publication interval.

```kusto
customEvents
| where cloud_RoleName == "secotron-akv-ksp" and name == "SignCompleted"
| summarize signatures = count()
| where signatures == 0
```

The misuse queries (m1-m5) read Key Vault's `AuditEvent` log and the Azure Activity log, so they
work even if the CA server itself is compromised. They need the vault's diagnostic settings
(AuditEvent → the workspace) and the subscription activity log in the same workspace.

## Notes

- Log search alerts bill per rule per evaluation frequency; 5 minutes is a
  reasonable default.
- Application Insights sampling can drop telemetry. If you enabled sampling,
  failure counts are estimates; the Event Log (query 1) is authoritative.
