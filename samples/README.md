# Samples

| Folder | What |
| --- | --- |
| [config/](config) | `config.json` examples: managed identity (system / user-assigned), Managed HSM, several CAs, service principal (certificate / secret), sovereign cloud, full diagnostics. All are validated by the unit tests |
| [monitoring/](monitoring) | Datadog agent config + monitors; Azure Monitor data collection rule, KQL queries, alert rules and an Application Insights workbook |

Copy one to `%ProgramData%\SECOTRON\AKV-KSP\config.json`, replace the placeholders and restart
`certsvc`. Details: [docs/TECHNICAL.md](../docs/TECHNICAL.md#-configuration-reference).
