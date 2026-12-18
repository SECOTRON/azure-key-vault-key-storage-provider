# Samples

| Folder | What |
| --- | --- |
| [config/](config) | `config.json` examples: managed identity (system / user-assigned), Managed HSM, a CA renewed with a new key (old and new key), service principal (certificate / LSA secret), sovereign cloud, full diagnostics, extra allowed callers. All are validated by the unit tests |
| [roles/](roles) | `CA Key Signer` custom role: only `keys/read` and `keys/sign/action`, for assignment on the CA key |
| [monitoring/](monitoring) | Datadog agent config + monitors; Azure Monitor data collection rule, KQL queries, alert rules and an Application Insights workbook |

Copy one to `%ProgramData%\SECOTRON\AKV-KSP\config.json` (a folder only SYSTEM and Administrators
can change, as the MSI creates it), replace the placeholders and restart `certsvc`. Details: [docs/TECHNICAL.md](../docs/TECHNICAL.md#-configuration-reference).
