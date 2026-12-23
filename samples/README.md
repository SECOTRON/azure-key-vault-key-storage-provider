# Samples

| Folder | What |
| --- | --- |
| [config/](config) | `config.json` examples (below). All are validated by the unit tests |
| [roles/](roles) | `CA Key Signer` custom role: only `keys/read` and `keys/sign/action`, for assignment on the CA key; `KSP Key Creator` for a vault dedicated to keys the provider creates; `KSP Key Decryptor` (`keys/read` + `keys/decrypt/action`) for RSA decryption keys |
| [monitoring/](monitoring) | Datadog agent config + monitors; Azure Monitor data collection rule, KQL queries, alert rules and an Application Insights workbook |

Copy one to `%ProgramData%\SECOTRON\AKV-KSP\config.json` (a folder only SYSTEM and Administrators
can change, as the MSI creates it), replace the placeholders and restart `certsvc`. Details: [configuration reference](../docs/reference/configuration.md).

## Config examples

| File | Validated on real infrastructure? |
| --- | --- |
| [managed-identity.json](config/managed-identity.json) | ✅ Azure VM, system-assigned identity |
| [renewed-ca.json](config/renewed-ca.json) | ✅ (new key: software keys) |
| [service-principal-certificate.json](config/service-principal-certificate.json), [service-principal-secret.json](config/service-principal-secret.json) | ✅ on an Azure VM; on-premises: 🧪 testers wanted |
| [full-diagnostics.json](config/full-diagnostics.json) | ✅ Event Log and Application Insights |
| [allowed-callers.json](config/allowed-callers.json) | ✅ Enterprise CA lab (NETWORK SERVICE for OCSP, the AD FS gMSA) |
| [adfs-gmsa.json](config/adfs-gmsa.json) | 🧪 Enterprise CA lab (one-node AD FS farm under a gMSA; give the gMSA read access to the config folder) |
| [user-assigned-identity.json](config/user-assigned-identity.json) | 🧪 testers wanted |
| [azure-arc.json](config/azure-arc.json) | 🧪 testers wanted (new) |
| [managed-hsm.json](config/managed-hsm.json) | 🧪 testers wanted |
| [sovereign-cloud-us-gov.json](config/sovereign-cloud-us-gov.json) | 🧪 testers wanted |
| [dnssec-create.json](config/dnssec-create.json) | ✅ Enterprise CA lab test with `"kty": ["RSA"]` on a Standard vault; `RSA-HSM` needs Premium |

🧪 = implemented, not yet run on real infrastructure. Tried one? Please tell us:
[Testers wanted](../docs/testers-wanted.md).
