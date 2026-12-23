---
title: "Authentication"
description: "Managed identity, Azure Arc-enabled servers and service principals: how the provider gets a token."
---

How the provider gets an Entra ID token for Key Vault. Use a **managed identity**; a service
principal only when neither an Azure VM nor Azure Arc is an option.

| Server | Method | Credential on the server | Status |
| --- | --- | --- | --- |
| Azure VM | Managed identity, system-assigned (default) | none | ✅ tested, recommended |
| Azure VM | Managed identity, user-assigned (`auth.client_id`) | none | 🧪 [testers wanted](../testers-wanted.md) |
| Elsewhere | [Azure Arc](#azure-arc-enabled-servers-testers-wanted) managed identity | none | 🧪 [testers wanted](../testers-wanted.md) |
| Elsewhere | [Service principal](#service-principal-discouraged): certificate or LSA secret | yes | ✅ tested on an Azure VM (manual script), discouraged |

![Authentication: with a managed identity the CA VM gets its token from IMDS or the Arc agent and signs in Key Vault with no secret on the server (recommended); with a service principal a CA server outside Azure gets its token from Entra ID with a certificate or secret that lives on the server (discouraged)](../diagrams/auth-options.light.svg#gh-light-mode-only)
![Authentication: with a managed identity the CA VM gets its token from IMDS or the Arc agent and signs in Key Vault with no secret on the server (recommended); with a service principal a CA server outside Azure gets its token from Entra ID with a certificate or secret that lives on the server (discouraged)](../diagrams/auth-options.dark.svg#gh-dark-mode-only)

## Managed identity (recommended)

Token from IMDS (`169.254.169.254`, never proxied), refreshed 5 minutes before expiry. Prefer
**system-assigned** (it lives and dies with the VM); for a user-assigned one set `auth.client_id`.

## Azure Arc-enabled servers ([testers wanted](../testers-wanted.md))

Servers onboarded to [Azure Arc](https://learn.microsoft.com/azure/azure-arc/servers/managed-identity-authentication)
use their system-assigned identity. Unit-tested, **not yet validated on a real Arc server**.

```json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" },
  "auth": { "method": "managed_identity", "source": "arc" } }
```

The default `"source": "auto"` picks Arc when the **machine** variable `IDENTITY_ENDPOINT` is set.
Grant the role on the key to the Arc server's identity (named after the server).

> **Note** Admins on the Arc server, and Azure roles that can run extensions or commands on it,
> can sign with the CA key: treat the server and its Azure resource as **Tier 0**.

<details>
<summary>How the Arc token is obtained</summary>

- Endpoint read from `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment` only;
  must be `http://localhost:40342` or `http://127.0.0.1:40342` plus the token path. Always
  `127.0.0.1`, no proxy, no redirects, within the 45 s operation limit.
- The agent's challenge names a key file: read only as a regular file (no link or junction)
  `<id>.key`, at most 4 KB, directly in `%ProgramData%\AzureConnectedMachineAgent\Tokens`
  (path re-checked after opening), sent back once, never logged.
- That folder is readable by SYSTEM, Administrators and *Hybrid agent extension applications*
  only: AD CS (SYSTEM) gets a token; an Online Responder as NETWORK SERVICE does not.
- System-assigned only: `client_id` with `"source": "arc"` is refused.

</details>

## Service principal (discouraged)

A credential that can sign with your CA key lives on the server, and you rotate it.

| Credential | How | Prefer? |
| --- | --- | --- |
| **Certificate** in `LocalMachine\My` | its CNG key (TPM: `Microsoft Platform Crypto Provider`) signs a 10-minute JWT assertion (RS256, `x5t#S256`) | ✅ yes |
| **Client secret** | LSA private data `L$SECOTRON_AKV_KSP_<client id>`; admins and SYSTEM only, never in `config.json` | only without a certificate |

```json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" },
  "auth": { "method": "service_principal",
            "tenant_id": "<tenant guid>", "client_id": "<app id>",
            "certificate_thumbprint": "<40 hex chars>" } }
```

`tenant_id`: GUID or verified domain; thumbprints may contain spaces.

1. **Certificate**: best, a TPM key with only the certificate registered with the app; or a PFX
   with a **CNG** key (not legacy CryptoAPI), imported non-exportable. Only LocalSystem (AD CS)
   needs access.

```text
certutil -csp "Microsoft Software Key Storage Provider" -importPFX My .\ca-sp.pfx NoExport
Remove-Item .\ca-sp.pfx
```

2. **Or a secret** (elevated, from stdin), then `"client_secret": "lsa"` in `auth`:

```text
secotron-akv-ksp set-secret <app id>          # prompts; or pipe it in
secotron-akv-ksp remove-secret <app id>       # when rotating away from secrets
```

**Sovereign clouds** ([testers wanted](../testers-wanted.md)): `authority_host` =
`https://login.microsoftonline.us`, `https://login.chinacloudapi.cn` or
`https://login.partner.microsoftonline.cn`; other hosts are refused.

<details>
<summary>Hardening a service principal</summary>

- Signing role **on the CA key only**; no app owners.
- An [app management policy](https://learn.microsoft.com/graph/api/resources/applicationauthenticationmethodpolicy)
  blocking password credentials; alerts on credential changes (Entra audit log: *Update
  application – Certificates and secrets management*).
- A [workload identity Conditional Access policy](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity)
  (named locations; Workload Identities Premium) and alerts on sign-ins from elsewhere.
- Short certificate lifetime; rotate with overlap: add the new certificate to the app, import it,
  update the thumbprint, restart `certsvc`, remove the old one.

</details>
