---
title: "Authentication"
description: "Managed identity, Azure Arc-enabled servers and service principals: how the provider gets a token."
---

![Authentication: with a managed identity the CA VM gets its token from IMDS or the Arc agent and signs in Key Vault with no secret on the server (recommended); with a service principal a CA server outside Azure gets its token from Entra ID with a certificate or secret that lives on the server (discouraged)](../diagrams/auth-options.light.svg#gh-light-mode-only)
![Authentication: with a managed identity the CA VM gets its token from IMDS or the Arc agent and signs in Key Vault with no secret on the server (recommended); with a service principal a CA server outside Azure gets its token from Entra ID with a certificate or secret that lives on the server (discouraged)](../diagrams/auth-options.dark.svg#gh-dark-mode-only)

*Managed identity (recommended) vs service principal (discouraged).*

## Managed identity (recommended)

No credential exists on the server; Azure rotates everything. The token comes from the Instance
Metadata Service (`169.254.169.254`, never proxied), is cached and refreshed 5 minutes before
expiry. Prefer the **system-assigned** identity (tested): it lives and dies with the VM and
cannot be attached anywhere else. With several user-assigned identities on the VM, set
`auth.client_id` (user-assigned identities: [testers wanted](../testers-wanted.md)).

## Azure Arc-enabled servers ([testers wanted](../testers-wanted.md))

For CA servers on-premises or in other clouds, onboarded to
[Azure Arc](https://learn.microsoft.com/azure/azure-arc/servers/managed-identity-authentication):
the server's system-assigned managed identity, so again no credential to manage. Implemented and
unit-tested, **not yet validated on a real Arc server**: please
[report how it goes](../testers-wanted.md).

```json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" },
  "auth": { "method": "managed_identity", "source": "arc" } }
```

With the default `"source": "auto"` the provider uses Arc whenever the Connected Machine agent
has set the **machine** environment variable `IDENTITY_ENDPOINT`. Grant the role on the key to
the Arc server's identity (its name is the server name). How a token is obtained, and what the
provider checks:

- The endpoint is read from `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
  (the process environment is ignored) and must be exactly `http://localhost:40342` or
  `http://127.0.0.1:40342` with the token path; the provider always connects to `127.0.0.1`,
  never through a proxy, never following redirects, within the 45 s operation limit.
- The agent answers the first request with a challenge naming a key file. The provider only
  reads a regular file (no link or junction) named `<id>.key`, at most 4 KB, directly in
  `%ProgramData%\AzureConnectedMachineAgent\Tokens` (ProgramData from the known-folder API, the
  resolved path checked again after opening). The file content is sent back to the agent once
  and never logged.
- Only SYSTEM, Administrators and members of the *Hybrid agent extension applications* group can
  read that folder. AD CS (SYSTEM) can; another account in `allowed_callers`, such as an Online
  Responder running as NETWORK SERVICE, cannot get a token on an Arc server.
- Arc supports only the **system-assigned** identity: `client_id` with `"source": "arc"` is
  refused.
- Anyone who can run code as an administrator on the Arc server, or run extensions or commands
  on it through Azure, can sign with the CA key: treat the Arc server and its Azure resource as
  **Tier 0**, as for a VM.

## Service principal (discouraged)

For CA servers outside Azure (on-premises, other clouds) where [Azure Arc](#azure-arc-enabled-servers-testers-wanted)
is not an option. Tested with a throwaway app registration on an Azure VM; on-premises
servers: [testers wanted](../testers-wanted.md).
**We advise against it**: a credential that can sign with your CA key now lives on the CA
server, and its rotation is your job. If you must:

| Credential | How | Prefer? |
| --- | --- | --- |
| **Certificate** in `LocalMachine\My` | The provider signs a 10-minute JWT client assertion (RS256, SHA-256 certificate thumbprint `x5t#S256`) with the certificate's CNG private key. Mark the key non-exportable, or keep it in the TPM (`Microsoft Platform Crypto Provider`) | ✅ yes |
| **Client secret** | Stored in **LSA private data** (`L$SECOTRON_AKV_KSP_<client id>`) by `secotron-akv-ksp set-secret`; readable by SYSTEM and administrators only, never in `config.json` | only if you cannot use a certificate |

```json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" },
  "auth": { "method": "service_principal",
            "tenant_id": "<tenant guid>", "client_id": "<app id>",
            "certificate_thumbprint": "<40 hex chars>" } }
```

Best: create the key on the server in the TPM (`Microsoft Platform Crypto Provider`) and register
only the public certificate with the app. Otherwise import a PFX with a **CNG** key (legacy
CryptoAPI keys are not supported), non-exportable; `certutil` prompts for the password, so it
never lands in the shell history. Delete the PFX afterwards:

```text
certutil -csp "Microsoft Software Key Storage Provider" -importPFX My .\ca-sp.pfx NoExport
Remove-Item .\ca-sp.pfx
```

AD CS runs as LocalSystem, which can already use keys in `LocalMachine\My`; grant nobody else
access. Thumbprints may contain spaces as copied from certlm.msc.

For a secret (elevated; read from stdin, never from the command line):

```text
secotron-akv-ksp set-secret <app id>          # prompts; or pipe it in
secotron-akv-ksp remove-secret <app id>       # when rotating away from secrets
```

and set `"client_secret": "lsa"` in the `auth` block. `tenant_id` is the directory GUID or a
verified domain, `client_id` the application GUID. Sovereign clouds ([testers wanted](../testers-wanted.md)): set `authority_host` to
`https://login.microsoftonline.us`, `https://login.chinacloudapi.cn` or
`https://login.partner.microsoftonline.cn`; other hosts are refused.

Hardening when using a service principal:

- The app registration gets the signing role **on the CA key only**, nothing else.
- No app owners; an [app management policy](https://learn.microsoft.com/graph/api/resources/applicationauthenticationmethodpolicy)
  that blocks password credentials on it; alert on credential changes to the app and its
  service principal (Entra audit log: *Update application – Certificates and secrets management*).
- Entra ID: a [workload identity Conditional Access policy](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity)
  (named locations; needs Workload Identities Premium) and alerts on sign-ins from elsewhere.
- Short certificate lifetime. Rotate with overlap: add the new certificate to the app, import it,
  update the thumbprint, restart `certsvc`, then remove the old one from the app.
