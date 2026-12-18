# Technical reference

Everything an engineer needs to plan, configure, operate and assess SECOTRON Azure Key Vault KSP.
The [README](../README.md) has the short version.

- [Requirements](#-requirements)
- [Components](#-components)
- [Configuration reference](#-configuration-reference)
- [Authentication](#-authentication)
- [Network: private endpoints, firewalls, proxies](#-network-private-endpoints-firewalls-proxies)
- [CA naming convention](#ca-naming-convention)
- [Key Vault limits, retries and queueing](#-key-vault-limits-retries-and-queueing)
- [Events and telemetry](#-events-and-telemetry)
- [Security model](#-security-model)
- [Cost: HSM appliance vs Key Vault](#-cost-hsm-appliance-vs-key-vault)
- [How it is tested](#-how-it-is-tested)
- [Limitations](#-limitations)

## 📋 Requirements

| Area | Requirement |
| --- | --- |
| OS | Windows Server 2019, 2022 or 2025 (x64), Desktop Experience or Server Core |
| Role | AD CS Certification Authority (standalone root tested; enterprise / subordinate not yet) |
| Vault | Azure Key Vault **Standard** or **Premium**, or **Managed HSM**; RBAC permission model recommended |
| Key | RSA 2048 / 3072 / 4096 or EC P-256 / P-384 / P-521, `sign` operation enabled, created in Key Vault |
| Identity | Managed identity of the Azure VM / scale set (recommended), or an Entra ID service principal |
| Role assignment | **Key Vault Crypto User** on the key (or on the vault). Nothing more is needed |
| Network | HTTPS (443) to `*.vault.azure.net` (or your private endpoint), and to `login.microsoftonline.com` for a service principal; IMDS `169.254.169.254` for a managed identity |
| Not supported yet | Azure Arc and App Service managed identities (they use a different local endpoint) |

## 🧱 Components

| File | Installed to | Purpose |
| --- | --- | --- |
| `secotron_akv_ksp.dll` | `%windir%\System32` | The CNG Key Storage Provider, loaded by `certsvc`, `certutil`, `certreq` and any CNG client |
| `secotron-akv-ksp.exe` | `%ProgramFiles%\SECOTRON\AKV-KSP` (on `PATH`) | CLI: `install`, `uninstall`, `status`, `check-update`, `protect-secret`, `version` |
| `config.json` | `%ProgramData%\SECOTRON\AKV-KSP` | Your configuration. Never created or removed by the installer |

Provider name: **`SECOTRON Azure Key Vault Key Storage Provider`**. `install` registers it in the
CNG KEY_STORAGE interface directly after the Microsoft Software KSP (see
[TROUBLESHOOTING](../TROUBLESHOOTING.md#ad-cs-setup-does-not-list-the-provider) for why the
position matters on Azure VMs) and registers the Event Log source `SECOTRON-AKV-KSP`.

CLI exit codes: `status` 0 healthy, 1 not registered, 3 hidden behind a failing provider;
`check-update` 0 up to date, 4 newer release available, 1 check failed.

## ⚙️ Configuration reference

Path: `%ProgramData%\SECOTRON\AKV-KSP\config.json`, or the file named by the system environment
variable `SECOTRON_AKV_CONFIG`. UTF-8 with or without BOM. Read once per process; restart
`certsvc` after a change.

```jsonc
{
  // Key container name (what AD CS calls the key, normally the CA name) -> Key Vault key id.
  "keys": {
    "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/0123456789abcdef0123456789abcdef"
  },

  // Optional. Omit for the system-assigned managed identity.
  "auth": { "method": "managed_identity", "client_id": "<user-assigned identity client id>" },

  // Optional. Defaults shown.
  "diagnostics": {
    "event_log": true,           // warnings/errors + load event to the Application log
    "audit": false,              // one event (410) per signature, with the key name
    "verbose": false,            // trace events (500): every CNG call, for troubleshooting only
    "app_insights_connection_string": null   // set to send events + latency to Application Insights
  }
}
```

| Setting | Notes |
| --- | --- |
| `keys` | Names are case-sensitive, up to 255 characters, spaces allowed. Key Vault key names allow only `a-z A-Z 0-9 -`, so the two names usually differ (`SECOTRON Root CA R1` → `secotron-root-ca-r1`) |
| key version | **Pin it.** Without a version, the version current at first use is pinned for the 5-minute public-key cache, so public key and signature never disagree; but a key rotation in Key Vault would then silently change the CA key. AD CS renewal with a *new* key = new Key Vault version + new config entry |
| `auth` | `managed_identity` (default) or `service_principal`, see [Authentication](#-authentication). The older top-level `managed_identity_client_id` still works |
| `diagnostics.*` | See [Events and telemetry](#-events-and-telemetry) |

More examples in [`samples/config/`](../samples/config): user-assigned identity, Managed HSM,
several CAs, service principal with certificate or secret, sovereign cloud, full telemetry.

## 🔑 Authentication

![Authentication options](diagrams/auth-options.png)

*Managed identity (recommended) vs service principal (discouraged).*

### Managed identity (recommended)

No credential exists on the server; Azure rotates everything. The token comes from the Instance
Metadata Service (`169.254.169.254`, never proxied), is cached and refreshed 5 minutes before
expiry. With several user-assigned identities on the VM, set `auth.client_id`.

### Service principal (discouraged)

For CA servers outside Azure (on-premises, other clouds) where Azure Arc is not an option.
**We advise against it**: a credential that can sign with your CA key now lives on the CA
server, and its rotation is your job. If you must:

| Credential | How | Prefer? |
| --- | --- | --- |
| **Certificate** in `LocalMachine\My` | The provider signs a 10-minute JWT client assertion (RS256, `x5t` + `x5t#S256`) with the certificate's CNG private key. Mark the key non-exportable, or keep it in the TPM (`Microsoft Platform Crypto Provider`) | ✅ yes |
| **Client secret** | Stored DPAPI-encrypted for the machine (`client_secret_dpapi`). Any process on this server can decrypt it, no other machine can | only if you cannot use a certificate |

```json
{ "keys": { "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" },
  "auth": { "method": "service_principal",
            "tenant_id": "<tenant guid>", "client_id": "<app id>",
            "certificate_thumbprint": "<40 hex chars>" } }
```

Import the certificate with a **CNG** key (legacy CryptoAPI keys are not supported), non-exportable:

```powershell
certutil -p <pfx password> -csp "Microsoft Software Key Storage Provider" -importPFX My .\ca-sp.pfx NoExport
```

Then give the CA service account read access to its private key (`certlm.msc` → *Manage
Private Keys*; `SYSTEM` already has it). Thumbprints may contain spaces as copied from certlm.msc.

For a secret: `secotron-akv-ksp protect-secret` (reads the secret from stdin, never from the
command line) prints the value for `client_secret_dpapi`. Sovereign clouds: set
`authority_host` (for example `https://login.microsoftonline.us`).

Hardening when using a service principal:

- The app registration gets **Key Vault Crypto User on the CA key only**, nothing else.
- Restrict the config file and the certificate's private key to `SYSTEM`, `Administrators` and
  the CA service account.
- Entra ID: use a [workload identity Conditional Access policy](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity)
  (named locations) and alert on sign-ins from elsewhere.
- Short credential lifetime; rotate and update the thumbprint.

## 🌐 Network: private endpoints, firewalls, proxies

![Private endpoint network](diagrams/private-endpoint.png)

*Private endpoint, private DNS zone, optional on-premises CA and HTTPS proxy.*

- **Private endpoints work.** The provider just resolves `<vault>.vault.azure.net`; with a private
  endpoint and the `privatelink.vaultcore.azure.net` private DNS zone linked to the VNet (or a
  conditional forwarder on-premises) that resolves to the private IP. Managed HSM uses
  `privatelink.managedhsm.azure.net`.
- Vault firewall: allow the private endpoint (and disable public access), or the server's
  public egress IP.
- **Proxy**: set the system environment variables `HTTPS_PROXY` (and `NO_PROXY`), then restart
  `certsvc`. WinHTTP / IE proxy settings are not used. IMDS is always reached directly.
- **TLS inspection**: TLS uses SChannel and the Windows certificate store, so an inspection CA
  trusted by the machine is trusted here too.
- Redirects are never followed, so a bearer token cannot be sent to another host.

## CA naming convention

![CA naming convention](diagrams/ca-naming.png)

*Example hierarchy with CA names and their Key Vault key names.*

The key container name is the CA name: AD CS uses it for the CA certificate subject, the
registry, the database and the CRL file names. We recommend the widely used scheme

> **`<Organisation> <Role> CA <Type letter><Generation>`**

| Example | Meaning |
| --- | --- |
| `SECOTRON Root CA R1` | Root CA, generation 1 (`R2` after a root key replacement) |
| `SECOTRON IM SSL CA X1` | Intermediate (issuing) CA for TLS server certificates, generation 1 |
| `SECOTRON SSL Interception CA S1` | Subordinate CA used by a TLS-inspection proxy |
| `SECOTRON User CA U1` | Issuing CA for user / S/MIME certificates |

The letter-plus-number suffix is the convention public CAs use to tell **instances and types**
apart (for example Let's Encrypt's `R10`/`E5`, ISRG `Root X1`, GlobalSign `R3`/`R6`): the letter
names the type or key family, the number the generation. A new key means a new number, never a
reused name, so certificates, CRLs and chains stay unambiguous. Key Vault key names use the
lower-case dashed form: `secotron-root-ca-r1`, `secotron-im-ssl-ca-x1`.

## 📈 Key Vault limits, retries and queueing

![Retries and throttling](diagrams/retry-throttling.png)

*What happens to one signature on 200, 401, 429, 5xx or a network error.*

Service limits, per vault, per region, per **10 seconds** ([Microsoft](https://learn.microsoft.com/azure/key-vault/general/service-limits)):

| Key type | Premium / HSM key | Standard / software key |
| --- | ---: | ---: |
| RSA 2048, EC P-256/384/521 | 2,000 | 4,000 |
| RSA 3072 | 500 | 1,000 |
| RSA 4096 | 250 | 500 |

Across all vaults of a subscription the limit is 5× the per-vault value. A token is cached and
the public key is cached for 5 minutes, so **one certificate or CRL = one Key Vault `sign` call**.

**Do typical CAs get near the limit? No.**

| Scenario | Signatures | Peak rate | vs. tightest limit (RSA-4096 HSM, 25/s) |
| --- | --- | --- | --- |
| Offline / standalone root: a few sub-CA certs + CRL per year | ~10 / year | — | 0 % |
| Issuing CA, 5,000 users, auto-enrolment, CRL every hour + delta | ~10k / day | burst of a few / s at logon peaks | < 20 % |
| Big issuing CA, 100,000 certs / day | 100k / day ≈ 1.2 / s | tens / s on bursts | possible only on bursts → retried |
| Mass re-issuance (e.g. 50k certs in one go) on RSA-4096 HSM | 50k | as fast as AD CS can | **will throttle** → paced by retries; use RSA-2048/EC or several CAs |

**What happens when Key Vault throttles (HTTP 429) or fails (5xx, network):**

- There is **no client-side queue**: AD CS calls the provider synchronously and the provider
  blocks that calling thread until Key Vault answers. AD CS's own request processing is the queue.
- Up to **4 attempts** per call. Waits: `Retry-After` from Key Vault (capped at 10 s), otherwise
  exponential 250 ms → 500 ms → 1 s. Connect timeout 5 s, overall 20 s per attempt.
- A 401 refreshes the token once and retries.
- Event **201** (throttled) / **200** (unreachable) is logged, rate-limited to one per minute.
- When all attempts fail, the signature fails: AD CS marks the request failed (it can be
  resubmitted with `certutil -resubmit`) or retries CRL publication on its next cycle.

## 📣 Events and telemetry

Application log, source **`SECOTRON-AKV-KSP`**. Warnings and errors are limited to one per id per
minute. Events never contain key material, digests or signatures; key names appear only with
`audit` (410) or `verbose` (500).

| Id | Level | Meaning | Alert? |
| --- | --- | --- | --- |
| 100 | Info | Provider loaded (number of configured keys) | |
| 101 | Error | Configuration missing or invalid | ✅ |
| 200 | Warning/Error | Key Vault unreachable or transient errors | ✅ if repeated |
| 201 | Warning | Throttled by Key Vault (retrying) | ✅ if > 10 / 30 min |
| 202 | Error | Access denied: identity needs *Key Vault Crypto User* | ✅ |
| 203 | Error | Configured key not found in Key Vault | ✅ |
| 204 | Warning | A key was requested that is not in `config.json` | |
| 206 | Warning | Key creation requested; create keys in Key Vault instead | |
| 300 | Error | Could not get a token (managed identity / service principal) | ✅ |
| 400 | Error | A signing operation failed | ✅ |
| 410 | Info | Signature created (`audit` only) | |
| 500 | Verbose | Trace of each CNG call (`verbose` only) | |
| 900 | Error | Unexpected internal error, failed safely | ✅ |

**Application Insights** (optional, off by default): set `app_insights_connection_string`; the
same events plus signing latency go out as `customEvents` from a background thread that can
never block or fail a signature. **Debugger channel**: events also go to `OutputDebugString`
(Sysinternals DebugView).

Ready-made: [Datadog agent config + monitors](../samples/monitoring/datadog),
[Azure Monitor DCR, KQL, alert rules and workbook](../samples/monitoring/azure-monitor).
Key Vault's own diagnostic logs (`AuditEvent`) record every `sign` call server-side as well:
send them to Log Analytics for an audit trail the CA server cannot tamper with.

## 🛡️ Security model

- **Sign-only.** No create, import, export, decrypt or delete of Key Vault keys. Unnamed
  `CreatePersistedKey` returns a template object (CertEnroll probes with it) that can never be
  finalised; named creation is refused (event 206).
- Signature **verification** (`NCryptVerifySignature`, e.g. .NET `VerifyData`, `certutil
  -verifykeys`) runs locally with BCrypt and the public key; it never calls Key Vault.
- The provider holds no secret with managed identity. Access is **Key Vault Crypto User**
  (`keys/sign`, `keys/read`), revocable centrally and instantly.
- Every operation is visible in Key Vault's `AuditEvent` log, independent of the CA server.
- Supply chain: SHA-pinned GitHub Actions, `cargo-deny` (licences, advisories), CodeQL, gitleaks,
  SBOM (SPDX) and build-provenance attestations on every release (`gh attestation verify`),
  immutable releases.
- What it does **not** protect against: an attacker with admin rights on the CA server can ask
  the provider to sign while they control the server, exactly like with a network HSM. They
  cannot take the key with them, and access stops the moment the identity's role is removed.

## 💶 Cost: HSM appliance vs Key Vault

Indicative, Azure prices in USD list price (West Europe), appliance prices in EUR, excluding VAT; check the [Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/?service=key-vault)
for your region and currency.

| Option | One-off | Yearly (one CA key) | Notes |
| --- | ---: | ---: | --- |
| On-prem network HSM (e.g. Thales Luna, Entrust nShield) | ~€25k–€60k for a redundant pair ³ | ~€5k–€15k support + datacentre + specialist time | Hardware refresh every 5–7 years |
| Azure Managed HSM | — | ≈ $28k (≈ $3.20 / h per pool) | Single tenant, FIPS 140-3 Level 3 |
| **Key Vault Premium, HSM key** (RSA 2048) | — | **≈ $12** (≈ $1 / month) + ≈ $0.03 per 10k signatures | FIPS 140 Level 3 HSM |
| **Key Vault Premium, HSM key** (RSA 3072/4096, EC) | — | **≈ $60** (≈ $5 / month) + operations | |
| Key Vault Standard, software key | — | ≈ $0.03 per 10k operations | FIPS 140 Level 1 |

³ No public list prices exist; range from published reseller quotes and our experience. Ask
vendors for a quote.

**Saving**: for a typical company PKI (one root, one or two issuing CAs) Key Vault Premium is a
few hundred euros a year against tens of thousands for an HSM pair. If this project makes that
possible for you, please [sponsor it](https://github.com/sponsors/thomasgeens) with a small part
of the difference — an invoice is available on request via [support@secotron.eu](mailto:support@secotron.eu).

## 🧪 How it is tested

![Test infrastructure](diagrams/test-infrastructure.png)

- **Unit tests** (every push): the CNG function table against a fake backend, the Key Vault and
  Entra ID clients against a local mock HTTP server (retries, throttling, token refresh, errors).
- **Static checks**: rustfmt, clippy (Linux, MSVC and mingw targets), cargo-deny, CodeQL,
  PSScriptAnalyzer + Pester, ShellCheck, actionlint + zizmor, OpenTofu validate, gitleaks, MSI build.
- **VM tests** (weekly, on demand, `run-vm-tests` PR label): OpenTofu creates per-run Standard and
  Premium vaults with RSA / EC / HSM keys and a Windows Server VM per image (2019, 2022, 2025;
  Desktop and Core). The suite registers the provider, signs via .NET, installs a standalone root
  CA on each key, issues a certificate, publishes a CRL, restarts the service, renews the CA
  certificate and checks every certificate against Key Vault's public key; then destroys all.
  A scheduled cleanup removes leftovers of crashed runs every 6 hours.

![Release pipeline](diagrams/release-pipeline.png)

*From a Conventional Commit pull request to a verified, immutable release.*

## 🚧 Limitations

- Not yet tested: enterprise and subordinate CAs, OCSP responder signing keys, HSM-backed ECDSA
  CA keys, multi-day soak.
- Azure Arc / App Service managed identities: not yet supported (use a service principal).
- One identity per process: all keys in `config.json` use the same authentication.
- Key archival / KRA and any decryption: not supported (sign-only).
