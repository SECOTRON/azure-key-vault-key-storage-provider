# Technical reference

Everything an engineer needs to plan, configure, operate and assess SECOTRON Azure Key Vault KSP.
The [README](../README.md) has the short version.

- [Requirements](#-requirements)
- [Components](#-components)
- [Configuration reference](#-configuration-reference)
- [Vault setup for a CA key](#-vault-setup-for-a-ca-key)
- [Authentication](#-authentication)
- [Network: private endpoints, firewalls, proxies](#-network-private-endpoints-firewalls-proxies)
- [CA naming convention](#ca-naming-convention)
- [Renewing the CA certificate](#-renewing-the-ca-certificate)
- [Other signers: Online Responder, AD FS, DNSSEC](#-other-signers-online-responder-ad-fs-dnssec)
- [Key Vault limits, retries and queueing](#-key-vault-limits-retries-and-queueing)
- [Events and telemetry](#-events-and-telemetry)
- [Security model](#-security-model)
- [Cost: HSM appliance vs Key Vault](#-cost-hsm-appliance-vs-key-vault)
- [How it is tested](#-how-it-is-tested)
- [Upgrades](#-upgrades)
- [Limitations](#-limitations)

## 📋 Requirements

| Area | Requirement |
| --- | --- |
| OS | Windows Server 2019, 2022 and 2025 (x64), Desktop Experience or Server Core: all tested in the VM matrix (Datacenter, Azure images). Other editions and non-Azure installs: [testers wanted](TESTERS-WANTED.md). 2016 is not supported |
| Role | AD CS Certification Authority (standalone root and standalone subordinate tested; enterprise: [testers wanted](TESTERS-WANTED.md)) |
| Vault | Azure Key Vault **Standard** or **Premium** (both tested); **Managed HSM** uses the same API but is not validated yet ([testers wanted](TESTERS-WANTED.md)); RBAC permission model recommended |
| Key | RSA 2048 / 4096 or EC P-256 (tested); RSA 3072, EC P-384 / P-521 ([testers wanted](TESTERS-WANTED.md)). `sign` operation enabled, created in Key Vault |
| Identity | Managed identity of the Azure VM / scale set (recommended; system-assigned tested), of an Azure Arc-enabled server ([testers wanted](TESTERS-WANTED.md)), or an Entra ID service principal |
| Role assignment | On **the key**, never the vault: the [`CA Key Signer`](../samples/roles) custom role (`keys/read` + `keys/sign/action` only) or **Key Vault Crypto User** (also allows encrypt, decrypt, wrap, unwrap) |
| Network | HTTPS (443) to `*.vault.azure.net` / `*.managedhsm.azure.net` (or your private endpoint), and to `login.microsoftonline.com` for a service principal; IMDS `169.254.169.254` for an Azure VM managed identity, the Arc agent on `localhost:40342` for an Azure Arc-enabled server. Sovereign clouds ([testers wanted](TESTERS-WANTED.md)): `vault.usgovcloudapi.net`, `vault.azure.cn` and their Managed HSM and sign-in hosts; other hosts are refused |
| Not supported | App Service managed identities; user-assigned identities on Azure Arc |

## 🧱 Components

| File | Installed to | Purpose |
| --- | --- | --- |
| `secotron_akv_ksp.dll` | `%windir%\System32` | The CNG Key Storage Provider, loaded by `certsvc`, `certutil`, `certreq` and any CNG client |
| `secotron-akv-ksp.exe` | `%ProgramFiles%\SECOTRON\AKV-KSP` (on `PATH`) | CLI: `install`, `uninstall [name] [--force]`, `status`, `set-secret` / `remove-secret <client id>`, `check-update`, `version` |
| `config.json` | `%ProgramData%\SECOTRON\AKV-KSP` | Your configuration. The installer creates the folder (owner Administrators; SYSTEM and Administrators only, nothing inherited) but never creates or removes the file |

Provider name: **`SECOTRON Azure Key Vault Key Storage Provider`**. `install` registers it in the
CNG KEY_STORAGE interface directly after the Microsoft Software KSP (see
[TROUBLESHOOTING](../TROUBLESHOOTING.md#ad-cs-setup-does-not-list-the-provider) for why the
position matters on Azure VMs) and registers the Event Log source `SECOTRON-AKV-KSP`.

CLI exit codes: `status` 0 healthy, 1 not registered, 3 hidden behind a failing provider;
`check-update` 0 up to date, 4 newer release available, 1 check failed.

## ⚙️ Configuration reference

Path: `%ProgramData%\SECOTRON\AKV-KSP\config.json`, or the absolute path in the **machine**
environment variable `SECOTRON_AKV_CONFIG` (read from
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`; the environment of the
process that loads the provider is ignored, and so is a user variable). UTF-8 with or without BOM.

**Protection.** The provider only reads a file whose folder **and** file are owned by SYSTEM,
Administrators or TrustedInstaller and that grant write, delete, permission or ownership changes
to nobody else; otherwise it refuses to start and logs event 101 with the fix. The MSI creates
the default folder that way. For another folder (or to repair one):

```text
icacls "<folder>" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F
icacls "<folder>" /setowner *S-1-5-32-544 /T
```

Standard users cannot read the file. For them the provider still opens (certificate enrollment
lists every provider) but shows no keys.

**When it is read.** Each process reads and validates the file once, at the first use of the
provider, and keeps that version: restart `certsvc` (and any other long-running CNG client) after
a change. Invalid content (unknown key host, malformed ids) is refused as a whole, with event 101.

```jsonc
{
  // Key container name (what AD CS calls the key, normally the CA name) -> Key Vault key id.
  "keys": {
    "SECOTRON Root CA R1": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/0123456789abcdef0123456789abcdef"
  },

  // Optional. Keys a caller will create: AD CS renewing a CA certificate with a new key.
  "new_keys": {
    "SECOTRON Root CA R1(1)": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1-k1/fedcba9876543210fedcba9876543210"
  },

  // Optional. Omit for the system-assigned managed identity.
  // "source": "auto" (default), "imds" (Azure VM) or "arc" (Azure Arc-enabled server).
  "auth": { "method": "managed_identity", "client_id": "<user-assigned identity client id>" },

  // Optional. Who may open the keys besides LocalSystem and (elevated) Administrators.
  "allowed_callers": [ "S-1-5-21-1004336348-1177238915-682003330-1105" ],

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
| `new_keys` | Same form as `keys`, for a key a caller is going to *create*, such as AD CS renewing the CA certificate with a new key. Such a key does not exist for CNG until the caller creates it; creating it binds the name to the Key Vault key (nothing is generated) and records that in `HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys`, so every process finds it from then on. A name cannot be in both lists. See [Renewing the CA certificate](#new-key) |
| key URI | `https://<vault>.vault.azure.net/keys/<name>/<version>` or `https://<hsm>.managedhsm.azure.net/keys/...` (sovereign-cloud equivalents allowed). No other hosts, ports or query strings |
| key version | **Pin it.** Without a version, the version current at first use is pinned for the life of the process (event 205 warns), so a new version in Key Vault never silently becomes the CA key; after a restart, though, the then-current version would be used. A CA renewal with a *new* key uses a new Key Vault key and a new config entry, see [Renewing the CA certificate](#-renewing-the-ca-certificate) |
| `auth` | `managed_identity` (default) or `service_principal`, see [Authentication](#-authentication). A managed identity's `source` is `auto` (default: the Azure Arc agent if it is installed, else the Azure VM metadata service), `imds` or `arc`. The older top-level `managed_identity_client_id` still works |
| `allowed_callers` | SIDs (users, groups, gMSAs) allowed to open keys in addition to LocalSystem and Administrators. Everyone else gets `NTE_PERM` and event 207. See [Security model](#-security-model) |
| `diagnostics.*` | See [Events and telemetry](#-events-and-telemetry) |

More examples in [`samples/config/`](../samples/config): user-assigned identity, Azure Arc,
Managed HSM, a CA renewed with a new key, service principal with certificate or secret,
sovereign cloud, full telemetry (see [samples/README](../samples/README.md) for which are
validated on real infrastructure).

**Why several keys?** One server hosts one CA, but `config.json` can list several key containers:

- **A CA renewed with a new key** has one key per key index: `SECOTRON Root CA R1` and
  `SECOTRON Root CA R1(1)`. AD CS keeps signing CRLs with the old key for the certificates issued
  under it, so both stay configured (and signable) until the old CA certificate has expired.
- Other software on the same server that signs with its own Key Vault key, such as an Online
  Responder (OCSP) signing key.
- Migration and testing: a second CA built on the server temporarily, a key under evaluation.

## 🏛️ Vault setup for a CA key

The provider signs with whatever key the configuration names; how well that key is protected is
decided in Azure. For a CA key:

- **Vault**: Premium (HSM keys) or Managed HSM ([testers wanted](TESTERS-WANTED.md)), **RBAC** permission model, soft delete and
  **purge protection** on, **public network access disabled** (private endpoint only), and a
  `CanNotDelete` resource lock on the vault.
- **Key**: created in Key Vault (`RSA-HSM` / `EC-HSM`), `--ops sign` only, **not exportable**
  (no release policy). Set no expiry (`exp`) shorter than the CA's life: Key Vault refuses to
  sign after `exp`, and every certificate and CRL fails from that moment. Do **not** enable
  automatic key rotation: a CA key changes only with a CA renewal with a new key (a new Key
  Vault key, see [Renewing the CA certificate](#-renewing-the-ca-certificate)).
- **Role**: on the key scope, never the vault or resource group. `Key Vault Crypto User` also
  allows encrypt, decrypt, wrap and unwrap; the [`CA Key Signer`](../samples/roles) custom role
  allows only `keys/read` and `keys/sign/action`.
- **Admins**: key administrators via PIM (`Key Vault Crypto Officer`, time-bound); nobody holds a
  standing assignment.
- **Logging**: enable the vault's diagnostic settings (`AuditEvent` to Log Analytics); without
  them Key Vault keeps no audit trail. Alert on unusual signing, see
  [`samples/monitoring`](../samples/monitoring/azure-monitor).
- **Backups** (`az keyvault key backup`) restore only into a vault in the same Azure geography
  (and, for HSM keys, the same security domain for Managed HSM).

```bash
az keyvault create -n kv-pki -g rg-pki -l westeurope --sku premium --enable-rbac-authorization true \
  --enable-purge-protection true --retention-days 90 --public-network-access Disabled
az lock create -n kv-pki-nodelete -g rg-pki --lock-type CanNotDelete \
  --resource kv-pki --resource-type Microsoft.KeyVault/vaults
az role definition create --role-definition samples/roles/ca-key-signer.json
```

## 🔑 Authentication

![Authentication options](diagrams/auth-options.png)

*Managed identity (recommended) vs service principal (discouraged).*

### Managed identity (recommended)

No credential exists on the server; Azure rotates everything. The token comes from the Instance
Metadata Service (`169.254.169.254`, never proxied), is cached and refreshed 5 minutes before
expiry. Prefer the **system-assigned** identity (tested): it lives and dies with the VM and
cannot be attached anywhere else. With several user-assigned identities on the VM, set
`auth.client_id` (user-assigned identities: [testers wanted](TESTERS-WANTED.md)).

### Azure Arc-enabled servers ([testers wanted](TESTERS-WANTED.md))

For CA servers on-premises or in other clouds, onboarded to
[Azure Arc](https://learn.microsoft.com/azure/azure-arc/servers/managed-identity-authentication):
the server's system-assigned managed identity, so again no credential to manage. Implemented and
unit-tested, **not yet validated on a real Arc server**: please
[report how it goes](TESTERS-WANTED.md).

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

### Service principal (discouraged)

For CA servers outside Azure (on-premises, other clouds) where [Azure Arc](#azure-arc-enabled-servers-testers-wanted)
is not an option. Tested with a throwaway app registration on an Azure VM; on-premises
servers: [testers wanted](TESTERS-WANTED.md).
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
verified domain, `client_id` the application GUID. Sovereign clouds ([testers wanted](TESTERS-WANTED.md)): set `authority_host` to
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

## 🌐 Network: private endpoints, firewalls, proxies

![Private endpoint network](diagrams/private-endpoint.png)

*Private endpoint, private DNS zone, optional on-premises CA and HTTPS proxy.*

Nothing here is specific to the provider, but our VM tests use a public vault: private
endpoints, firewalls, proxies and TLS inspection are not validated on real infrastructure yet
([testers wanted](TESTERS-WANTED.md)).

- **Private endpoints.** The provider just resolves `<vault>.vault.azure.net`; with a private
  endpoint and the `privatelink.vaultcore.azure.net` private DNS zone linked to the VNet (or a
  conditional forwarder on-premises) that resolves to the private IP. Managed HSM uses
  `privatelink.managedhsm.azure.net`.
- Vault firewall: allow the private endpoint (and disable public access), or the server's
  public egress IP.
- **Proxy**: set the system environment variables `HTTPS_PROXY` (and `NO_PROXY`), then restart
  `certsvc`. WinHTTP / IE proxy settings are not used. IMDS and the Azure Arc agent are always reached
  directly.
- **Proxy credentials** in `HTTPS_PROXY` are readable by every process and user on the server:
  prefer a proxy that authenticates the machine (or allowlists the CA's address).
- **TLS inspection**: TLS uses SChannel and the Windows certificate store, so an inspection CA
  trusted by the machine is trusted here too. Better: exclude the Key Vault and sign-in hosts from
  inspection, since the inspecting device otherwise sees the bearer tokens.
- **On-premises CA with a private endpoint**: add a conditional forwarder for `vault.azure.net`
  (and `managedhsm.azure.net`) to an Azure DNS Private Resolver inbound endpoint, so the vault
  name resolves to the private IP.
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
names the type or key family, the number the generation. A **new generation** (`R1` → `R2`) is a
new CA: a new name, its own certificate chain and CRLs, distributed as a new trust anchor. Key
Vault key names use the lower-case dashed form: `secotron-root-ca-r1`, `secotron-im-ssl-ca-x1`.

**Renewing** a CA with a new key is not a new generation: the CA keeps its name
(`SECOTRON Root CA R1`) and AD CS appends an index to its internal names only: the key
container `SECOTRON Root CA R1(1)` and the CRL file `SECOTRON Root CA R1(1).crl`. Name the Key
Vault key after it: `secotron-root-ca-r1-k1`.

## 🔁 Renewing the CA certificate

Every CA certificate expires; AD CS renews it in place, with the same key or with a new one.

### Same key (works out of the box)

The CA keeps signing with the same Key Vault key; only a new certificate is issued (self-signed for
a root, by the parent for a subordinate). Nothing changes in Key Vault or `config.json`.

```text
certutil -renewCert ReuseKeys
Restart-Service certsvc
```

In the Certification Authority console: *All Tasks → Renew CA Certificate*, and answer **No** to
"generate a new public and private key pair". A subordinate CA writes a request
file for its parent CA instead of signing itself; install the parent's answer with
`certutil -installcert <file>`.

### New key

AD CS asks the provider to *create* a key named `<CA name>(<n>)`, where `n` is the index of the
CA certificate the renewal creates, i.e. the number of CA certificates the CA has so far
(`certutil -cainfo certcount`): `(1)` for a CA that was never renewed, `(2)` for one renewed once
with the same key, and so on.

This provider never generates keys: you create the key in Key Vault first and list it in
`config.json` under `new_keys` with exactly that name. AD CS first checks that the key does not
exist yet (it offers to delete it otherwise), so a `new_keys` entry stays invisible until AD CS
creates it. The provider then **adopts** it: the create request is bound to the configured Key
Vault key, nothing is generated, overwritten or deleted, and it only succeeds when the algorithm
and size AD CS asks for match the key (otherwise event 206 names both). The adoption is recorded
in `HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys` (value: key name, data: key URI), so the CA
service finds the key from then on.

Use a **new key**, not a new version of the existing key: the old key must keep signing CRLs for
the certificates issued under the old CA certificate, so both keys stay configured until that
certificate has expired.

1. Create the key, same type and size as the CA asks for (by default those of the current key):

   ```text
   az keyvault key create --vault-name kv-pki --name secotron-root-ca-r1-k1 --kty RSA-HSM --size 4096 --ops sign
   ```

2. Give the CA identity the signing role on **the new key** (as for the first key):

   ```text
   az role assignment create --assignee-object-id <CA identity object id> --assignee-principal-type ServicePrincipal \
     --role "Key Vault Crypto User" --scope "$(az keyvault show -n kv-pki --query id -o tsv)/keys/secotron-root-ca-r1-k1"
   ```

3. Add it to `config.json` under `new_keys`, named after the CA plus the index, with the version,
   and keep the old entry under `keys`:

   ```json
   { "keys":     { "SECOTRON Root CA R1":    "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/<version>" },
     "new_keys": { "SECOTRON Root CA R1(1)": "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1-k1/<version>" } }
   ```

   The index is the CA certificate count before the renewal: `certutil -cainfo certcount`
   (`1` for a CA that was never renewed).

4. Restart the CA service so it reads the new configuration, then renew without `ReuseKeys` (in the
   console: answer **Yes** to a new key pair):

   ```text
   Restart-Service certsvc
   certutil -renewCert
   Restart-Service certsvc
   ```

   Event 208 (*KeyAdopted*) records that the create request was bound to the Key Vault key. The
   entry can stay under `new_keys` (or move to `keys` at a later restart: same effect).

5. Verify:

   ```text
   certutil -ca.cert new-ca.cer        # the newest CA certificate: its public key is the new Key Vault key
   certutil -verifykeys                # every CA certificate matches its key
   certutil -CRL                       # one CRL per key: "SECOTRON Root CA R1.crl" and "SECOTRON Root CA R1(1).crl"
   ```

   Compare `az keyvault key show --id <new key URI> --query key.n` with the certificate's public
   key, and publish the new CA certificate and CRL locations as you did for the first ones.

The VM tests run exactly this sequence on every build (Standard vault software keys; HSM keys
take the same path in the provider, only Key Vault differs), and check that each CRL is signed by
its own key and that new certificates are signed by the new key.

## 🧩 Other signers: Online Responder, AD FS, DNSSEC

Any Windows service that signs through a CNG key storage provider can use a Key Vault key, as
long as it only needs to **sign** with a key that **already exists**. Three Microsoft services
are worth it, because their signing key is the one an attacker wants:

| Service | Key in Key Vault | Status |
| --- | --- | --- |
| Online Responder (OCSP) | OCSP response signing key | lab-tested quarterly (Enterprise CA test) |
| AD FS | token-signing key | 🧪 passes in the Enterprise CA lab test (one node), [testers wanted](TESTERS-WANTED.md) |
| Windows DNS (DNSSEC) | key signing key (KSK) only | ❌ not working yet ([why](#dnssec-key-signing-key)) |

Two rules apply to all of them:

- **Manual key rollover.** Automatic rollover asks the provider to generate a new key, which it
  never does. Create the next key in Key Vault, then switch to it as described below.
- **The service account must be allowed.** LocalSystem and Administrators are; anything else
  (NETWORK SERVICE for OCSP, the AD FS gMSA) goes into `allowed_callers` by SID.

### Online Responder (OCSP)

The default OCSP setup auto-enrolls a signing certificate from the *OCSP Response Signing*
template every two weeks, with a **new key** each time. Use a manually assigned certificate on
an existing Key Vault key instead:

1. Create the key (`--ops sign`), list it under `keys` (for example `"SECOTRON OCSP Signer O1"`),
   add `S-1-5-20` (NETWORK SERVICE) to `allowed_callers` and give NETWORK SERVICE read access to
   the configuration folder.
2. Duplicate the *OCSP Response Signing* template with a longer validity (months, not two weeks)
   and enroll with `certreq` and `UseExistingKeySet = TRUE`, `ProviderName = "SECOTRON Azure Key
   Vault Key Storage Provider"`, `KeyContainer = "<name>"`, `MachineKeySet = TRUE`.
3. In the revocation configuration choose **Manually select a signing certificate** and assign
   it, on **every** array member. Renew it before it expires with the same steps.

**Throughput.** One OCSP response is one Key Vault `sign` call, except responses the responder
serves from its cache. Requests with a nonce are signed every time. For a busy responder (TLS
inspection, many clients) use **RSA 2048 or P-256** (2,000 HSM signatures per 10 s per vault)
rather than RSA 4096 (250), keep the OCSP key in its own vault, or use Managed HSM. Watch event
201 (throttled).

**Enterprise CA notes.** The CA exchange key (key archival, CA exchange certificate) is created
by the provider under `EncryptionCSP`. CA setup puts the CA signing provider there too, so with
this provider AD CS would ask it to create the exchange key, which it refuses (event 206; it
cannot decrypt either). Right after setup, move the exchange key to the Microsoft software
provider:

```powershell
certutil -setreg ca\EncryptionCSP\Provider "Microsoft Software Key Storage Provider"
Restart-Service certsvc
certutil -CAInfo xchg              # the CA exchange certificate, signed by the Key Vault CA key
```

Renewing an Enterprise CA certificate publishes the new certificate in Active Directory, so run
it as an **Enterprise Admin** (as SYSTEM or a local administrator it fails with
`0x80070005 ERROR_ACCESS_DENIED`). With the same key it works as on a standalone CA; with a new
key, see [New key](#new-key).

### AD FS token signing

A stolen token-signing key lets an attacker sign tokens for any user (Golden SAML). With the key
in Key Vault there is nothing to steal from the AD FS servers' DPAPI store, and every farm node
uses the same key without copying it.

1. Create an RSA key (`--ops sign`; RSA 2048 for busy farms, see the limits below) and list it
   under `keys`, for example `"ADFS Token Signing T1"`.
2. Add the SID of the AD FS service account (the gMSA: `(Get-ADServiceAccount <name>).SID`) to
   `allowed_callers`, give it read access to the configuration folder
   (`icacls "$env:ProgramData\SECOTRON\AKV-KSP" /grant "*<SID>:(OI)(CI)RX"`) and restart AD FS
   (`Restart-Service adfssrv`): a running process keeps the configuration it loaded, and refuses
   the gMSA with event 207. Do this on every farm node.
3. On every node, create a self-signed token-signing certificate on that key:

   ```text
   [NewRequest]
   Subject = "CN=ADFS Signing - <federation service name>"
   ProviderName = "SECOTRON Azure Key Vault Key Storage Provider"
   KeyContainer = "ADFS Token Signing T1"
   UseExistingKeySet = TRUE
   MachineKeySet = TRUE
   RequestType = Cert
   HashAlgorithm = SHA256
   KeyUsage = 0x80
   ValidityPeriod = Years
   ValidityPeriodUnits = 1
   ```

   `certreq -new -machine adfs.inf adfs.cer` (create it once, then import the same certificate
   on the other nodes: the key is the same Key Vault key).
4. On the primary node, as a Domain Admin (the cmdlets read AD FS's key container in Active
   Directory; as SYSTEM they fail with `0x8007200A`):

   ```powershell
   Set-AdfsProperties -AutoCertificateRollover $false
   Add-AdfsCertificate -CertificateType Token-Signing -Thumbprint <thumbprint>
   Set-AdfsCertificate -CertificateType Token-Signing -Thumbprint <thumbprint> -IsPrimary
   ```

   Tell your relying parties about the new certificate (or let them read the federation
   metadata) before you make it primary.

The **token-decrypting** certificate stays on a software key: it needs decryption.

**Caveats.** Microsoft's [KeySpec article](https://learn.microsoft.com/windows-server/identity/ad-fs/technical-reference/ad-fs-and-keyspec-property)
lists CNG keys for the SSL certificate only, while HSM vendors document CNG token-signing keys:
this is why AD FS is experimental here until it has passed on real farms. Every sign-in needs
Key Vault: if the vault is unreachable, nobody can sign in, so use a private endpoint and alert
on events 200 and 201. An attacker with SYSTEM on an AD FS server can still *use* the key while
they are there; they just cannot take it with them.

### DNSSEC key signing key

The DNS server's Key Master generates signing keys itself (`Add-DnsServerSigningKey
-KeyStorageProvider`) and names them. Keep only the **KSK** in Key Vault: the zone signing key
signs every record set of the zone on every DNS server, far too many signatures for a remote key.

1. Create an RSA 2048 key (`--ops sign`) and give the DNS server's identity **Key Vault Crypto
   User** on it.
2. While `new_keys` is empty, add the KSK with this provider and a software ZSK (default
   provider), then sign the zone (`Invoke-DnsServerZoneSign`). Adding only records the key
   settings; the DNS server creates the keys when it signs, so signing is refused and event 206
   names the key the DNS server tried to create.
3. List that name under `new_keys`, mapped to the Key Vault key, restart the DNS service and sign
   the zone again. Disable automatic KSK rollover and roll the KSK by hand with a new Key Vault
   key.

Use a file-backed zone, or an AD-integrated zone where every DNS server that signs has the
provider: `StoreKeysInAD` only replicates keys of the Microsoft software provider.

**Not working yet.** The experimental test shows that the DNS server (Windows Server 2022) asks
for a new random key name, a GUID such as `{EE60E711-…}`, on every signing attempt, so a
`new_keys` entry with a fixed name can never match. Adopting a DNSSEC KSK needs provider support
for a name pattern, which does not exist yet.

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
- **45 s per operation in total**, token fetch and backoff included, so an outage fails a request
  in bounded time instead of stalling the CA service. Concurrent signers share one token refresh
  and never wait past their own deadline.
- A 401 refreshes the token once and retries.
- Event **201** (throttled) / **200** (unreachable) is logged, rate-limited to one per minute.
- When all attempts fail, the signature fails: AD CS marks the request failed (it can be
  resubmitted with `certutil -resubmit`) or retries CRL publication on its next cycle.

## 📣 Events and telemetry

Application log, source **`SECOTRON-AKV-KSP`**. Warnings and errors are limited to one per id per
minute. Events never contain key material, digests or signatures; key names appear only with
`audit` (204, 205, 206, 207, 208, 410) or `verbose` (500). Names supplied by callers are stripped of
control characters and cut at 128 characters.

| Id | Level | Meaning | Alert? |
| --- | --- | --- | --- |
| 100 | Info | Provider loaded (number of configured keys, process name) | |
| 101 | Error | Configuration missing, invalid or not protected (the text includes the icacls fix) | ✅ |
| 200 | Warning/Error | Key Vault unreachable or transient errors | ✅ if repeated |
| 201 | Warning | Throttled by Key Vault (retrying) | ✅ if > 10 / 30 min |
| 202 | Error | Access denied: identity needs *Key Vault Crypto User* | ✅ |
| 203 | Error | Configured key not found in Key Vault | ✅ |
| 204 | Warning | A key was requested that is not in `config.json` | |
| 205 | Warning | A key URI has no version; the current one is pinned until restart | ✅ |
| 206 | Warning | Key creation refused: the name is not in `config.json` (create the key in Key Vault and add it), or the request does not match the configured key | |
| 207 | Warning | A process whose identity is not allowed tried to open a key (caller SID, process) | ✅ |
| 208 | Info | A key creation request was bound to the configured Key Vault key (CA renewal with a new key) | |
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
Key Vault's own `AuditEvent` log records every `sign` call server-side, **if** the vault's
diagnostic settings send it somewhere (Log Analytics): it is off by default. That is the audit
trail the CA server cannot tamper with.

## 🛡️ Security model

**What the provider does**

- **Sign-only.** No create, import, export, decrypt or delete of Key Vault keys. Unnamed
  `CreatePersistedKey` returns a template object (CertEnroll probes with it) that can never be
  finalised. A named `CreatePersistedKey` for a name listed in `config.json` (`keys` or
  `new_keys`) *adopts* that existing Key Vault key: same caller check as opening it; finalising
  only succeeds when the requested algorithm and length match; it is idempotent and
  `NCRYPT_OVERWRITE_KEY_FLAG` changes nothing, as nothing is ever generated or replaced; a
  `new_keys` adoption is recorded in HKLM (writable by SYSTEM and administrators only). Any
  other name is refused (event 206), and `DeleteKey` never deletes anything.
- **Who may open a key.** `OpenKey` checks the caller's token (the thread's impersonation token,
  else the process token): LocalSystem, **elevated** members of Administrators and the SIDs in
  `allowed_callers` are allowed; everyone else gets `NTE_PERM` and event 207. Listing the provider
  and its key names stays open, as certificate enrollment needs it.
- **Protected configuration.** Only a configuration that just SYSTEM and administrators can change
  is used, and its path comes from machine settings only (see
  [Configuration reference](#-configuration-reference)). Key URIs, sign-in and telemetry hosts
  are checked against allowlists, so a token is only ever sent to Key Vault / Managed HSM or
  Entra ID of an Azure cloud.
- Signature **verification** (`NCryptVerifySignature`, e.g. .NET `VerifyData`, `certutil
  -verifykeys`) runs locally with BCrypt and the public key; it never calls Key Vault.
- With a managed identity the provider holds no secret; a service principal secret lives in LSA
  private data, never in a file.
- Supply chain: SHA-pinned GitHub Actions, `cargo-deny` (licences, advisories), CodeQL, gitleaks,
  SBOM (SPDX) and build-provenance attestations on every release (`gh attestation verify`),
  immutable releases, statically linked C runtime.
- **Code signing.** From v0.1.1 on, the DLL, the EXE and the MSI are Authenticode-signed by
  **SECOTRON** (`CN=SECOTRON, O=SECOTRON, C=BE`, issued by Microsoft ID Verified CS EOC CA,
  RFC 3161 timestamp) through Azure Artifact Signing, from the release workflow with GitHub
  OIDC; no signing key exists outside Microsoft's HSMs. v0.1.0 is not signed.
- **Application control (App Control for Business / WDAC, AppLocker).** A **publisher** rule on
  `CN=SECOTRON` covers every signed release. Keep a **file hash** rule as a fallback
  (`secotron_akv_ksp.dll` in `System32`, `secotron-akv-ksp.exe` in
  `%ProgramFiles%\SECOTRON\AKV-KSP`; it changes with every release): if the signing certificate
  were ever revoked, a publisher-only policy stops `certsvc` from loading the provider and the CA
  stops signing. See Microsoft's
  [file rule levels](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create).

**What it does not protect against**

The provider's caller check keeps other users and services on the CA server away from the key
*through the provider*. It is not a boundary against code that runs on the server with enough
rights, or against people who control the VM in Azure:

- **Any process on the CA server can ask IMDS for the managed identity's token** and call Key
  Vault directly, without the provider. Restrict IMDS to SYSTEM: the Azure
  [Metadata Security Protocol](https://learn.microsoft.com/azure/virtual-machines/metadata-security-protocol/overview)
  (Guest Proxy Agent) with an allowlist, or at least a Windows Firewall rule, for example:

  ```text
  New-NetFirewallRule -DisplayName "IMDS: SYSTEM only" -Direction Outbound -Action Block `
    -Protocol TCP -RemoteAddress 169.254.169.254 -LocalUser "O:LSD:(D;;CC;;;S-1-5-18)(A;;CC;;;S-1-1-0)"
  ```

  (Blocks everyone, with SYSTEM as the exception; the Azure guest agent runs as SYSTEM and keeps
  working. Other agents that use IMDS, such as monitoring agents running as another account, need
  their own exception: test before rolling out.)
- **Azure roles that can run code on the VM are signing rights**: Owner, Contributor and Virtual
  Machine Contributor (Run Command, extensions, disk access), and anyone who can attach a
  user-assigned identity with the signing role to another resource. Treat the **CA VM, its
  resource group, its identity and the vault as Tier 0**: same admins and controls as your
  domain controllers, and a system-assigned identity. Do not co-host Web Enrollment, CES/CEP or
  other services on the CA server.
- **Stolen tokens** stay valid for up to ~24 hours (managed identity tokens are long-lived).
  Disable public network access on the vault so they are useless off the virtual network.
- **Revocation is not instant.** Removing a role assignment takes effect within minutes, and
  tokens already issued keep working until they expire. To stop signing **immediately**, disable
  the key (`az keyvault key set-attributes --enabled false`).
- An administrator of the CA server can sign while they control it, exactly like with a network
  HSM. They cannot take the key with them.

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
- **VM tests** (weekly, on demand, `run-vm-tests` PR label) run the CI-built binaries: OpenTofu creates per-run Standard and
  Premium vaults with RSA / EC / HSM keys and a Windows Server VM per image (2019, 2022, 2025;
  Desktop and Core). The suite registers the provider, signs via .NET, installs a standalone root
  CA on each key (software and HSM, RSA and ECDSA), issues a certificate, publishes a CRL,
  restarts the service, renews the CA certificate with the same key and (software keys) with a
  new key, and checks every certificate and CRL against Key Vault's public key. One run also
  replaces the root by a standalone subordinate CA on a Key Vault key, signed by a throwaway
  local test root. Then everything is destroyed.
  A scheduled cleanup removes leftovers of crashed runs every 6 hours.
- **Enterprise CA test** (quarterly, on demand): a throwaway Active Directory forest (domain
  controller VM + CA VM). Enterprise root CA on a Key Vault key, a certificate from the
  *Machine* template, and an Online Responder signing OCSP responses with a second Key Vault
  key; *good* and *revoked* answers are verified against Key Vault's public key. The Online
  Responder runs as NETWORK SERVICE, so the test grants it read access to the configuration
  folder and lists `S-1-5-20` in `allowed_callers`. It also moves the CA exchange key to the
  Microsoft software provider (`EncryptionCSP`), renews the CA certificate with the same key and enrolls
  under the renewed certificate. Two **experimental** phases follow, reported but not yet
  blocking: a DNSSEC KSK on a third Key Vault key on the domain controller's DNS server, and an
  AD FS farm whose token-signing certificate is on a fourth key, with the federation metadata
  signature verified against Key Vault's public key.
- **Soak test** (quarterly, on demand): 26 hours of .NET signatures from one long-lived process
  (every 5 minutes) and CRLs from the CA service (every 10 minutes, one service restart),
  across the ~24 h managed identity token lifetime; zero failures and no provider error events.
  Last run: 19–21 December 2026, Windows Server 2022: 313 signatures, 156 CRLs, one service
  restart, 0 failures, 0 provider warnings or errors.

![Release pipeline](diagrams/release-pipeline.png)

*From a Conventional Commit pull request to a verified, immutable release.*

## ⬆️ Upgrades

CertSvc keeps the provider DLL loaded, so stop it around an upgrade:

```text
Stop-Service certsvc
msiexec /i secotron-akv-ksp-<version>-x64.msi /qn
Start-Service certsvc
```

The MSI re-registers the provider (also fixing its position in the provider list) and keeps the
configuration folder and file.

## 🚧 Limitations

- Implemented but not yet validated on real infrastructure, see **[Testers wanted](TESTERS-WANTED.md)**:
  Azure Arc-enabled servers, Managed HSM, sovereign clouds, on-premises service principals,
  user-assigned identities, private endpoints and proxies, Windows Server versions other than
  2022, clustered AD CS, enterprise CAs and OCSP in production forests, new HSM-backed keys at
  renewal, RSA 3072 / P-384 / P-521, very high signing volumes.
- Windows Server 2016: not supported.
- App Service managed identities: not supported; user-assigned identities on Azure Arc: not
  supported (Arc limitation).
- One identity per process: all keys in `config.json` use the same authentication.
- Key archival / KRA and any decryption: not supported (sign-only).
