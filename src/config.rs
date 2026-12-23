use serde::Deserialize;
use std::collections::HashMap;

/// Provider config, e.g. C:\ProgramData\SECOTRON\AKV-KSP\config.json
///
/// ```json
/// { "keys": { "MyCA": "https://myvault.vault.azure.net/keys/ca-key/abc123" },
///   "managed_identity_client_id": "optional, for a user-assigned identity" }
/// ```
///
/// Unknown top-level fields are ignored so that a config.json keeps loading (and the CA keeps
/// signing) after an upgrade or with a typo, but they are kept in `unknown_fields` and
/// reported as a warning (event 101), so a typo such as `allowed_caller` does not go unseen.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Config {
    pub keys: HashMap<String, String>,
    /// Keys a caller is going to create, such as AD CS renewing a CA certificate with a new
    /// key (`"<CA name>(1)"`). Same form as `keys`, but each stays invisible until a caller
    /// creates it (`NCryptCreatePersistedKey`), which binds the name to this Key Vault key
    /// (see `created`). Nothing is ever generated.
    #[serde(default)]
    pub new_keys: HashMap<String, String>,
    /// Client id of a user-assigned managed identity. Omit to use the system-assigned one.
    #[serde(default)]
    pub managed_identity_client_id: Option<String>,
    #[serde(default)]
    pub diagnostics: Diagnostics,
    /// How to authenticate to Key Vault. Omit for the (recommended) managed identity.
    #[serde(default)]
    pub auth: Option<Auth>,
    /// SIDs that may open the keys besides LocalSystem and BUILTIN\Administrators, e.g. a
    /// group managed service account that runs a signing service.
    #[serde(default)]
    pub allowed_callers: Vec<String>,
    /// Processes that may create new keys in Key Vault, by executable file name (such as
    /// `dns.exe`, case-insensitive), or `"*"` for any process the caller check allows
    /// (listing processes is recommended). Off unless present. See `CreatePolicy`.
    #[serde(default)]
    pub create: HashMap<String, CreatePolicy>,
    /// Top-level fields of the file this provider does not know, sorted (filled by `parse`).
    #[serde(skip)]
    pub unknown_fields: Vec<String>,
}

/// Every top-level field `Config` reads.
pub const KNOWN_FIELDS: [&str; 7] = [
    "keys",
    "new_keys",
    "managed_identity_client_id",
    "diagnostics",
    "auth",
    "allowed_callers",
    "create",
];

/// Where and how a listed process creates keys: `NCryptFinalizeKey` of a new persisted key
/// under a name that is not in `keys` / `new_keys` creates a key in `vault` (`keys/create`),
/// named after the requested CNG name, and records the binding (see `created`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CreatePolicy {
    /// `https://<vault>.vault.azure.net` (or a Managed HSM / sovereign cloud host). Use a
    /// vault dedicated to this use: the identity needs vault-wide `keys/create`.
    pub vault: String,
    /// Key Vault key types the process may create; the algorithm and size come from the
    /// caller's request and must fit one of them (RSA -> `RSA`/`RSA-HSM`, ECDSA -> `EC`/`EC-HSM`).
    pub kty: Vec<Kty>,
    /// Put in front of every Key Vault key name, e.g. `dnssec-`.
    #[serde(default)]
    pub prefix: String,
    /// Extra tags for every created key (Key Vault allows 15 tags per key; the provider adds 4).
    #[serde(default)]
    pub tags: HashMap<String, String>,
}

/// A Key Vault key type the provider may create.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub enum Kty {
    #[serde(rename = "RSA")]
    Rsa,
    #[serde(rename = "RSA-HSM")]
    RsaHsm,
    #[serde(rename = "EC")]
    Ec,
    #[serde(rename = "EC-HSM")]
    EcHsm,
}

impl Kty {
    pub fn as_str(self) -> &'static str {
        match self {
            Kty::Rsa => "RSA",
            Kty::RsaHsm => "RSA-HSM",
            Kty::Ec => "EC",
            Kty::EcHsm => "EC-HSM",
        }
    }

    pub fn is_rsa(self) -> bool {
        matches!(self, Kty::Rsa | Kty::RsaHsm)
    }
}

/// Longest `create.*.prefix`: leaves room for the CNG name in Key Vault's 127 characters.
pub const MAX_CREATE_PREFIX: usize = 40;
/// Tags the provider sets on every key it creates; config tags must not use these names.
pub const CREATE_TAGS: [&str; 4] = ["cng-name", "host", "process", "created-by"];

/// Where a service principal's client secret is kept.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SecretStore {
    /// LSA private data, written by `secotron-akv-ksp set-secret <client id>`.
    Lsa,
}

/// Key Vault authentication.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Auth {
    /// The server's Azure managed identity (recommended): no credential on the server.
    ManagedIdentity {
        /// Client id of a user-assigned identity; omit for the system-assigned one. Not
        /// supported on Azure Arc-enabled servers.
        #[serde(default)]
        client_id: Option<String>,
        /// Where the token comes from; default `auto`.
        #[serde(default)]
        source: IdentitySource,
    },
    /// An Entra ID app registration (service principal). Discouraged: a credential has to
    /// live on the CA server. Use exactly one of the two credential options.
    ServicePrincipal {
        /// Directory (tenant) id: a GUID or a verified domain name.
        tenant_id: String,
        /// Application (client) id, a GUID.
        client_id: String,
        /// SHA-1 thumbprint of a certificate in LocalMachine\My whose private key the
        /// provider may use (preferred over a secret).
        #[serde(default)]
        certificate_thumbprint: Option<String>,
        /// `"lsa"`: the client secret is in LSA private data (`set-secret`), never in the file.
        #[serde(default)]
        client_secret: Option<SecretStore>,
        /// Entra ID sign-in host of a sovereign cloud; default https://login.microsoftonline.com.
        #[serde(default)]
        authority_host: Option<String>,
    },
}

/// Where a managed identity token comes from.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IdentitySource {
    /// The Azure Arc agent if it is installed (its machine environment variable
    /// `IDENTITY_ENDPOINT` exists), else the Azure VM metadata service.
    #[default]
    Auto,
    /// The Azure VM / scale set Instance Metadata Service (169.254.169.254).
    Imds,
    /// The Azure Arc Connected Machine agent (localhost:40342), for Arc-enabled servers.
    Arc,
}

/// What the provider reports and where.
#[derive(Debug, Clone, Deserialize)]
pub struct Diagnostics {
    /// Write warnings and errors (and the load event) to the Windows Event Log.
    #[serde(default = "yes")]
    pub event_log: bool,
    /// Also write one event per signing operation (id 410) and per decryption (id 420).
    /// Off by default.
    #[serde(default)]
    pub audit: bool,
    /// Trace every provider call (id 500). For troubleshooting an integration; noisy.
    #[serde(default)]
    pub verbose: bool,
    /// Send events to Application Insights. Omit to send nothing off the machine.
    #[serde(default)]
    pub app_insights_connection_string: Option<String>,
}

fn yes() -> bool {
    true
}

impl Default for Diagnostics {
    fn default() -> Self {
        Self {
            event_log: true,
            audit: false,
            verbose: false,
            app_insights_connection_string: None,
        }
    }
}

/// Longest key name accepted (CNG `Max Name Length`).
pub const MAX_KEY_NAME: usize = 255;

impl Config {
    pub fn parse(json: &str) -> Result<Self, serde_json::Error> {
        // Notepad and Windows PowerShell write UTF-8 files with a BOM; JSON parsers reject it.
        let value: serde_json::Value = serde_json::from_str(json.trim_start_matches('\u{feff}'))?;
        let mut unknown: Vec<String> = value
            .as_object()
            .map(|o| {
                o.keys()
                    .filter(|k| !KNOWN_FIELDS.contains(&k.as_str()))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        unknown.sort();
        let mut c: Self = serde_json::from_value(value)?;
        c.unknown_fields = unknown;
        Ok(c)
    }

    /// The warning for unknown top-level fields (event 101), if there are any. Field names
    /// come from the file, so they are sanitised.
    pub fn unknown_fields_warning(&self) -> Option<String> {
        if self.unknown_fields.is_empty() {
            return None;
        }
        let names: Vec<String> = self
            .unknown_fields
            .iter()
            .map(|f| format!("{:?}", crate::diag::sanitize(f)))
            .collect();
        Some(format!(
            "config.json: unknown setting{} {} ignored; check the spelling (known settings: {}).",
            if names.len() == 1 { "" } else { "s" },
            names.join(", "),
            KNOWN_FIELDS.join(", ")
        ))
    }

    /// Parses and validates a configuration file's contents.
    pub fn load(json: &str) -> Result<Self, String> {
        let c = Self::parse(json).map_err(|e| e.to_string())?;
        c.validate()?;
        Ok(c)
    }

    /// Everything that can be checked without the network: authentication, allowed callers
    /// and every key name and URI (Key Vault hosts of the Azure clouds only).
    pub fn validate(&self) -> Result<(), String> {
        self.effective_auth()?;
        if let Some(bad) = self
            .allowed_callers
            .iter()
            .find(|s| !crate::access::is_sid(s))
        {
            return Err(format!(
                "allowed_callers: {bad:?} is not a SID (like S-1-5-21-...-1105)"
            ));
        }
        for (section, map) in [("keys", &self.keys), ("new_keys", &self.new_keys)] {
            for (name, uri) in map {
                if name.is_empty()
                    || name.chars().count() > MAX_KEY_NAME
                    || name.chars().any(char::is_control)
                {
                    return Err(format!("{section}: {name:?} is not a valid key name"));
                }
                crate::keyvault::KeyRef::parse(uri, false)
                    .map_err(|e| format!("{section}: {name:?}: {e}"))?;
            }
        }
        if let Some(both) = self.new_keys.keys().find(|n| self.keys.contains_key(*n)) {
            return Err(format!(
                "new_keys: {both:?} is also listed under keys; a key is either existing or new"
            ));
        }
        self.validate_create()
    }

    fn validate_create(&self) -> Result<(), String> {
        // Vaults that hold configured (CA) keys: a create vault must never be one of them,
        // since create rights are vault-wide.
        let key_vaults: Vec<String> = self
            .keys
            .values()
            .chain(self.new_keys.values())
            .filter_map(|u| crate::keyvault::KeyRef::parse(u, false).ok())
            .map(|k| k.host().to_string())
            .collect();
        // Processes match case-insensitively, so two spellings of one name would make the
        // policy that applies depend on HashMap order.
        let mut seen: Vec<String> = Vec::new();
        let mut names: Vec<&String> = self.create.keys().collect();
        names.sort();
        for process in names {
            let folded = process.to_ascii_lowercase();
            if seen.contains(&folded) {
                return Err(format!(
                    "create: {process:?} is listed more than once (process names are \
                     case-insensitive)"
                ));
            }
            seen.push(folded);
        }
        for (process, p) in &self.create {
            let at = |why: String| format!("create: {process:?}: {why}");
            if process == "*" {
                // Any process that passes the caller check; listing processes is recommended.
            } else if process.is_empty()
                || process.len() > 260
                || process
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?'))
            {
                return Err(at("must be an executable file name such as dns.exe".into()));
            }
            let host = create_vault_host(&p.vault).map_err(at)?;
            if key_vaults.contains(&host) {
                return Err(at(format!(
                    "vault {host} also holds keys listed under keys/new_keys; use a vault \
                     dedicated to created keys (create rights are vault-wide)"
                )));
            }
            if p.kty.is_empty() {
                return Err(at("kty must list at least one key type".into()));
            }
            if host.contains(".managedhsm.")
                && p.kty.iter().any(|k| matches!(k, Kty::Rsa | Kty::Ec))
            {
                return Err(at(
                    "a Managed HSM only creates RSA-HSM and EC-HSM keys".into()
                ));
            }
            if p.prefix.len() > MAX_CREATE_PREFIX
                || !p
                    .prefix
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                return Err(at(format!(
                    "prefix must be at most {MAX_CREATE_PREFIX} letters, digits or '-'"
                )));
            }
            if p.tags.len() + CREATE_TAGS.len() > 15 {
                return Err(at(format!(
                    "at most {} tags (Key Vault allows 15, the provider sets {})",
                    15 - CREATE_TAGS.len(),
                    CREATE_TAGS.len()
                )));
            }
            for (k, v) in &p.tags {
                if CREATE_TAGS.contains(&k.as_str()) {
                    return Err(at(format!("tag {k:?} is set by the provider")));
                }
                if k.is_empty() || k.chars().count() > 512 || v.chars().count() > 256 {
                    return Err(at(format!(
                        "tag {k:?}: names are 1-512 characters, values at most 256"
                    )));
                }
            }
        }
        Ok(())
    }

    /// What `secotron-akv-ksp status` reports about key creation; `created` is the number of
    /// keys recorded as created by the provider.
    pub fn create_summary(&self, created: usize) -> String {
        if self.create.is_empty() {
            return "Key creation: off (no create section in config.json).".into();
        }
        let mut processes: Vec<_> = self.create.iter().collect();
        processes.sort_by(|a, b| a.0.cmp(b.0));
        let mut out = format!(
            "Key creation: on for {} process(es); {created} created key(s) recorded in HKLM\\{}.\n",
            processes.len(),
            crate::created::GENERATED_REGISTRY_KEY
        );
        for (process, p) in processes {
            let kty: Vec<&str> = p.kty.iter().map(|k| k.as_str()).collect();
            out += &format!(
                "  {process}: vault {}, kty {}, prefix {:?}, {} extra tag(s)\n",
                p.vault.trim_end_matches('/'),
                kty.join("/"),
                p.prefix,
                p.tags.len()
            );
        }
        out
    }

    /// The create policy for a process (executable file name, case-insensitive), else the
    /// `"*"` entry (any process), if there is one.
    pub fn create_policy(&self, process: &str) -> Option<&CreatePolicy> {
        self.create
            .iter()
            .find(|(p, _)| p.eq_ignore_ascii_case(process))
            .map(|(_, c)| c)
            .or_else(|| self.create.get("*"))
    }

    /// Whether a key id is in a vault listed under `create` (keys created there are opened
    /// by every process; removing the vault from config.json hides them again).
    pub fn is_create_vault(&self, key_uri: &str) -> bool {
        let Ok(k) = crate::keyvault::KeyRef::parse(key_uri, false) else {
            return false;
        };
        self.create
            .values()
            .any(|p| create_vault_host(&p.vault).is_ok_and(|h| h == k.host()))
    }

    /// The authentication to use, after validation. `managed_identity_client_id` (the older
    /// top-level setting) is honoured when no `auth` block is present. A service principal's
    /// `authority_host` comes back normalised to `https://<host>`.
    pub fn effective_auth(&self) -> Result<Auth, String> {
        let auth = self.auth.clone().unwrap_or(Auth::ManagedIdentity {
            client_id: self.managed_identity_client_id.clone(),
            source: IdentitySource::Auto,
        });
        if let Auth::ManagedIdentity {
            client_id: Some(_),
            source: IdentitySource::Arc,
        } = auth
        {
            return Err(
                "auth: Azure Arc-enabled servers only support the system-assigned managed \
                 identity; remove client_id"
                    .into(),
            );
        }
        let Auth::ServicePrincipal {
            tenant_id,
            client_id,
            certificate_thumbprint,
            client_secret,
            authority_host,
        } = auth
        else {
            return Ok(auth);
        };
        let (tenant_id, client_id) = (tenant_id.trim().to_string(), client_id.trim().to_string());
        if !crate::url::is_dns_name(&tenant_id) {
            return Err(
                "auth: tenant_id must be the directory (tenant) GUID or domain name".into(),
            );
        }
        if !crate::url::is_guid(&client_id) {
            return Err("auth: client_id must be the application (client) id, a GUID".into());
        }
        match (&certificate_thumbprint, client_secret) {
            (Some(_), Some(_)) => {
                return Err(
                    "auth: set either certificate_thumbprint or client_secret, not both".into(),
                )
            }
            (None, None) => {
                return Err(
                    "auth: a service principal needs certificate_thumbprint or \"client_secret\": \"lsa\""
                        .into(),
                )
            }
            (Some(t), None) => {
                let t = t.replace([' ', ':'], "");
                if t.len() != 40 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("auth: certificate_thumbprint must be a 40-character SHA-1 hex thumbprint".into());
                }
            }
            (None, Some(_)) => {}
        }
        let authority_host = authority_host
            .map(|h| crate::url::authority(&h).map_err(|e| format!("auth: authority_host: {e}")))
            .transpose()?;
        Ok(Auth::ServicePrincipal {
            tenant_id,
            client_id,
            certificate_thumbprint,
            client_secret,
            authority_host,
        })
    }

    pub fn key_uri(&self, name: &str) -> Option<&str> {
        self.keys.get(name).map(String::as_str)
    }

    /// The URI of a `new_keys` entry (whether or not it was created yet).
    pub fn new_key_uri(&self, name: &str) -> Option<&str> {
        self.new_keys.get(name).map(String::as_str)
    }
}

/// The host of a `create.*.vault` setting: `https://<vault host>` with nothing after it (a
/// trailing slash is fine), on a Key Vault or Managed HSM host of the Azure clouds.
pub fn create_vault_host(vault: &str) -> Result<String, String> {
    let bad = || {
        format!(
            "vault {vault:?} must be https://<name>.vault.azure.net (or a Managed HSM / sovereign \
             cloud host), without a path"
        )
    };
    let base = vault.strip_suffix('/').unwrap_or(vault);
    if base.matches('/').count() != 2 {
        return Err(bad());
    }
    crate::keyvault::KeyRef::parse(&format!("{base}/keys/x"), false)
        .map(|k| k.host().to_string())
        .map_err(|_| bad())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_resolves() {
        let c = Config::parse(r#"{"keys":{"CA":"https://v.vault.azure.net/keys/k/1"}}"#).unwrap();
        assert_eq!(c.key_uri("CA"), Some("https://v.vault.azure.net/keys/k/1"));
        assert_eq!(c.key_uri("nope"), None);
        assert_eq!(c.managed_identity_client_id, None);
        // Diagnostics default: Event Log on, audit off, nothing leaves the machine.
        assert!(c.diagnostics.event_log && !c.diagnostics.audit);
        assert_eq!(c.diagnostics.app_insights_connection_string, None);
    }

    #[test]
    fn auth_defaults_to_managed_identity_and_honours_the_old_setting() {
        let c = Config::parse(r#"{"keys":{}}"#).unwrap();
        assert_eq!(
            c.effective_auth().unwrap(),
            Auth::ManagedIdentity {
                client_id: None,
                source: IdentitySource::Auto
            }
        );
        let c = Config::parse(r#"{"keys":{},"managed_identity_client_id":"abc"}"#).unwrap();
        assert_eq!(
            c.effective_auth().unwrap(),
            Auth::ManagedIdentity {
                client_id: Some("abc".into()),
                source: IdentitySource::Auto
            }
        );
        let c =
            Config::parse(r#"{"keys":{},"auth":{"method":"managed_identity","client_id":"x"}}"#)
                .unwrap();
        assert_eq!(
            c.effective_auth().unwrap(),
            Auth::ManagedIdentity {
                client_id: Some("x".into()),
                source: IdentitySource::Auto
            }
        );
    }

    #[test]
    fn managed_identity_source() {
        let auth = |a: &str| {
            Config::parse(&format!(r#"{{"keys":{{}},"auth":{a}}}"#))
                .map_err(|e| e.to_string())?
                .effective_auth()
        };
        for (json, source) in [
            (r#"{"method":"managed_identity"}"#, IdentitySource::Auto),
            (
                r#"{"method":"managed_identity","source":"auto"}"#,
                IdentitySource::Auto,
            ),
            (
                r#"{"method":"managed_identity","source":"imds"}"#,
                IdentitySource::Imds,
            ),
            (
                r#"{"method":"managed_identity","source":"arc"}"#,
                IdentitySource::Arc,
            ),
        ] {
            assert_eq!(
                auth(json).unwrap(),
                Auth::ManagedIdentity {
                    client_id: None,
                    source
                },
                "{json}"
            );
        }
        // Arc has no user-assigned identities.
        let e =
            auth(r#"{"method":"managed_identity","source":"arc","client_id":"x"}"#).unwrap_err();
        assert!(
            e.contains("system-assigned") && e.contains("client_id"),
            "{e}"
        );
        // An unknown source is a parse error, not a silent fallback.
        assert!(auth(r#"{"method":"managed_identity","source":"appservice"}"#).is_err());
    }

    const TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
    const CLIENT: &str = "00000000-1111-2222-3333-444444444444";

    fn sp(extra: &str) -> Result<Auth, String> {
        Config::parse(&format!(
            r#"{{"keys":{{}},"auth":{{"method":"service_principal","tenant_id":"{TENANT}","client_id":"{CLIENT}"{extra}}}}}"#
        ))
        .unwrap()
        .effective_auth()
    }

    #[test]
    fn service_principal_needs_exactly_one_valid_credential() {
        assert!(
            sp(r#","certificate_thumbprint":"0123456789abcdef0123456789ABCDEF01234567""#).is_ok()
        );
        assert!(sp(r#","client_secret":"lsa""#).is_ok());
        assert!(sp("").unwrap_err().contains("needs"));
        assert!(sp(r#","certificate_thumbprint":"0123456789abcdef0123456789abcdef01234567","client_secret":"lsa""#)
            .unwrap_err()
            .contains("not both"));
        assert!(sp(r#","certificate_thumbprint":"abc""#)
            .unwrap_err()
            .contains("40-character"));
        // A secret value (instead of where it is stored) is a parse error, never accepted.
        assert!(Config::parse(&format!(
            r#"{{"keys":{{}},"auth":{{"method":"service_principal","tenant_id":"{TENANT}","client_id":"{CLIENT}","client_secret":"s3cret"}}}}"#
        ))
        .is_err());
        // An unknown method is a parse error, not a silent fallback.
        assert!(Config::parse(r#"{"keys":{},"auth":{"method":"password"}}"#).is_err());
    }

    #[test]
    fn service_principal_ids_and_authority_are_validated() {
        let ok = r#","client_secret":"lsa""#;
        let Auth::ServicePrincipal { authority_host, .. } = sp(&format!(
            r#"{ok},"authority_host":"https://login.microsoftonline.us/""#
        ))
        .unwrap() else {
            panic!()
        };
        assert_eq!(
            authority_host.as_deref(),
            Some("https://login.microsoftonline.us")
        );
        for bad_host in [
            "http://login.microsoftonline.com",
            "https://evil.example",
            "https://login.microsoftonline.com/x",
            "https://login.microsoftonline.com:8443",
        ] {
            let e = sp(&format!(r#"{ok},"authority_host":"{bad_host}""#)).unwrap_err();
            assert!(e.contains("authority_host"), "{bad_host}: {e}");
        }
        let with_ids = |tenant: &str, client: &str| {
            Config::parse(&format!(
                r#"{{"keys":{{}},"auth":{{"method":"service_principal","tenant_id":"{tenant}","client_id":"{client}","client_secret":"lsa"}}}}"#
            ))
            .unwrap()
            .effective_auth()
        };
        assert!(with_ids("contoso.onmicrosoft.com", CLIENT).is_ok());
        for bad in ["..", "a/b", "t?x=1", "", "contoso..com"] {
            assert!(
                with_ids(bad, CLIENT).unwrap_err().contains("tenant_id"),
                "{bad:?}"
            );
        }
        for bad in ["c", "", "not-a-guid-at-all-0000-000000000000"] {
            assert!(
                with_ids(TENANT, bad).unwrap_err().contains("client_id"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn validation_covers_keys_and_allowed_callers() {
        let ok = r#"{"keys":{"CA":"https://kv.vault.azure.net/keys/k/0123"},"allowed_callers":["S-1-5-21-1-2-3-1105"]}"#;
        let c = Config::load(ok).unwrap();
        assert_eq!(c.allowed_callers, ["S-1-5-21-1-2-3-1105"]);
        for (bad, why) in [
            (r#"{"keys":{"CA":"https://evil.example/keys/k/1"}}"#, "keys"),
            (
                r#"{"keys":{"CA":"http://kv.vault.azure.net/keys/k/1"}}"#,
                "keys",
            ),
            (
                r#"{"keys":{"":"https://kv.vault.azure.net/keys/k/1"}}"#,
                "key name",
            ),
            (
                r#"{"keys":{},"allowed_callers":["Domain Users"]}"#,
                "allowed_callers",
            ),
            (r#"{"keys":{} "#, "EOF"),
            (
                r#"{"keys":{},"new_keys":{"CA(1)":"https://evil.example/keys/k/1"}}"#,
                "new_keys",
            ),
            (
                r#"{"keys":{"CA":"https://kv.vault.azure.net/keys/k/1"},"new_keys":{"CA":"https://kv.vault.azure.net/keys/k1/1"}}"#,
                "either existing or new",
            ),
        ] {
            let e = Config::load(bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    #[test]
    fn create_section_is_validated() {
        let ok = r#"{"keys":{"CA":"https://kv-ca.vault.azure.net/keys/k/1"},
            "create":{"dns.exe":{"vault":"https://kv-dnssec.vault.azure.net/","kty":["RSA-HSM","EC-HSM"],
            "prefix":"dnssec-","tags":{"purpose":"dnssec"}}}}"#;
        let c = Config::load(ok).unwrap();
        let summary = c.create_summary(2);
        assert!(
            summary.contains("on for 1 process(es); 2 created key(s)"),
            "{summary}"
        );
        assert!(summary.contains("dns.exe: vault https://kv-dnssec.vault.azure.net, kty RSA-HSM/EC-HSM, prefix \"dnssec-\", 1 extra tag(s)"), "{summary}");
        assert!(Config::default().create_summary(0).contains("off"));
        let p = c.create_policy("DNS.EXE").unwrap();
        assert_eq!(p.kty, [Kty::RsaHsm, Kty::EcHsm]);
        assert_eq!(p.prefix, "dnssec-");
        assert!(c.create_policy("certreq.exe").is_none());
        assert!(c.is_create_vault("https://KV-DNSSEC.vault.azure.net/keys/x/123"));
        assert!(!c.is_create_vault("https://kv-ca.vault.azure.net/keys/k/1"));
        assert!(!c.is_create_vault("not a uri"));
        // "*": any process, used when no entry names the process.
        let any = Config::load(
            r#"{"keys":{},"create":{"*":{"vault":"https://kv-a.vault.azure.net","kty":["RSA"]},
            "dns.exe":{"vault":"https://kv-b.vault.azure.net","kty":["RSA"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            any.create_policy("certreq.exe").unwrap().vault,
            "https://kv-a.vault.azure.net"
        );
        assert_eq!(
            any.create_policy("dns.exe").unwrap().vault,
            "https://kv-b.vault.azure.net"
        );
        // Off unless configured.
        assert!(Config::load(r#"{"keys":{}}"#).unwrap().create.is_empty());
        // The same process twice in different case would make the policy nondeterministic.
        let e = Config::load(
            r#"{"keys":{},"create":{"dns.exe":{"vault":"https://kv-a.vault.azure.net","kty":["RSA"]},
            "DNS.EXE":{"vault":"https://kv-b.vault.azure.net","kty":["EC"]}}}"#,
        )
        .unwrap_err();
        assert!(e.contains("more than once"), "{e}");

        let with = |entry: &str| {
            Config::load(&format!(
                r#"{{"keys":{{"CA":"https://kv-ca.vault.azure.net/keys/k/1"}},"create":{{{entry}}}}}"#
            ))
        };
        for (bad, why) in [
            (
                r#""dns.exe":{"vault":"https://kv-ca.vault.azure.net","kty":["RSA"]}"#,
                "dedicated",
            ),
            (
                r#""dns.exe":{"vault":"https://evil.example","kty":["RSA"]}"#,
                "vault",
            ),
            (
                r#""dns.exe":{"vault":"http://kv.vault.azure.net","kty":["RSA"]}"#,
                "vault",
            ),
            (
                r#""dns.exe":{"vault":"https://kv.vault.azure.net/keys","kty":["RSA"]}"#,
                "without a path",
            ),
            (
                r#""dns.exe":{"vault":"https://kv.vault.azure.net","kty":[]}"#,
                "kty",
            ),
            (
                r#""dns.exe":{"vault":"https://hsm.managedhsm.azure.net","kty":["RSA"]}"#,
                "Managed HSM",
            ),
            (
                r#""dns.exe":{"vault":"https://kv.vault.azure.net","kty":["RSA"],"prefix":"a_b"}"#,
                "prefix",
            ),
            (
                r#""dns.exe":{"vault":"https://kv.vault.azure.net","kty":["RSA"],"tags":{"host":"x"}}"#,
                "set by the provider",
            ),
            (
                r#""C:/Windows/dns.exe":{"vault":"https://kv.vault.azure.net","kty":["RSA"]}"#,
                "file name",
            ),
            (
                r#""":{"vault":"https://kv.vault.azure.net","kty":["RSA"]}"#,
                "file name",
            ),
        ] {
            let e = with(bad).unwrap_err();
            assert!(e.contains(why) && e.contains("create"), "{bad}: {e}");
        }
        let many: String = (0..12)
            .map(|i| format!(r#""t{i}":"v""#))
            .collect::<Vec<_>>()
            .join(",");
        let e = with(&format!(
            r#""dns.exe":{{"vault":"https://kv.vault.azure.net","kty":["RSA"],"tags":{{{many}}}}}"#
        ))
        .unwrap_err();
        assert!(e.contains("at most 11 tags"), "{e}");
        // Unknown key types and settings are parse errors, not silently ignored.
        assert!(with(r#""dns.exe":{"vault":"https://kv.vault.azure.net","kty":["oct"]}"#).is_err());
        assert!(with(
            r#""dns.exe":{"vault":"https://kv.vault.azure.net","kty":["RSA"],"exportable":true}"#
        )
        .is_err());
    }

    #[test]
    fn every_sample_config_is_valid() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/samples/config");
        let mut n = 0;
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let c = Config::load(&std::fs::read_to_string(&p).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            assert!(
                c.unknown_fields.is_empty(),
                "{}: {:?}",
                p.display(),
                c.unknown_fields
            );
            assert!(
                !c.keys.is_empty() || !c.create.is_empty(),
                "{}",
                p.display()
            );
            n += 1;
        }
        assert!(n >= 8);
    }

    #[test]
    fn unknown_top_level_fields_load_with_a_warning() {
        // A typo must not stop the provider (and the CA) after an upgrade: it loads and warns.
        let c = Config::load(
            r#"{"keys":{"CA":"https://kv.vault.azure.net/keys/ca/1"},"allowed_caller":["S-1-5-20"],"zz\n":1}"#,
        )
        .unwrap();
        assert_eq!(
            c.key_uri("CA"),
            Some("https://kv.vault.azure.net/keys/ca/1")
        );
        assert_eq!(c.unknown_fields, ["allowed_caller", "zz\n"]);
        let w = c.unknown_fields_warning().unwrap();
        assert!(
            w.starts_with(r#"config.json: unknown settings "allowed_caller", "zz" ignored; check the spelling"#),
            "{w}"
        );
        assert!(Config::load(r#"{"keys":{}}"#)
            .unwrap()
            .unknown_fields_warning()
            .is_none());
        // Unknown settings inside a create entry are still errors (see create_policy tests).
    }

    /// Every config.json example in the documentation still loads (fields are checked).
    #[test]
    fn every_documented_config_parses() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "md") {
                    out.push(p);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = vec![root.join("README.md")];
        walk(&root.join("docs"), &mut files);
        let mut n = 0;
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            for block in text.split("```").skip(1).step_by(2) {
                let body = block.split_once('\n').map_or("", |(_, b)| b);
                let Ok(serde_json::Value::Object(o)) = serde_json::from_str(body) else {
                    continue;
                };
                if !o.contains_key("keys") {
                    continue;
                }
                let c =
                    Config::parse(body).unwrap_or_else(|e| panic!("{}: {e}\n{body}", f.display()));
                assert!(
                    c.unknown_fields.is_empty(),
                    "{}: {:?}",
                    f.display(),
                    c.unknown_fields
                );
                n += 1;
            }
        }
        assert!(n >= 1, "no config.json examples found");
    }

    #[test]
    fn parses_diagnostics() {
        let c = Config::parse(
            r#"{"keys":{},"diagnostics":{"event_log":false,"audit":true,"app_insights_connection_string":"InstrumentationKey=k"}}"#,
        )
        .unwrap();
        assert!(!c.diagnostics.event_log && c.diagnostics.audit);
        assert_eq!(
            c.diagnostics.app_insights_connection_string.as_deref(),
            Some("InstrumentationKey=k")
        );
        // A partial section keeps the other defaults.
        let c = Config::parse(r#"{"keys":{},"diagnostics":{"audit":true}}"#).unwrap();
        assert!(c.diagnostics.event_log && c.diagnostics.audit);
    }

    #[test]
    fn tolerates_a_utf8_bom() {
        let c = Config::parse("\u{feff}{\"keys\":{\"CA\":\"https://v/keys/k/1\"}}").unwrap();
        assert_eq!(c.key_uri("CA"), Some("https://v/keys/k/1"));
    }

    #[test]
    fn parses_user_assigned_identity() {
        let c = Config::parse(r#"{"keys":{},"managed_identity_client_id":"abc"}"#).unwrap();
        assert_eq!(c.managed_identity_client_id.as_deref(), Some("abc"));
    }
}
