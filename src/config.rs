use serde::Deserialize;
use std::collections::HashMap;

/// Provider config, e.g. C:\ProgramData\SECOTRON\AKV-KSP\config.json
///
/// ```json
/// { "keys": { "MyCA": "https://myvault.vault.azure.net/keys/ca-key/abc123" },
///   "managed_identity_client_id": "optional, for a user-assigned identity" }
/// ```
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
}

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
    /// Also write one event per signing operation (id 410). Off by default.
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
        serde_json::from_str(json.trim_start_matches('\u{feff}'))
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
        Ok(())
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
    fn every_sample_config_is_valid() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/samples/config");
        let mut n = 0;
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let c = Config::load(&std::fs::read_to_string(&p).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            assert!(!c.keys.is_empty(), "{}", p.display());
            n += 1;
        }
        assert!(n >= 8);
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
