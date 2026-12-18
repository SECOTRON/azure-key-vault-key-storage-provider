use serde::Deserialize;
use std::collections::HashMap;

/// Provider config, e.g. C:\ProgramData\SECOTRON\AKV-KSP\config.json
///
/// ```json
/// { "keys": { "MyCA": "https://myvault.vault.azure.net/keys/ca-key/abc123" },
///   "managed_identity_client_id": "optional, for a user-assigned identity" }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub keys: HashMap<String, String>,
    /// Client id of a user-assigned managed identity. Omit to use the system-assigned one.
    #[serde(default)]
    pub managed_identity_client_id: Option<String>,
    #[serde(default)]
    pub diagnostics: Diagnostics,
    /// How to authenticate to Key Vault. Omit for the (recommended) managed identity.
    #[serde(default)]
    pub auth: Option<Auth>,
}

/// Key Vault authentication.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Auth {
    /// The server's Azure managed identity (recommended): no credential on the server.
    ManagedIdentity {
        /// Client id of a user-assigned identity; omit for the system-assigned one.
        #[serde(default)]
        client_id: Option<String>,
    },
    /// An Entra ID app registration (service principal). Discouraged: a credential has to
    /// live on the CA server. Use exactly one of the two credential options.
    ServicePrincipal {
        tenant_id: String,
        client_id: String,
        /// SHA-1 thumbprint of a certificate in LocalMachine\My whose private key the
        /// provider may use (preferred over a secret).
        #[serde(default)]
        certificate_thumbprint: Option<String>,
        /// Client secret encrypted with DPAPI (machine scope), produced by
        /// `secotron-akv-ksp protect-secret`.
        #[serde(default)]
        client_secret_dpapi: Option<String>,
        /// Sign-in host for sovereign clouds; default https://login.microsoftonline.com.
        #[serde(default)]
        authority_host: Option<String>,
    },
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

impl Config {
    pub fn parse(json: &str) -> Result<Self, serde_json::Error> {
        // Notepad and Windows PowerShell write UTF-8 files with a BOM; JSON parsers reject it.
        serde_json::from_str(json.trim_start_matches('\u{feff}'))
    }

    /// The authentication to use, after validation. `managed_identity_client_id` (the older
    /// top-level setting) is honoured when no `auth` block is present.
    pub fn effective_auth(&self) -> Result<Auth, String> {
        let auth = self.auth.clone().unwrap_or(Auth::ManagedIdentity {
            client_id: self.managed_identity_client_id.clone(),
        });
        if let Auth::ServicePrincipal {
            tenant_id,
            client_id,
            certificate_thumbprint,
            client_secret_dpapi,
            authority_host,
        } = &auth
        {
            if tenant_id.trim().is_empty() || client_id.trim().is_empty() {
                return Err("auth: tenant_id and client_id are required".into());
            }
            match (certificate_thumbprint, client_secret_dpapi) {
                (Some(_), Some(_)) => {
                    return Err(
                        "auth: set either certificate_thumbprint or client_secret_dpapi, not both"
                            .into(),
                    )
                }
                (None, None) => return Err(
                    "auth: a service principal needs certificate_thumbprint or client_secret_dpapi"
                        .into(),
                ),
                (Some(t), None) => {
                    let t = t.replace([' ', ':'], "");
                    if t.len() != 40 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Err("auth: certificate_thumbprint must be a 40-character SHA-1 hex thumbprint".into());
                    }
                }
                (None, Some(_)) => {}
            }
            if let Some(h) = authority_host {
                if !h.starts_with("https://") {
                    return Err("auth: authority_host must be https".into());
                }
            }
        }
        Ok(auth)
    }

    pub fn key_uri(&self, name: &str) -> Option<&str> {
        self.keys.get(name).map(String::as_str)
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
            Auth::ManagedIdentity { client_id: None }
        );
        let c = Config::parse(r#"{"keys":{},"managed_identity_client_id":"abc"}"#).unwrap();
        assert_eq!(
            c.effective_auth().unwrap(),
            Auth::ManagedIdentity {
                client_id: Some("abc".into())
            }
        );
        let c =
            Config::parse(r#"{"keys":{},"auth":{"method":"managed_identity","client_id":"x"}}"#)
                .unwrap();
        assert_eq!(
            c.effective_auth().unwrap(),
            Auth::ManagedIdentity {
                client_id: Some("x".into())
            }
        );
    }

    #[test]
    fn service_principal_needs_exactly_one_valid_credential() {
        let sp = |extra: &str| {
            Config::parse(&format!(
                r#"{{"keys":{{}},"auth":{{"method":"service_principal","tenant_id":"t","client_id":"c"{extra}}}}}"#
            ))
            .unwrap()
            .effective_auth()
        };
        assert!(
            sp(r#","certificate_thumbprint":"0123456789abcdef0123456789ABCDEF01234567""#).is_ok()
        );
        assert!(sp(r#","client_secret_dpapi":"AQID""#).is_ok());
        assert!(sp("").unwrap_err().contains("needs"));
        assert!(sp(r#","certificate_thumbprint":"0123456789abcdef0123456789abcdef01234567","client_secret_dpapi":"AQID""#)
            .unwrap_err()
            .contains("not both"));
        assert!(sp(r#","certificate_thumbprint":"abc""#)
            .unwrap_err()
            .contains("40-character"));
        assert!(
            sp(r#","client_secret_dpapi":"AQID","authority_host":"http://x""#)
                .unwrap_err()
                .contains("https")
        );
        // An unknown method is a parse error, not a silent fallback.
        assert!(Config::parse(r#"{"keys":{},"auth":{"method":"password"}}"#).is_err());
    }

    #[test]
    fn every_sample_config_is_valid() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/samples/config");
        let mut n = 0;
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let c = Config::parse(&std::fs::read_to_string(&p).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            c.effective_auth()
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
