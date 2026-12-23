//! `secotron-akv-ksp configure`: builds config.json from flags or questions, checks it the
//! way the provider will (offline) and against Key Vault (live), and writes it atomically
//! into the protected folder.
//!
//! The file is edited as a JSON object, not through [`Config`], so settings this version
//! does not know (an older or newer file) survive an edit untouched; the result is always
//! checked with [`Config::load`], the same parser the provider uses.

pub mod checks;
pub mod diff;
pub mod interactive;
pub mod migrate;
pub mod unattended;
#[cfg(windows)]
pub mod win;
pub mod write;

use crate::config::Config;
use serde_json::{json, Map, Value};

/// config.json as a JSON object.
pub type Doc = Map<String, Value>;

/// Exit code when a live check failed (nothing is written without `--force`).
pub const EXIT_CHECK_FAILED: i32 = 5;
/// Exit code of `--migrate --check` when config.json needs migrating.
pub const EXIT_MIGRATION_NEEDED: i32 = 6;

/// Parses config.json text (a UTF-8 BOM is fine) into an object.
pub fn parse_doc(text: &str) -> Result<Doc, String> {
    match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err("config.json must contain a JSON object ({ ... })".into()),
        Err(e) => Err(format!("config.json is not valid JSON: {e}")),
    }
}

/// The file as written: pretty JSON, settings in alphabetical order, final newline.
pub fn render(doc: &Doc) -> String {
    let mut s = serde_json::to_string_pretty(&Value::Object(doc.clone()))
        .expect("a JSON object always serialises");
    s.push('\n');
    s
}

/// The offline check the provider runs on load.
pub fn check_offline(text: &str) -> Result<Config, String> {
    Config::load(text).map_err(|e| format!("the provider would refuse this configuration: {e}"))
}

fn object<'a>(doc: &'a mut Doc, key: &str) -> &'a mut Doc {
    let v = doc.entry(key).or_insert_with(|| json!({}));
    if !v.is_object() {
        *v = json!({});
    }
    v.as_object_mut().expect("just made an object")
}

/// `keys` or `new_keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Keys,
    NewKeys,
}

impl Section {
    pub fn as_str(self) -> &'static str {
        match self {
            Section::Keys => "keys",
            Section::NewKeys => "new_keys",
        }
    }
}

/// Maps a CNG key name to a Key Vault key URI in `section`, removing it from the other one
/// (a name is either an existing or a new key).
pub fn set_key(doc: &mut Doc, section: Section, name: &str, uri: &str) {
    let other = match section {
        Section::Keys => Section::NewKeys,
        Section::NewKeys => Section::Keys,
    };
    if let Some(o) = doc.get_mut(other.as_str()).and_then(Value::as_object_mut) {
        o.remove(name);
    }
    object(doc, section.as_str()).insert(name.to_string(), json!(uri));
}

/// Removes a key name from `keys` and `new_keys`; whether it was there.
pub fn remove_key(doc: &mut Doc, name: &str) -> bool {
    let mut found = false;
    for s in [Section::Keys, Section::NewKeys] {
        if let Some(o) = doc.get_mut(s.as_str()).and_then(Value::as_object_mut) {
            found |= o.remove(name).is_some();
        }
    }
    if doc
        .get("new_keys")
        .and_then(Value::as_object)
        .is_some_and(Map::is_empty)
    {
        doc.remove("new_keys");
    }
    found
}

/// The name → URI pairs of a section, sorted by name.
pub fn keys_of(doc: &Doc, section: Section) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = doc
        .get(section.as_str())
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// How the provider signs in to Key Vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthSpec {
    ManagedIdentity {
        client_id: Option<String>,
        /// `auto`, `imds` or `arc`; `None` leaves it out (auto).
        source: Option<String>,
    },
    ServicePrincipal {
        tenant_id: String,
        client_id: String,
        /// `None`: the client secret is kept in LSA (`set-secret`).
        certificate_thumbprint: Option<String>,
    },
}

/// Replaces the `auth` block (and the older top-level `managed_identity_client_id`).
pub fn set_auth(doc: &mut Doc, auth: &AuthSpec) {
    doc.remove("managed_identity_client_id");
    let v = match auth {
        AuthSpec::ManagedIdentity { client_id, source } => {
            let mut m = Doc::new();
            m.insert("method".into(), json!("managed_identity"));
            if let Some(c) = client_id {
                m.insert("client_id".into(), json!(c));
            }
            if let Some(s) = source.as_deref().filter(|s| *s != "auto") {
                m.insert("source".into(), json!(s));
            }
            Value::Object(m)
        }
        AuthSpec::ServicePrincipal {
            tenant_id,
            client_id,
            certificate_thumbprint,
        } => {
            let mut m = Doc::new();
            m.insert("method".into(), json!("service_principal"));
            m.insert("tenant_id".into(), json!(tenant_id));
            m.insert("client_id".into(), json!(client_id));
            match certificate_thumbprint {
                Some(t) => m.insert("certificate_thumbprint".into(), json!(t)),
                None => m.insert("client_secret".into(), json!("lsa")),
            };
            // Keep a sovereign cloud sign-in host that was set by hand.
            if let Some(h) = doc.get("auth").and_then(|a| a.get("authority_host")) {
                m.insert("authority_host".into(), h.clone());
            }
            Value::Object(m)
        }
    };
    doc.insert("auth".into(), v);
}

/// The current authentication, as `configure` would ask for it.
pub fn auth_of(doc: &Doc) -> AuthSpec {
    let s = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_string);
    match doc.get("auth") {
        Some(a) if a.get("method").and_then(Value::as_str) == Some("service_principal") => {
            AuthSpec::ServicePrincipal {
                tenant_id: s(a.get("tenant_id")).unwrap_or_default(),
                client_id: s(a.get("client_id")).unwrap_or_default(),
                certificate_thumbprint: s(a.get("certificate_thumbprint")),
            }
        }
        Some(a) => AuthSpec::ManagedIdentity {
            client_id: s(a.get("client_id")),
            source: s(a.get("source")),
        },
        None => AuthSpec::ManagedIdentity {
            client_id: s(doc.get("managed_identity_client_id")),
            source: None,
        },
    }
}

/// The `allowed_callers` SIDs.
pub fn allowed_callers_of(doc: &Doc) -> Vec<String> {
    doc.get("allowed_callers")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Adds a SID to `allowed_callers` unless it is there.
pub fn add_allowed_caller(doc: &mut Doc, sid: &str) {
    let mut list = allowed_callers_of(doc);
    if !list.iter().any(|s| s.eq_ignore_ascii_case(sid)) {
        list.push(sid.to_string());
    }
    doc.insert("allowed_callers".into(), json!(list));
}

/// Removes a SID from `allowed_callers`; whether it was there.
pub fn remove_allowed_caller(doc: &mut Doc, sid: &str) -> bool {
    let mut list = allowed_callers_of(doc);
    let before = list.len();
    list.retain(|s| !s.eq_ignore_ascii_case(sid));
    let found = list.len() != before;
    if list.is_empty() {
        doc.remove("allowed_callers");
    } else {
        doc.insert("allowed_callers".into(), json!(list));
    }
    found
}

/// Sets `diagnostics.<field>`; `Value::Null` removes it (the default applies).
pub fn set_diagnostic(doc: &mut Doc, field: &str, value: Value) {
    let d = object(doc, "diagnostics");
    if value.is_null() {
        d.remove(field);
    } else {
        d.insert(field.to_string(), value);
    }
    if d.is_empty() {
        doc.remove("diagnostics");
    }
}

/// `diagnostics.<field>` as a flag, with the provider's default.
pub fn diagnostic_flag(doc: &Doc, field: &str) -> bool {
    doc.get("diagnostics")
        .and_then(|d| d.get(field))
        .and_then(Value::as_bool)
        .unwrap_or(field == "event_log")
}

/// One `create` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateSpec {
    pub process: String,
    pub vault: String,
    pub kty: Vec<String>,
    pub prefix: String,
}

impl CreateSpec {
    /// `PROCESS=VAULT[;kty=A,B][;prefix=P]`, as `--create` takes it.
    pub fn parse(s: &str) -> Result<Self, String> {
        let bad = || {
            format!(
                "--create {s:?}: expected PROCESS=VAULT[;kty=RSA-HSM,EC-HSM][;prefix=NAME-], \
                 e.g. dns.exe=https://kv-dnssec.vault.azure.net;kty=RSA-HSM"
            )
        };
        let mut parts = s.split(';');
        let (process, vault) = parts
            .next()
            .and_then(|p| p.split_once('='))
            .ok_or_else(bad)?;
        let mut spec = CreateSpec {
            process: process.trim().to_string(),
            vault: vault.trim().to_string(),
            kty: vec!["RSA-HSM".into()],
            prefix: String::new(),
        };
        for p in parts.filter(|p| !p.trim().is_empty()) {
            match p.split_once('=').map(|(k, v)| (k.trim(), v.trim())) {
                Some(("kty", v)) => {
                    spec.kty = v
                        .split([',', '+'])
                        .map(|k| k.trim().to_string())
                        .filter(|k| !k.is_empty())
                        .collect()
                }
                Some(("prefix", v)) => spec.prefix = v.to_string(),
                _ => return Err(bad()),
            }
        }
        if spec.process.is_empty() || spec.vault.is_empty() {
            return Err(bad());
        }
        Ok(spec)
    }
}

/// Adds or replaces a `create` entry (keeping tags that were set by hand).
pub fn set_create(doc: &mut Doc, spec: &CreateSpec) {
    let create = object(doc, "create");
    let tags = create
        .get(&spec.process)
        .and_then(|p| p.get("tags"))
        .cloned();
    let mut m = Doc::new();
    m.insert("vault".into(), json!(spec.vault));
    m.insert("kty".into(), json!(spec.kty));
    if !spec.prefix.is_empty() {
        m.insert("prefix".into(), json!(spec.prefix));
    }
    if let Some(t) = tags {
        m.insert("tags".into(), t);
    }
    create.insert(spec.process.clone(), Value::Object(m));
}

/// Removes a `create` entry; whether it was there.
pub fn remove_create(doc: &mut Doc, process: &str) -> bool {
    let Some(c) = doc.get_mut("create").and_then(Value::as_object_mut) else {
        return false;
    };
    let found = c.remove(process).is_some();
    if c.is_empty() {
        doc.remove("create");
    }
    found
}

/// The `create` processes, sorted.
pub fn create_processes(doc: &Doc) -> Vec<String> {
    let mut v: Vec<String> = doc
        .get("create")
        .and_then(Value::as_object)
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// Command line of `configure`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Args {
    pub keys: Vec<(Section, String, String)>,
    pub remove_keys: Vec<String>,
    pub auth: Option<String>,
    pub client_id: Option<String>,
    pub tenant_id: Option<String>,
    pub source: Option<String>,
    pub certificate_thumbprint: Option<String>,
    /// SIDs or account names (resolved by the caller).
    pub allowed_callers: Vec<String>,
    pub remove_allowed_callers: Vec<String>,
    pub creates: Vec<CreateSpec>,
    pub remove_creates: Vec<String>,
    pub event_log: Option<bool>,
    pub audit: Option<bool>,
    pub verbose: Option<bool>,
    /// Read the Application Insights connection string from stdin.
    pub app_insights_stdin: bool,
    pub no_app_insights: bool,
    /// Start from an empty file instead of the current one.
    pub replace: bool,
    pub validate: bool,
    pub sign_test: bool,
    pub dry_run: bool,
    pub yes: bool,
    pub force: bool,
    /// Bring an older config.json to the current form.
    pub migrate: bool,
    /// With `migrate`: only report whether migration is needed (exit 6), write nothing.
    pub check: bool,
    /// Take the whole configuration from a file, `azure-user-data` or `azure-custom-data`.
    pub from: Option<String>,
}

pub const USAGE: &str = "\
usage: secotron-akv-ksp configure                 (questions; starts from the current config.json)
       secotron-akv-ksp configure [options]       (no questions)
  --key NAME=URI            map a CNG key name to a Key Vault key (repeatable)
  --new-key NAME=URI        a key a caller will create, e.g. a CA renewed with a new key
  --remove-key NAME
  --auth msi|sp             managed identity (default) or service principal
  --client-id ID            user-assigned identity, or the service principal's application id
  --source auto|imds|arc    where a managed identity token comes from
  --tenant-id ID            service principal directory (tenant)
  --cert-thumbprint HEX     service principal certificate (else the secret in LSA: set-secret)
  --allowed-caller SID|ACCOUNT, --remove-allowed-caller SID|ACCOUNT
  --create \"PROCESS=VAULT[;kty=RSA-HSM,EC-HSM][;prefix=P]\", --remove-create PROCESS
  --event-log on|off, --audit on|off, --verbose on|off
  --app-insights-stdin      read the Application Insights connection string from stdin
  --no-app-insights
  --replace                 start from an empty configuration
  --no-validate             skip the Key Vault checks
  --no-sign-test            check token and key, but do not sign a test digest
  --dry-run                 show the result and the checks, write nothing
  --force                   write even if a Key Vault check failed
  --yes                     do not ask before writing
  --from FILE|azure-user-data|azure-custom-data
                            the whole configuration from an answers file or the Azure VM's
                            user data / custom data (other options apply on top)
  --migrate                 bring an older config.json to the current form (legacy settings,
                            misspelt or unknown settings, unversioned key URIs)
  --migrate --check         only report: exit 6 if config.json needs migrating";

fn on_off(flag: &str, v: &str) -> Result<bool, String> {
    match v.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Ok(true),
        "off" | "false" | "no" | "0" => Ok(false),
        _ => Err(format!("{flag} takes on or off, not {v:?}")),
    }
}

/// Splits `NAME=URI`. The name may contain `=`; the URI starts at the last `=https://`.
fn name_uri(flag: &str, v: &str) -> Result<(String, String), String> {
    let at = v
        .rfind("=https://")
        .or_else(|| v.rfind("=http://"))
        .or_else(|| v.find('='));
    match at {
        Some(i) if i > 0 && i + 1 < v.len() => Ok((v[..i].to_string(), v[i + 1..].to_string())),
        _ => Err(format!(
            "{flag} takes NAME=URI, e.g. \"SECOTRON Root CA R1=https://kv-pki.vault.azure.net/keys/root/<version>\""
        )),
    }
}

impl Args {
    pub fn parse(args: &[&str]) -> Result<Self, String> {
        let mut a = Args {
            validate: true,
            sign_test: true,
            ..Args::default()
        };
        let mut it = args.iter();
        while let Some(&flag) = it.next() {
            let mut value = || {
                it.next()
                    .map(|v| v.to_string())
                    .ok_or_else(|| format!("{flag} needs a value"))
            };
            match flag {
                "--key" => {
                    let (n, u) = name_uri(flag, &value()?)?;
                    a.keys.push((Section::Keys, n, u));
                }
                "--new-key" => {
                    let (n, u) = name_uri(flag, &value()?)?;
                    a.keys.push((Section::NewKeys, n, u));
                }
                "--remove-key" => a.remove_keys.push(value()?),
                "--auth" => {
                    let v = value()?;
                    a.auth = Some(match v.as_str() {
                        "msi" | "mi" | "managed_identity" | "managed-identity" => "msi".into(),
                        "sp" | "service_principal" | "service-principal" => "sp".into(),
                        _ => return Err(format!("--auth takes msi or sp, not {v:?}")),
                    });
                }
                "--client-id" => a.client_id = Some(value()?),
                "--tenant-id" => a.tenant_id = Some(value()?),
                "--source" => {
                    let v = value()?;
                    if !matches!(v.as_str(), "auto" | "imds" | "arc") {
                        return Err(format!("--source takes auto, imds or arc, not {v:?}"));
                    }
                    a.source = Some(v);
                }
                "--cert-thumbprint" => a.certificate_thumbprint = Some(value()?),
                "--allowed-caller" => a.allowed_callers.push(value()?),
                "--remove-allowed-caller" => a.remove_allowed_callers.push(value()?),
                "--create" => a.creates.push(CreateSpec::parse(&value()?)?),
                "--remove-create" => a.remove_creates.push(value()?),
                "--event-log" => a.event_log = Some(on_off(flag, &value()?)?),
                "--audit" => a.audit = Some(on_off(flag, &value()?)?),
                "--verbose" => a.verbose = Some(on_off(flag, &value()?)?),
                "--app-insights-stdin" => a.app_insights_stdin = true,
                "--no-app-insights" => a.no_app_insights = true,
                "--replace" => a.replace = true,
                "--no-validate" => a.validate = false,
                "--no-sign-test" => a.sign_test = false,
                "--dry-run" => a.dry_run = true,
                "--yes" | "-y" => a.yes = true,
                "--force" => a.force = true,
                "--migrate" => a.migrate = true,
                "--from" => {
                    let v = value()?;
                    unattended::Source::parse(&v)?;
                    a.from = Some(v);
                }
                "--check" => a.check = true,
                _ if flag.contains("secret") => {
                    return Err(format!(
                        "{flag}: secrets are never taken on the command line; use \
                         secotron-akv-ksp set-secret <client id> (reads stdin)"
                    ))
                }
                _ => return Err(format!("unknown option {flag:?}")),
            }
        }
        if a.app_insights_stdin && a.no_app_insights {
            return Err("--app-insights-stdin and --no-app-insights exclude each other".into());
        }
        if a.check && !a.migrate {
            return Err("--check goes with --migrate".into());
        }
        if a.auth.as_deref() != Some("sp")
            && (a.tenant_id.is_some() || a.certificate_thumbprint.is_some())
        {
            return Err("--tenant-id and --cert-thumbprint need --auth sp".into());
        }
        Ok(a)
    }

    /// Whether any setting is changed by a flag (else `configure` asks questions).
    pub fn edits(&self) -> bool {
        !self.keys.is_empty()
            || !self.remove_keys.is_empty()
            || self.auth.is_some()
            || self.client_id.is_some()
            || self.source.is_some()
            || !self.allowed_callers.is_empty()
            || !self.remove_allowed_callers.is_empty()
            || !self.creates.is_empty()
            || !self.remove_creates.is_empty()
            || self.event_log.is_some()
            || self.audit.is_some()
            || self.verbose.is_some()
            || self.app_insights_stdin
            || self.no_app_insights
            || self.replace
            || self.migrate
            || self.from.is_some()
    }

    /// Applies the flags. `resolve` turns an account name into a SID (a SID stays as is);
    /// `app_insights` is the connection string read from stdin, if asked for.
    pub fn apply(
        &self,
        doc: &mut Doc,
        resolve: &dyn Fn(&str) -> Result<String, String>,
        app_insights: Option<String>,
    ) -> Result<(), String> {
        for (section, name, uri) in &self.keys {
            set_key(doc, *section, name, uri);
        }
        for name in &self.remove_keys {
            if !remove_key(doc, name) {
                return Err(format!("--remove-key: {name:?} is not configured"));
            }
        }
        if self.auth.is_some() || self.client_id.is_some() || self.source.is_some() {
            let current = auth_of(doc);
            let sp = match self.auth.as_deref() {
                Some(a) => a == "sp",
                None => matches!(current, AuthSpec::ServicePrincipal { .. }),
            };
            let auth = if sp {
                let (cur_tenant, cur_client, cur_thumb) = match current {
                    AuthSpec::ServicePrincipal {
                        tenant_id,
                        client_id,
                        certificate_thumbprint,
                    } => (Some(tenant_id), Some(client_id), certificate_thumbprint),
                    _ => (None, None, None),
                };
                if self.source.is_some() {
                    return Err("--source applies to a managed identity only".into());
                }
                AuthSpec::ServicePrincipal {
                    tenant_id: self
                        .tenant_id
                        .clone()
                        .or(cur_tenant)
                        .ok_or("--auth sp needs --tenant-id")?,
                    client_id: self
                        .client_id
                        .clone()
                        .or(cur_client)
                        .ok_or("--auth sp needs --client-id")?,
                    certificate_thumbprint: self.certificate_thumbprint.clone().or(cur_thumb),
                }
            } else {
                let (cur_client, cur_source) = match current {
                    AuthSpec::ManagedIdentity { client_id, source } => (client_id, source),
                    _ => (None, None),
                };
                // `--client-id ""` switches back to the system-assigned identity.
                let client_id = match &self.client_id {
                    Some(c) if c.is_empty() => None,
                    Some(c) => Some(c.clone()),
                    None => cur_client,
                };
                AuthSpec::ManagedIdentity {
                    client_id,
                    source: self.source.clone().or(cur_source),
                }
            };
            set_auth(doc, &auth);
        }
        for who in &self.allowed_callers {
            add_allowed_caller(doc, &resolve(who)?);
        }
        for who in &self.remove_allowed_callers {
            let sid = resolve(who)?;
            if !remove_allowed_caller(doc, &sid) {
                return Err(format!("--remove-allowed-caller: {who:?} is not listed"));
            }
        }
        for spec in &self.creates {
            set_create(doc, spec);
        }
        for p in &self.remove_creates {
            if !remove_create(doc, p) {
                return Err(format!("--remove-create: {p:?} is not listed"));
            }
        }
        for (field, v) in [
            ("event_log", self.event_log),
            ("audit", self.audit),
            ("verbose", self.verbose),
        ] {
            if let Some(v) = v {
                // Defaults are left out of the file.
                let default = field == "event_log";
                set_diagnostic(
                    doc,
                    field,
                    if v == default { Value::Null } else { json!(v) },
                );
            }
        }
        if self.no_app_insights {
            set_diagnostic(doc, "app_insights_connection_string", Value::Null);
        }
        if let Some(s) = app_insights {
            set_diagnostic(doc, "app_insights_connection_string", json!(s));
        }
        Ok(())
    }
}

/// `--allowed-caller` resolution that only accepts SIDs (non-Windows builds and tests).
pub fn sid_only(who: &str) -> Result<String, String> {
    if crate::access::is_sid(who) {
        Ok(who.to_string())
    } else {
        Err(format!("{who:?} is not a SID (like S-1-5-21-...-1105)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URI: &str = "https://kv-pki.vault.azure.net/keys/root/0123456789abcdef0123456789abcdef";
    const URI2: &str =
        "https://kv-pki.vault.azure.net/keys/root-k1/fedcba9876543210fedcba9876543210";

    fn args(a: &[&str]) -> Args {
        Args::parse(a).unwrap()
    }

    fn applied(start: &str, a: &[&str]) -> Doc {
        let mut doc = parse_doc(start).unwrap();
        args(a).apply(&mut doc, &sid_only, None).unwrap();
        doc
    }

    #[test]
    fn a_minimal_configuration_from_flags_loads() {
        let doc = applied("{}", &["--key", &format!("SECOTRON Root CA R1={URI}")]);
        let c = check_offline(&render(&doc)).unwrap();
        assert_eq!(c.key_uri("SECOTRON Root CA R1"), Some(URI));
        assert!(render(&doc).ends_with("}\n"));
    }

    #[test]
    fn names_may_contain_equals_signs() {
        let a = args(&["--key", &format!("a=b={URI}")]);
        assert_eq!(a.keys, [(Section::Keys, "a=b".into(), URI.into())]);
        assert!(Args::parse(&["--key", "nothing"]).is_err());
        assert!(Args::parse(&["--key"]).is_err());
    }

    #[test]
    fn edits_keep_settings_this_version_does_not_know() {
        let doc = applied(
            r#"{"keys":{},"future_setting":{"x":1}}"#,
            &["--key", &format!("CA={URI}")],
        );
        assert_eq!(doc["future_setting"], json!({"x": 1}));
    }

    #[test]
    fn a_name_moves_between_keys_and_new_keys() {
        let mut doc = applied("{}", &["--key", &format!("CA(1)={URI2}")]);
        args(&["--new-key", &format!("CA(1)={URI2}")])
            .apply(&mut doc, &sid_only, None)
            .unwrap();
        assert!(keys_of(&doc, Section::Keys).is_empty());
        assert_eq!(keys_of(&doc, Section::NewKeys).len(), 1);
        assert!(remove_key(&mut doc, "CA(1)"));
        assert!(!doc.contains_key("new_keys"));
        let mut doc = parse_doc("{}").unwrap();
        assert!(args(&["--remove-key", "x"])
            .apply(&mut doc, &sid_only, None)
            .is_err());
    }

    #[test]
    fn managed_identity_replaces_the_legacy_setting() {
        let doc = applied(
            r#"{"keys":{},"managed_identity_client_id":"11111111-1111-1111-1111-111111111111"}"#,
            &["--source", "imds"],
        );
        assert!(!doc.contains_key("managed_identity_client_id"));
        assert_eq!(
            doc["auth"],
            json!({"method":"managed_identity","client_id":"11111111-1111-1111-1111-111111111111","source":"imds"})
        );
        // Back to the system-assigned identity, source auto left out.
        let doc = applied(&render(&doc), &["--client-id", "", "--source", "auto"]);
        assert_eq!(doc["auth"], json!({"method":"managed_identity"}));
    }

    #[test]
    fn service_principal_defaults_to_the_lsa_secret() {
        let doc = applied(
            "{\"keys\":{}}",
            &[
                "--auth",
                "sp",
                "--tenant-id",
                "contoso.onmicrosoft.com",
                "--client-id",
                "22222222-2222-2222-2222-222222222222",
            ],
        );
        assert_eq!(doc["auth"]["client_secret"], json!("lsa"));
        check_offline(&render(&doc)).unwrap();
        let mut doc = parse_doc("{}").unwrap();
        assert_eq!(
            args(&["--auth", "sp", "--client-id", "x"]).apply(&mut doc, &sid_only, None),
            Err("--auth sp needs --tenant-id".into())
        );
        assert!(Args::parse(&["--tenant-id", "x"]).is_err());
    }

    #[test]
    fn secrets_are_refused_on_the_command_line() {
        let e = Args::parse(&["--client-secret", "hunter2"]).unwrap_err();
        assert!(e.contains("set-secret"), "{e}");
        assert!(!e.contains("hunter2"));
    }

    #[test]
    fn allowed_callers_dedupe_and_remove() {
        let sid = "S-1-5-21-1004336348-1177238915-682003330-1105";
        let mut doc = applied("{}", &["--allowed-caller", sid, "--allowed-caller", sid]);
        assert_eq!(allowed_callers_of(&doc), [sid]);
        assert!(args(&["--allowed-caller", "CONTOSO\\svc$"])
            .apply(&mut doc, &sid_only, None)
            .is_err());
        args(&["--remove-allowed-caller", sid])
            .apply(&mut doc, &sid_only, None)
            .unwrap();
        assert!(!doc.contains_key("allowed_callers"));
    }

    #[test]
    fn create_entries_parse_and_keep_tags() {
        let s = CreateSpec::parse(
            "dns.exe=https://kv-dnssec.vault.azure.net;kty=RSA-HSM,EC-HSM;prefix=dnssec-",
        )
        .unwrap();
        assert_eq!(s.kty, ["RSA-HSM", "EC-HSM"]);
        assert_eq!(s.prefix, "dnssec-");
        assert!(CreateSpec::parse("dns.exe").is_err());
        assert!(CreateSpec::parse("dns.exe=https://x.vault.azure.net;color=red").is_err());
        let mut doc = parse_doc(
            r#"{"keys":{},"create":{"dns.exe":{"vault":"https://old.vault.azure.net","kty":["RSA"],"tags":{"t":"1"}}}}"#,
        )
        .unwrap();
        set_create(&mut doc, &s);
        assert_eq!(doc["create"]["dns.exe"]["tags"], json!({"t":"1"}));
        assert_eq!(
            doc["create"]["dns.exe"]["vault"],
            json!("https://kv-dnssec.vault.azure.net")
        );
        check_offline(&render(&doc)).unwrap();
        assert!(remove_create(&mut doc, "dns.exe"));
        assert!(!doc.contains_key("create"));
    }

    #[test]
    fn diagnostics_leave_defaults_out() {
        let doc = applied(
            "{}",
            &["--audit", "on", "--event-log", "on", "--verbose", "off"],
        );
        assert_eq!(doc["diagnostics"], json!({"audit": true}));
        let doc = applied(&render(&doc), &["--audit", "off"]);
        assert!(!doc.contains_key("diagnostics"));
        assert!(Args::parse(&["--audit", "maybe"]).is_err());
        let mut doc = parse_doc("{}").unwrap();
        args(&["--app-insights-stdin"])
            .apply(&mut doc, &sid_only, Some("InstrumentationKey=x".into()))
            .unwrap();
        assert_eq!(
            doc["diagnostics"]["app_insights_connection_string"],
            json!("InstrumentationKey=x")
        );
    }

    #[test]
    fn no_flags_means_questions() {
        assert!(!args(&[]).edits());
        assert!(!args(&["--dry-run", "--no-validate"]).edits());
        assert!(args(&["--audit", "on"]).edits());
        assert!(args(&["--migrate"]).edits());
        assert!(args(&["--from", "azure-user-data"]).edits());
        assert!(Args::parse(&["--from", ""]).is_err());
        assert!(Args::parse(&["--check"]).is_err());
        assert!(args(&["--migrate", "--check"]).check);
        assert!(Args::parse(&["--bogus"]).is_err());
    }

    #[test]
    fn bad_json_and_non_objects_are_refused() {
        assert!(parse_doc("[1]").is_err());
        assert!(parse_doc("{").is_err());
        assert!(parse_doc("\u{feff}{}").is_ok());
    }
}
