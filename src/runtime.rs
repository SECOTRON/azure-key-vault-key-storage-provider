//! Process-wide wiring: which backend to sign with and where the config lives.

use crate::appinsights::AppInsightsSink;
use crate::backend::{
    BackendError, DecryptScheme, KeyUsage, NamedKey, NewKeySpec, SigScheme, SignBackend,
};
use crate::config::Config;
use crate::config::Diagnostics;
use crate::diag::{self, id, Event, Level, RateLimited, Sink};
use crate::error::KspError;
use crate::eventlog::EventLogSink;
use crate::keyvault::{build_agent, KeyVaultBackend};
use crate::secure_config::{self, ReadError};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::Duration;

type Override = Option<(Arc<dyn SignBackend>, Config)>;
static OVERRIDE: Mutex<Override> = Mutex::new(None);

fn lock() -> std::sync::MutexGuard<'static, Override> {
    OVERRIDE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Replaces the backend and config for this process (tests, embedding). `None` restores defaults.
pub fn set_override(v: Override) {
    *lock() = v;
}

/// Stands in when the real backend cannot be built; every call reports why.
struct Failed(String);

impl SignBackend for Failed {
    fn public_key_spki(&self, _: &str) -> Result<Vec<u8>, BackendError> {
        Err(BackendError::Unavailable(self.0.clone()))
    }
    fn sign_digest(&self, _: &str, _: SigScheme, _: &[u8]) -> Result<Vec<u8>, BackendError> {
        Err(BackendError::Unavailable(self.0.clone()))
    }
    fn find_key(&self, _: &str, _: &str) -> Result<Option<NamedKey>, BackendError> {
        Err(BackendError::Unavailable(self.0.clone()))
    }
    fn create_key(
        &self,
        _: &str,
        _: &str,
        _: &NewKeySpec,
        _: &[(String, String)],
    ) -> Result<NamedKey, BackendError> {
        Err(BackendError::Unavailable(self.0.clone()))
    }
    fn delete_key(&self, _: &str) -> Result<bool, BackendError> {
        Err(BackendError::Unavailable(self.0.clone()))
    }
}

static KEY_VAULT: Mutex<Option<Arc<dyn SignBackend>>> = Mutex::new(None);

/// The process-wide backend. One instance is shared by every provider handle so the
/// token and public-key caches are shared too. Built from the first config seen.
pub fn backend(config: &Config) -> Arc<dyn SignBackend> {
    if let Some((b, _)) = &*lock() {
        return Arc::clone(b);
    }
    let mut shared = KEY_VAULT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(b) = &*shared {
        return Arc::clone(b);
    }
    let built = config
        .effective_auth()
        .map_err(BackendError::Unavailable)
        .and_then(|a| KeyVaultBackend::from_auth(&a));
    let b: Arc<dyn SignBackend> = match built {
        Ok(b) => Arc::new(b),
        Err(e) => {
            // Bad `auth` block, missing certificate, undecryptable secret: a configuration
            // problem, reported once here; every later call fails with the same reason.
            diag::emit(Event::new(
                id::CONFIG_ERROR,
                "ConfigError",
                Level::Error,
                format!("The Azure Key Vault KSP cannot authenticate: {e}"),
            ));
            Arc::new(Failed(e.to_string()))
        }
    };
    *shared = Some(Arc::clone(&b));
    b
}

/// The process-wide backend if it exists already; never builds one.
fn built_backend() -> Option<Arc<dyn SignBackend>> {
    if let Some((b, _)) = &*lock() {
        return Some(Arc::clone(b));
    }
    KEY_VAULT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// A backend that is only built when a key is really used. Opening the provider (which every
/// certificate enrollment does, also for standard users) then never reads credentials or
/// reports authentication problems; opening a key does.
struct Deferred(Config);

impl SignBackend for Deferred {
    fn public_key_spki(&self, uri: &str) -> Result<Vec<u8>, BackendError> {
        backend(&self.0).public_key_spki(uri)
    }
    fn cached_public_key_spki(&self, uri: &str) -> Option<Vec<u8>> {
        built_backend()?.cached_public_key_spki(uri)
    }
    fn sign_digest(
        &self,
        uri: &str,
        scheme: SigScheme,
        digest: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        backend(&self.0).sign_digest(uri, scheme, digest)
    }
    fn find_key(&self, vault: &str, name: &str) -> Result<Option<NamedKey>, BackendError> {
        backend(&self.0).find_key(vault, name)
    }
    fn create_key(
        &self,
        vault: &str,
        name: &str,
        spec: &NewKeySpec,
        tags: &[(String, String)],
    ) -> Result<NamedKey, BackendError> {
        backend(&self.0).create_key(vault, name, spec, tags)
    }
    fn delete_key(&self, kid: &str) -> Result<bool, BackendError> {
        backend(&self.0).delete_key(kid)
    }
    fn key_usage(&self, uri: &str) -> KeyUsage {
        built_backend().map_or(KeyUsage::SIGN, |b| b.key_usage(uri))
    }
    fn decrypt(
        &self,
        uri: &str,
        scheme: DecryptScheme,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        backend(&self.0).decrypt(uri, scheme, ciphertext)
    }
}

/// The backend for a provider handle: built on first use (see [`Deferred`]).
pub fn deferred_backend(config: &Config) -> Arc<dyn SignBackend> {
    Arc::new(Deferred(config.clone()))
}

/// Builds the sinks the config asks for. Problems come back as events to emit once the
/// sinks are installed, so a bad telemetry setting is visible in the Event Log.
pub fn build_sinks(d: &Diagnostics) -> (Vec<Arc<dyn Sink>>, Vec<Event>) {
    let mut sinks: Vec<Arc<dyn Sink>> = Vec::new();
    let mut problems = Vec::new();
    if d.event_log {
        if let Some(log) = EventLogSink::open(d.audit) {
            // A Key Vault outage must not flood the log: one warning/error per id per minute.
            sinks.push(Arc::new(RateLimited::new(
                Arc::new(log),
                Duration::from_secs(60),
            )));
        }
    }
    if let Some(conn) = d
        .app_insights_connection_string
        .as_deref()
        .filter(|c| !c.trim().is_empty())
    {
        let built = build_agent()
            .map_err(|e| e.to_string())
            .and_then(|agent| AppInsightsSink::new(conn, agent));
        match built {
            Ok(sink) => sinks.push(Arc::new(sink)),
            Err(e) => problems.push(Event::new(
                id::CONFIG_ERROR,
                "ConfigError",
                Level::Warning,
                format!("Application Insights is configured but unusable, telemetry is off: {e}"),
            )),
        }
    }
    (sinks, problems)
}

/// Warnings about a config.json that loaded (event 101, Warning): unknown settings.
fn config_warnings(config: &Config) -> Vec<Event> {
    config
        .unknown_fields_warning()
        .map(|w| Event::new(id::CONFIG_ERROR, "ConfigError", Level::Warning, w))
        .into_iter()
        .collect()
}

static DIAG_INIT: Once = Once::new();

/// Reports a problem that keeps the provider from starting. Before the configuration is
/// loaded there are no sinks yet, so the Event Log is written directly (rate limited, as
/// every CNG call opens the provider again).
pub fn report_startup_error(message: String) {
    let ev = Event::new(id::CONFIG_ERROR, "ConfigError", Level::Error, message);
    if DIAG_INIT.is_completed() || lock().is_some() {
        return diag::emit(ev);
    }
    static FALLBACK: OnceLock<Option<Arc<dyn Sink>>> = OnceLock::new();
    let fallback = FALLBACK.get_or_init(|| {
        EventLogSink::open(false).map(|log| {
            Arc::new(RateLimited::new(Arc::new(log), Duration::from_secs(60))) as Arc<dyn Sink>
        })
    });
    if let Some(sink) = fallback {
        sink.emit(&ev);
    }
    // Debugger output, and test sinks.
    diag::emit(ev);
}

/// Installs diagnostics sinks from the first config seen. A test override leaves the
/// process-wide sinks alone.
pub fn init_diagnostics(config: &Config) {
    if lock().is_some() {
        return;
    }
    DIAG_INIT.call_once(|| {
        diag::set_audit(config.diagnostics.audit);
        diag::set_verbose(config.diagnostics.verbose);
        let (sinks, mut problems) = build_sinks(&config.diagnostics);
        diag::set_sinks(sinks);
        problems.extend(config_warnings(config));
        for p in problems {
            diag::emit(p);
        }
    });
}

/// The configuration, read and validated once per process.
///
/// The first successful read is kept for the life of the process (restart the service after
/// a change). A caller that may not read the file (a standard user enumerating providers)
/// gets an empty configuration: the provider opens, lists nothing and refuses keys.
pub fn config() -> Result<Config, KspError> {
    if let Some((_, c)) = &*lock() {
        return Ok(c.clone());
    }
    static LOADED: OnceLock<Config> = OnceLock::new();
    if let Some(c) = LOADED.get() {
        return Ok(c.clone());
    }
    match load()? {
        Some(loaded) => Ok(LOADED.get_or_init(|| loaded).clone()),
        // Not cached: the same process may read it later under another identity (a service
        // that impersonated a client during this call, for example).
        None => Ok(Config::default()),
    }
}

/// The validated configuration, or `None` when the caller may not read it.
fn load() -> Result<Option<Config>, KspError> {
    let path = secure_config::config_path().map_err(KspError::Internal)?;
    match secure_config::read(&path) {
        Ok(text) => Config::load(&text)
            .map(Some)
            .map_err(|e| KspError::Internal(format!("bad config {}: {e}", path.display()))),
        Err(ReadError::AccessDenied) => Ok(None),
        Err(e) => Err(KspError::Internal(format!(
            "cannot use {}: {e}",
            path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_errors_reach_the_event_stream() {
        use crate::diag::testing::Collect;
        let sink = Arc::new(Collect::default());
        diag::with_local_sinks(vec![sink.clone()], || {
            report_startup_error("cannot use C:\\x\\config.json: nope".into())
        });
        let ev = sink.events();
        assert_eq!((ev[0].id, ev[0].level), (id::CONFIG_ERROR, Level::Error));
    }

    #[test]
    fn load_reads_validates_and_reports_problems() {
        let dir = std::env::temp_dir().join(format!("akvksp-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let run = |text: Option<&str>| {
            match text {
                Some(t) => std::fs::write(&path, t).unwrap(),
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
            secure_config::with_test_path(&path, load)
        };
        if cfg!(not(windows)) {
            // (On Windows the temp folder is not admin-only, so the ACL check refuses it.)
            let c = run(Some(
                r#"{"keys":{"CA":"https://kv.vault.azure.net/keys/ca/1"}}"#,
            ))
            .unwrap()
            .unwrap();
            assert_eq!(
                c.key_uri("CA"),
                Some("https://kv.vault.azure.net/keys/ca/1")
            );
            let e = run(Some(r#"{"keys":{"CA":"https://evil.example/keys/ca/1"}}"#)).unwrap_err();
            assert!(e.to_string().contains("bad config"), "{e}");
        }
        let e = run(None).unwrap_err();
        assert!(e.to_string().contains("cannot use"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_settings_become_a_warning_not_a_failure() {
        let c = Config::load(r#"{"keys":{},"allowed_caller":["S-1-5-20"]}"#).unwrap();
        let w = config_warnings(&c);
        assert_eq!(w.len(), 1);
        assert_eq!((w[0].id, w[0].level), (id::CONFIG_ERROR, Level::Warning));
        assert!(
            w[0].message
                .contains(r#"unknown setting "allowed_caller" ignored; check the spelling"#),
            "{}",
            w[0].message
        );
        assert!(config_warnings(&Config::load(r#"{"keys":{}}"#).unwrap()).is_empty());
    }

    #[test]
    fn sinks_follow_the_config() {
        let (sinks, problems) = build_sinks(&Diagnostics::default());
        // No Event Log off Windows, no telemetry unless asked for.
        assert!(problems.is_empty());
        assert_eq!(sinks.len(), usize::from(cfg!(windows)));

        let d = Diagnostics {
            app_insights_connection_string: Some(
                "InstrumentationKey=k;IngestionEndpoint=http://127.0.0.1:1/".into(),
            ),
            ..Diagnostics::default()
        };
        let (sinks, problems) = build_sinks(&d);
        assert!(problems.is_empty());
        assert_eq!(sinks.len(), 1 + usize::from(cfg!(windows)));
    }

    #[test]
    fn a_bad_telemetry_setting_becomes_a_warning_not_a_failure() {
        let d = Diagnostics {
            event_log: false,
            app_insights_connection_string: Some("not a connection string".into()),
            ..Diagnostics::default()
        };
        let (sinks, problems) = build_sinks(&d);
        assert!(sinks.is_empty());
        assert_eq!(problems.len(), 1);
        assert_eq!(
            (problems[0].id, problems[0].level),
            (id::CONFIG_ERROR, Level::Warning)
        );
        // Empty / whitespace means "not configured", not an error.
        let d = Diagnostics {
            event_log: false,
            app_insights_connection_string: Some("  ".into()),
            ..Diagnostics::default()
        };
        assert!(build_sinks(&d).1.is_empty());
    }
}
