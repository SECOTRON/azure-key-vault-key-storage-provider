//! Process-wide wiring: which backend to sign with and where the config lives.

use crate::appinsights::AppInsightsSink;
use crate::backend::{BackendError, SigScheme, SignBackend};
use crate::config::Config;
use crate::config::Diagnostics;
use crate::diag::{self, id, Event, Level, RateLimited, Sink};
use crate::error::KspError;
use crate::eventlog::EventLogSink;
use crate::keyvault::{build_agent, KeyVaultBackend};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Once};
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

static DIAG_INIT: Once = Once::new();

/// Installs diagnostics sinks from the first config seen. A test override leaves the
/// process-wide sinks alone.
pub fn init_diagnostics(config: &Config) {
    if lock().is_some() {
        return;
    }
    DIAG_INIT.call_once(|| {
        diag::set_audit(config.diagnostics.audit);
        diag::set_verbose(config.diagnostics.verbose);
        let (sinks, problems) = build_sinks(&config.diagnostics);
        diag::set_sinks(sinks);
        for p in problems {
            diag::emit(p);
        }
    });
}

/// `SECOTRON_AKV_CONFIG`, else `%ProgramData%\SECOTRON\AKV-KSP\config.json`.
pub fn config_path() -> PathBuf {
    if let Some(p) = std::env::var_os("SECOTRON_AKV_CONFIG") {
        return PathBuf::from(p);
    }
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(base)
        .join("SECOTRON")
        .join("AKV-KSP")
        .join("config.json")
}

pub fn config() -> Result<Config, KspError> {
    if let Some((_, c)) = &*lock() {
        return Ok(c.clone());
    }
    let path = config_path();
    let text = std::fs::read_to_string(&path)
        .map_err(|e| KspError::Internal(format!("cannot read {}: {e}", path.display())))?;
    Config::parse(&text)
        .map_err(|e| KspError::Internal(format!("bad config {}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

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
