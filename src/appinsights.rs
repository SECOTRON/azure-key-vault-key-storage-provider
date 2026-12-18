//! Optional Application Insights sink. Off unless a connection string is configured.
//!
//! Events are queued (bounded; dropped when full) and posted in batches by a background
//! thread to `<IngestionEndpoint>/v2/track`. Nothing here can block or fail a signing call.

use crate::diag::{Event, Level, Sink};
use serde_json::{json, Value};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TrySendError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_ENDPOINT: &str = "https://dc.services.visualstudio.com/";
const QUEUE_CAPACITY: usize = 512;
const MAX_BATCH: usize = 25;

#[derive(Debug, PartialEq, Eq)]
pub struct ConnectionString {
    pub instrumentation_key: String,
    /// Always ends with a slash.
    pub endpoint: String,
}

impl ConnectionString {
    /// `InstrumentationKey=...;IngestionEndpoint=https://....in.applicationinsights.azure.com/;...`
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut key = None;
        let mut endpoint = None;
        for part in s.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            if let Some((k, v)) = part.split_once('=') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "instrumentationkey" => key = Some(v.trim().to_string()),
                    "ingestionendpoint" => endpoint = Some(v.trim().to_string()),
                    _ => {}
                }
            }
        }
        let instrumentation_key = key
            .filter(|k| !k.is_empty())
            .ok_or("connection string has no InstrumentationKey")?;
        let mut endpoint = endpoint.unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());
        // Parsed, not prefix-matched: plain http only to the exact loopback host (local
        // tests), never to a look-alike such as http://127.0.0.1.example.com.
        let u = crate::url::parse(&endpoint).map_err(|e| format!("IngestionEndpoint: {e}"))?;
        if u.scheme != "https" && !u.is_loopback() {
            return Err("IngestionEndpoint must be https".into());
        }
        if !endpoint.ends_with('/') {
            endpoint.push('/');
        }
        Ok(Self {
            instrumentation_key,
            endpoint,
        })
    }
}

/// RFC 3339 UTC timestamp, e.g. `2023-11-14T22:13:20.000Z`.
pub fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (secs, ms) = (d.as_secs() as i64, d.subsec_millis());
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + (month <= 2) as i64;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// The `customEvents` envelope Application Insights ingests.
pub fn envelope(e: &Event, ikey: &str, role_instance: &str, at: SystemTime) -> Value {
    let mut props = serde_json::Map::new();
    props.insert("eventId".into(), json!(e.id.to_string()));
    props.insert("level".into(), json!(e.level.as_str()));
    props.insert("message".into(), json!(e.message));
    for (k, v) in &e.props {
        props.insert((*k).into(), json!(v));
    }
    let measurements: serde_json::Map<String, Value> = e
        .measurements
        .iter()
        .map(|(k, v)| ((*k).to_string(), json!(v)))
        .collect();
    json!({
        "name": format!("Microsoft.ApplicationInsights.{}.Event", ikey.replace('-', "")),
        "time": rfc3339(at),
        "iKey": ikey,
        "tags": {
            "ai.cloud.role": "secotron-akv-ksp",
            "ai.cloud.roleInstance": role_instance,
            "ai.internal.sdkVersion": concat!("secotron-akv-ksp:", env!("CARGO_PKG_VERSION")),
        },
        "data": {
            "baseType": "EventData",
            "baseData": { "ver": 2, "name": e.name, "properties": props, "measurements": measurements },
        },
    })
}

pub struct AppInsightsSink {
    tx: SyncSender<Value>,
    ikey: String,
    role_instance: String,
}

impl AppInsightsSink {
    pub fn new(conn: &str, agent: ureq::Agent) -> Result<Self, String> {
        Self::with_flush_interval(conn, agent, Duration::from_secs(5))
    }

    pub fn with_flush_interval(
        conn: &str,
        agent: ureq::Agent,
        flush: Duration,
    ) -> Result<Self, String> {
        let cs = ConnectionString::parse(conn)?;
        let url = format!("{}v2/track", cs.endpoint);
        let (tx, rx) = sync_channel::<Value>(QUEUE_CAPACITY);
        std::thread::Builder::new()
            .name("secotron-akv-telemetry".into())
            .spawn(move || loop {
                // Block for the first item, then gather more until the flush deadline.
                let Ok(first) = rx.recv() else { return };
                let mut batch = vec![first];
                let deadline = std::time::Instant::now() + flush;
                let mut closed = false;
                while batch.len() < MAX_BATCH {
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    match rx.recv_timeout(left) {
                        Ok(v) => batch.push(v),
                        Err(RecvTimeoutError::Timeout) => break,
                        Err(RecvTimeoutError::Disconnected) => {
                            closed = true;
                            break;
                        }
                    }
                }
                // Best effort: a failed post is dropped, never retried or surfaced.
                let _ = agent
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .send(Value::Array(batch).to_string());
                if closed {
                    return;
                }
            })
            .map_err(|e| format!("cannot start telemetry thread: {e}"))?;
        Ok(Self {
            tx,
            ikey: cs.instrumentation_key,
            role_instance: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into()),
        })
    }
}

impl Sink for AppInsightsSink {
    fn emit(&self, e: &Event) {
        let _ = Level::Info; // (Level is part of the envelope via Event)
        let env = envelope(e, &self.ikey, &self.role_instance, SystemTime::now());
        match self.tx.try_send(env) {
            Ok(()) | Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::{id, Level};
    use crate::testutil::{json as ok, Mock};

    #[test]
    fn parses_connection_strings() {
        let c = ConnectionString::parse(
            "InstrumentationKey=00000000-1111-2222-3333-444444444444;IngestionEndpoint=https://we.in.applicationinsights.azure.com;LiveEndpoint=https://x/",
        )
        .unwrap();
        assert_eq!(
            c.instrumentation_key,
            "00000000-1111-2222-3333-444444444444"
        );
        assert_eq!(c.endpoint, "https://we.in.applicationinsights.azure.com/");
        // Default endpoint when none is given; keys are case-insensitive.
        let c = ConnectionString::parse("instrumentationkey=abc").unwrap();
        assert_eq!(c.endpoint, DEFAULT_ENDPOINT);
        assert!(ConnectionString::parse("IngestionEndpoint=https://x/").is_err());
        assert!(ConnectionString::parse("InstrumentationKey=").is_err());
        assert!(ConnectionString::parse(
            "InstrumentationKey=a;IngestionEndpoint=http://evil.example/"
        )
        .is_err());
        assert!(ConnectionString::parse(
            "InstrumentationKey=a;IngestionEndpoint=http://127.0.0.1:9/"
        )
        .is_ok());
        for bad in [
            "http://127.0.0.1.evil.example/",
            "http://localhost.evil.example/",
            "http://localhostevil.example/",
            "https://user@we.in.applicationinsights.azure.com/",
            "https://we.in.applicationinsights.azure.com:0/",
        ] {
            assert!(
                ConnectionString::parse(&format!("InstrumentationKey=a;IngestionEndpoint={bad}"))
                    .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn timestamps() {
        let at = |s: u64, ms: u64| UNIX_EPOCH + Duration::from_millis(s * 1000 + ms);
        assert_eq!(rfc3339(at(0, 0)), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(at(1_700_000_000, 42)), "2023-11-14T22:13:20.042Z");
        assert_eq!(rfc3339(at(951_782_400, 0)), "2000-02-29T00:00:00.000Z"); // leap day
        assert_eq!(rfc3339(at(4_102_444_799, 999)), "2099-12-31T23:59:59.999Z");
    }

    #[test]
    fn envelope_shape() {
        let e = Event::new(
            id::KEYVAULT_THROTTLED,
            "KeyVaultThrottled",
            Level::Warning,
            "slow down",
        )
        .prop("status", "429")
        .measure("retryAfterSeconds", 2.0);
        let v = envelope(&e, "aaaabbbb-cccc", "HOST1", UNIX_EPOCH);
        assert_eq!(
            v["name"],
            "Microsoft.ApplicationInsights.aaaabbbbcccc.Event"
        );
        assert_eq!(v["iKey"], "aaaabbbb-cccc");
        assert_eq!(v["tags"]["ai.cloud.roleInstance"], "HOST1");
        let d = &v["data"]["baseData"];
        assert_eq!(v["data"]["baseType"], "EventData");
        assert_eq!(d["name"], "KeyVaultThrottled");
        assert_eq!(d["properties"]["eventId"], "201");
        assert_eq!(d["properties"]["level"], "Warning");
        assert_eq!(d["properties"]["status"], "429");
        assert_eq!(d["measurements"]["retryAfterSeconds"], 2.0);
    }

    #[test]
    fn batches_and_posts_events() {
        let m = Mock::start(|_, _| ok(200, r#"{"itemsReceived":2,"itemsAccepted":2,"errors":[]}"#));
        let conn = format!("InstrumentationKey=k-1;IngestionEndpoint={}", m.base);
        let sink = AppInsightsSink::with_flush_interval(
            &conn,
            crate::keyvault::build_agent().unwrap(),
            Duration::from_millis(80),
        )
        .unwrap();
        sink.emit(&Event::new(
            id::PROVIDER_LOADED,
            "ProviderLoaded",
            Level::Info,
            "one",
        ));
        sink.emit(&Event::new(
            id::SIGN_FAILED,
            "SignFailed",
            Level::Error,
            "two",
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while m.requests().is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let reqs = m.requests();
        assert_eq!(reqs.len(), 1, "both events should travel in one batch");
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].target, "/v2/track");
        let body: Value = serde_json::from_str(&reqs[0].body).unwrap();
        let names: Vec<&str> = body
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["data"]["baseData"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["ProviderLoaded", "SignFailed"]);
    }

    #[test]
    fn an_unreachable_endpoint_never_blocks_or_panics() {
        let sink = AppInsightsSink::with_flush_interval(
            "InstrumentationKey=k;IngestionEndpoint=http://127.0.0.1:1/",
            crate::keyvault::build_agent().unwrap(),
            Duration::from_millis(10),
        )
        .unwrap();
        let start = std::time::Instant::now();
        for _ in 0..2_000 {
            sink.emit(&Event::new(
                id::SIGN_AUDIT,
                "SignCompleted",
                Level::Info,
                "x",
            ));
        }
        // The queue is bounded: overflow is dropped, and emitting stays fast.
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "emit blocked for {:?}",
            start.elapsed()
        );
    }
}
