//! Diagnostics: one event stream with several sinks (debugger, Windows Event Log, and
//! optionally Application Insights).
//!
//! Emitting an event must never fail or noticeably slow a signing call, so sinks are
//! best-effort, panics are contained, and repeated warnings/errors are rate limited.
//!
//! Events carry no key material, digests or signatures. Key *names* appear only in audit
//! events, which are off by default.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, RwLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Info,
    Warning,
    Error,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Info => "Information",
            Level::Warning => "Warning",
            Level::Error => "Error",
        }
    }
}

/// Stable event ids. They stay within 1..=1000 so Windows can render them with the generic
/// `EventCreate.exe` message file, without shipping a message table in the DLL.
/// Documented for admins in the README; do not renumber.
pub mod id {
    pub const PROVIDER_LOADED: u16 = 100;
    pub const CONFIG_ERROR: u16 = 101;
    pub const KEYVAULT_UNAVAILABLE: u16 = 200;
    pub const KEYVAULT_THROTTLED: u16 = 201;
    pub const KEYVAULT_ACCESS_DENIED: u16 = 202;
    pub const KEY_NOT_FOUND: u16 = 203;
    pub const KEY_NOT_CONFIGURED: u16 = 204;
    /// A key URI without a version: the current version is pinned for the process.
    pub const KEY_VERSION_NOT_PINNED: u16 = 205;
    pub const KEY_CREATION_REFUSED: u16 = 206;
    /// A process whose identity is not allowed tried to open a key.
    pub const CALLER_NOT_ALLOWED: u16 = 207;
    /// A key was "created" under a configured name and bound to that Key Vault key (renewal
    /// of a CA certificate with a new key).
    pub const KEY_ADOPTED: u16 = 208;
    /// A listed process (`create` in config.json) created a new key in Key Vault, or a
    /// created key was deleted (`NCryptDeleteKey`; soft-deleted in Key Vault).
    pub const KEY_CREATED: u16 = 209;
    /// A listed process asked for a key that its `create` entry does not allow, or Key Vault
    /// refused to delete a created key (no keys/delete).
    pub const KEY_CREATE_REFUSED: u16 = 210;
    /// Creating a key in Key Vault, or recording it, failed.
    pub const KEY_CREATE_FAILED: u16 = 211;
    pub const TOKEN_FAILURE: u16 = 300;
    pub const SIGN_FAILED: u16 = 400;
    pub const SIGN_AUDIT: u16 = 410;
    /// An RSA decryption through Key Vault failed.
    pub const DECRYPT_FAILED: u16 = 401;
    /// One event per decryption (key name with audit on), like 410 for signatures.
    pub const DECRYPT_AUDIT: u16 = 420;
    /// Verbose call trace (`diagnostics.verbose`): one event per provider call.
    pub const TRACE: u16 = 500;
    pub const INTERNAL_ERROR: u16 = 900;
}

#[derive(Clone, Debug)]
pub struct Event {
    pub id: u16,
    /// Short machine-friendly name, e.g. `KeyVaultThrottled`.
    pub name: &'static str,
    pub level: Level,
    pub message: String,
    pub props: Vec<(&'static str, String)>,
    pub measurements: Vec<(&'static str, f64)>,
}

impl Event {
    pub fn new(id: u16, name: &'static str, level: Level, message: impl Into<String>) -> Self {
        Self {
            id,
            name,
            level,
            message: message.into(),
            props: Vec::new(),
            measurements: Vec::new(),
        }
    }

    pub fn prop(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.props.push((key, value.into()));
        self
    }

    pub fn measure(mut self, key: &'static str, value: f64) -> Self {
        self.measurements.push((key, value));
        self
    }

    /// Message plus properties, as plain text for the Event Log and debugger.
    pub fn text(&self) -> String {
        let mut t = self.message.clone();
        for (k, v) in &self.props {
            t.push_str(&format!("\n{k}: {v}"));
        }
        t
    }
}

pub trait Sink: Send + Sync {
    fn emit(&self, event: &Event);
}

static AUDIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether per-signature audit details (including the key name) may be reported.
pub fn set_audit(on: bool) {
    AUDIT.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn audit_enabled() -> bool {
    #[cfg(test)]
    if let Some(on) = testing::AUDIT_OVERRIDE.with(|o| o.get()) {
        return on;
    }
    AUDIT.load(std::sync::atomic::Ordering::Relaxed)
}

static VERBOSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Verbose mode traces every provider call (name, arguments, result). Off by default.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn verbose() -> bool {
    #[cfg(test)]
    if let Some(on) = testing::VERBOSE_OVERRIDE.with(|o| o.get()) {
        return on;
    }
    VERBOSE.load(std::sync::atomic::Ordering::Relaxed)
}

thread_local! {
    static DETAIL: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Records what the current provider call was asked to do, for the verbose trace. The
/// closure only runs in verbose mode, so normal operation pays nothing.
pub fn detail(f: impl FnOnce() -> String) {
    if verbose() {
        DETAIL.with(|d| *d.borrow_mut() = f());
    }
}

/// Emits the trace event for a finished call (verbose mode only).
pub fn trace(what: &str, status: i32) {
    if !verbose() {
        return;
    }
    // Diagnostics must never unwind into the caller (ncrypt).
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let detail = DETAIL.with(|d| std::mem::take(&mut *d.borrow_mut()));
        emit(Event::new(
            id::TRACE,
            "Trace",
            Level::Info,
            format!("{what} -> 0x{:08X} {detail}", status as u32),
        ));
    }));
}

/// Longest caller-supplied string put into an event.
pub const MAX_CALLER_TEXT: usize = 128;

/// Makes a caller-supplied string (a key name, a property name) safe to log: control
/// characters (line breaks that could fake extra event lines, terminal escapes) are dropped
/// and the length is capped.
pub fn sanitize(s: &str) -> String {
    let mut out: String = s
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_CALLER_TEXT)
        .collect();
    if s.chars().filter(|c| !c.is_control()).count() > MAX_CALLER_TEXT {
        out.push('…');
    }
    out
}

static SINKS: RwLock<Vec<Arc<dyn Sink>>> = RwLock::new(Vec::new());

/// Replaces the installed sinks.
pub fn set_sinks(sinks: Vec<Arc<dyn Sink>>) {
    *SINKS.write().unwrap_or_else(|e| e.into_inner()) = sinks;
}

#[cfg(test)]
thread_local! {
    /// Test-only: sinks that replace the global ones for events emitted on this thread, so
    /// parallel tests cannot see each other's events.
    static LOCAL_SINKS: std::cell::RefCell<Option<Vec<Arc<dyn Sink>>>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` with `sinks` receiving every event emitted on this thread.
#[cfg(test)]
pub fn with_local_sinks<T>(sinks: Vec<Arc<dyn Sink>>, f: impl FnOnce() -> T) -> T {
    LOCAL_SINKS.with(|l| *l.borrow_mut() = Some(sinks));
    let out = f();
    LOCAL_SINKS.with(|l| *l.borrow_mut() = None);
    out
}

fn current_sinks() -> Vec<Arc<dyn Sink>> {
    #[cfg(test)]
    if let Some(local) = LOCAL_SINKS.with(|l| l.borrow().clone()) {
        return local;
    }
    SINKS.read().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn emit(event: Event) {
    // Nothing in here may unwind into the caller: a misbehaving sink must not take the
    // signing path down with it.
    let _ = catch_unwind(AssertUnwindSafe(|| debug_output(&event)));
    let sinks = current_sinks();
    for sink in sinks {
        let _ = catch_unwind(AssertUnwindSafe(|| sink.emit(&event)));
    }
}

/// Debugger-only line, for conditions not worth an Event Log entry (e.g. a caller's bad flag).
pub fn debug(msg: &str) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        debug_output(&Event::new(0, "Debug", Level::Info, msg))
    }));
}

/// Debugger channel (view with DebugView). Always on; costs nothing when nobody listens.
fn debug_output(event: &Event) {
    #[cfg(windows)]
    {
        let line = format!(
            "SECOTRON AKV KSP [{} {}] {}",
            event.id,
            event.level.as_str(),
            event.text().replace('\n', " | ")
        );
        let w = crate::wide::to_wide(&line);
        // SAFETY: `w` is NUL-terminated and outlives the call.
        unsafe { windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW(w.as_ptr()) };
    }
    #[cfg(not(windows))]
    let _ = event;
}

/// Limits warnings and errors to one per event id per window, folding the number of
/// suppressed repeats into the next event that gets through. Information events (provider
/// loaded, audit trail) always pass: they are bounded by design or opted into.
pub struct RateLimited {
    inner: Arc<dyn Sink>,
    window_ms: u64,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    state: Mutex<HashMap<u16, (u64, u32)>>, // id -> (last emitted at, suppressed since)
}

impl RateLimited {
    pub fn new(inner: Arc<dyn Sink>, window: std::time::Duration) -> Self {
        let start = std::time::Instant::now();
        Self::with_clock(
            inner,
            window,
            Box::new(move || start.elapsed().as_millis() as u64),
        )
    }

    pub fn with_clock(
        inner: Arc<dyn Sink>,
        window: std::time::Duration,
        clock: Box<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            inner,
            window_ms: window.as_millis() as u64,
            clock,
            state: Mutex::new(HashMap::new()),
        }
    }
}

impl Sink for RateLimited {
    fn emit(&self, event: &Event) {
        if event.level == Level::Info {
            return self.inner.emit(event);
        }
        let now = (self.clock)();
        let suppressed = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let entry = st.entry(event.id).or_insert((0, 0));
            let first = entry.1 == 0 && entry.0 == 0;
            if !first && now.saturating_sub(entry.0) < self.window_ms {
                entry.1 += 1;
                return;
            }
            let n = entry.1;
            *entry = (now.max(1), 0);
            n
        };
        if suppressed == 0 {
            self.inner.emit(event);
        } else {
            let mut e = event.clone();
            e.message.push_str(&format!(
                " ({suppressed} similar events suppressed in the last {}s)",
                self.window_ms / 1000
            ));
            self.inner.emit(&e);
        }
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// Per-thread audit setting that wins over the process-wide one, so parallel tests
        /// cannot flip it under each other.
        pub(super) static AUDIT_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
        /// The same for verbose mode.
        pub(super) static VERBOSE_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
    }

    fn with_override<T>(
        slot: &'static std::thread::LocalKey<Cell<Option<bool>>>,
        on: bool,
        f: impl FnOnce() -> T,
    ) -> T {
        struct Restore(
            &'static std::thread::LocalKey<Cell<Option<bool>>>,
            Option<bool>,
        );
        impl Drop for Restore {
            fn drop(&mut self) {
                self.0.with(|o| o.set(self.1));
            }
        }
        let _restore = Restore(slot, slot.with(|o| o.replace(Some(on))));
        f()
    }

    /// Runs `f` with audit on or off for this thread only.
    pub fn with_audit<T>(on: bool, f: impl FnOnce() -> T) -> T {
        with_override(&AUDIT_OVERRIDE, on, f)
    }

    /// Runs `f` with verbose mode on or off for this thread only.
    pub fn with_verbose<T>(on: bool, f: impl FnOnce() -> T) -> T {
        with_override(&VERBOSE_OVERRIDE, on, f)
    }

    /// Collects events for assertions; install with `with_local_sinks`.
    #[derive(Default)]
    pub struct Collect(pub Mutex<Vec<Event>>);

    impl Sink for Collect {
        fn emit(&self, e: &Event) {
            self.0.lock().unwrap().push(e.clone());
        }
    }

    impl Collect {
        pub fn events(&self) -> Vec<Event> {
            self.0.lock().unwrap().clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    #[test]
    fn events_reach_every_sink_and_survive_a_panicking_one() {
        struct Boom;
        impl Sink for Boom {
            fn emit(&self, _: &Event) {
                panic!("sink bug");
            }
        }
        let a = Arc::new(Collect::default());
        with_local_sinks(vec![Arc::new(Boom), a.clone()], || {
            emit(
                Event::new(id::SIGN_FAILED, "SignFailed", Level::Error, "nope")
                    .prop("scheme", "RS256"),
            );
        });
        let ev = a.events();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].text(), "nope\nscheme: RS256");
    }

    fn limited(window_s: u64) -> (Arc<Collect>, RateLimited, Arc<AtomicU64>) {
        let sink = Arc::new(Collect::default());
        let now = Arc::new(AtomicU64::new(1_000));
        let n = now.clone();
        let rl = RateLimited::with_clock(
            sink.clone(),
            Duration::from_secs(window_s),
            Box::new(move || n.load(Ordering::SeqCst)),
        );
        (sink, rl, now)
    }

    fn err(id: u16) -> Event {
        Event::new(id, "E", Level::Error, "boom")
    }

    #[test]
    fn repeated_errors_are_limited_per_id_and_counted() {
        let (sink, rl, now) = limited(60);
        rl.emit(&err(200));
        rl.emit(&err(200)); // suppressed
        rl.emit(&err(200)); // suppressed
        rl.emit(&err(201)); // different id passes
        assert_eq!(sink.events().len(), 2);
        now.fetch_add(61_000, Ordering::SeqCst);
        rl.emit(&err(200));
        let ev = sink.events();
        assert_eq!(ev.len(), 3);
        assert!(
            ev[2]
                .message
                .contains("2 similar events suppressed in the last 60s"),
            "{}",
            ev[2].message
        );
        // The counter resets after it is reported.
        now.fetch_add(61_000, Ordering::SeqCst);
        rl.emit(&err(200));
        assert_eq!(sink.events()[3].message, "boom");
    }

    #[test]
    fn caller_text_is_sanitized() {
        assert_eq!(sanitize("CA\r\nFake: line\u{1b}[31m"), "CAFake: line[31m");
        let long = "x".repeat(500);
        let s = sanitize(&long);
        assert_eq!(s.chars().count(), MAX_CALLER_TEXT + 1);
        assert!(s.ends_with('…'));
        assert_eq!(sanitize("SECOTRON Root CA R1"), "SECOTRON Root CA R1");
    }

    #[test]
    fn tracing_is_off_unless_verbose_and_never_panics() {
        let a = Arc::new(Collect::default());
        with_local_sinks(vec![a.clone()], || {
            with_verbose(false, || {
                trace("OpenKey", 0);
                debug("only for the debugger");
            })
        });
        assert!(a.events().is_empty());
    }

    #[test]
    fn audit_and_verbose_overrides_are_per_thread_and_restored() {
        assert!(!audit_enabled() && !verbose());
        with_audit(true, || {
            assert!(audit_enabled());
            with_audit(false, || assert!(!audit_enabled()));
            assert!(audit_enabled(), "restored after the inner override");
            std::thread::spawn(|| assert!(!audit_enabled(), "other threads unaffected"))
                .join()
                .unwrap();
        });
        assert!(!audit_enabled());
        let a = Arc::new(Collect::default());
        with_local_sinks(vec![a.clone()], || {
            with_verbose(true, || {
                detail(|| "name=CA".into());
                trace("OpenKey", 0);
            })
        });
        assert!(!verbose());
        assert_eq!(a.events().len(), 1);
        assert!(a.events()[0]
            .message
            .contains("OpenKey -> 0x00000000 name=CA"));
    }

    #[test]
    fn information_events_are_never_limited() {
        let (sink, rl, _) = limited(60);
        for _ in 0..5 {
            rl.emit(&Event::new(
                id::SIGN_AUDIT,
                "SignCompleted",
                Level::Info,
                "ok",
            ));
        }
        assert_eq!(sink.events().len(), 5);
    }
}
