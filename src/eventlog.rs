//! Windows Event Log sink (Application log, source `SECOTRON-AKV-KSP`).
//!
//! The source is registered by `secotron-akv-ksp install`, with `EventCreate.exe` as the
//! message file: it renders event ids 1..=1000 as their first insertion string, so the
//! DLL needs no message table. Events are still written if the source was never registered;
//! Event Viewer then just adds a "description cannot be found" preamble.

use crate::diag::{id, Event, Level, Sink};

pub const SOURCE: &str = "SECOTRON-AKV-KSP";

pub struct EventLogSink {
    #[cfg(windows)]
    handle: usize,
    /// Per-operation audit events (ids 410 and 420) are only written when this is set.
    audit: bool,
}

// SAFETY: an event source handle may be used from any thread.
#[cfg(windows)]
unsafe impl Send for EventLogSink {}
#[cfg(windows)]
unsafe impl Sync for EventLogSink {}

impl EventLogSink {
    /// `None` where there is no Event Log (non-Windows) or the source cannot be opened.
    pub fn open(audit: bool) -> Option<Self> {
        #[cfg(windows)]
        {
            use crate::wide::to_wide;
            use windows_sys::Win32::System::EventLog::RegisterEventSourceW;
            let name = to_wide(SOURCE);
            // SAFETY: `name` is NUL-terminated; a null server name means the local machine.
            let h = unsafe { RegisterEventSourceW(std::ptr::null(), name.as_ptr()) };
            if h.is_null() {
                return None;
            }
            Some(Self {
                handle: h as usize,
                audit,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = audit;
            None
        }
    }

    fn wants(&self, e: &Event) -> bool {
        !matches!(e.id, id::SIGN_AUDIT | id::DECRYPT_AUDIT) || self.audit
    }
}

impl Sink for EventLogSink {
    fn emit(&self, e: &Event) {
        if !self.wants(e) {
            return;
        }
        #[cfg(windows)]
        {
            use crate::wide::to_wide;
            use windows_sys::Win32::System::EventLog::{
                ReportEventW, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
            };
            let ty = match e.level {
                Level::Info => EVENTLOG_INFORMATION_TYPE,
                Level::Warning => EVENTLOG_WARNING_TYPE,
                Level::Error => EVENTLOG_ERROR_TYPE,
            };
            let text = to_wide(&e.text());
            let strings = [text.as_ptr()];
            // SAFETY: the handle came from RegisterEventSourceW; `strings` holds one valid
            // NUL-terminated string and outlives the call.
            unsafe {
                ReportEventW(
                    self.handle as _,
                    ty,
                    0,
                    e.id as u32,
                    std::ptr::null_mut(),
                    1,
                    0,
                    strings.as_ptr(),
                    std::ptr::null(),
                );
            }
        }
        #[cfg(not(windows))]
        let _ = (e, Level::Info);
    }
}

#[cfg(windows)]
impl Drop for EventLogSink {
    fn drop(&mut self) {
        // SAFETY: the handle came from RegisterEventSourceW and is closed once.
        unsafe { windows_sys::Win32::System::EventLog::DeregisterEventSource(self.handle as _) };
    }
}

#[cfg(windows)]
pub use registration::{register_source, unregister_source};

#[cfg(windows)]
mod registration {
    use super::SOURCE;
    use crate::wide::to_wide;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
    };

    fn key_path() -> Vec<u16> {
        to_wide(&format!(
            r"SYSTEM\CurrentControlSet\Services\EventLog\Application\{SOURCE}"
        ))
    }

    /// Creates the event source (needs elevation).
    pub fn register_source() -> Result<(), String> {
        let path = key_path();
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: all pointers refer to locals that outlive the calls.
        unsafe {
            let r = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            );
            if r != 0 {
                return Err(format!("RegCreateKeyExW failed with {r}"));
            }
            let file = to_wide(r"%SystemRoot%\System32\EventCreate.exe");
            let file_bytes = std::slice::from_raw_parts(file.as_ptr() as *const u8, file.len() * 2);
            let name = to_wide("EventMessageFile");
            let r1 = RegSetValueExW(
                key,
                name.as_ptr(),
                0,
                REG_EXPAND_SZ,
                file_bytes.as_ptr(),
                file_bytes.len() as u32,
            );
            let types = to_wide("TypesSupported");
            let supported: u32 = 7; // error | warning | information
            let r2 = RegSetValueExW(
                key,
                types.as_ptr(),
                0,
                REG_DWORD,
                &supported as *const u32 as *const u8,
                4,
            );
            RegCloseKey(key);
            if r1 != 0 || r2 != 0 {
                return Err(format!("RegSetValueExW failed with {r1}/{r2}"));
            }
        }
        Ok(())
    }

    pub fn unregister_source() -> Result<(), String> {
        let path = key_path();
        // SAFETY: `path` is NUL-terminated and outlives the call.
        let r = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, path.as_ptr()) };
        // 2 = ERROR_FILE_NOT_FOUND: nothing to remove.
        if r == 0 || r == 2 {
            Ok(())
        } else {
            Err(format!("RegDeleteKeyW failed with {r}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_events_need_the_audit_flag() {
        // Built directly: no Event Log on this platform, and the filter is platform neutral.
        let audit = Event::new(id::SIGN_AUDIT, "SignCompleted", Level::Info, "signed");
        let other = Event::new(id::SIGN_FAILED, "SignFailed", Level::Error, "failed");
        #[cfg(windows)]
        {
            let _ = (&audit, &other);
        }
        #[cfg(not(windows))]
        {
            let off = EventLogSink { audit: false };
            let on = EventLogSink { audit: true };
            assert!(!off.wants(&audit) && on.wants(&audit));
            let decrypted = Event::new(id::DECRYPT_AUDIT, "DecryptCompleted", Level::Info, "ok");
            assert!(!off.wants(&decrypted) && on.wants(&decrypted));
            assert!(off.wants(&other) && on.wants(&other));
        }
    }
}
