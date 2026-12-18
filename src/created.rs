//! Which `new_keys` entries a caller has already "created" (adopted).
//!
//! A key listed under `new_keys` in config.json is one a caller is going to create, such as
//! AD CS renewing a CA certificate with a new key. AD CS first checks that the key does not
//! exist yet (and asks to delete it if it does), so such a key must stay invisible until the
//! caller has created it; from then on every process must find it. That fact has to outlive
//! the creating process (certutil) and reach the CA service, so it is kept in the registry:
//! `HKLM\SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys`, value name = key name, data = the Key Vault
//! key URI it was bound to. Only SYSTEM and administrators can write there (HKLM\SOFTWARE
//! default ACL), the same principals that may change config.json. Nothing in Key Vault is
//! touched; deleting the value makes the key "not created" again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// Registry path below HKEY_LOCAL_MACHINE.
pub const REGISTRY_KEY: &str = r"SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys";

pub trait CreatedKeys: Send + Sync {
    /// The key URI recorded for `name`, if a caller created it.
    fn uri(&self, name: &str) -> Option<String>;
    /// Records that `name` was created, bound to `uri`.
    fn record(&self, name: &str, uri: &str) -> Result<(), String>;
}

/// In-memory record (unit tests, and platforms without a registry).
#[derive(Default)]
pub struct Memory(Mutex<HashMap<String, String>>);

impl CreatedKeys for Memory {
    fn uri(&self, name: &str) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    fn record(&self, name: &str, uri: &str) -> Result<(), String> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_string(), uri.to_string());
        Ok(())
    }
}

/// The record this process uses: the registry on Windows, memory in tests.
pub fn store() -> Arc<dyn CreatedKeys> {
    static STORE: OnceLock<Arc<dyn CreatedKeys>> = OnceLock::new();
    STORE
        .get_or_init(|| {
            #[cfg(all(windows, not(test)))]
            {
                Arc::new(registry::Registry)
            }
            #[cfg(not(all(windows, not(test))))]
            {
                Arc::new(Memory::default())
            }
        })
        .clone()
}

#[cfg(all(windows, not(test)))]
mod registry {
    use super::{CreatedKeys, REGISTRY_KEY};
    use crate::wide::{from_pcwstr, to_wide};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegGetValueW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
    };

    pub struct Registry;

    impl CreatedKeys for Registry {
        fn uri(&self, name: &str) -> Option<String> {
            let (key, value) = (to_wide(REGISTRY_KEY), to_wide(name));
            let mut size = 0u32;
            // SAFETY: size query, then a buffer of at least that size.
            unsafe {
                let r = RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    value.as_ptr(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut size,
                );
                if r != 0 {
                    return None;
                }
                let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
                let r = RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    value.as_ptr(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut size,
                );
                if r != 0 {
                    return None;
                }
                from_pcwstr(buf.as_ptr())
            }
        }

        fn record(&self, name: &str, uri: &str) -> Result<(), String> {
            let (key, value, data) = (to_wide(REGISTRY_KEY), to_wide(name), to_wide(uri));
            let mut h: HKEY = std::ptr::null_mut();
            // SAFETY: plain registry calls on local buffers; the key handle is always closed.
            unsafe {
                let r = RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    0,
                    std::ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE,
                    std::ptr::null(),
                    &mut h,
                    std::ptr::null_mut(),
                );
                if r != 0 {
                    return Err(format!("cannot open HKLM\\{REGISTRY_KEY} (error {r})"));
                }
                let r = RegSetValueExW(
                    h,
                    value.as_ptr(),
                    0,
                    REG_SZ,
                    data.as_ptr().cast(),
                    (data.len() * 2) as u32,
                );
                RegCloseKey(h);
                if r != 0 {
                    return Err(format!("cannot write HKLM\\{REGISTRY_KEY} (error {r})"));
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_records_per_name() {
        let m = Memory::default();
        assert_eq!(m.uri("CA(1)"), None);
        m.record("CA(1)", "https://v/keys/k1/1").unwrap();
        assert_eq!(m.uri("CA(1)").as_deref(), Some("https://v/keys/k1/1"));
        assert_eq!(m.uri("ca(1)"), None, "names are case-sensitive");
    }
}
