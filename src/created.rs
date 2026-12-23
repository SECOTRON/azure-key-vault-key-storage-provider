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
//!
//! Keys the provider generated in Key Vault for a process listed under `create` are recorded
//! the same way in a sibling key, `...\GeneratedKeys` (value name = CNG key name, data = the
//! versioned key id of the new Key Vault key). `NCryptDeleteKey` of such a key deletes it in
//! Key Vault (soft delete, when the identity has keys/delete) and then removes the value.
//!
//! Registry value names are case-insensitive, so every store treats names that way.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// Registry path below HKEY_LOCAL_MACHINE.
pub const REGISTRY_KEY: &str = r"SOFTWARE\SECOTRON\AKV-KSP\CreatedKeys";
/// Registry path below HKEY_LOCAL_MACHINE of the keys the provider generated in Key Vault.
pub const GENERATED_REGISTRY_KEY: &str = r"SOFTWARE\SECOTRON\AKV-KSP\GeneratedKeys";

pub trait CreatedKeys: Send + Sync {
    /// The key URI recorded for `name`, if a caller created it.
    fn uri(&self, name: &str) -> Option<String>;
    /// Records that `name` was created, bound to `uri`.
    fn record(&self, name: &str, uri: &str) -> Result<(), String>;
    /// Forgets `name` (nothing recorded is fine).
    fn remove(&self, name: &str) -> Result<(), String>;
    /// Every recorded name, for enumeration.
    fn names(&self) -> Vec<String>;
}

/// In-memory record (unit tests, and platforms without a registry). Names are
/// case-insensitive like registry value names; `names` returns them as first recorded.
#[derive(Default)]
pub struct Memory(Mutex<HashMap<String, (String, String)>>);

/// The map key of a name: registry value names compare case-insensitively.
fn fold(name: &str) -> String {
    name.to_lowercase()
}

impl CreatedKeys for Memory {
    fn uri(&self, name: &str) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&fold(name))
            .map(|(_, uri)| uri.clone())
    }

    fn record(&self, name: &str, uri: &str) -> Result<(), String> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(fold(name))
            .and_modify(|(_, u)| *u = uri.to_string())
            .or_insert_with(|| (name.to_string(), uri.to_string()));
        Ok(())
    }

    fn remove(&self, name: &str) -> Result<(), String> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&fold(name));
        Ok(())
    }

    fn names(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|(name, _)| name.clone())
            .collect()
    }
}

/// The record of adopted `new_keys` this process uses: the registry on Windows, memory in tests.
pub fn store() -> Arc<dyn CreatedKeys> {
    static STORE: OnceLock<Arc<dyn CreatedKeys>> = OnceLock::new();
    STORE.get_or_init(|| open(REGISTRY_KEY)).clone()
}

/// The record of keys the provider generated in Key Vault.
pub fn generated_store() -> Arc<dyn CreatedKeys> {
    static STORE: OnceLock<Arc<dyn CreatedKeys>> = OnceLock::new();
    STORE.get_or_init(|| open(GENERATED_REGISTRY_KEY)).clone()
}

fn open(_path: &'static str) -> Arc<dyn CreatedKeys> {
    #[cfg(all(windows, not(test)))]
    {
        Arc::new(registry::Registry::machine(_path))
    }
    #[cfg(not(all(windows, not(test))))]
    {
        Arc::new(Memory::default())
    }
}

#[cfg(windows)]
pub mod registry {
    use super::CreatedKeys;
    use crate::wide::{from_pcwstr, to_wide};
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegEnumValueW, RegGetValueW,
        RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
    };

    /// The predefined registry root a store lives under.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Root {
        /// HKEY_LOCAL_MACHINE: the production records.
        LocalMachine,
        /// HKEY_CURRENT_USER: tests, which need no administrator rights.
        CurrentUser,
    }

    impl Root {
        fn hkey(self) -> HKEY {
            match self {
                Root::LocalMachine => HKEY_LOCAL_MACHINE,
                Root::CurrentUser => HKEY_CURRENT_USER,
            }
        }

        fn short(self) -> &'static str {
            match self {
                Root::LocalMachine => "HKLM",
                Root::CurrentUser => "HKCU",
            }
        }
    }

    /// The registry key (root + path) holding the records.
    pub struct Registry {
        root: Root,
        path: String,
    }

    impl Registry {
        /// A store below HKEY_LOCAL_MACHINE (the production records).
        pub fn machine(path: &str) -> Self {
            Self::new(Root::LocalMachine, path)
        }

        pub fn new(root: Root, path: &str) -> Self {
            Self {
                root,
                path: path.to_string(),
            }
        }

        /// `HKLM\<path>`, for messages.
        pub fn location(&self) -> String {
            format!("{}\\{}", self.root.short(), self.path)
        }
    }

    impl CreatedKeys for Registry {
        fn uri(&self, name: &str) -> Option<String> {
            let (key, value) = (to_wide(&self.path), to_wide(name));
            let mut size = 0u32;
            // SAFETY: size query, then a buffer of at least that size.
            unsafe {
                let r = RegGetValueW(
                    self.root.hkey(),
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
                    self.root.hkey(),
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
            let (key, value, data) = (to_wide(&self.path), to_wide(name), to_wide(uri));
            let mut h: HKEY = std::ptr::null_mut();
            // SAFETY: plain registry calls on local buffers; the key handle is always closed.
            unsafe {
                let r = RegCreateKeyExW(
                    self.root.hkey(),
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
                    return Err(format!("cannot open {} (error {r})", self.location()));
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
                    return Err(format!("cannot write {} (error {r})", self.location()));
                }
            }
            Ok(())
        }

        fn remove(&self, name: &str) -> Result<(), String> {
            let (key, value) = (to_wide(&self.path), to_wide(name));
            // SAFETY: plain registry call on local NUL-terminated buffers.
            let r = unsafe { RegDeleteKeyValueW(self.root.hkey(), key.as_ptr(), value.as_ptr()) };
            match r {
                0 | ERROR_FILE_NOT_FOUND => Ok(()),
                r => Err(format!(
                    "cannot delete from {} (error {r})",
                    self.location()
                )),
            }
        }

        fn names(&self) -> Vec<String> {
            let key = to_wide(&self.path);
            let mut h: HKEY = std::ptr::null_mut();
            let mut out = Vec::new();
            // SAFETY: the key handle is closed; each name buffer is large enough for any
            // value name (16,383 characters) and its length is passed in and out.
            unsafe {
                if RegOpenKeyExW(self.root.hkey(), key.as_ptr(), 0, KEY_QUERY_VALUE, &mut h) != 0 {
                    return out;
                }
                let mut buf = vec![0u16; 16_384];
                for i in 0.. {
                    let mut len = buf.len() as u32;
                    let r = RegEnumValueW(
                        h,
                        i,
                        buf.as_mut_ptr(),
                        &mut len,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                    if r != 0 {
                        break;
                    }
                    out.push(String::from_utf16_lossy(&buf[..len as usize]));
                }
                RegCloseKey(h);
            }
            out
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;

        /// A scratch key below HKCU, deleted (with everything in it) when dropped.
        struct Scratch(String);

        impl Scratch {
            fn new(tag: &str) -> Self {
                Self(format!(
                    r"Software\SECOTRON-test-{}\{tag}",
                    std::process::id()
                ))
            }
        }

        impl Drop for Scratch {
            fn drop(&mut self) {
                let parent = to_wide(&format!(r"Software\SECOTRON-test-{}", std::process::id()));
                // SAFETY: plain registry call on a local NUL-terminated buffer.
                unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, parent.as_ptr()) };
            }
        }

        #[test]
        fn production_stores_are_below_hklm() {
            assert_eq!(
                Registry::machine(super::super::GENERATED_REGISTRY_KEY).location(),
                r"HKLM\SOFTWARE\SECOTRON\AKV-KSP\GeneratedKeys"
            );
        }

        #[test]
        fn records_round_trip_case_insensitively_and_clean_up() {
            let scratch = Scratch::new("round-trip");
            let r = Registry::new(Root::CurrentUser, &scratch.0);
            // Nothing there yet: no key, no names, removing is fine.
            assert_eq!(r.uri("CA(1)"), None);
            assert!(r.names().is_empty());
            r.remove("never-there").unwrap();

            r.record("CA(1)", "https://v/keys/k1/1").unwrap();
            r.record("{EE60E711}", "https://v/keys/k2/2").unwrap();
            assert_eq!(r.uri("CA(1)").as_deref(), Some("https://v/keys/k1/1"));
            // Value names are case-insensitive: the in-memory store must behave the same.
            assert_eq!(r.uri("ca(1)").as_deref(), Some("https://v/keys/k1/1"));
            r.record("ca(1)", "https://v/keys/k1/3").unwrap();
            assert_eq!(r.uri("CA(1)").as_deref(), Some("https://v/keys/k1/3"));
            let mut names: Vec<String> = r.names().into_iter().map(|n| n.to_lowercase()).collect();
            names.sort();
            assert_eq!(names, ["ca(1)", "{ee60e711}"]);

            r.remove("Ca(1)").unwrap();
            assert_eq!(r.uri("CA(1)"), None);
            r.remove("CA(1)").unwrap();
            assert_eq!(r.names(), ["{EE60E711}"]);

            let path = scratch.0.clone();
            drop(scratch);
            let gone = Registry::new(Root::CurrentUser, &path);
            assert!(gone.names().is_empty(), "scratch key deleted");
            assert_eq!(gone.uri("{EE60E711}"), None);
        }
    }
}

/// Test doubles.
#[cfg(test)]
pub mod testing {
    use super::{CreatedKeys, Memory};

    /// A store whose writes fail like a registry without write access (`record`, `remove`
    /// or both); reads see what was recorded before.
    #[derive(Default)]
    pub struct FailingStore {
        pub inner: Memory,
        pub fail_record: bool,
        pub fail_remove: bool,
    }

    impl CreatedKeys for FailingStore {
        fn uri(&self, name: &str) -> Option<String> {
            self.inner.uri(name)
        }

        fn record(&self, name: &str, uri: &str) -> Result<(), String> {
            if self.fail_record {
                return Err("cannot write HKLM\\test (error 5)".into());
            }
            self.inner.record(name, uri)
        }

        fn remove(&self, name: &str) -> Result<(), String> {
            if self.fail_remove {
                return Err("cannot delete from HKLM\\test (error 5)".into());
            }
            self.inner.remove(name)
        }

        fn names(&self) -> Vec<String> {
            self.inner.names()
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
        // Case-insensitive, like registry value names; the first spelling is kept.
        assert_eq!(m.uri("ca(1)").as_deref(), Some("https://v/keys/k1/1"));
        m.record("ca(1)", "https://v/keys/k1/2").unwrap();
        assert_eq!(m.uri("CA(1)").as_deref(), Some("https://v/keys/k1/2"));
        assert_eq!(m.names(), ["CA(1)"]);
        m.remove("Ca(1)").unwrap();
        m.remove("never-there").unwrap();
        assert_eq!(m.uri("CA(1)"), None);
        assert!(m.names().is_empty());
    }
}
