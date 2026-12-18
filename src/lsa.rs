//! Service principal client secrets in LSA private data.
//!
//! The secret is stored with `LsaStorePrivateData` under a local (`L$`) key: only SYSTEM and
//! administrators can read it, it never appears in `config.json`, and it does not leave the
//! machine. `secotron-akv-ksp set-secret <client id>` writes it (elevated, from stdin);
//! `remove-secret` deletes it. The provider reads it once per process.

/// The LSA private data key for a client id: `L$SECOTRON_AKV_KSP_<client id>`.
pub fn key_name(client_id: &str) -> String {
    format!(
        "L$SECOTRON_AKV_KSP_{}",
        client_id.trim().to_ascii_lowercase()
    )
}

#[cfg(windows)]
pub use self::win::{remove, retrieve, store};

#[cfg(windows)]
mod win {
    use super::key_name;
    use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_OBJECT_NAME_NOT_FOUND};
    use windows_sys::Win32::Security::Authentication::Identity::{
        LsaClose, LsaFreeMemory, LsaNtStatusToWinError, LsaOpenPolicy, LsaRetrievePrivateData,
        LsaStorePrivateData, LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING,
        POLICY_CREATE_SECRET, POLICY_GET_PRIVATE_INFORMATION,
    };

    /// An open LSA policy handle, closed on drop.
    struct Policy(LSA_HANDLE);

    impl Drop for Policy {
        fn drop(&mut self) {
            // SAFETY: the handle came from LsaOpenPolicy and is closed once.
            unsafe { LsaClose(self.0) };
        }
    }

    fn describe(status: NTSTATUS) -> String {
        // SAFETY: pure conversion.
        let code = unsafe { LsaNtStatusToWinError(status) };
        std::io::Error::from_raw_os_error(code as i32).to_string()
    }

    fn open(access: i32) -> Result<Policy, String> {
        let attrs = LSA_OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>() as u32,
            ..Default::default()
        };
        let mut h: LSA_HANDLE = 0;
        // SAFETY: null system name = local machine; out-pointer is valid.
        let st = unsafe { LsaOpenPolicy(std::ptr::null(), &attrs, access as u32, &mut h) };
        if st != 0 {
            return Err(format!(
                "cannot open the local security policy ({}); this needs SYSTEM or an elevated administrator",
                describe(st)
            ));
        }
        Ok(Policy(h))
    }

    /// A counted UTF-16 string over `buf` (no terminating NUL).
    fn unicode(buf: &[u16]) -> Result<LSA_UNICODE_STRING, String> {
        let bytes = u16::try_from(buf.len() * 2).map_err(|_| "value too long".to_string())?;
        Ok(LSA_UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: buf.as_ptr() as *mut u16,
        })
    }

    fn name_w(client_id: &str) -> Vec<u16> {
        key_name(client_id).encode_utf16().collect()
    }

    /// Stores (or replaces) the client secret for `client_id`.
    pub fn store(client_id: &str, secret: &str) -> Result<(), String> {
        let policy = open(POLICY_CREATE_SECRET)?;
        let name = name_w(client_id);
        let mut value: Vec<u16> = secret.encode_utf16().collect();
        let (k, v) = (unicode(&name)?, unicode(&value)?);
        // SAFETY: both strings point to live buffers for the duration of the call.
        let st = unsafe { LsaStorePrivateData(policy.0, &k, &v) };
        value.iter_mut().for_each(|c| *c = 0);
        if st != 0 {
            return Err(format!("LsaStorePrivateData failed: {}", describe(st)));
        }
        Ok(())
    }

    /// Deletes the stored secret. `Ok(false)` when there was none.
    pub fn remove(client_id: &str) -> Result<bool, String> {
        let policy = open(POLICY_CREATE_SECRET)?;
        let name = name_w(client_id);
        let k = unicode(&name)?;
        // SAFETY: a null value deletes the private data object.
        let st = unsafe { LsaStorePrivateData(policy.0, &k, std::ptr::null()) };
        match st {
            0 => Ok(true),
            STATUS_OBJECT_NAME_NOT_FOUND => Ok(false),
            _ => Err(format!("LsaStorePrivateData failed: {}", describe(st))),
        }
    }

    /// Reads the client secret for `client_id`.
    pub fn retrieve(client_id: &str) -> Result<String, String> {
        let policy = open(POLICY_GET_PRIVATE_INFORMATION)?;
        let name = name_w(client_id);
        let k = unicode(&name)?;
        let mut out: *mut LSA_UNICODE_STRING = std::ptr::null_mut();
        // SAFETY: LSA allocates `out`; it is wiped and freed below.
        unsafe {
            let st = LsaRetrievePrivateData(policy.0, &k, &mut out);
            if st == STATUS_OBJECT_NAME_NOT_FOUND {
                return Err(format!(
                    "no client secret is stored for {client_id}; run 'secotron-akv-ksp set-secret {client_id}' (elevated)"
                ));
            }
            if st != 0 || out.is_null() {
                return Err(format!(
                    "cannot read the client secret from LSA: {}",
                    describe(st)
                ));
            }
            let s = &*out;
            let chars = s.Length as usize / 2;
            let secret = if s.Buffer.is_null() {
                String::new()
            } else {
                let units = std::slice::from_raw_parts(s.Buffer, chars);
                let text = String::from_utf16_lossy(units);
                std::ptr::write_bytes(s.Buffer, 0, chars);
                text
            };
            LsaFreeMemory(out as _);
            if secret.is_empty() {
                return Err(format!("the stored client secret for {client_id} is empty"));
            }
            Ok(secret)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_names_are_local_and_normalised() {
        assert_eq!(
            key_name(" 72F988BF-86f1-41af-91ab-2d7cd011db47 "),
            "L$SECOTRON_AKV_KSP_72f988bf-86f1-41af-91ab-2d7cd011db47"
        );
    }
}
