//! Who may use the provider's keys.
//!
//! The provider runs inside whatever process loads it, and its keys are machine keys. Opening
//! a key is therefore restricted to the identities that legitimately sign with a CA key:
//! LocalSystem (the CA service), members of BUILTIN\Administrators (setup, `certutil`), and
//! any extra SIDs listed in `allowed_callers`. The check uses the calling thread's
//! impersonation token if there is one, else the process token, and `CheckTokenMembership`,
//! so a UAC-filtered administrator token (Administrators present only as deny-only) and
//! restricted tokens do not count as administrators.
//!
//! Enumerating the provider and its key names stays open to everyone: certificate
//! enrollment probes every registered provider, also for standard users.

/// LocalSystem.
pub const SYSTEM: &str = "S-1-5-18";
/// BUILTIN\Administrators.
pub const ADMINISTRATORS: &str = "S-1-5-32-544";
/// NT SERVICE\TrustedInstaller.
pub const TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// A string SID: `S-1-<authority>(-<subauthority>)+`, with at most 15 sub-authorities.
pub fn is_sid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    (2..=16).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 20 && p.chars().all(|c| c.is_ascii_digit()))
}

/// The access decision: `is_member(sid)` answers whether the caller's token holds `sid` as
/// an enabled (not deny-only) identity or group.
pub fn decide(is_member: &dyn Fn(&str) -> bool, allowed_callers: &[String]) -> bool {
    is_member(SYSTEM)
        || is_member(ADMINISTRATORS)
        || allowed_callers.iter().any(|sid| is_member(sid))
}

/// Why a caller was refused, for the event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The caller's user SID (or why it could not be read).
    pub user: String,
}

/// Checks the current caller against the policy.
pub fn check_caller(allowed_callers: &[String]) -> Result<(), Refused> {
    #[cfg(test)]
    if let Some(r) = testing::fake_check(allowed_callers) {
        return r;
    }
    #[cfg(all(windows, not(test)))]
    {
        let token = match win::Token::current() {
            Ok(t) => t,
            // Fail closed: without a token there is nothing to authorise.
            Err(e) => return Err(Refused { user: e }),
        };
        if decide(&|sid| token.is_member(sid), allowed_callers) {
            Ok(())
        } else {
            Err(Refused {
                user: token.user_sid(),
            })
        }
    }
    #[cfg(any(not(windows), test))]
    {
        // No Windows token model off Windows; unit tests opt in with `testing::as_caller`.
        let _ = allowed_callers;
        Ok(())
    }
}

/// True when the current process runs as LocalSystem or as an elevated administrator.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        win::Token::current().is_ok_and(|t| t.is_member(SYSTEM) || t.is_member(ADMINISTRATORS))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
mod win {
    use crate::wide::{from_pcwstr, to_wide};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_NO_TOKEN, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSidToSidW,
    };
    use windows_sys::Win32::Security::{
        CheckTokenMembership, DuplicateToken, GetTokenInformation, SecurityIdentification,
        TokenUser, PSID, TOKEN_DUPLICATE, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    /// An identification-level copy of the caller's token (what `CheckTokenMembership`
    /// needs), closed on drop.
    pub struct Token(HANDLE);

    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: the handle came from DuplicateToken and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    impl Token {
        /// The calling thread's impersonation token, else the process token.
        pub fn current() -> Result<Self, String> {
            let access = TOKEN_QUERY | TOKEN_DUPLICATE;
            let mut h: HANDLE = std::ptr::null_mut();
            // SAFETY: plain Win32 calls with valid out-pointers; handles are closed below.
            unsafe {
                // OpenAsSelf: open with the process's rights, the caller may not be allowed to.
                if OpenThreadToken(GetCurrentThread(), access, 1, &mut h) == 0 {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() != Some(ERROR_NO_TOKEN as i32) {
                        return Err(format!("cannot open the thread token: {e}"));
                    }
                    if OpenProcessToken(GetCurrentProcess(), access, &mut h) == 0 {
                        return Err(format!(
                            "cannot open the process token: {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                }
                let mut dup: HANDLE = std::ptr::null_mut();
                let ok = DuplicateToken(h, SecurityIdentification, &mut dup);
                let err = std::io::Error::last_os_error();
                CloseHandle(h);
                if ok == 0 {
                    return Err(format!("cannot duplicate the caller token: {err}"));
                }
                Ok(Self(dup))
            }
        }

        /// Whether `sid` is an enabled identity or group in this token. Deny-only groups
        /// (a UAC-filtered administrator) and SIDs removed by a restricted token are not.
        pub fn is_member(&self, sid: &str) -> bool {
            let w = to_wide(sid);
            let mut psid: PSID = std::ptr::null_mut();
            // SAFETY: `w` is NUL-terminated; the SID is freed with LocalFree.
            unsafe {
                if ConvertStringSidToSidW(w.as_ptr(), &mut psid) == 0 {
                    return false;
                }
                let mut member = 0;
                let ok = CheckTokenMembership(self.0, psid, &mut member);
                LocalFree(psid as _);
                ok != 0 && member != 0
            }
        }

        /// The token's user SID as a string, for events.
        pub fn user_sid(&self) -> String {
            let mut len = 0u32;
            // SAFETY: size query, then a buffer of that size; the string is freed with LocalFree.
            unsafe {
                GetTokenInformation(self.0, TokenUser, std::ptr::null_mut(), 0, &mut len);
                // u64 elements keep the buffer aligned for TOKEN_USER.
                let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
                if GetTokenInformation(self.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len)
                    == 0
                {
                    return "unknown".into();
                }
                let user = &*(buf.as_ptr() as *const TOKEN_USER);
                let mut s = std::ptr::null_mut();
                if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
                    return "unknown".into();
                }
                let out = from_pcwstr(s).unwrap_or_else(|| "unknown".into());
                LocalFree(s as _);
                out
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn reads_the_real_token() {
            let t = Token::current().unwrap();
            assert!(t.user_sid().starts_with("S-1-5-"), "{}", t.user_sid());
            // Everyone (S-1-1-0) is in every normal token; a nonsense SID is in none.
            assert!(t.is_member("S-1-1-0"));
            assert!(!t.is_member("S-1-5-21-1-2-3-4242"));
            assert!(!t.is_member("not a sid"));
        }
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        /// SIDs held by the pretend caller on this thread; the first one is its user SID.
        static CALLER: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
    }

    /// Runs `f` as a caller whose token holds exactly `sids` (user SID first).
    pub fn as_caller<T>(sids: &[&str], f: impl FnOnce() -> T) -> T {
        CALLER.with(|c| *c.borrow_mut() = Some(sids.iter().map(|s| s.to_string()).collect()));
        let out = f();
        CALLER.with(|c| *c.borrow_mut() = None);
        out
    }

    pub(super) fn fake_check(allowed: &[String]) -> Option<Result<(), Refused>> {
        CALLER.with(|c| {
            let sids = c.borrow().clone()?;
            let member = |sid: &str| sids.iter().any(|s| s == sid);
            Some(if decide(&member, allowed) {
                Ok(())
            } else {
                Err(Refused {
                    user: sids.first().cloned().unwrap_or_default(),
                })
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_strings() {
        assert!(is_sid(SYSTEM) && is_sid(ADMINISTRATORS) && is_sid(TRUSTED_INSTALLER));
        assert!(is_sid("S-1-5-21-1004336348-1177238915-682003330-512"));
        for bad in [
            "",
            "S-1-5",
            "S-1-5-",
            "S-1--5-18",
            "S-2-5-18",
            "s-1-5-18",
            "S-1-5-18 ",
            "S-1-5-x",
            "Administrators",
        ] {
            assert!(!is_sid(bad), "{bad:?}");
        }
    }

    #[test]
    fn system_and_administrators_are_allowed_by_default() {
        let member_of = |set: &'static [&'static str]| move |sid: &str| set.contains(&sid);
        assert!(decide(&member_of(&[SYSTEM]), &[]));
        assert!(decide(
            &member_of(&["S-1-5-21-1-2-3-500", ADMINISTRATORS]),
            &[]
        ));
        // A standard user, or a UAC-filtered admin whose Administrators group is deny-only
        // (CheckTokenMembership reports it as not a member), is refused.
        assert!(!decide(
            &member_of(&["S-1-5-21-1-2-3-1001", "S-1-5-32-545"]),
            &[]
        ));
    }

    #[test]
    fn allowed_callers_extend_the_default() {
        let gmsa = "S-1-5-21-1-2-3-1105".to_string();
        let member = |sid: &str| sid == "S-1-5-21-1-2-3-1105";
        assert!(!decide(&member, &[]));
        assert!(decide(&member, std::slice::from_ref(&gmsa)));
    }

    #[test]
    fn the_test_hook_drives_check_caller() {
        assert_eq!(check_caller(&[]), Ok(()), "no hook: allowed in unit tests");
        let r = testing::as_caller(&["S-1-5-21-9-9-9-1001", "S-1-1-0"], || check_caller(&[]));
        assert_eq!(
            r,
            Err(Refused {
                user: "S-1-5-21-9-9-9-1001".into()
            })
        );
        let r = testing::as_caller(&["S-1-5-21-9-9-9-1001"], || {
            check_caller(&["S-1-5-21-9-9-9-1001".into()])
        });
        assert_eq!(r, Ok(()));
    }
}
