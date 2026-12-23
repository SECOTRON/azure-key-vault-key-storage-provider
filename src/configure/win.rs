//! Windows-only helpers for `configure`: account name → SID, and console echo.

use crate::wide::{from_pcwstr, to_wide};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
};

/// A SID string for a SID (returned as is) or an account / group name such as
/// `CONTOSO\svc-ocsp$` or `CONTOSO\PKI Operators`.
pub fn resolve_account(who: &str) -> Result<String, String> {
    if crate::access::is_sid(who) {
        return Ok(who.to_string());
    }
    let name = to_wide(who);
    let (mut sid_len, mut dom_len, mut kind): (u32, u32, SID_NAME_USE) = (0, 0, 0);
    // SAFETY: the first call only reports the buffer sizes.
    unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut sid_len,
            std::ptr::null_mut(),
            &mut dom_len,
            &mut kind,
        );
    }
    if sid_len == 0 {
        return Err(format!(
            "{who:?}: no such account or group (use DOMAIN\\name, or the SID)"
        ));
    }
    let mut sid = vec![0u8; sid_len as usize];
    let mut dom = vec![0u16; dom_len.max(1) as usize];
    // SAFETY: buffers have the sizes the first call reported.
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr() as _,
            &mut sid_len,
            dom.as_mut_ptr(),
            &mut dom_len,
            &mut kind,
        )
    };
    if ok == 0 {
        return Err(format!(
            "{who:?}: lookup failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    let mut s = std::ptr::null_mut();
    // SAFETY: `sid` holds the SID just returned; the string is freed with LocalFree.
    unsafe {
        if ConvertSidToStringSidW(sid.as_mut_ptr() as _, &mut s) == 0 {
            return Err(format!("{who:?}: cannot convert the SID"));
        }
        let out = from_pcwstr(s);
        LocalFree(s as _);
        out.ok_or_else(|| format!("{who:?}: cannot convert the SID"))
    }
}

/// Turns echo of console input on or off (no effect when stdin is not a console).
pub fn set_echo(on: bool) {
    // SAFETY: plain console mode calls on the process's own stdin handle.
    unsafe {
        let h = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0;
        if GetConsoleMode(h, &mut mode) != 0 {
            let mode = if on {
                mode | ENABLE_ECHO_INPUT
            } else {
                mode & !ENABLE_ECHO_INPUT
            };
            SetConsoleMode(h, mode);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_well_known_accounts() {
        assert_eq!(resolve_account("S-1-5-18").unwrap(), "S-1-5-18");
        assert_eq!(
            resolve_account("NT AUTHORITY\\SYSTEM").unwrap(),
            crate::access::SYSTEM
        );
        assert!(resolve_account("NO-SUCH-DOMAIN\\no-such-account-x").is_err());
    }
}
