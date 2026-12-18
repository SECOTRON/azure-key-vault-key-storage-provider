//! UTF-16 helpers for the CNG boundary.

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `p` must be null or point to a readable, NUL-terminated UTF-16 string.
pub unsafe fn from_pcwstr(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: caller guarantees NUL termination.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` elements were just read successfully.
    let s = unsafe { std::slice::from_raw_parts(p, len) };
    Some(String::from_utf16_lossy(s))
}

/// UTF-16 with a trailing NUL.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16LE bytes with a trailing NUL, the format CNG string properties use.
pub fn to_wide_bytes(s: &str) -> Vec<u8> {
    to_wide(s).into_iter().flat_map(u16::to_le_bytes).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let w = to_wide("RSA");
        assert_eq!(w, [b'R' as u16, b'S' as u16, b'A' as u16, 0]);
        assert_eq!(unsafe { from_pcwstr(w.as_ptr()) }.as_deref(), Some("RSA"));
        assert_eq!(unsafe { from_pcwstr(std::ptr::null()) }, None);
        assert_eq!(to_wide_bytes("A"), [0x41, 0x00, 0x00, 0x00]);
    }
}
