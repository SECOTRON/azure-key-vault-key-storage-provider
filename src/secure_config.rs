//! Where the configuration lives, and the check that only administrators can change it.
//!
//! `config.json` decides which Key Vault key a CA name signs with, where telemetry goes and
//! which callers are allowed, so it must be as protected as the CA itself. Before the file is
//! parsed, the file **and** its folder must be owned by SYSTEM, Administrators or
//! TrustedInstaller, and no access-allowed entry may give anyone else a right to change them.
//! The path is taken from machine-wide settings only (the registry), never from the
//! environment of the process that happened to load the provider.

use crate::access::{ADMINISTRATORS, SYSTEM, TRUSTED_INSTALLER};
use std::path::{Path, PathBuf};

/// Machine environment variable that points to another configuration file.
pub const OVERRIDE_VARIABLE: &str = "SECOTRON_AKV_CONFIG";

/// Identities allowed to own or modify the configuration.
pub const TRUSTED_WRITERS: [&str; 3] = [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER];

/// CREATOR OWNER and OWNER RIGHTS: placeholders that only ever apply to the owner, which is
/// checked separately.
const OWNER_PLACEHOLDERS: [&str; 2] = ["S-1-3-0", "S-1-3-4"];

/// Rights that let a holder change the file or folder, its contents, its ACL or its owner
/// (FILE_WRITE_DATA / ADD_FILE, FILE_APPEND_DATA / ADD_SUBDIRECTORY, FILE_DELETE_CHILD,
/// DELETE, WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED, GENERIC_ALL, GENERIC_WRITE).
pub const WRITE_RIGHTS: u32 = 0x0000_0002
    | 0x0000_0004
    | 0x0000_0040
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x0200_0000
    | 0x1000_0000
    | 0x4000_0000;

/// One access control entry, reduced to what the check needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub kind: AceKind,
    pub sid: String,
    pub mask: u32,
    /// INHERIT_ONLY_ACE: applies to children only (which are checked on their own).
    pub inherit_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AceKind {
    Allow,
    Deny,
    /// Any other ACE type; treated as unsafe because its effect is not evaluated here.
    Other(u8),
}

/// Owner and DACL of a file or folder. `dacl: None` is a NULL DACL (everyone, full control).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Security {
    pub owner: String,
    pub dacl: Option<Vec<Ace>>,
}

/// Why a configuration file or folder is not safe to use.
pub fn assess(s: &Security) -> Result<(), String> {
    if !TRUSTED_WRITERS.contains(&s.owner.as_str()) {
        return Err(format!(
            "it is owned by {}, not by SYSTEM, Administrators or TrustedInstaller",
            s.owner
        ));
    }
    let Some(dacl) = &s.dacl else {
        return Err("it has no access control list (everyone has full control)".into());
    };
    for ace in dacl.iter().filter(|a| !a.inherit_only) {
        match ace.kind {
            AceKind::Deny => {}
            AceKind::Other(t) => {
                return Err(format!(
                    "its access control list has an entry of type {t} that cannot be evaluated"
                ))
            }
            AceKind::Allow => {
                let trusted = TRUSTED_WRITERS.contains(&ace.sid.as_str())
                    || OWNER_PLACEHOLDERS.contains(&ace.sid.as_str());
                if !trusted && ace.mask & WRITE_RIGHTS != 0 {
                    return Err(format!(
                        "{} may change it (access mask 0x{:08X})",
                        ace.sid, ace.mask
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The icacls commands that lock a configuration folder down.
pub fn fix_hint(dir: &Path) -> String {
    let d = dir.display();
    format!(
        "Fix it from an elevated prompt: icacls \"{d}\" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F \
         *S-1-5-32-544:(OI)(CI)F and icacls \"{d}\" /setowner *S-1-5-32-544 /T, then remove any \
         other entries that grant write access (icacls \"{d}\" /T shows them)."
    )
}

/// Validates the value of the machine-wide `SECOTRON_AKV_CONFIG` variable: an absolute
/// local path (`X:\...`), no environment references.
pub fn override_path(value: &str) -> Result<PathBuf, String> {
    let v = value.trim();
    let b = v.as_bytes();
    let absolute = b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    if !absolute || v.contains('%') {
        return Err(format!(
            "{OVERRIDE_VARIABLE} must be an absolute path like C:\\PKI\\config.json without %variables%, not {v:?}"
        ));
    }
    Ok(PathBuf::from(v))
}

/// Why the configuration could not be read.
#[derive(Debug)]
pub enum ReadError {
    NotFound,
    /// The caller may not read it (a standard user; only administrators may).
    AccessDenied,
    /// It exists but anyone besides administrators could have changed it.
    Insecure(String),
    Other(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::NotFound => f.write_str("the file does not exist"),
            ReadError::AccessDenied => f.write_str("access denied"),
            ReadError::Insecure(why) | ReadError::Other(why) => f.write_str(why),
        }
    }
}

fn io_error(e: std::io::Error) -> ReadError {
    match e.kind() {
        std::io::ErrorKind::NotFound => ReadError::NotFound,
        std::io::ErrorKind::PermissionDenied => ReadError::AccessDenied,
        _ => ReadError::Other(e.to_string()),
    }
}

#[cfg(test)]
thread_local! {
    static TEST_PATH: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Test hook: use `path` as the configuration path on this thread.
#[cfg(test)]
pub fn with_test_path<T>(path: &Path, f: impl FnOnce() -> T) -> T {
    TEST_PATH.with(|p| *p.borrow_mut() = Some(path.to_path_buf()));
    let out = f();
    TEST_PATH.with(|p| *p.borrow_mut() = None);
    out
}

/// The configuration file: the machine-wide `SECOTRON_AKV_CONFIG` if set, else
/// `<ProgramData>\SECOTRON\AKV-KSP\config.json` with ProgramData from the known-folder API.
pub fn config_path() -> Result<PathBuf, String> {
    #[cfg(test)]
    if let Some(p) = TEST_PATH.with(|p| p.borrow().clone()) {
        return Ok(p);
    }
    #[cfg(windows)]
    {
        if let Some(v) = win::machine_variable(OVERRIDE_VARIABLE)? {
            return override_path(&v);
        }
        Ok(win::program_data()?
            .join("SECOTRON")
            .join("AKV-KSP")
            .join("config.json"))
    }
    #[cfg(not(windows))]
    {
        // Development builds only: the provider itself is Windows-only.
        Ok(std::env::var_os(OVERRIDE_VARIABLE)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/etc/secotron-akv-ksp/config.json")))
    }
}

/// Machine environment (HKLM) and known-folder lookups, shared with the Azure Arc token
/// source.
#[cfg(windows)]
pub(crate) use win::{machine_variable, program_data};

/// Reads the configuration after checking the folder and the file (on Windows).
pub fn read(path: &Path) -> Result<String, ReadError> {
    #[cfg(windows)]
    {
        win::read_protected(path)
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string(path).map_err(io_error)
    }
}

/// Checks that a folder is safe to keep the configuration in (owner and DACL as for
/// reading, and not a link). `configure` refuses to write into any other folder; it never
/// changes permissions itself.
pub fn check_folder(dir: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::check_folder(dir).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Checks an open file the way [`read`] checks the configuration file.
pub fn check_file(file: &std::fs::File, path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::check_file(file, path).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = (file, path);
        Ok(())
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::wide::{from_pcwstr, to_wide};
    use std::io::Read;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_FILE_NOT_FOUND, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    /// A value from the machine environment (HKLM), not the process environment.
    pub fn machine_variable(name: &str) -> Result<Option<String>, String> {
        let key = to_wide(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment");
        let value = to_wide(name);
        let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
        let mut size = 0u32;
        // SAFETY: size query, then a buffer of at least that size.
        unsafe {
            let r = RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                flags,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            );
            if r == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if r != 0 {
                return Err(format!(
                    "cannot read the machine variable {name} (error {r})"
                ));
            }
            let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
            let r = RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            );
            if r != 0 {
                return Err(format!(
                    "cannot read the machine variable {name} (error {r})"
                ));
            }
            Ok(from_pcwstr(buf.as_ptr()).filter(|v| !v.trim().is_empty()))
        }
    }

    /// `C:\ProgramData` as the system knows it (FOLDERID_ProgramData).
    pub fn program_data() -> Result<PathBuf, String> {
        let mut p = std::ptr::null_mut();
        // SAFETY: the returned string is freed with CoTaskMemFree, also on failure.
        unsafe {
            let hr = SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut p);
            let path = from_pcwstr(p);
            CoTaskMemFree(p as _);
            match (hr, path) {
                (0, Some(path)) => Ok(PathBuf::from(path)),
                _ => Err(format!("cannot locate ProgramData (0x{:08X})", hr as u32)),
            }
        }
    }

    fn sid_string(sid: PSID) -> String {
        let mut s = std::ptr::null_mut();
        // SAFETY: `sid` points into a security descriptor that outlives this call.
        unsafe {
            if sid.is_null() || ConvertSidToStringSidW(sid, &mut s) == 0 {
                return "unknown".into();
            }
            let out = from_pcwstr(s).unwrap_or_else(|| "unknown".into());
            LocalFree(s as _);
            out
        }
    }

    /// Converts what GetSecurityInfo returned, then frees the descriptor.
    ///
    /// # Safety
    /// The pointers must come from a successful Get(Named)SecurityInfo call.
    unsafe fn security(owner: PSID, dacl: *mut ACL, sd: PSECURITY_DESCRIPTOR) -> Security {
        let mut out = Security {
            owner: sid_string(owner),
            dacl: None,
        };
        if !dacl.is_null() {
            let mut aces = Vec::new();
            // SAFETY: (caller) `dacl` is a valid ACL inside `sd`.
            let count = unsafe { (*dacl).AceCount };
            for i in 0..count as u32 {
                let mut p = std::ptr::null_mut();
                // SAFETY: index within AceCount; GetAce returns a pointer into the ACL.
                if unsafe { GetAce(dacl, i, &mut p) } == 0 {
                    aces.push(Ace {
                        kind: AceKind::Other(255),
                        sid: String::new(),
                        mask: 0,
                        inherit_only: false,
                    });
                    continue;
                }
                // SAFETY: every ACE starts with an ACE_HEADER.
                let header = unsafe { *(p as *const ACE_HEADER) };
                let inherit_only = u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0;
                let ace = match header.AceType {
                    // ACCESS_ALLOWED(_CALLBACK) and ACCESS_DENIED(_CALLBACK) share this layout.
                    t @ (0 | 1 | 9 | 10) => {
                        let a = p as *const ACCESS_ALLOWED_ACE;
                        // SAFETY: layout per the ACE type checked above.
                        let (mask, sid) =
                            unsafe { ((*a).Mask, std::ptr::addr_of!((*a).SidStart) as PSID) };
                        Ace {
                            kind: if t == 0 || t == 9 {
                                AceKind::Allow
                            } else {
                                AceKind::Deny
                            },
                            sid: sid_string(sid),
                            mask,
                            inherit_only,
                        }
                    }
                    t => Ace {
                        kind: AceKind::Other(t),
                        sid: String::new(),
                        mask: 0,
                        inherit_only,
                    },
                };
                aces.push(ace);
            }
            out.dacl = Some(aces);
        }
        // SAFETY: the descriptor was allocated by the Get*SecurityInfo call.
        unsafe { LocalFree(sd as _) };
        out
    }

    fn named_security(path: &Path) -> Result<Security, ReadError> {
        let w = to_wide(&path.to_string_lossy());
        let (mut owner, mut dacl, mut sd) = (
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        // SAFETY: out-pointers are valid; the descriptor is freed by `security`.
        unsafe {
            let r = GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            );
            if r != 0 {
                return Err(io_error(std::io::Error::from_raw_os_error(r as i32)));
            }
            Ok(security(owner, dacl, sd))
        }
    }

    fn handle_security(h: HANDLE) -> Result<Security, ReadError> {
        let (mut owner, mut dacl, mut sd) = (
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        // SAFETY: as above, on an open handle with READ_CONTROL.
        unsafe {
            let r = GetSecurityInfo(
                h,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            );
            if r != 0 {
                return Err(io_error(std::io::Error::from_raw_os_error(r as i32)));
            }
            Ok(security(owner, dacl, sd))
        }
    }

    fn insecure(what: &str, path: &Path, why: String, dir: &Path) -> ReadError {
        ReadError::Insecure(format!(
            "the configuration {what} {} is not protected: {why}. {}",
            path.display(),
            fix_hint(dir)
        ))
    }

    pub fn check_folder(dir: &Path) -> Result<(), ReadError> {
        let meta = std::fs::symlink_metadata(dir).map_err(io_error)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(insecure(
                "folder",
                dir,
                "it is a link or junction".into(),
                dir,
            ));
        }
        assess(&named_security(dir)?).map_err(|why| insecure("folder", dir, why, dir))
    }

    pub fn check_file(file: &std::fs::File, path: &Path) -> Result<(), ReadError> {
        let dir = path.parent().unwrap_or(path);
        assess(&handle_security(file.as_raw_handle() as HANDLE)?)
            .map_err(|why| insecure("file", path, why, dir))
    }

    pub fn read_protected(path: &Path) -> Result<String, ReadError> {
        let dir = path
            .parent()
            .ok_or_else(|| ReadError::Other(format!("{} has no folder", path.display())))?;
        check_folder(dir)?;

        // Check and read through the same handle, so the file cannot be swapped in between.
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(io_error)?;
        let meta = file.metadata().map_err(io_error)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
            return Err(insecure(
                "file",
                path,
                "it is not a regular file".into(),
                dir,
            ));
        }
        assess(&handle_security(file.as_raw_handle() as HANDLE)?)
            .map_err(|why| insecure("file", path, why, dir))?;
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(io_error)?;
        Ok(text)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn finds_program_data_and_reads_real_descriptors() {
            let pd = program_data().unwrap();
            assert!(pd.ends_with("ProgramData"), "{}", pd.display());
            // System32 is owned by TrustedInstaller and only it may change it.
            let windir = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
            let s = named_security(&windir.join("System32")).unwrap();
            assert_eq!(s.owner, TRUSTED_INSTALLER);
            assert!(s.dacl.is_some_and(|d| !d.is_empty()));
            assert!(matches!(
                read_protected(&pd.join("no-such-dir-akvksp").join("config.json")),
                Err(ReadError::NotFound)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(sid: &str, mask: u32) -> Ace {
        Ace {
            kind: AceKind::Allow,
            sid: sid.into(),
            mask,
            inherit_only: false,
        }
    }

    /// What the MSI and the documented icacls commands produce.
    fn locked() -> Security {
        Security {
            owner: ADMINISTRATORS.into(),
            dacl: Some(vec![
                allow(SYSTEM, 0x001F_01FF),
                allow(ADMINISTRATORS, 0x001F_01FF),
            ]),
        }
    }

    #[test]
    fn the_locked_down_layout_passes() {
        assert_eq!(assess(&locked()), Ok(()));
        // Read access for others, deny entries and inherit-only entries are fine.
        let mut s = locked();
        let dacl = s.dacl.as_mut().unwrap();
        dacl.push(allow("S-1-5-32-545", 0x0012_00A9)); // Users: read & execute
        dacl.push(Ace {
            kind: AceKind::Deny,
            sid: "S-1-1-0".into(),
            mask: 0x001F_01FF,
            inherit_only: false,
        });
        dacl.push(Ace {
            inherit_only: true,
            ..allow("S-1-3-0", 0x1000_0000) // CREATOR OWNER, inherit-only
        });
        s.owner = SYSTEM.into();
        assert_eq!(assess(&s), Ok(()));
        s.owner = TRUSTED_INSTALLER.into();
        assert_eq!(assess(&s), Ok(()));
    }

    #[test]
    fn the_default_program_data_layout_is_refused() {
        // A folder created under %ProgramData% without locking it down: Users may create
        // files and folders (WD/AD), CREATOR OWNER full control.
        let mut s = locked();
        s.dacl
            .as_mut()
            .unwrap()
            .push(allow("S-1-5-32-545", 0x0000_0116));
        let why = assess(&s).unwrap_err();
        assert!(why.contains("S-1-5-32-545"), "{why}");
    }

    #[test]
    fn untrusted_owners_and_write_rights_are_refused() {
        let user = "S-1-5-21-1-2-3-1001";
        let mut s = locked();
        s.owner = user.into();
        assert!(assess(&s).unwrap_err().contains("owned by"));
        for mask in [
            0x0000_0002, // write data
            0x0000_0004, // append / add subfolder
            0x0000_0040, // delete child
            0x0001_0000, // delete
            0x0004_0000, // WRITE_DAC
            0x0008_0000, // WRITE_OWNER
            0x1000_0000, // GENERIC_ALL
            0x4000_0000, // GENERIC_WRITE
        ] {
            let mut s = locked();
            s.dacl.as_mut().unwrap().push(allow(user, mask));
            assert!(assess(&s).is_err(), "mask 0x{mask:08X}");
        }
        let s = Security {
            owner: ADMINISTRATORS.into(),
            dacl: None,
        };
        assert!(assess(&s).unwrap_err().contains("no access control list"));
        let mut s = locked();
        s.dacl.as_mut().unwrap().push(Ace {
            kind: AceKind::Other(5),
            sid: String::new(),
            mask: 0,
            inherit_only: false,
        });
        assert!(assess(&s).unwrap_err().contains("type 5"));
    }

    #[test]
    fn override_must_be_a_plain_absolute_path() {
        assert_eq!(
            override_path(r"D:\PKI\config.json").unwrap(),
            PathBuf::from(r"D:\PKI\config.json")
        );
        for bad in [
            "config.json",
            r"\\server\share\config.json",
            r"%ProgramData%\x\config.json",
            r"C:relative.json",
            "",
        ] {
            assert!(override_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_hint_names_the_folder() {
        let h = fix_hint(Path::new(r"C:\ProgramData\SECOTRON\AKV-KSP"));
        assert!(h.contains(r#"icacls "C:\ProgramData\SECOTRON\AKV-KSP" /inheritance:r"#));
        assert!(h.contains("/setowner *S-1-5-32-544"));
    }

    #[cfg(not(windows))]
    #[test]
    fn reads_a_plain_file_off_windows() {
        let missing = std::env::temp_dir().join("akvksp-no-such-config.json");
        assert!(matches!(read(&missing), Err(ReadError::NotFound)));
    }
}
