//! Writes config.json without a moment where it is half written or unprotected.
//!
//! The new text goes to `<name>.new` in the same (protected) folder, so it inherits the
//! folder's locked-down permissions; its owner and DACL are checked like the provider checks
//! the file, it is flushed to disk, the current file is copied to `<name>.bak-<UTC time>`, and
//! the new file is renamed over the old one (an atomic replace on NTFS). Permissions are never
//! changed here: an unprotected folder is refused with the commands that fix it.

use crate::secure_config::{self, ReadError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// `YYYYMMDDTHHMMSSZ` for a time after 1970 (UTC).
pub fn timestamp(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// Copies `path` to a new `<name>.bak-<UTC time>[-n]`; never overwrites an earlier backup.
fn backup_copy(path: &Path, now: SystemTime) -> Result<PathBuf, String> {
    let stamp = timestamp(now);
    for n in 0..100 {
        let suffix = if n == 0 {
            format!(".bak-{stamp}")
        } else {
            format!(".bak-{stamp}-{n}")
        };
        let b = sibling(path, &suffix);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&b)
        {
            Ok(mut f) => {
                let copied = std::fs::File::open(path)
                    .and_then(|mut src| std::io::copy(&mut src, &mut f))
                    .and_then(|_| f.sync_all());
                return match copied {
                    Ok(()) => Ok(b),
                    Err(e) => {
                        drop(f);
                        let _ = std::fs::remove_file(&b);
                        Err(format!("cannot back up to {}: {e}", b.display()))
                    }
                };
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot back up to {}: {e}", b.display())),
        }
    }
    Err(format!(
        "too many backups of {} in this second",
        path.display()
    ))
}

/// The current file's contents, `None` if there is none; refused if it is not protected.
pub fn read_current(path: &Path) -> Result<Option<String>, String> {
    match secure_config::read(path) {
        Ok(t) => Ok(Some(t)),
        Err(ReadError::NotFound) => Ok(None),
        Err(ReadError::AccessDenied) => Err(format!(
            "cannot read {}: access denied (run from an elevated prompt)",
            path.display()
        )),
        Err(e) => Err(format!("cannot use {}: {e}", path.display())),
    }
}

/// Writes `text` to `path`; returns the backup of the previous file, if there was one.
pub fn write_config(path: &Path, text: &str, now: SystemTime) -> Result<Option<PathBuf>, String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no folder", path.display()))?;
    if !dir.is_dir() {
        return Err(format!(
            "the folder {} does not exist; the MSI creates it with the right permissions \
             (reinstall or repair it), or create it and lock it down: {}",
            dir.display(),
            secure_config::fix_hint(dir)
        ));
    }
    secure_config::check_folder(dir)?;
    // Refuses a current file that is not protected (or unreadable) before touching anything.
    let existed = read_current(path)?.is_some();

    let tmp = sibling(path, ".new");
    let _ = std::fs::remove_file(&tmp);
    let result = (|| {
        let mut f = std::fs::OpenOptions::new()
            .read(true) // READ_CONTROL, to check the new file's permissions
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        secure_config::check_file(&f, &tmp)?;
        f.write_all(text.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    let backup = if existed {
        match backup_copy(path, now) {
            Ok(b) => Some(b),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        }
    } else {
        None
    };
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", path.display())
    })?;
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn timestamps_are_utc_and_sortable() {
        assert_eq!(timestamp(UNIX_EPOCH), "19700101T000000Z");
        // 2026-12-23 13:14:15 UTC
        let t = UNIX_EPOCH + Duration::from_secs(1_798_031_655);
        assert_eq!(timestamp(t), "20261223T131415Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400); // 2000-02-29
        assert_eq!(timestamp(leap), "20000229T000000Z");
    }

    #[test]
    fn writes_new_then_replaces_with_a_backup() {
        let dir = std::env::temp_dir().join(format!("akv-configure-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        // Windows: the temp folder is not protected like ProgramData, so only the parts
        // that do not depend on permissions run here; the VM tests cover the real folder.
        if cfg!(windows) {
            std::fs::remove_dir_all(&dir).unwrap();
            return;
        }
        assert_eq!(
            write_config(&path, "{\"a\":1}\n", UNIX_EPOCH).unwrap(),
            None
        );
        let b = write_config(&path, "{\"a\":2}\n", UNIX_EPOCH)
            .unwrap()
            .unwrap();
        assert_eq!(b.file_name().unwrap(), "config.json.bak-19700101T000000Z");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "{\"a\":1}\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":2}\n");
        // A second write in the same second keeps the first backup.
        let b2 = write_config(&path, "{\"a\":3}\n", UNIX_EPOCH)
            .unwrap()
            .unwrap();
        assert_eq!(
            b2.file_name().unwrap(),
            "config.json.bak-19700101T000000Z-1"
        );
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "{\"a\":1}\n");
        assert_eq!(std::fs::read_to_string(&b2).unwrap(), "{\"a\":2}\n");
        assert!(!dir.join("config.json.new").exists());
        assert!(
            write_config(&dir.join("missing").join("config.json"), "{}", UNIX_EPOCH)
                .unwrap_err()
                .contains("does not exist")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
