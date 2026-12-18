//! Health checks shared by the command-line tool (and later the GUI).

/// Where this provider sits in the CNG key-storage provider list, and whether AD CS can
/// reach it. AD CS setup walks the list in order and stops at the first provider that fails
/// to initialize, so a failing provider *ahead* of ours hides us from CA setup.
#[derive(Debug, PartialEq, Eq)]
pub enum ListHealth {
    /// Reachable: every provider ahead of ours initializes.
    Ok { position: usize },
    /// Registered with CNG but missing from the key-storage provider list.
    NotListed,
    /// One or more providers ahead of ours fail to initialize.
    BehindFailing {
        position: usize,
        failing: Vec<String>,
    },
}

pub fn assess(order: &[String], me: &str, initializes: &dyn Fn(&str) -> bool) -> ListHealth {
    let Some(position) = order.iter().position(|p| p == me) else {
        return ListHealth::NotListed;
    };
    let failing: Vec<String> = order[..position]
        .iter()
        .filter(|p| !initializes(p))
        .cloned()
        .collect();
    if failing.is_empty() {
        ListHealth::Ok { position }
    } else {
        ListHealth::BehindFailing { position, failing }
    }
}

/// Splits a REG_MULTI_SZ buffer (NUL-separated, double-NUL terminated) into strings.
pub fn parse_multi_sz(buf: &[u16]) -> Vec<String> {
    buf.split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn reachable_when_everything_ahead_initializes() {
        let o = order(&["MS Software", "Ours", "Azure HSM"]);
        // A failing provider *behind* us does not matter.
        let h = assess(&o, "Ours", &|p| p != "Azure HSM");
        assert_eq!(h, ListHealth::Ok { position: 1 });
    }

    #[test]
    fn hidden_behind_a_failing_provider() {
        let o = order(&["MS Software", "Azure HSM", "Ours"]);
        let h = assess(&o, "Ours", &|p| p != "Azure HSM");
        assert_eq!(
            h,
            ListHealth::BehindFailing {
                position: 2,
                failing: vec!["Azure HSM".into()]
            }
        );
    }

    #[test]
    fn not_listed() {
        assert_eq!(
            assess(&order(&["MS Software"]), "Ours", &|_| true),
            ListHealth::NotListed
        );
        assert_eq!(assess(&[], "Ours", &|_| true), ListHealth::NotListed);
    }

    #[test]
    fn multi_sz() {
        let raw: Vec<u16> = "A b\0Cd\0\0".encode_utf16().collect();
        assert_eq!(parse_multi_sz(&raw), ["A b", "Cd"]);
        assert!(parse_multi_sz(&[0, 0]).is_empty());
        assert!(parse_multi_sz(&[]).is_empty());
    }
}

/// The provider name `uninstall [name] [--force]` may remove. Without a name: this provider.
/// A name is accepted when it is a SECOTRON registration (an older name of this provider);
/// removing any other provider needs `--force`, so a typo cannot unregister someone else's.
pub fn uninstall_target(args: &[&str], own: &str) -> Result<String, String> {
    let force = args.contains(&"--force");
    let names: Vec<&str> = args.iter().copied().filter(|a| *a != "--force").collect();
    match names.as_slice() {
        [] => Ok(own.to_string()),
        [name] if force || name.to_ascii_uppercase().starts_with("SECOTRON ") => {
            Ok(name.to_string())
        }
        [name] => Err(format!(
            "{name:?} is not a SECOTRON provider; add --force to unregister it anyway"
        )),
        _ => Err("uninstall takes at most one provider name".into()),
    }
}

#[cfg(test)]
mod uninstall_tests {
    use super::*;

    #[test]
    fn uninstall_only_removes_secotron_providers_unless_forced() {
        let own = "SECOTRON Azure Key Vault Key Storage Provider";
        assert_eq!(uninstall_target(&[], own).unwrap(), own);
        assert_eq!(
            uninstall_target(&["SECOTRON Old KSP"], own).unwrap(),
            "SECOTRON Old KSP"
        );
        let other = "Microsoft Software Key Storage Provider";
        assert!(uninstall_target(&[other], own)
            .unwrap_err()
            .contains("--force"));
        assert_eq!(uninstall_target(&[other, "--force"], own).unwrap(), other);
        assert_eq!(uninstall_target(&["--force", other], own).unwrap(), other);
        assert!(uninstall_target(&["a", "b"], own).is_err());
    }
}
