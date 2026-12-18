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
