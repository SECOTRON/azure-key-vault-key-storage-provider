//! `configure --migrate`: brings an older or hand-edited config.json to the current form.
//!
//! config.json has no schema version, so "older" means known legacy shapes and settings the
//! provider ignores (it warns about them since 0.2.1, event 101):
//! - top-level `managed_identity_client_id` becomes an `auth` block;
//! - unknown top-level and `diagnostics` settings: a close misspelling of a known one is
//!   renamed (`allowed_caller` → `allowed_callers`), anything else is removed (it had no
//!   effect; the backup keeps it);
//! - key URIs without a version are pinned to the current version (needs Key Vault, done by
//!   the caller with [`super::checks::pin`]).

use super::{keys_of, set_key, Doc, Section};
use crate::keyvault::KeyRef;
use serde_json::{json, Value};

/// Every top-level setting the provider reads.
pub const TOP_LEVEL: [&str; 7] = crate::config::KNOWN_FIELDS;
/// Every `diagnostics` setting.
pub const DIAGNOSTICS: [&str; 4] = [
    "event_log",
    "audit",
    "verbose",
    "app_insights_connection_string",
];

/// Edit distance (insert, delete, substitute), case-insensitive.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (
        a.to_lowercase().chars().collect(),
        b.to_lowercase().chars().collect(),
    );
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cur = row[j + 1];
            row[j + 1] = if ca == cb {
                prev
            } else {
                1 + prev.min(row[j]).min(row[j + 1])
            };
            prev = cur;
        }
    }
    row[b.len()]
}

/// The known setting an unknown name is most likely a misspelling of.
pub fn suggest<'a>(name: &str, known: &[&'a str]) -> Option<&'a str> {
    let normalised = name.trim().replace(['-', ' '], "_");
    known
        .iter()
        .map(|k| (distance(&normalised, k), *k))
        .filter(|(d, _)| *d <= 2)
        .min_by_key(|(d, _)| *d)
        .map(|(_, k)| k)
}

/// Renames or removes unknown settings of one object; returns what was done.
fn tidy(obj: &mut Doc, known: &[&str], at: &str) -> Vec<String> {
    let mut out = Vec::new();
    let unknown: Vec<String> = obj
        .keys()
        .filter(|k| !known.contains(&k.as_str()))
        .cloned()
        .collect();
    for name in unknown {
        let value = obj.remove(&name).expect("listed above");
        match suggest(&name, known).filter(|k| !obj.contains_key(*k)) {
            Some(k) => {
                out.push(format!(
                    "renamed {at}{name:?} to {at}{k:?} (unknown setting, likely misspelt)"
                ));
                obj.insert(k.to_string(), value);
            }
            None => out.push(format!(
                "removed {at}{name:?}: unknown setting, it had no effect"
            )),
        }
    }
    out
}

/// Applies the offline migrations to `doc`; returns one line per change (empty: current).
pub fn offline(doc: &mut Doc) -> Vec<String> {
    let mut out = tidy(doc, &TOP_LEVEL, "");
    if let Some(d) = doc.get_mut("diagnostics").and_then(Value::as_object_mut) {
        out.extend(tidy(d, &DIAGNOSTICS, "diagnostics."));
    }
    if let Some(legacy) = doc.remove("managed_identity_client_id") {
        if doc.contains_key("auth") {
            out.push(
                "removed managed_identity_client_id: the auth block takes precedence, it had no effect"
                    .into(),
            );
        } else {
            let mut auth = json!({"method": "managed_identity"});
            if legacy.as_str().is_some_and(|s| !s.is_empty()) {
                auth["client_id"] = legacy;
            }
            doc.insert("auth".into(), auth);
            out.push("moved managed_identity_client_id into an auth block".into());
        }
    }
    out
}

/// `keys` / `new_keys` entries whose URI has no version.
pub fn unpinned(doc: &Doc) -> Vec<(Section, String, String)> {
    [Section::Keys, Section::NewKeys]
        .into_iter()
        .flat_map(|s| keys_of(doc, s).into_iter().map(move |(n, u)| (s, n, u)))
        .filter(|(_, _, u)| KeyRef::parse(u, false).is_ok_and(|k| k.version.is_none()))
        .collect()
}

/// Pins every unversioned key URI with `pin`; returns one line per key.
pub fn pin_all(doc: &mut Doc, pin: &dyn Fn(&str) -> Result<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    for (section, name, uri) in unpinned(doc) {
        match pin(&uri) {
            Ok(pinned) => {
                set_key(doc, section, &name, &pinned);
                out.push(format!("pinned {} {name:?} to {pinned}", section.as_str()));
            }
            Err(e) => out.push(format!(
                "could not pin {} {name:?} (left unversioned): {e}",
                section.as_str()
            )),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configure::{check_offline, parse_doc, render};

    #[test]
    fn known_names_match_the_parser() {
        let mut doc = parse_doc(r#"{"keys":{},"allowed_caller":[]}"#).unwrap();
        // The provider's own list (unknown_fields_warning) names the same settings.
        let warning = crate::config::Config::parse(&render(&doc))
            .unwrap()
            .unknown_fields_warning()
            .unwrap();
        for k in TOP_LEVEL {
            assert!(warning.contains(k), "{k} missing from {warning}");
        }
        offline(&mut doc);
        assert!(doc.contains_key("allowed_callers"));
    }

    #[test]
    fn suggestions_need_a_close_match() {
        assert_eq!(
            suggest("allowed_caller", &TOP_LEVEL),
            Some("allowed_callers")
        );
        assert_eq!(
            suggest("Allowed-Callers", &TOP_LEVEL),
            Some("allowed_callers")
        );
        assert_eq!(suggest("newkeys", &TOP_LEVEL), Some("new_keys"));
        assert_eq!(suggest("verbos", &DIAGNOSTICS), Some("verbose"));
        assert_eq!(suggest("color", &TOP_LEVEL), None);
        assert_eq!(distance("kitten", "sitting"), 3);
    }

    #[test]
    fn an_old_file_becomes_current_and_loads_without_warnings() {
        let mut doc = parse_doc(
            r#"{"keys":{"CA":"https://kv.vault.azure.net/keys/ca/0123456789abcdef0123456789abcdef"},
                "managed_identity_client_id":"11111111-1111-1111-1111-111111111111",
                "allowed_caller":["S-1-5-21-1-2-3-1105"],
                "diagnostics":{"audti":true,"colour":"blue"},
                "comment":"written by hand"}"#,
        )
        .unwrap();
        let changes = offline(&mut doc);
        assert_eq!(changes.len(), 5, "{changes:#?}");
        let c = check_offline(&render(&doc)).unwrap();
        assert!(c.unknown_fields.is_empty());
        assert_eq!(c.allowed_callers, ["S-1-5-21-1-2-3-1105"]);
        assert!(c.diagnostics.audit);
        assert_eq!(
            doc["auth"],
            json!({"method":"managed_identity","client_id":"11111111-1111-1111-1111-111111111111"})
        );
        // Running it again changes nothing.
        assert!(offline(&mut doc).is_empty());
    }

    #[test]
    fn a_misspelling_never_overwrites_the_real_setting() {
        let mut doc = parse_doc(
            r#"{"keys":{},"allowed_callers":["S-1-5-18"],"allowed_caller":["S-1-5-19"]}"#,
        )
        .unwrap();
        let changes = offline(&mut doc);
        assert_eq!(doc["allowed_callers"], json!(["S-1-5-18"]));
        assert!(
            changes[0].starts_with("removed \"allowed_caller\""),
            "{changes:?}"
        );
    }

    #[test]
    fn the_legacy_identity_is_dropped_when_auth_exists() {
        let mut doc = parse_doc(
            r#"{"keys":{},"auth":{"method":"managed_identity"},"managed_identity_client_id":"x"}"#,
        )
        .unwrap();
        assert_eq!(offline(&mut doc).len(), 1);
        assert_eq!(doc["auth"], json!({"method":"managed_identity"}));
    }

    #[test]
    fn unversioned_keys_are_pinned() {
        let mut doc = parse_doc(
            r#"{"keys":{"A":"https://kv.vault.azure.net/keys/a","B":"https://kv.vault.azure.net/keys/b/0123456789abcdef0123456789abcdef"},
                "new_keys":{"A(1)":"https://kv.vault.azure.net/keys/a1"}}"#,
        )
        .unwrap();
        assert_eq!(unpinned(&doc).len(), 2);
        let changes = pin_all(&mut doc, &|u| {
            if u.ends_with("/a1") {
                Err("not found".into())
            } else {
                Ok(format!("{u}/fedcba9876543210fedcba9876543210"))
            }
        });
        assert_eq!(changes.len(), 2);
        assert_eq!(
            doc["keys"]["A"],
            json!("https://kv.vault.azure.net/keys/a/fedcba9876543210fedcba9876543210")
        );
        assert_eq!(unpinned(&doc).len(), 1);
        assert_eq!(
            doc["new_keys"]["A(1)"],
            json!("https://kv.vault.azure.net/keys/a1")
        );
    }
}
