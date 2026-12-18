//! Explicit update check against GitHub Releases.
//!
//! Only the command-line tool calls this, and only when asked (`secotron-akv-ksp
//! check-update`). The provider DLL loaded by AD CS never contacts anything but Key Vault,
//! the managed identity endpoint and, if configured, Application Insights.

use serde::Deserialize;

pub const REPOSITORY: &str = "secotron/azure-key-vault-key-storage-provider";

pub fn latest_release_url() -> String {
    format!("https://api.github.com/repos/{REPOSITORY}/releases/latest")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub url: String,
}

#[derive(Deserialize)]
struct ApiRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// `v1.2.3` / `1.2.3` -> (1, 2, 3). Pre-release or build suffixes make it unparseable on
/// purpose: only stable releases are offered as updates.
pub fn parse_version(tag: &str) -> Option<(u64, u64, u64)> {
    let mut parts = tag.trim().trim_start_matches('v').split('.');
    let mut next = || parts.next()?.parse::<u64>().ok();
    let v = (next()?, next()?, next()?);
    parts.next().is_none().then_some(v)
}

pub fn is_newer(current: &str, candidate: &str) -> bool {
    match (parse_version(current), parse_version(candidate)) {
        (Some(c), Some(n)) => n > c,
        _ => false,
    }
}

/// Returns the latest stable release if it is newer than `current`.
pub fn check(agent: &ureq::Agent, url: &str, current: &str) -> Result<Option<Release>, String> {
    let mut resp = agent
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .header(
            "User-Agent",
            concat!("secotron-akv-ksp/", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .map_err(|e| format!("cannot reach GitHub: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("reading the GitHub response: {e}"))?;
    match status {
        200 => {}
        404 => return Ok(None), // no release published yet
        _ => return Err(format!("GitHub returned HTTP {status}")),
    }
    let r: ApiRelease =
        serde_json::from_str(&body).map_err(|e| format!("unexpected GitHub response: {e}"))?;
    if r.draft || r.prerelease || !is_newer(current, &r.tag_name) {
        return Ok(None);
    }
    Ok(Some(Release {
        tag: r.tag_name,
        url: r.html_url,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{json, Mock};

    #[test]
    fn versions() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("0.10.0"), Some((0, 10, 0)));
        assert_eq!(parse_version("v1.2.3-rc.1"), None);
        assert_eq!(parse_version("v1.2"), None);
        assert_eq!(parse_version("v1.2.3.4"), None);
        assert!(is_newer("0.1.0", "v0.2.0"));
        assert!(is_newer("0.9.9", "v0.10.0"));
        assert!(!is_newer("0.2.0", "v0.2.0"));
        assert!(!is_newer("0.3.0", "v0.2.9"));
        assert!(!is_newer("0.1.0", "v0.2.0-beta"));
    }

    fn agent() -> ureq::Agent {
        crate::keyvault::build_imds_agent().unwrap()
    }

    #[test]
    fn reports_a_newer_stable_release() {
        let m = Mock::start(|_, _| {
            json(
                200,
                r#"{"tag_name":"v0.3.0","html_url":"https://example.test/r/v0.3.0","draft":false,"prerelease":false}"#,
            )
        });
        let r = check(&agent(), &format!("{}/latest", m.base), "0.1.0").unwrap();
        assert_eq!(
            r,
            Some(Release {
                tag: "v0.3.0".into(),
                url: "https://example.test/r/v0.3.0".into()
            })
        );
        let req = &m.requests()[0];
        assert_eq!(req.headers["accept"], "application/vnd.github+json");
        assert!(req.headers["user-agent"].starts_with("secotron-akv-ksp/"));
    }

    #[test]
    fn nothing_to_report() {
        let same = Mock::start(|_, _| json(200, r#"{"tag_name":"v0.1.0","html_url":"u"}"#));
        assert_eq!(check(&agent(), &same.base, "0.1.0").unwrap(), None);
        let pre = Mock::start(|_, _| {
            json(
                200,
                r#"{"tag_name":"v9.0.0","html_url":"u","prerelease":true}"#,
            )
        });
        assert_eq!(check(&agent(), &pre.base, "0.1.0").unwrap(), None);
        let none = Mock::start(|_, _| json(404, "{}"));
        assert_eq!(check(&agent(), &none.base, "0.1.0").unwrap(), None);
    }

    #[test]
    fn errors_are_reported() {
        let m = Mock::start(|_, _| json(500, "{}"));
        assert!(check(&agent(), &m.base, "0.1.0")
            .unwrap_err()
            .contains("500"));
        let m = Mock::start(|_, _| json(200, "not json"));
        assert!(check(&agent(), &m.base, "0.1.0").is_err());
    }
}
