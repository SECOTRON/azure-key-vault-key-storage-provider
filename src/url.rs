//! Strict handling of the few URLs the provider talks to.
//!
//! Every endpoint that receives a bearer token, a client credential or telemetry is either
//! on a fixed allowlist (Key Vault and Entra ID hosts of the Azure clouds) or, for local
//! tests only, the loopback address. URLs are parsed, not prefix-matched: credentials in
//! the authority (`user@host`), unexpected ports and stray paths are rejected.

/// The parts of an absolute `scheme://host[:port]/rest` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url<'a> {
    /// Lower-case scheme, `http` or `https`.
    pub scheme: &'a str,
    /// Host as written (IPv6 literals keep their brackets).
    pub host: &'a str,
    pub port: Option<u16>,
    /// Everything after the authority: empty or starting with `/`, `?` or `#`.
    pub rest: &'a str,
}

impl Url<'_> {
    /// `host` or `host:port`, for comparing two URLs' origins.
    pub fn authority(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.host),
            None => self.host.to_string(),
        }
    }

    /// True for `localhost`, `127.0.0.1` and `[::1]` exactly.
    pub fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost")
            || self.host == "127.0.0.1"
            || self.host == "[::1]"
    }
}

/// Parses an absolute http(s) URL. Rejects user info, empty hosts, invalid ports, control
/// characters, whitespace and backslashes anywhere in the string.
pub fn parse(s: &str) -> Result<Url<'_>, String> {
    if s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err("contains whitespace, control characters or a backslash".into());
    }
    let (scheme, after) = s.split_once("://").ok_or("not an absolute URL")?;
    if scheme != "https" && scheme != "http" {
        return Err(format!("scheme {scheme:?} is not http or https"));
    }
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let (authority, rest) = after.split_at(end);
    if authority.contains('@') {
        return Err("must not contain credentials".into());
    }
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']').ok_or("unterminated IPv6 literal")?;
        let (host, tail) = authority.split_at(close + 1);
        (host, tail)
    } else {
        match authority.find(':') {
            Some(i) => authority.split_at(i),
            None => (authority, ""),
        }
    };
    if host.is_empty() || host == "[]" {
        return Err("empty host".into());
    }
    let port = match port {
        "" => None,
        p => Some(
            p.strip_prefix(':')
                .and_then(|n| n.parse::<u16>().ok())
                .filter(|n| *n != 0)
                .ok_or("invalid port")?,
        ),
    };
    Ok(Url {
        scheme,
        host,
        port,
        rest,
    })
}

/// Entra ID sign-in hosts of the Azure public, US Government and China clouds.
pub const AUTHORITY_HOSTS: [&str; 4] = [
    "login.microsoftonline.com",
    "login.microsoftonline.us",
    "login.chinacloudapi.cn",
    "login.partner.microsoftonline.cn",
];

/// Validates an `authority_host` setting and returns it normalised to `https://<host>`.
/// Only the Entra ID hosts in [`AUTHORITY_HOSTS`] are accepted, without port or path.
pub fn authority(setting: &str) -> Result<String, String> {
    let u = parse(setting.trim())?;
    let host = u.host.to_ascii_lowercase();
    if u.scheme != "https" {
        return Err("must be https".into());
    }
    if u.port.is_some() || !(u.rest.is_empty() || u.rest == "/") {
        return Err("must be just https://<host>, without port or path".into());
    }
    if !AUTHORITY_HOSTS.contains(&host.as_str()) {
        return Err(format!(
            "{host} is not an Entra ID sign-in host (allowed: {})",
            AUTHORITY_HOSTS.join(", ")
        ));
    }
    Ok(format!("https://{host}"))
}

/// Key Vault and Managed HSM DNS suffixes per cloud, with the OAuth resource each one needs.
pub const VAULT_SUFFIXES: [(&str, &str); 6] = [
    ("vault.azure.net", "https://vault.azure.net"),
    ("vault.usgovcloudapi.net", "https://vault.usgovcloudapi.net"),
    ("vault.azure.cn", "https://vault.azure.cn"),
    ("managedhsm.azure.net", "https://managedhsm.azure.net"),
    (
        "managedhsm.usgovcloudapi.net",
        "https://managedhsm.usgovcloudapi.net",
    ),
    ("managedhsm.azure.cn", "https://managedhsm.azure.cn"),
];

/// The OAuth resource for a `<name>.<known suffix>` vault host, or `None` for any other
/// host. The name is a single DNS label (vault and HSM names allow letters, digits, `-`).
pub fn vault_resource(host: &str) -> Option<&'static str> {
    let host = host.to_ascii_lowercase();
    let (name, suffix) = host.split_once('.')?;
    let label_ok = !name.is_empty()
        && name.len() <= 63
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if !label_ok {
        return None;
    }
    VAULT_SUFFIXES
        .iter()
        .find(|(s, _)| *s == suffix)
        .map(|(_, resource)| *resource)
}

/// A DNS name (letters, digits, dots and hyphens; labels of 1-63 characters not starting
/// or ending with a hyphen). GUIDs qualify too, so this accepts every tenant id form Entra
/// ID uses (`<guid>` or `contoso.onmicrosoft.com`).
pub fn is_dns_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (hex digits, any case).
pub fn is_guid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.chars().all(|c| c.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_parts() {
        let u = parse("https://a.vault.azure.net/keys/k?x#y").unwrap();
        assert_eq!(
            (u.scheme, u.host, u.port, u.rest),
            ("https", "a.vault.azure.net", None, "/keys/k?x#y")
        );
        let u = parse("http://127.0.0.1:8080").unwrap();
        assert_eq!((u.host, u.port, u.rest), ("127.0.0.1", Some(8080), ""));
        assert!(u.is_loopback());
        assert_eq!(u.authority(), "127.0.0.1:8080");
        let u = parse("http://[::1]:9/x").unwrap();
        assert_eq!((u.host, u.port), ("[::1]", Some(9)));
        assert!(u.is_loopback());
    }

    #[test]
    fn rejects_malformed_and_deceptive_urls() {
        for bad in [
            "vault.azure.net/keys",
            "ftp://x/",
            "https://user:pw@x/",
            "https://x@127.0.0.1/",
            "https:///keys",
            "https://x:/",
            "https://x:0/",
            "https://x:99999/",
            "https://x:12ab/",
            "https://x y/",
            "https://x\\y/",
            "https://x/\n",
            "https://[::1/",
        ] {
            assert!(parse(bad).is_err(), "{bad} should be rejected");
        }
        // Loopback is decided on the parsed host, not a prefix.
        for not_loopback in [
            "http://127.0.0.1.evil.example/",
            "http://localhost.evil.example/",
            "http://127.0.0.10/",
        ] {
            assert!(
                !parse(not_loopback).unwrap().is_loopback(),
                "{not_loopback}"
            );
        }
    }

    #[test]
    fn authority_hosts_are_allowlisted_and_normalised() {
        assert_eq!(
            authority("https://login.microsoftonline.us/").unwrap(),
            "https://login.microsoftonline.us"
        );
        assert_eq!(
            authority("https://LOGIN.chinacloudapi.cn").unwrap(),
            "https://login.chinacloudapi.cn"
        );
        for bad in [
            "http://login.microsoftonline.com",
            "https://login.microsoftonline.com:444",
            "https://login.microsoftonline.com/tenant",
            "https://login.microsoftonline.com?x=1",
            "https://evil@login.microsoftonline.com",
            "https://login.microsoftonline.com.evil.example",
            "https://evil.example",
        ] {
            assert!(authority(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn vault_hosts_map_to_their_resource() {
        assert_eq!(
            vault_resource("kv-pki.vault.azure.net"),
            Some("https://vault.azure.net")
        );
        assert_eq!(
            vault_resource("HSM1.managedhsm.usgovcloudapi.net"),
            Some("https://managedhsm.usgovcloudapi.net")
        );
        assert_eq!(
            vault_resource("x.vault.azure.cn"),
            Some("https://vault.azure.cn")
        );
        for bad in [
            "vault.azure.net",
            "a.b.vault.azure.net",
            "evil.example",
            "x.vault.azure.net.evil.example",
            "x_y.vault.azure.net",
            ".vault.azure.net",
        ] {
            assert_eq!(vault_resource(bad), None, "{bad}");
        }
    }

    #[test]
    fn tenant_and_client_id_shapes() {
        assert!(is_dns_name("contoso.onmicrosoft.com"));
        assert!(is_dns_name("72f988bf-86f1-41af-91ab-2d7cd011db47"));
        for bad in ["", "..", "a..b", "-a.com", "a-.com", "a/b", "a b", "a?b"] {
            assert!(!is_dns_name(bad), "{bad:?}");
        }
        assert!(is_guid("72f988bf-86f1-41AF-91ab-2d7cd011db47"));
        for bad in [
            "",
            "72f988bf86f141af91ab2d7cd011db47",
            "72f988bf-86f1-41af-91ab-2d7cd011db4",
            "72f988bf-86f1-41af-91ab-2d7cd011db4g",
            "{72f988bf-86f1-41af-91ab-2d7cd011db47}",
        ] {
            assert!(!is_guid(bad), "{bad:?}");
        }
    }
}
