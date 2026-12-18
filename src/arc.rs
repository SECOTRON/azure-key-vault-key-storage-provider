//! Managed identity on Azure Arc-enabled servers (on-premises or other clouds).
//!
//! The Azure Connected Machine agent serves managed identity tokens on
//! `http://localhost:40342/metadata/identity/oauth2/token` and advertises that URL in the
//! machine environment variable `IDENTITY_ENDPOINT`. A token request is a challenge:
//!
//! 1. `GET {endpoint}?api-version=2020-06-01&resource=…` with `Metadata: true` answers
//!    `401` with `WWW-Authenticate: Basic realm=<path of a .key file>`.
//! 2. The file lies in `%ProgramData%\AzureConnectedMachineAgent\Tokens`, readable only by
//!    SYSTEM, Administrators and the *Hybrid agent extension applications* group; reading it
//!    proves the caller is one of them.
//! 3. The same request with `Authorization: Basic <file content>` returns the token.
//!
//! The agent's answer decides which file is read, so it is not trusted: the endpoint must be
//! the agent's loopback address and port exactly (read from HKLM, never from the process
//! environment), and the challenge must name a small regular `<id>.key` file directly in
//! the agent's token folder (no links, no other folders, no UNC paths). The file content is
//! never written to an error, event or log.

use crate::backend::{BackendError, Deadline};
use crate::keyvault::{token_response, TokenSource, REQUEST_TIMEOUT, TOKEN_REFRESH_MARGIN};
use crate::token_cache::TokenCache;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// The api-version the Arc agent documents for token requests.
pub const ARC_API_VERSION: &str = "2020-06-01";
/// Machine environment variable the Arc agent sets to its token endpoint.
pub const ENDPOINT_VARIABLE: &str = "IDENTITY_ENDPOINT";
const ARC_PORT: u16 = 40342;
const ARC_PATH: &str = "/metadata/identity/oauth2/token";
/// The only URL tokens are requested from: the loopback literal, so no name resolution and
/// no proxy is involved.
const ARC_URL: &str = "http://127.0.0.1:40342/metadata/identity/oauth2/token";
/// Upper bound for the challenge file (the agent writes a short random secret).
pub const MAX_KEY_FILE: u64 = 4096;

fn unavailable(msg: impl Into<String>) -> BackendError {
    BackendError::Unavailable(msg.into())
}

/// Checks the agent's `IDENTITY_ENDPOINT` value: exactly `http://localhost:40342` or
/// `http://127.0.0.1:40342` with the token path, nothing else. Returns the URL to use.
pub fn validate_endpoint(value: &str) -> Result<&'static str, String> {
    let wrong = || {
        format!(
            "{ENDPOINT_VARIABLE} {value:?} is not the Azure Arc agent's endpoint \
             (http://localhost:{ARC_PORT}{ARC_PATH})"
        )
    };
    let u = crate::url::parse(value.trim()).map_err(|e| format!("{}: {e}", wrong()))?;
    let loopback = u.host.eq_ignore_ascii_case("localhost") || u.host == "127.0.0.1";
    if u.scheme != "http" || !loopback || u.port != Some(ARC_PORT) || u.rest != ARC_PATH {
        return Err(wrong());
    }
    Ok(ARC_URL)
}

/// Checks the realm of the agent's challenge without touching the file system: an absolute
/// path to `<id>.key` (letters, digits, `-`, `_`) directly inside `tokens_dir`. Both `\` and
/// `/` count as separators; comparison ignores case, like Windows does.
pub fn challenge_file(realm: &str, tokens_dir: &str) -> Result<PathBuf, String> {
    let bad = |why: &str| {
        Err(format!(
            "the Azure Arc agent's challenge names an unacceptable file: {why}"
        ))
    };
    let realm = realm.trim().trim_matches('"');
    if realm.is_empty() {
        return bad("no path");
    }
    if realm.chars().any(char::is_control) {
        return bad("control characters");
    }
    let r = realm.replace('/', "\\");
    if r.starts_with("\\\\") {
        return bad("a UNC or device path");
    }
    if r.split('\\').any(|seg| seg == ".." || seg == ".") {
        return bad("a relative path component");
    }
    let dir = tokens_dir.replace('/', "\\");
    let dir = dir.trim_end_matches('\\');
    let Some((parent, name)) = r.rsplit_once('\\') else {
        return bad("not an absolute path");
    };
    if dir.is_empty() || !parent.eq_ignore_ascii_case(dir) {
        return bad("outside the agent's token folder");
    }
    let stem = match name.len().checked_sub(4).map(|i| name.split_at(i)) {
        Some((stem, ext)) if ext.eq_ignore_ascii_case(".key") => stem,
        _ => return bad("not a .key file"),
    };
    if stem.is_empty()
        || stem.len() > 128
        || !stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return bad("unexpected file name");
    }
    Ok(Path::new(tokens_dir).join(name))
}

/// The challenge secret: trimmed, printable ASCII only (it goes into an HTTP header).
fn secret_from(bytes: &[u8]) -> Result<String, String> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| "the Azure Arc challenge file is not text".to_string())?
        .trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the Azure Arc challenge file has unexpected content".into());
    }
    Ok(s.to_string())
}

/// Reads the challenge file: a regular file (not a link or junction), at most
/// [`MAX_KEY_FILE`] bytes, whose resolved location is still directly in `tokens_dir`.
fn read_secret(path: &Path, tokens_dir: &Path) -> Result<String, String> {
    use std::io::Read;
    let name = path
        .file_name()
        .ok_or("the Azure Arc challenge file has no name")?;
    let denied = |e: std::io::Error| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            "cannot read the Azure Arc challenge file: access denied (only SYSTEM, \
             Administrators and the 'Hybrid agent extension applications' group may)"
                .to_string()
        } else {
            format!("cannot read the Azure Arc challenge file: {e}")
        }
    };
    let mut file = open_no_follow(path).map_err(denied)?;
    let meta = file.metadata().map_err(denied)?;
    if !meta.is_file() || is_link(&meta) {
        return Err("the Azure Arc challenge file is not a regular file".into());
    }
    if meta.len() > MAX_KEY_FILE {
        return Err(format!(
            "the Azure Arc challenge file is larger than {MAX_KEY_FILE} bytes"
        ));
    }
    let expected = std::fs::canonicalize(tokens_dir)
        .map_err(|e| format!("cannot resolve the Azure Arc token folder: {e}"))?
        .join(name);
    let actual = final_path(&file, path)?;
    if !actual
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected.to_string_lossy())
    {
        return Err(
            "the Azure Arc challenge file resolves outside the agent's token folder".into(),
        );
    }
    let mut buf = Vec::new();
    (&mut file)
        .take(MAX_KEY_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(denied)?;
    if buf.len() as u64 > MAX_KEY_FILE {
        return Err(format!(
            "the Azure Arc challenge file is larger than {MAX_KEY_FILE} bytes"
        ));
    }
    secret_from(&buf)
}

#[cfg(windows)]
fn open_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(not(windows))]
fn open_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    // Development builds only. A link is caught here (the opened file would be its target).
    if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(std::io::Error::other("is a symbolic link"));
    }
    std::fs::File::open(path)
}

#[cfg(windows)]
fn is_link(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Where the open handle really points (all links and short names resolved).
#[cfg(windows)]
fn final_path(file: &std::fs::File, _: &Path) -> Result<PathBuf, String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let mut buf = vec![0u16; 1024];
    // SAFETY: valid handle; the buffer length is passed in characters.
    let n = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle() as _,
            buf.as_mut_ptr(),
            buf.len() as u32,
            0, // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
        )
    } as usize;
    if n == 0 || n >= buf.len() {
        return Err("cannot resolve the Azure Arc challenge file's location".into());
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..n])))
}

#[cfg(not(windows))]
fn final_path(_: &std::fs::File, path: &Path) -> Result<PathBuf, String> {
    std::fs::canonicalize(path)
        .map_err(|e| format!("cannot resolve the Azure Arc challenge file's location: {e}"))
}

/// `IDENTITY_ENDPOINT` from the machine environment (HKLM), if the Arc agent set it. The
/// process environment is ignored: whoever starts a CNG client must not be able to point
/// the provider elsewhere.
pub fn machine_endpoint() -> Result<Option<String>, BackendError> {
    #[cfg(windows)]
    {
        crate::secure_config::machine_variable(ENDPOINT_VARIABLE).map_err(unavailable)
    }
    #[cfg(not(windows))]
    {
        Ok(None)
    }
}

/// `%ProgramData%\AzureConnectedMachineAgent\Tokens`, ProgramData from the known-folder API.
pub fn tokens_dir() -> Result<PathBuf, BackendError> {
    #[cfg(windows)]
    {
        Ok(crate::secure_config::program_data()
            .map_err(unavailable)?
            .join("AzureConnectedMachineAgent")
            .join("Tokens"))
    }
    #[cfg(not(windows))]
    {
        Err(unavailable(
            "auth: an Azure Arc managed identity needs Windows",
        ))
    }
}

/// Managed identity through the Azure Arc Connected Machine agent (system-assigned only).
pub struct ArcToken {
    agent: ureq::Agent,
    url: String,
    tokens_dir: PathBuf,
    cache: TokenCache,
}

impl ArcToken {
    /// `agent` must not use a proxy (see `keyvault::build_imds_agent`); `identity_endpoint`
    /// is the agent's `IDENTITY_ENDPOINT` value and must pass [`validate_endpoint`].
    pub fn new(
        agent: ureq::Agent,
        identity_endpoint: &str,
        tokens_dir: PathBuf,
    ) -> Result<Self, BackendError> {
        let url =
            validate_endpoint(identity_endpoint).map_err(|e| unavailable(format!("auth: {e}")))?;
        Ok(Self::unchecked(agent, url.to_string(), tokens_dir))
    }

    fn unchecked(agent: ureq::Agent, url: String, tokens_dir: PathBuf) -> Self {
        Self {
            agent,
            url,
            tokens_dir,
            cache: TokenCache::new(TOKEN_REFRESH_MARGIN),
        }
    }

    /// One token request; `secret` answers the challenge.
    fn request(
        &self,
        resource: &str,
        secret: Option<&str>,
        end: Instant,
    ) -> Result<(u16, Option<String>, String), BackendError> {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(unavailable(
                "the Azure Arc agent did not answer within the operation limit",
            ));
        }
        let mut req = self
            .agent
            .get(&self.url)
            .header("Metadata", "true")
            .query("api-version", ARC_API_VERSION)
            .query("resource", resource);
        if let Some(s) = secret {
            req = req.header("Authorization", &format!("Basic {s}"));
        }
        let mut resp = req
            .config()
            .timeout_global(Some(left.min(REQUEST_TIMEOUT)))
            .build()
            .call()
            .map_err(|e| unavailable(format!("Azure Arc agent unreachable: {e}")))?;
        let status = resp.status().as_u16();
        let challenge = resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| unavailable(format!("reading the Azure Arc agent's response: {e}")))?;
        Ok((status, challenge, body))
    }

    fn fetch(
        &self,
        resource: &str,
        time_left: Duration,
    ) -> Result<(String, SystemTime), BackendError> {
        let end = Instant::now() + time_left;
        let (status, challenge, body) = self.request(resource, None, end)?;
        if status != 401 {
            return Err(unavailable(format!(
                "the Azure Arc agent answered HTTP {status} instead of an authentication \
                 challenge: {}",
                body.chars().take(300).collect::<String>()
            )));
        }
        let realm = challenge
            .as_deref()
            .and_then(|h| {
                let h = h.trim();
                h.get(..12)
                    .filter(|p| p.eq_ignore_ascii_case("basic realm="))
                    .map(|_| &h[12..])
            })
            .ok_or_else(|| {
                unavailable("the Azure Arc agent's answer has no Basic realm challenge")
            })?;
        let path =
            challenge_file(realm, &self.tokens_dir.to_string_lossy()).map_err(unavailable)?;
        let secret = read_secret(&path, &self.tokens_dir).map_err(unavailable)?;
        let (status, _, body) = self.request(resource, Some(&secret), end)?;
        token_response(status, &body)
    }
}

impl TokenSource for ArcToken {
    fn token(&self, resource: &str, deadline: Deadline) -> Result<String, BackendError> {
        self.cache
            .get(resource, deadline, |left| self.fetch(resource, left))
    }

    fn invalidate(&self) {
        self.cache.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyvault::build_imds_agent;
    use crate::testutil::{json, Mock, Resp};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::UNIX_EPOCH;

    const SECRET: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";

    #[test]
    fn only_the_agents_loopback_endpoint_is_accepted() {
        for ok in [
            "http://localhost:40342/metadata/identity/oauth2/token",
            "http://LOCALHOST:40342/metadata/identity/oauth2/token",
            "http://127.0.0.1:40342/metadata/identity/oauth2/token",
            " http://localhost:40342/metadata/identity/oauth2/token ",
        ] {
            assert_eq!(validate_endpoint(ok), Ok(ARC_URL), "{ok}");
        }
        for bad in [
            "",
            "https://localhost:40342/metadata/identity/oauth2/token",
            "http://evil.example:40342/metadata/identity/oauth2/token",
            "http://localhost.evil.example:40342/metadata/identity/oauth2/token",
            "http://169.254.169.254/metadata/identity/oauth2/token",
            "http://10.0.0.5:40342/metadata/identity/oauth2/token",
            "http://[::1]:40342/metadata/identity/oauth2/token",
            "http://localhost/metadata/identity/oauth2/token",
            "http://localhost:40343/metadata/identity/oauth2/token",
            "http://localhost:40342/metadata/identity/oauth2/token?x=1",
            "http://localhost:40342/metadata/identity/oauth2/token/",
            "http://localhost:40342/other",
            "http://user@localhost:40342/metadata/identity/oauth2/token",
            "http://localhost:40342\\metadata/identity/oauth2/token",
        ] {
            assert!(validate_endpoint(bad).is_err(), "{bad} should be rejected");
        }
        assert!(ArcToken::new(
            build_imds_agent().unwrap(),
            "http://evil.example:40342/metadata/identity/oauth2/token",
            PathBuf::from("x"),
        )
        .is_err());
    }

    const DIR: &str = r"C:\ProgramData\AzureConnectedMachineAgent\Tokens";

    #[test]
    fn challenge_files_must_be_key_files_in_the_token_folder() {
        let ok = |r: &str| challenge_file(r, DIR);
        let p = ok(r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\8c1f9a2e-0000-4b4b-9e9e-123456789abc.key")
            .unwrap();
        assert!(p
            .to_string_lossy()
            .ends_with("8c1f9a2e-0000-4b4b-9e9e-123456789abc.key"));
        // Case, quotes and forward slashes are tolerated, like Windows does.
        assert!(ok(r#""c:\programdata\azureconnectedmachineagent\tokens\A_b-1.KEY""#).is_ok());
        assert!(ok("C:/ProgramData/AzureConnectedMachineAgent/Tokens/a.key").is_ok());
        assert!(challenge_file(
            r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\a.key",
            &format!("{DIR}\\")
        )
        .is_ok());
        for (bad, why) in [
            ("", "no path"),
            ("a.key", "absolute"),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\a.key",
                "outside",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens2\a.key",
                "outside",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\sub\a.key",
                "outside",
            ),
            (r"C:\Windows\Temp\a.key", "outside"),
            (
                r"D:\ProgramData\AzureConnectedMachineAgent\Tokens\a.key",
                "outside",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\..\a.key",
                "relative",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\..\..\..\Windows\a.key",
                "relative",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\.\a.key",
                "relative",
            ),
            (
                r"\\evil\share\ProgramData\AzureConnectedMachineAgent\Tokens\a.key",
                "UNC",
            ),
            ("//evil/share/a.key", "UNC"),
            (
                r"\\?\C:\ProgramData\AzureConnectedMachineAgent\Tokens\a.key",
                "UNC",
            ),
            (
                r"\\.\C:\ProgramData\AzureConnectedMachineAgent\Tokens\a.key",
                "UNC",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\a.txt",
                ".key",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\a.key.txt",
                ".key",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\a.keyx",
                ".key",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\key",
                ".key",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\.key",
                "file name",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\a b.key",
                "file name",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\a:s.key",
                "file name",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\a.b.key",
                "file name",
            ),
            (
                r"C:\ProgramData\AzureConnectedMachineAgent\Tokens\TOKENS~1.key",
                "file name",
            ),
            (
                "C:\\ProgramData\\AzureConnectedMachineAgent\\Tokens\\a\n.key",
                "control",
            ),
        ] {
            let e = ok(bad).unwrap_err();
            assert!(e.contains(why), "{bad:?}: {e}");
        }
        assert!(challenge_file(r"C:\a.key", "").is_err());
    }

    #[test]
    fn challenge_content_is_checked_and_never_echoed() {
        assert_eq!(secret_from(b"abc123\r\n").unwrap(), "abc123");
        for bad in [&b""[..], b"  \n", b"a b", b"a\r\nInjected: x", b"\xff\xfe"] {
            let e = secret_from(bad).unwrap_err();
            assert!(!e.contains("Injected"), "{e}");
        }
    }

    /// A fresh `Tokens` folder for one test.
    fn tokens_folder() -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir()
            .join(format!(
                "akvksp-arc-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ))
            .join("Tokens");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// An Arc agent: 401 + challenge for `realm` without credentials, a token for the right
    /// secret, 401 for a wrong one.
    fn agent_mock(realm: String) -> Mock {
        Mock::start(move |_, req| match req.headers.get("authorization") {
            None => Resp {
                status: 401,
                headers: vec![("WWW-Authenticate", format!("Basic realm={realm}"))],
                body: String::new(),
            },
            Some(a) if *a == format!("Basic {SECRET}") => {
                let exp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 3600;
                json(
                    200,
                    format!(
                        r#"{{"access_token":"arc-tok","expires_on":"{exp}","token_type":"Bearer"}}"#
                    ),
                )
            }
            Some(_) => json(401, r#"{"error":"invalid_client"}"#),
        })
    }

    fn arc(m: &Mock, dir: &Path) -> ArcToken {
        ArcToken::unchecked(
            build_imds_agent().unwrap(),
            format!("{}{ARC_PATH}", m.base),
            dir.to_path_buf(),
        )
    }

    fn soon() -> Deadline {
        Deadline::after(Duration::from_secs(10))
    }

    #[test]
    fn answers_the_challenge_and_caches_the_token() {
        let dir = tokens_folder();
        let key = dir.join("8c1f9a2e-0000-4b4b-9e9e-123456789abc.key");
        std::fs::write(&key, format!("{SECRET}\n")).unwrap();
        let m = agent_mock(key.to_string_lossy().into_owned());
        let t = arc(&m, &dir);
        assert_eq!(
            t.token("https://vault.azure.net", soon()).unwrap(),
            "arc-tok"
        );
        let reqs = m.requests();
        assert_eq!(reqs.len(), 2);
        for r in &reqs {
            assert_eq!(r.method, "GET");
            assert_eq!(r.headers["metadata"], "true");
            assert!(r.target.starts_with(ARC_PATH), "{}", r.target);
            assert!(r.target.contains("api-version=2020-06-01"), "{}", r.target);
            assert!(r.target.contains("resource=https"), "{}", r.target);
            assert!(!r.target.contains("client_id"), "{}", r.target);
        }
        assert!(!reqs[0].headers.contains_key("authorization"));
        assert_eq!(reqs[1].headers["authorization"], format!("Basic {SECRET}"));
        // Cached: no new challenge.
        assert_eq!(
            t.token("https://vault.azure.net", soon()).unwrap(),
            "arc-tok"
        );
        assert_eq!(m.requests().len(), 2);
        // Another audience, then invalidation: new challenges.
        t.token("https://managedhsm.azure.net", soon()).unwrap();
        assert_eq!(m.requests().len(), 4);
        t.invalidate();
        t.token("https://vault.azure.net", soon()).unwrap();
        assert_eq!(m.requests().len(), 6);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// Runs one token request against an agent that challenges with `realm`; returns the
    /// error and how many requests the agent saw.
    fn refused(realm: String, dir: &Path) -> (String, usize) {
        let m = agent_mock(realm);
        let e = arc(&m, dir).token("r", soon()).unwrap_err().to_string();
        assert!(!e.contains(SECRET), "the secret leaked: {e}");
        (e, m.requests().len())
    }

    #[test]
    fn refuses_challenges_outside_the_token_folder() {
        let dir = tokens_folder();
        let root = dir.parent().unwrap().to_path_buf();
        // A readable .key file next to (not in) the token folder.
        let outside = root.join("outside.key");
        std::fs::write(&outside, SECRET).unwrap();
        let wrong_ext = dir.join("token.txt");
        std::fs::write(&wrong_ext, SECRET).unwrap();
        let traversal = format!(
            "{}{}..{}outside.key",
            dir.display(),
            std::path::MAIN_SEPARATOR,
            std::path::MAIN_SEPARATOR
        );
        for (realm, why) in [
            (outside.to_string_lossy().into_owned(), "outside"),
            (wrong_ext.to_string_lossy().into_owned(), ".key"),
            (traversal, "relative"),
            (r"\\evil\share\x.key".to_string(), "UNC"),
            (String::new(), "no path"),
        ] {
            let (e, n) = refused(realm.clone(), &dir);
            assert!(e.contains(why), "{realm}: {e}");
            assert_eq!(n, 1, "{realm}: the secret must not be sent");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_oversized_missing_and_linked_files() {
        let dir = tokens_folder();
        let big = dir.join("big.key");
        std::fs::write(&big, "a".repeat(MAX_KEY_FILE as usize + 1)).unwrap();
        let (e, n) = refused(big.to_string_lossy().into_owned(), &dir);
        assert!(e.contains("larger than"), "{e}");
        assert_eq!(n, 1);

        let (e, n) = refused(dir.join("missing.key").to_string_lossy().into_owned(), &dir);
        assert!(e.contains("cannot read"), "{e}");
        assert_eq!(n, 1);

        #[cfg(unix)]
        {
            let target = dir.parent().unwrap().join("target.key");
            std::fs::write(&target, SECRET).unwrap();
            let link = dir.join("link.key");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let (e, n) = refused(link.to_string_lossy().into_owned(), &dir);
            assert!(e.contains("link") || e.contains("regular"), "{e}");
            assert_eq!(n, 1);
        }
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn needs_a_basic_challenge_and_reports_agent_errors() {
        let dir = tokens_folder();
        // No challenge header at all.
        let m = Mock::start(|_, _| json(401, "{}"));
        let e = arc(&m, &dir).token("r", soon()).unwrap_err().to_string();
        assert!(e.contains("no Basic realm"), "{e}");
        // Another scheme.
        let m = Mock::start(|_, _| Resp {
            status: 401,
            headers: vec![("WWW-Authenticate", "Bearer realm=x".into())],
            body: String::new(),
        });
        let e = arc(&m, &dir).token("r", soon()).unwrap_err().to_string();
        assert!(e.contains("no Basic realm"), "{e}");
        // No challenge: the agent is unhappy for another reason.
        let m = Mock::start(|_, _| json(400, r#"{"error":"invalid_request"}"#));
        let e = arc(&m, &dir).token("r", soon()).unwrap_err().to_string();
        assert!(e.contains("400") && e.contains("invalid_request"), "{e}");
        // The secret is rejected: the error says so without repeating it.
        let key = dir.join("k.key");
        std::fs::write(&key, "wrong-secret").unwrap();
        let (e, n) = refused(key.to_string_lossy().into_owned(), &dir);
        assert!(e.contains("401") && !e.contains("wrong-secret"), "{e}");
        assert_eq!(n, 2);
        // Nothing listening.
        let t = ArcToken::unchecked(
            build_imds_agent().unwrap(),
            "http://127.0.0.1:1/t".into(),
            dir.clone(),
        );
        assert!(t
            .token("r", soon())
            .unwrap_err()
            .to_string()
            .contains("unreachable"));
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn stops_at_the_deadline() {
        let dir = tokens_folder();
        let m = agent_mock(dir.join("k.key").to_string_lossy().into_owned());
        let e = arc(&m, &dir)
            .token("r", Deadline::after(Duration::ZERO))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("operation limit") || e.contains("timed out"),
            "{e}"
        );
        assert!(m.requests().is_empty());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
