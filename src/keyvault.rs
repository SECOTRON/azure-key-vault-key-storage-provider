//! Azure Key Vault / Managed HSM REST backend.
//!
//! Two data-plane calls are used: `GET {kid}` for the public key and `POST {kid}/sign`
//! for signatures over a pre-computed digest. The private key never leaves Key Vault.
//! Authentication is a managed identity token from the Azure Instance Metadata Service.

use crate::backend::{BackendError, HashAlg, SigScheme, SignBackend};
use crate::der::{self, Curve};
use crate::diag::{self, id, Event, Level};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

pub const API_VERSION: &str = "7.4";
const IMDS_ENDPOINT: &str = "http://169.254.169.254/metadata/identity/oauth2/token";
const IMDS_API_VERSION: &str = "2018-02-01";
/// Attempts per request (first try plus retries on throttling / transient errors).
const MAX_ATTEMPTS: u32 = 4;
/// Public keys are cached this long; signing always uses the version pinned at fetch time.
const KEY_CACHE_TTL: Duration = Duration::from_secs(300);
/// Tokens are refreshed this long before they expire.
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(300);

fn unavailable(msg: impl Into<String>) -> BackendError {
    BackendError::Unavailable(msg.into())
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(s: &str) -> Result<Vec<u8>, BackendError> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|e| unavailable(format!("bad base64url from Key Vault: {e}")))
}

/// First 300 chars of a response body, for error messages.
fn snippet(body: &str) -> String {
    body.chars().take(300).collect()
}

// ---------------------------------------------------------------------------------------
// Key references
// ---------------------------------------------------------------------------------------

/// A validated `https://<vault host>/keys/<name>[/<version>]` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRef {
    scheme: String,
    host: String,
    /// URI without a trailing slash, query or fragment.
    pub base: String,
}

impl KeyRef {
    pub fn parse(uri: &str, allow_insecure: bool) -> Result<Self, BackendError> {
        let bad = |why: &str| unavailable(format!("invalid Key Vault key URI {uri:?}: {why}"));
        let (scheme, rest) = uri.split_once("://").ok_or_else(|| bad("no scheme"))?;
        let local = rest.starts_with("127.0.0.1:") || rest.starts_with("localhost:");
        match scheme {
            "https" => {}
            "http" if allow_insecure && local => {}
            _ => return Err(bad("must be https")),
        }
        if uri.contains(['?', '#', '@', '\\']) {
            return Err(bad("must not contain a query, fragment or credentials"));
        }
        let (host, path) = rest.split_once('/').ok_or_else(|| bad("no path"))?;
        if host.is_empty() {
            return Err(bad("empty host"));
        }
        let segs: Vec<&str> = path.trim_end_matches('/').split('/').collect();
        let valid_seg = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        };
        match segs.as_slice() {
            ["keys", name] if valid_seg(name) => {}
            ["keys", name, version] if valid_seg(name) && valid_seg(version) => {}
            _ => return Err(bad("path must be /keys/<name>[/<version>]")),
        }
        Ok(Self {
            scheme: scheme.to_string(),
            host: host.to_string(),
            base: format!("{scheme}://{host}/{}", segs.join("/")),
        })
    }

    /// OAuth audience for this host: the host with its first label removed, so
    /// `x.vault.azure.net` -> `https://vault.azure.net` and
    /// `x.managedhsm.azure.net` -> `https://managedhsm.azure.net` (also sovereign clouds).
    pub fn token_resource(&self) -> String {
        let host = self
            .host
            .split_once('.')
            .map_or(self.host.as_str(), |(_, r)| r);
        format!("{}://{host}", self.scheme)
    }
}

// ---------------------------------------------------------------------------------------
// Token sources
// ---------------------------------------------------------------------------------------

pub trait TokenSource: Send + Sync {
    fn token(&self, resource: &str) -> Result<String, BackendError>;
    /// Drop cached tokens after the service rejected one.
    fn invalidate(&self) {}
}

/// Fixed token, for tests and local development.
pub struct StaticToken(pub String);

impl TokenSource for StaticToken {
    fn token(&self, _: &str) -> Result<String, BackendError> {
        Ok(self.0.clone())
    }
}

/// Managed identity via the Azure Instance Metadata Service.
///
/// Covers Azure VMs and scale sets. Azure Arc and App Service use a different local
/// endpoint and are not supported yet.
pub struct ImdsToken {
    agent: ureq::Agent,
    endpoint: String,
    client_id: Option<String>,
    cache: Mutex<HashMap<String, (String, SystemTime)>>,
}

#[derive(Deserialize)]
struct ImdsResponse {
    access_token: String,
    expires_on: Option<serde_json::Value>,
    expires_in: Option<serde_json::Value>,
}

/// IMDS reports numbers as strings; accept either.
fn as_secs(v: &serde_json::Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.parse().ok())
}

impl ImdsToken {
    pub fn new(agent: ureq::Agent, client_id: Option<String>) -> Self {
        Self::with_endpoint(agent, IMDS_ENDPOINT.to_string(), client_id)
    }

    pub fn with_endpoint(agent: ureq::Agent, endpoint: String, client_id: Option<String>) -> Self {
        Self {
            agent,
            endpoint,
            client_id,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn fetch(&self, resource: &str) -> Result<(String, SystemTime), BackendError> {
        let mut req = self
            .agent
            .get(&self.endpoint)
            .header("Metadata", "true")
            .query("api-version", IMDS_API_VERSION)
            .query("resource", resource);
        if let Some(id) = &self.client_id {
            req = req.query("client_id", id);
        }
        let mut resp = req
            .call()
            .map_err(|e| unavailable(format!("managed identity endpoint unreachable: {e}")))?;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| unavailable(format!("reading managed identity response: {e}")))?;
        if status != 200 {
            return Err(unavailable(format!(
                "managed identity token request failed ({status}): {}",
                snippet(&body)
            )));
        }
        let r: ImdsResponse = serde_json::from_str(&body)
            .map_err(|e| unavailable(format!("bad managed identity response: {e}")))?;
        let now = SystemTime::now();
        let expiry = if let Some(on) = r.expires_on.as_ref().and_then(as_secs) {
            UNIX_EPOCH + Duration::from_secs(on)
        } else if let Some(secs) = r.expires_in.as_ref().and_then(as_secs) {
            now + Duration::from_secs(secs)
        } else {
            return Err(unavailable("managed identity response has no expiry"));
        };
        Ok((r.access_token, expiry))
    }
}

impl TokenSource for ImdsToken {
    fn token(&self, resource: &str) -> Result<String, BackendError> {
        // Holding the lock across the fetch is deliberate: concurrent signers share one
        // refresh instead of stampeding the metadata service.
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((tok, exp)) = cache.get(resource) {
            if exp
                .duration_since(SystemTime::now())
                .is_ok_and(|left| left > TOKEN_REFRESH_MARGIN)
            {
                return Ok(tok.clone());
            }
        }
        let (tok, exp) = self.fetch(resource)?;
        cache.insert(resource.to_string(), (tok.clone(), exp));
        Ok(tok)
    }

    fn invalidate(&self) {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

// ---------------------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------------------

struct CachedKey {
    spki: Vec<u8>,
    /// Versioned key id; signing is pinned to it so we sign with the key we reported.
    kid: KeyRef,
    fetched: Instant,
}

pub struct KeyVaultBackend {
    agent: ureq::Agent,
    tokens: Box<dyn TokenSource>,
    allow_insecure: bool,
    retry_base: Duration,
    keys: Mutex<HashMap<String, std::sync::Arc<CachedKey>>>,
}

/// HTTP client for Key Vault and other HTTPS services.
///
/// - TLS through SChannel and the Windows certificate store, so enterprise roots and
///   TLS-inspection CAs work.
/// - Proxy from the standard `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` environment variables
///   (for a service such as CertSvc: system environment variables). WinHTTP proxy settings
///   are not used.
/// - No redirects: Key Vault never redirects, and following one could carry the bearer
///   token to another host.
pub fn build_agent() -> Result<ureq::Agent, BackendError> {
    Ok(agent_config(true))
}

/// HTTP client for the Instance Metadata Service. IMDS must be reached directly: it rejects
/// proxied requests, so proxy environment variables are ignored here.
pub fn build_imds_agent() -> Result<ureq::Agent, BackendError> {
    Ok(agent_config(false))
}

fn agent_config(use_env_proxy: bool) -> ureq::Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    let proxy = if use_env_proxy {
        ureq::Proxy::try_from_env()
    } else {
        None
    };
    ureq::Agent::config_builder()
        .tls_config(tls)
        .proxy(proxy)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(5)))
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .into()
}

enum Method<'a> {
    Get,
    Post(&'a str),
}

impl KeyVaultBackend {
    /// Production constructor: managed identity (system-assigned unless a client id is given).
    pub fn managed_identity(client_id: Option<String>) -> Result<Self, BackendError> {
        let agent = build_agent()?;
        let tokens = ImdsToken::new(build_imds_agent()?, client_id);
        Ok(Self::with_tokens(agent, Box::new(tokens)))
    }

    /// Production constructor from the configured authentication.
    pub fn from_auth(auth: &crate::config::Auth) -> Result<Self, BackendError> {
        use crate::config::Auth;
        match auth {
            Auth::ManagedIdentity { client_id } => Self::managed_identity(client_id.clone()),
            Auth::ServicePrincipal {
                tenant_id,
                client_id,
                certificate_thumbprint,
                client_secret_dpapi,
                authority_host,
            } => {
                #[cfg(not(windows))]
                {
                    let _ = (
                        tenant_id,
                        client_id,
                        certificate_thumbprint,
                        client_secret_dpapi,
                        authority_host,
                    );
                    Err(BackendError::Unavailable(
                        "auth: service principal credentials need Windows (certificate store / DPAPI)".into(),
                    ))
                }
                #[cfg(windows)]
                {
                    let credential = match (certificate_thumbprint, client_secret_dpapi) {
                    (Some(t), _) => crate::entra::Credential::Certificate(Box::new(
                        crate::entra::StoreCertificate::open(t)?,
                    )),
                    (None, Some(p)) => crate::entra::Credential::Secret(crate::entra::unprotect_secret(p)?),
                    (None, None) => {
                        return Err(BackendError::Unavailable(
                            "auth: a service principal needs certificate_thumbprint or client_secret_dpapi".into(),
                        ))
                    }
                };
                    let agent = build_agent()?;
                    let tokens = crate::entra::ClientCredentialToken::new(
                        agent.clone(),
                        authority_host.as_deref(),
                        tenant_id,
                        client_id,
                        credential,
                    );
                    Ok(Self::with_tokens(agent, Box::new(tokens)))
                }
            }
        }
    }

    pub fn with_tokens(agent: ureq::Agent, tokens: Box<dyn TokenSource>) -> Self {
        Self {
            agent,
            tokens,
            allow_insecure: false,
            retry_base: Duration::from_millis(250),
            keys: Mutex::new(HashMap::new()),
        }
    }

    /// Test hook: permit `http://127.0.0.1` URIs and shorten backoff.
    #[cfg(test)]
    fn for_tests(tokens: Box<dyn TokenSource>) -> Self {
        let mut b = Self::with_tokens(build_agent().unwrap(), tokens);
        b.allow_insecure = true;
        b.retry_base = Duration::from_millis(1);
        b
    }

    fn delay(&self, attempt: u32, retry_after: Option<&str>) -> Duration {
        match retry_after.and_then(|v| v.trim().parse::<u64>().ok()) {
            Some(s) => Duration::from_secs(s.min(10)),
            None => self.retry_base * 2u32.pow(attempt),
        }
    }

    /// Sends one authenticated request with refresh-on-401 and retry on throttling.
    fn send(&self, kr: &KeyRef, url: &str, method: &Method) -> Result<(u16, String), BackendError> {
        let resource = kr.token_resource();
        let mut refreshed = false;
        let mut attempt = 0;
        loop {
            let token = self.tokens.token(&resource).inspect_err(|e| {
                diag::emit(Event::new(
                    id::TOKEN_FAILURE,
                    "TokenFailure",
                    Level::Error,
                    format!(
                        "Could not get an access token for Key Vault ({}): {e}",
                        kr.host
                    ),
                ))
            })?;
            let auth = format!("Bearer {token}");
            let result = match method {
                Method::Get => self.agent.get(url).header("Authorization", &auth).call(),
                Method::Post(body) => self
                    .agent
                    .post(url)
                    .header("Authorization", &auth)
                    .header("Content-Type", "application/json")
                    .send(*body),
            };
            let mut resp = match result {
                Ok(r) => r,
                Err(e) => {
                    attempt += 1;
                    if attempt >= MAX_ATTEMPTS {
                        diag::emit(
                            Event::new(
                                id::KEYVAULT_UNAVAILABLE,
                                "KeyVaultUnavailable",
                                Level::Error,
                                format!(
                                    "Key Vault {} is unreachable after {attempt} attempts: {e}",
                                    kr.host
                                ),
                            )
                            .prop("vault", kr.host.clone()),
                        );
                        return Err(unavailable(format!("Key Vault request failed: {e}")));
                    }
                    std::thread::sleep(self.delay(attempt - 1, None));
                    continue;
                }
            };
            let status = resp.status().as_u16();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = resp
                .body_mut()
                .read_to_string()
                .map_err(|e| unavailable(format!("reading Key Vault response: {e}")))?;

            if status == 401 && !refreshed {
                refreshed = true;
                self.tokens.invalidate();
                continue;
            }
            if matches!(status, 429 | 500 | 502 | 503 | 504) {
                attempt += 1;
                if attempt < MAX_ATTEMPTS {
                    let wait = self.delay(attempt - 1, retry_after.as_deref());
                    let (eid, name, what) = if status == 429 {
                        (
                            id::KEYVAULT_THROTTLED,
                            "KeyVaultThrottled",
                            "is throttling requests",
                        )
                    } else {
                        (
                            id::KEYVAULT_UNAVAILABLE,
                            "KeyVaultUnavailable",
                            "returned a transient error",
                        )
                    };
                    diag::emit(
                        Event::new(
                            eid,
                            name,
                            Level::Warning,
                            format!("Key Vault {} {what} (HTTP {status}); retrying.", kr.host),
                        )
                        .prop("vault", kr.host.clone())
                        .prop("status", status.to_string())
                        .measure("attempt", attempt as f64)
                        .measure("retryDelayMs", wait.as_millis() as f64),
                    );
                    std::thread::sleep(wait);
                    continue;
                }
            }
            return Ok((status, body));
        }
    }

    /// Maps a non-2xx Key Vault response to a backend error.
    fn error_for(&self, status: u16, body: &str, uri: &str) -> BackendError {
        #[derive(Deserialize)]
        struct Wrapper {
            error: Detail,
        }
        #[derive(Deserialize)]
        struct Detail {
            code: Option<String>,
            message: Option<String>,
        }
        let detail = serde_json::from_str::<Wrapper>(body)
            .map(|w| {
                format!(
                    "{}: {}",
                    w.error.code.unwrap_or_default(),
                    w.error.message.unwrap_or_default()
                )
            })
            .unwrap_or_else(|_| snippet(body));
        let vault = uri
            .split_once("://")
            .and_then(|(_, r)| r.split('/').next())
            .unwrap_or("?")
            .to_string();
        let report = |eid: u16, name: &'static str, msg: String| {
            diag::emit(
                Event::new(eid, name, Level::Error, msg)
                    .prop("vault", vault.clone())
                    .prop("status", status.to_string()),
            )
        };
        match status {
            404 => {
                report(
                    id::KEY_NOT_FOUND,
                    "KeyNotFound",
                    format!("A configured key was not found in Key Vault {vault}. Check the key URI in config.json."),
                );
                BackendError::KeyNotFound(uri.to_string())
            }
            401 | 403 => {
                report(
                    id::KEYVAULT_ACCESS_DENIED,
                    "KeyVaultAccessDenied",
                    format!(
                        "Key Vault {vault} denied access (HTTP {status}). The server's managed identity needs \
                         'Key Vault Crypto User' on the key. {detail}"
                    ),
                );
                unavailable(format!(
                    "Key Vault denied access ({status}); the identity needs 'Key Vault Crypto User' \
                     on the key: {detail}"
                ))
            }
            400 => BackendError::Unsupported(format!("Key Vault rejected the request: {detail}")),
            _ => {
                report(
                    id::KEYVAULT_UNAVAILABLE,
                    "KeyVaultUnavailable",
                    format!("Key Vault {vault} returned HTTP {status}: {detail}"),
                );
                unavailable(format!("Key Vault returned {status}: {detail}"))
            }
        }
    }

    /// Public key (and pinned key id) for a configured URI, cached.
    fn resolve(&self, uri: &str) -> Result<std::sync::Arc<CachedKey>, BackendError> {
        if let Some(c) = self.keys.lock().unwrap_or_else(|e| e.into_inner()).get(uri) {
            if c.fetched.elapsed() < KEY_CACHE_TTL {
                return Ok(c.clone());
            }
        }
        let kr = KeyRef::parse(uri, self.allow_insecure)?;
        let url = format!("{}?api-version={API_VERSION}", kr.base);
        let (status, body) = self.send(&kr, &url, &Method::Get)?;
        if status != 200 {
            return Err(self.error_for(status, &body, uri));
        }
        let (spki, kid) = parse_key_bundle(&body)?;
        // Never follow a key id to another host: the bearer token goes wherever we POST.
        let kid = KeyRef::parse(&kid, self.allow_insecure)?;
        if kid.host != kr.host {
            return Err(unavailable(format!(
                "Key Vault returned a key id on a different host ({}), refusing to use it",
                kid.host
            )));
        }
        let cached = std::sync::Arc::new(CachedKey {
            spki,
            kid,
            fetched: Instant::now(),
        });
        self.keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(uri.to_string(), cached.clone());
        Ok(cached)
    }
}

/// JWS algorithm name Key Vault expects for a signature scheme.
pub fn jws_alg(scheme: SigScheme) -> &'static str {
    match scheme {
        SigScheme::RsaPkcs1(HashAlg::Sha256) => "RS256",
        SigScheme::RsaPkcs1(HashAlg::Sha384) => "RS384",
        SigScheme::RsaPkcs1(HashAlg::Sha512) => "RS512",
        SigScheme::Ecdsa(HashAlg::Sha256) => "ES256",
        SigScheme::Ecdsa(HashAlg::Sha384) => "ES384",
        SigScheme::Ecdsa(HashAlg::Sha512) => "ES512",
    }
}

#[derive(Deserialize)]
struct KeyBundle {
    key: Jwk,
}

#[derive(Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    #[serde(default)]
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

/// Parses a Key Vault key bundle into (SubjectPublicKeyInfo DER, versioned key id).
fn parse_key_bundle(body: &str) -> Result<(Vec<u8>, String), BackendError> {
    let bundle: KeyBundle = serde_json::from_str(body)
        .map_err(|e| unavailable(format!("unexpected Key Vault key response: {e}")))?;
    let k = bundle.key;
    if let Some(ops) = &k.key_ops {
        if !ops.iter().any(|o| o == "sign") {
            return Err(BackendError::Unsupported(format!(
                "key {} does not allow the 'sign' operation (key_ops: {ops:?})",
                k.kid
            )));
        }
    }
    let field = |v: &Option<String>, name: &str| {
        v.as_deref()
            .ok_or_else(|| unavailable(format!("key response is missing '{name}'")))
            .and_then(unb64)
    };
    let spki = match k.kty.as_str() {
        "RSA" | "RSA-HSM" => der::rsa_spki(&field(&k.n, "n")?, &field(&k.e, "e")?),
        "EC" | "EC-HSM" => {
            let curve = match k.crv.as_deref() {
                Some("P-256") => Curve::P256,
                Some("P-384") => Curve::P384,
                Some("P-521") => Curve::P521,
                other => {
                    return Err(BackendError::Unsupported(format!("EC curve {other:?}")));
                }
            };
            der::ec_spki(curve, &field(&k.x, "x")?, &field(&k.y, "y")?)
                .map_err(|e| unavailable(e.to_string()))?
        }
        other => return Err(BackendError::Unsupported(format!("key type {other}"))),
    };
    Ok((spki, k.kid))
}

impl SignBackend for KeyVaultBackend {
    fn public_key_spki(&self, key_uri: &str) -> Result<Vec<u8>, BackendError> {
        Ok(self.resolve(key_uri)?.spki.clone())
    }

    fn sign_digest(
        &self,
        key_uri: &str,
        scheme: SigScheme,
        digest: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let key = self.resolve(key_uri)?;
        let url = format!("{}/sign?api-version={API_VERSION}", key.kid.base);
        let body = serde_json::json!({ "alg": jws_alg(scheme), "value": b64(digest) }).to_string();
        let (status, resp) = self.send(&key.kid, &url, &Method::Post(&body))?;
        if status != 200 {
            return Err(self.error_for(status, &resp, key_uri));
        }
        #[derive(Deserialize)]
        struct Signed {
            value: String,
        }
        let signed: Signed = serde_json::from_str(&resp)
            .map_err(|e| unavailable(format!("unexpected Key Vault sign response: {e}")))?;
        unb64(&signed.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{json, Mock, Resp};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    const RSA: &[u8] = include_bytes!("../tests/fixtures/rsa2048.spki.der");
    const P256: &[u8] = include_bytes!("../tests/fixtures/p256.spki.der");

    fn jwk_rsa(kid: &str) -> String {
        let der::PublicKey::Rsa { modulus, exponent } = der::parse_spki(RSA).unwrap() else {
            panic!()
        };
        serde_json::json!({"key": {"kid": kid, "kty": "RSA", "key_ops": ["sign", "verify"],
            "n": b64(&modulus), "e": b64(&exponent)}})
        .to_string()
    }

    fn jwk_ec(kid: &str) -> String {
        let der::PublicKey::Ec { x, y, .. } = der::parse_spki(P256).unwrap() else {
            panic!()
        };
        serde_json::json!({"key": {"kid": kid, "kty": "EC-HSM", "crv": "P-256",
            "x": b64(&x), "y": b64(&y)}})
        .to_string()
    }

    fn backend() -> KeyVaultBackend {
        KeyVaultBackend::for_tests(Box::new(StaticToken("tok".into())))
    }

    /// Counts token fetches and invalidations.
    #[derive(Default)]
    struct CountingToken {
        fetched: AtomicU32,
        invalidated: AtomicU32,
    }

    impl TokenSource for Arc<CountingToken> {
        fn token(&self, _: &str) -> Result<String, BackendError> {
            let n = self.fetched.fetch_add(1, Ordering::SeqCst);
            Ok(format!("tok{n}"))
        }
        fn invalidate(&self) {
            self.invalidated.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn key_ref_validation() {
        let ok = |u: &str| KeyRef::parse(u, false);
        assert!(ok("https://v.vault.azure.net/keys/ca").is_ok());
        assert!(ok("https://v.vault.azure.net/keys/ca/0123abcd/").is_ok());
        for bad in [
            "http://v.vault.azure.net/keys/ca",
            "https://v.vault.azure.net/keys",
            "https://v.vault.azure.net/secrets/ca",
            "https://v.vault.azure.net/keys/ca/v/extra",
            "https://v.vault.azure.net/keys/../ca",
            "https://v.vault.azure.net/keys/ca?x=1",
            "https://user@v.vault.azure.net/keys/ca",
            "https:///keys/ca",
            "v.vault.azure.net/keys/ca",
        ] {
            assert!(ok(bad).is_err(), "{bad} should be rejected");
        }
        // Plain http is only ever allowed to loopback, and only when explicitly enabled.
        assert!(KeyRef::parse("http://127.0.0.1:99/keys/ca", false).is_err());
        assert!(KeyRef::parse("http://evil.example:99/keys/ca", true).is_err());
        assert!(KeyRef::parse("http://127.0.0.1:99/keys/ca", true).is_ok());
    }

    #[test]
    fn token_resource_from_host() {
        let r = |u: &str| KeyRef::parse(u, false).unwrap().token_resource();
        assert_eq!(
            r("https://a.vault.azure.net/keys/k"),
            "https://vault.azure.net"
        );
        assert_eq!(
            r("https://a.managedhsm.azure.net/keys/k"),
            "https://managedhsm.azure.net"
        );
        assert_eq!(
            r("https://a.vault.usgovcloudapi.net/keys/k"),
            "https://vault.usgovcloudapi.net"
        );
    }

    #[test]
    fn jws_algorithms() {
        assert_eq!(jws_alg(SigScheme::RsaPkcs1(HashAlg::Sha256)), "RS256");
        assert_eq!(jws_alg(SigScheme::RsaPkcs1(HashAlg::Sha512)), "RS512");
        assert_eq!(jws_alg(SigScheme::Ecdsa(HashAlg::Sha384)), "ES384");
    }

    #[test]
    fn fetches_rsa_public_key_with_bearer_token() {
        let m = Mock::start(|base, _| json(200, jwk_rsa(&format!("{base}/keys/ca/v1"))));
        let spki = backend()
            .public_key_spki(&format!("{}/keys/ca/v1", m.base))
            .unwrap();
        assert_eq!(spki, RSA);
        let r = &m.requests()[0];
        assert_eq!(r.method, "GET");
        assert_eq!(r.target, "/keys/ca/v1?api-version=7.4");
        assert_eq!(r.headers["authorization"], "Bearer tok");
    }

    #[test]
    fn fetches_ec_public_key() {
        let m = Mock::start(|base, _| json(200, jwk_ec(&format!("{base}/keys/ec/v1"))));
        let spki = backend()
            .public_key_spki(&format!("{}/keys/ec/v1", m.base))
            .unwrap();
        assert_eq!(spki, P256);
    }

    #[test]
    fn signing_is_pinned_to_the_version_seen_when_the_key_was_fetched() {
        let sig = vec![0x5A; 256];
        let sig_b64 = b64(&sig);
        let m = Mock::start(move |base, req| {
            if req.method == "GET" {
                // Unversioned request; Key Vault answers with the current version.
                json(200, jwk_rsa(&format!("{base}/keys/ca/ver42")))
            } else {
                json(
                    200,
                    serde_json::json!({"kid": "x", "value": sig_b64}).to_string(),
                )
            }
        });
        let b = backend();
        let digest = [9u8; 32];
        let out = b
            .sign_digest(
                &format!("{}/keys/ca", m.base),
                SigScheme::RsaPkcs1(HashAlg::Sha256),
                &digest,
            )
            .unwrap();
        assert_eq!(out, sig);
        let reqs = m.requests();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[1].method, "POST");
        assert_eq!(reqs[1].target, "/keys/ca/ver42/sign?api-version=7.4");
        assert_eq!(reqs[1].headers["content-type"], "application/json");
        let body: serde_json::Value = serde_json::from_str(&reqs[1].body).unwrap();
        assert_eq!(body["alg"], "RS256");
        assert_eq!(body["value"], b64(&digest));
    }

    #[test]
    fn public_key_is_cached() {
        let m = Mock::start(|base, _| json(200, jwk_rsa(&format!("{base}/keys/ca/v1"))));
        let b = backend();
        let uri = format!("{}/keys/ca/v1", m.base);
        b.public_key_spki(&uri).unwrap();
        b.public_key_spki(&uri).unwrap();
        assert_eq!(m.requests().len(), 1);
    }

    #[test]
    fn maps_error_statuses() {
        let status = |code: u16, body: &'static str| {
            let m = Mock::start(move |_, _| json(code, body));
            backend()
                .public_key_spki(&format!("{}/keys/ca/v1", m.base))
                .unwrap_err()
        };
        assert!(matches!(status(404, "{}"), BackendError::KeyNotFound(_)));
        let BackendError::Unavailable(msg) = status(
            403,
            r#"{"error":{"code":"Forbidden","message":"Caller is not authorized"}}"#,
        ) else {
            panic!()
        };
        assert!(
            msg.contains("Forbidden") && msg.contains("Crypto User"),
            "{msg}"
        );
        let BackendError::Unsupported(msg) = status(
            400,
            r#"{"error":{"code":"BadParameter","message":"Unsupported algorithm"}}"#,
        ) else {
            panic!()
        };
        assert!(msg.contains("Unsupported algorithm"), "{msg}");
    }

    /// Runs `f` and returns the events it emitted on this thread.
    fn with_events<T>(f: impl FnOnce() -> T) -> (T, Vec<diag::Event>) {
        use crate::diag::testing::Collect;
        let sink = Arc::new(Collect::default());
        let out = diag::with_local_sinks(vec![sink.clone()], f);
        (out, sink.events())
    }

    #[test]
    fn reports_throttling_denied_access_and_missing_keys_as_events() {
        // 429 then success: one warning with the vault and retry details, and no key name.
        let n = Arc::new(AtomicU32::new(0));
        let n2 = n.clone();
        let m = Mock::start(move |base, _| {
            if n2.fetch_add(1, Ordering::SeqCst) == 0 {
                Resp {
                    status: 429,
                    headers: vec![("Retry-After", "0".into())],
                    body: "{}".into(),
                }
            } else {
                json(200, jwk_rsa(&format!("{base}/keys/ca/v1")))
            }
        });
        let (_, ev) = with_events(|| {
            backend().public_key_spki(&format!("{}/keys/secret-ca-name/v1", m.base))
        });
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(
            (ev[0].id, ev[0].level),
            (id::KEYVAULT_THROTTLED, Level::Warning)
        );
        assert!(ev[0]
            .props
            .iter()
            .any(|(k, v)| *k == "status" && v == "429"));
        assert!(
            !ev[0].text().contains("secret-ca-name"),
            "events must not leak key names: {}",
            ev[0].text()
        );

        let m = Mock::start(|_, _| json(403, r#"{"error":{"code":"Forbidden","message":"nope"}}"#));
        let (_, ev) = with_events(|| {
            backend().public_key_spki(&format!("{}/keys/secret-ca-name/v1", m.base))
        });
        assert_eq!(
            (ev[0].id, ev[0].level),
            (id::KEYVAULT_ACCESS_DENIED, Level::Error)
        );
        assert!(ev[0].message.contains("Key Vault Crypto User"));
        assert!(!ev[0].text().contains("secret-ca-name"));

        let m = Mock::start(|_, _| json(404, "{}"));
        let (_, ev) = with_events(|| {
            backend().public_key_spki(&format!("{}/keys/secret-ca-name/v1", m.base))
        });
        assert_eq!(ev[0].id, id::KEY_NOT_FOUND);
        assert!(!ev[0].text().contains("secret-ca-name"));
    }

    #[test]
    fn reports_an_outage_after_the_last_retry_and_token_failures() {
        let m = Mock::start(|_, _| json(503, "{}"));
        let (_, ev) = with_events(|| backend().public_key_spki(&format!("{}/keys/ca/v1", m.base)));
        // Warnings for each retry, then one error when it gives up.
        let warnings = ev.iter().filter(|e| e.level == Level::Warning).count();
        assert_eq!(warnings, (MAX_ATTEMPTS - 1) as usize, "{ev:?}");
        assert_eq!(ev.last().unwrap().id, id::KEYVAULT_UNAVAILABLE);
        assert_eq!(ev.last().unwrap().level, Level::Error);

        struct NoToken;
        impl TokenSource for NoToken {
            fn token(&self, _: &str) -> Result<String, BackendError> {
                Err(BackendError::Unavailable("no identity".into()))
            }
        }
        let b = KeyVaultBackend::for_tests(Box::new(NoToken));
        let (_, ev) = with_events(|| b.public_key_spki("http://127.0.0.1:9/keys/ca/v1"));
        assert_eq!(ev[0].id, id::TOKEN_FAILURE);
    }

    #[test]
    fn retries_throttling_then_succeeds() {
        let n = Arc::new(AtomicU32::new(0));
        let n2 = n.clone();
        let m = Mock::start(move |base, _| {
            if n2.fetch_add(1, Ordering::SeqCst) == 0 {
                Resp {
                    status: 429,
                    headers: vec![("Retry-After", "0".into())],
                    body: "{}".into(),
                }
            } else {
                json(200, jwk_rsa(&format!("{base}/keys/ca/v1")))
            }
        });
        assert!(backend()
            .public_key_spki(&format!("{}/keys/ca/v1", m.base))
            .is_ok());
        assert_eq!(m.requests().len(), 2);
    }

    #[test]
    fn gives_up_after_max_attempts() {
        let m = Mock::start(|_, _| json(503, "{}"));
        let e = backend()
            .public_key_spki(&format!("{}/keys/ca/v1", m.base))
            .unwrap_err();
        assert!(matches!(e, BackendError::Unavailable(_)));
        assert_eq!(m.requests().len(), MAX_ATTEMPTS as usize);
    }

    #[test]
    fn refreshes_token_once_on_401() {
        let n = Arc::new(AtomicU32::new(0));
        let n2 = n.clone();
        let m = Mock::start(move |base, _| {
            if n2.fetch_add(1, Ordering::SeqCst) == 0 {
                json(401, "{}")
            } else {
                json(200, jwk_rsa(&format!("{base}/keys/ca/v1")))
            }
        });
        let tokens = Arc::new(CountingToken::default());
        let b = KeyVaultBackend::for_tests(Box::new(tokens.clone()));
        assert!(b.public_key_spki(&format!("{}/keys/ca/v1", m.base)).is_ok());
        assert_eq!(tokens.invalidated.load(Ordering::SeqCst), 1);
        assert_eq!(m.requests()[0].headers["authorization"], "Bearer tok0");
        assert_eq!(m.requests()[1].headers["authorization"], "Bearer tok1");
    }

    #[test]
    fn persistent_401_does_not_loop() {
        let m = Mock::start(|_, _| json(401, "{}"));
        let e = backend()
            .public_key_spki(&format!("{}/keys/ca/v1", m.base))
            .unwrap_err();
        assert!(matches!(e, BackendError::Unavailable(_)));
        assert_eq!(m.requests().len(), 2); // original + one retry with a fresh token
    }

    #[test]
    fn refuses_key_id_on_another_host() {
        let m = Mock::start(|_, _| json(200, jwk_rsa("http://127.0.0.1:1/keys/ca/v1")));
        let e = backend()
            .public_key_spki(&format!("{}/keys/ca/v1", m.base))
            .unwrap_err();
        assert!(e.to_string().contains("different host"), "{e}");
    }

    #[test]
    fn rejects_unusable_keys() {
        let sign_less = |base: &str| {
            serde_json::json!({"key": {"kid": format!("{base}/keys/ca/v1"), "kty": "RSA",
                "key_ops": ["verify"], "n": "AQAB", "e": "AQAB"}})
            .to_string()
        };
        let m = Mock::start(move |base, _| json(200, sign_less(base)));
        let e = backend()
            .public_key_spki(&format!("{}/keys/ca/v1", m.base))
            .unwrap_err();
        assert!(matches!(e, BackendError::Unsupported(_)), "{e}");

        let m = Mock::start(|base, _| {
            json(
                200,
                format!(r#"{{"key":{{"kid":"{base}/keys/ca/v1","kty":"oct-HSM"}}}}"#),
            )
        });
        let e = backend()
            .public_key_spki(&format!("{}/keys/ca/v1", m.base))
            .unwrap_err();
        assert!(matches!(e, BackendError::Unsupported(_)), "{e}");
    }

    fn imds_mock(expires_in: u64) -> Mock {
        Mock::start(move |_, _| {
            let exp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + expires_in;
            json(
                200,
                format!(r#"{{"access_token":"abc","expires_on":"{exp}"}}"#),
            )
        })
    }

    #[test]
    fn imds_request_shape_and_caching() {
        let m = imds_mock(3600);
        let t = ImdsToken::with_endpoint(
            build_agent().unwrap(),
            format!("{}/metadata/identity/oauth2/token", m.base),
            Some("cid-123".into()),
        );
        assert_eq!(t.token("https://vault.azure.net").unwrap(), "abc");
        assert_eq!(t.token("https://vault.azure.net").unwrap(), "abc");
        assert_eq!(
            m.requests().len(),
            1,
            "second call must come from the cache"
        );
        let r = &m.requests()[0];
        assert_eq!(r.headers["metadata"], "true");
        assert!(r.target.contains("api-version=2018-02-01"), "{}", r.target);
        assert!(r.target.contains("client_id=cid-123"), "{}", r.target);
        assert!(r.target.contains("resource=https"), "{}", r.target);
        // A different audience is a separate token.
        t.token("https://managedhsm.azure.net").unwrap();
        assert_eq!(m.requests().len(), 2);
        // Invalidation forces a refetch.
        t.invalidate();
        t.token("https://vault.azure.net").unwrap();
        assert_eq!(m.requests().len(), 3);
    }

    #[test]
    fn imds_refreshes_tokens_close_to_expiry() {
        let m = imds_mock(60); // inside the refresh margin: never served from cache
        let t = ImdsToken::with_endpoint(build_agent().unwrap(), format!("{}/t", m.base), None);
        t.token("r").unwrap();
        t.token("r").unwrap();
        assert_eq!(m.requests().len(), 2);
        assert!(!m.requests()[0].target.contains("client_id"));
    }

    #[test]
    fn imds_errors_are_descriptive() {
        let m = Mock::start(|_, _| json(400, r#"{"error":"invalid_request"}"#));
        let t = ImdsToken::with_endpoint(build_agent().unwrap(), format!("{}/t", m.base), None);
        let e = t.token("r").unwrap_err();
        assert!(
            e.to_string().contains("400") && e.to_string().contains("invalid_request"),
            "{e}"
        );
        // Nothing listening at all.
        let t =
            ImdsToken::with_endpoint(build_agent().unwrap(), "http://127.0.0.1:1/t".into(), None);
        assert!(t
            .token("r")
            .unwrap_err()
            .to_string()
            .contains("unreachable"));
    }

    #[test]
    fn base64url_decoding_is_lenient_about_padding() {
        assert_eq!(unb64("AQAB").unwrap(), [1, 0, 1]);
        assert_eq!(unb64("AQA=").unwrap(), [1, 0]);
        assert!(unb64("not valid!").is_err());
    }
}
