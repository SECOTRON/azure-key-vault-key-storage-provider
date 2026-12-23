//! Azure Key Vault / Managed HSM REST backend.
//!
//! Data-plane calls: `GET {kid}` for the public key and its `key_ops`, `POST {kid}/sign` for
//! signatures over a pre-computed digest, `POST {kid}/decrypt` for RSA decryption, and for
//! keys the provider creates (`create` in config.json) `GET`, `POST .../create` and `DELETE`
//! by name. The private key never leaves Key Vault.
//! Authentication is a managed identity token (Azure Instance Metadata Service, or the Azure
//! Arc agent: `arc`) or a service principal (`entra`).

use crate::backend::{
    BackendError, Deadline, DecryptScheme, HashAlg, KeyUsage, NamedKey, NewKeySpec, SigScheme,
    SignBackend, OPERATION_BUDGET,
};
use crate::der::{self, Curve};
use crate::diag::{self, id, Event, Level};
use crate::token_cache::TokenCache;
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
/// Public keys are re-read this often (by their pinned version) so a disabled or deleted key
/// is noticed; signing always uses the version pinned when the key was first resolved.
const KEY_CACHE_TTL: Duration = Duration::from_secs(300);
/// Upper bound for one HTTP request; the operation's deadline can make it shorter.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// Tokens are refreshed this long before they expire.
pub(crate) const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(300);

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

/// A validated `https://<vault host>/keys/<name>[/<version>]` URI on a Key Vault or Managed
/// HSM host of one of the Azure clouds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRef {
    /// `host[:port]`; a port only ever appears on loopback test URIs.
    authority: String,
    /// OAuth resource (audience) for the host, from the allowlist.
    resource: &'static str,
    /// URI without a trailing slash, query or fragment.
    pub base: String,
    /// Key version, if the URI names one.
    pub version: Option<String>,
}

impl KeyRef {
    pub fn parse(uri: &str, allow_insecure: bool) -> Result<Self, BackendError> {
        let bad = |why: &str| unavailable(format!("invalid Key Vault key URI {uri:?}: {why}"));
        let u = crate::url::parse(uri).map_err(|e| bad(&e))?;
        let test_host = allow_insecure && u.is_loopback();
        let resource = match (u.scheme, crate::url::vault_resource(u.host)) {
            ("https", Some(r)) if u.port.is_none() => r,
            (_, _) if test_host => "https://vault.azure.net",
            ("https", Some(_)) => return Err(bad("must not name a port")),
            ("https", None) => {
                return Err(bad(
                    "host must be <name>.vault.azure.net or <name>.managedhsm.azure.net (or a sovereign cloud equivalent)",
                ))
            }
            _ => return Err(bad("must be https")),
        };
        let path = u
            .rest
            .strip_prefix('/')
            .ok_or_else(|| bad("path must be /keys/<name>[/<version>]"))?;
        if path.contains(['?', '#']) {
            return Err(bad("must not contain a query or fragment"));
        }
        let segs: Vec<&str> = path.trim_end_matches('/').split('/').collect();
        let valid_seg = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        };
        let version = match segs.as_slice() {
            ["keys", name] if valid_seg(name) => None,
            ["keys", name, version] if valid_seg(name) && valid_seg(version) => {
                Some(version.to_string())
            }
            _ => return Err(bad("path must be /keys/<name>[/<version>]")),
        };
        let authority = u.authority().to_ascii_lowercase();
        Ok(Self {
            base: format!("{}://{authority}/{}", u.scheme, segs.join("/")),
            authority,
            resource,
            version,
        })
    }

    /// OAuth audience for this host, from the fixed suffix table (never derived from the
    /// host itself).
    pub fn token_resource(&self) -> &'static str {
        self.resource
    }

    /// `host[:port]`, for events and same-origin checks.
    pub fn host(&self) -> &str {
        &self.authority
    }
}

// ---------------------------------------------------------------------------------------
// Token sources
// ---------------------------------------------------------------------------------------

pub trait TokenSource: Send + Sync {
    /// A bearer token for `resource`, obtained before `deadline`.
    fn token(&self, resource: &str, deadline: Deadline) -> Result<String, BackendError>;
    /// Drop cached tokens after the service rejected one.
    fn invalidate(&self) {}
}

/// Fixed token, for tests and local development.
pub struct StaticToken(pub String);

impl TokenSource for StaticToken {
    fn token(&self, _: &str, _: Deadline) -> Result<String, BackendError> {
        Ok(self.0.clone())
    }
}

/// Managed identity via the Azure Instance Metadata Service.
///
/// Covers Azure VMs and scale sets. Azure Arc-enabled servers use [`crate::arc::ArcToken`];
/// App Service is not supported.
pub struct ImdsToken {
    agent: ureq::Agent,
    endpoint: String,
    client_id: Option<String>,
    cache: TokenCache,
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
            cache: TokenCache::new(TOKEN_REFRESH_MARGIN),
        }
    }

    fn fetch(
        &self,
        resource: &str,
        time_left: Duration,
    ) -> Result<(String, SystemTime), BackendError> {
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
            .config()
            .timeout_global(Some(time_left.min(REQUEST_TIMEOUT)))
            .build()
            .call()
            .map_err(|e| unavailable(format!("managed identity endpoint unreachable: {e}")))?;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| unavailable(format!("reading managed identity response: {e}")))?;
        token_response(status, &body)
    }
}

/// A managed identity token endpoint's answer (Azure VM IMDS or the Azure Arc agent): the
/// access token and when it expires.
pub(crate) fn token_response(
    status: u16,
    body: &str,
) -> Result<(String, SystemTime), BackendError> {
    if status != 200 {
        return Err(unavailable(format!(
            "managed identity token request failed ({status}): {}",
            snippet(body)
        )));
    }
    let r: ImdsResponse = serde_json::from_str(body)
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

impl TokenSource for ImdsToken {
    fn token(&self, resource: &str, deadline: Deadline) -> Result<String, BackendError> {
        self.cache
            .get(resource, deadline, |left| self.fetch(resource, left))
    }

    fn invalidate(&self) {
        self.cache.clear();
    }
}

// ---------------------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------------------

struct CachedKey {
    spki: Vec<u8>,
    usage: KeyUsage,
    /// Versioned key id, pinned for the life of the process: signing always uses it, so the
    /// provider signs with the key it reported, even if a new version appears in Key Vault.
    kid: KeyRef,
    fetched: Instant,
}

pub struct KeyVaultBackend {
    agent: ureq::Agent,
    tokens: Box<dyn TokenSource>,
    allow_insecure: bool,
    retry_base: Duration,
    /// Total time one CNG operation may take (see [`OPERATION_BUDGET`]).
    budget: Duration,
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
        .timeout_global(Some(REQUEST_TIMEOUT))
        .build()
        .into()
}

enum Method<'a> {
    Get,
    Post(&'a str),
    Delete,
}

impl KeyVaultBackend {
    /// Production constructor: managed identity (system-assigned unless a client id is given).
    /// `source` picks the Azure VM metadata service or the Azure Arc agent; `auto` uses Arc
    /// when the Arc agent's machine environment is present, else the VM metadata service.
    pub fn managed_identity(
        client_id: Option<String>,
        source: crate::config::IdentitySource,
    ) -> Result<Self, BackendError> {
        use crate::config::IdentitySource;
        let arc_endpoint = match source {
            IdentitySource::Imds => None,
            IdentitySource::Arc => Some(crate::arc::machine_endpoint()?.ok_or_else(|| {
                unavailable(
                    "auth: source \"arc\" but the Azure Arc agent is not installed \
                     (no machine environment variable IDENTITY_ENDPOINT)",
                )
            })?),
            IdentitySource::Auto => crate::arc::machine_endpoint()?,
        };
        let agent = build_agent()?;
        let tokens: Box<dyn TokenSource> = match arc_endpoint {
            None => Box::new(ImdsToken::new(build_imds_agent()?, client_id)),
            Some(_) if client_id.is_some() => {
                return Err(unavailable(
                    "auth: this server uses the Azure Arc agent, which only supports the \
                     system-assigned managed identity; remove client_id",
                ))
            }
            Some(endpoint) => Box::new(crate::arc::ArcToken::new(
                build_imds_agent()?,
                &endpoint,
                crate::arc::tokens_dir()?,
            )?),
        };
        Ok(Self::with_tokens(agent, tokens))
    }

    /// Production constructor from the configured (validated) authentication.
    pub fn from_auth(auth: &crate::config::Auth) -> Result<Self, BackendError> {
        use crate::config::Auth;
        match auth {
            Auth::ManagedIdentity { client_id, source } => {
                Self::managed_identity(client_id.clone(), *source)
            }
            Auth::ServicePrincipal {
                tenant_id,
                client_id,
                certificate_thumbprint,
                client_secret,
                authority_host,
            } => {
                #[cfg(not(windows))]
                {
                    let _ = (
                        tenant_id,
                        client_id,
                        certificate_thumbprint,
                        client_secret,
                        authority_host,
                    );
                    Err(BackendError::Unavailable(
                        "auth: service principal credentials need Windows (certificate store / LSA)".into(),
                    ))
                }
                #[cfg(windows)]
                {
                    use crate::config::SecretStore;
                    let credential = match (certificate_thumbprint, client_secret) {
                        (Some(t), _) => crate::entra::Credential::Certificate(Box::new(
                            crate::entra::StoreCertificate::open(t)?,
                        )),
                        (None, Some(SecretStore::Lsa)) => crate::entra::Credential::Secret(
                            crate::lsa::retrieve(client_id)
                                .map_err(|e| unavailable(format!("auth: {e}")))?,
                        ),
                        (None, None) => {
                            return Err(BackendError::Unavailable(
                                "auth: a service principal needs certificate_thumbprint or \"client_secret\": \"lsa\"".into(),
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
            budget: OPERATION_BUDGET,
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

    /// Reports that an operation is being given up and returns the error for it.
    fn give_up(&self, kr: &KeyRef, why: String) -> BackendError {
        diag::emit(
            Event::new(
                id::KEYVAULT_UNAVAILABLE,
                "KeyVaultUnavailable",
                Level::Error,
                format!("Key Vault {} {why}", kr.host()),
            )
            .prop("vault", kr.host().to_string()),
        );
        unavailable(format!("Key Vault request failed: {why}"))
    }

    /// Sends one authenticated request with refresh-on-401 and retry on throttling, all
    /// within `deadline`.
    fn send(
        &self,
        kr: &KeyRef,
        url: &str,
        method: &Method,
        deadline: Deadline,
    ) -> Result<(u16, String), BackendError> {
        let mut refreshed = false;
        let mut attempt = 0;
        loop {
            if deadline.expired() {
                return Err(self.give_up(
                    kr,
                    format!(
                        "did not answer within the {} s operation limit",
                        self.budget.as_secs()
                    ),
                ));
            }
            let token = self
                .tokens
                .token(kr.token_resource(), deadline)
                .inspect_err(|e| {
                    diag::emit(Event::new(
                        id::TOKEN_FAILURE,
                        "TokenFailure",
                        Level::Error,
                        format!(
                            "Could not get an access token for Key Vault ({}): {e}",
                            kr.host()
                        ),
                    ))
                })?;
            let auth = format!("Bearer {token}");
            let timeout = Some(deadline.remaining().min(REQUEST_TIMEOUT));
            let result = match method {
                Method::Get => self
                    .agent
                    .get(url)
                    .header("Authorization", &auth)
                    .config()
                    .timeout_global(timeout)
                    .build()
                    .call(),
                Method::Delete => self
                    .agent
                    .delete(url)
                    .header("Authorization", &auth)
                    .config()
                    .timeout_global(timeout)
                    .build()
                    .call(),
                Method::Post(body) => self
                    .agent
                    .post(url)
                    .header("Authorization", &auth)
                    .header("Content-Type", "application/json")
                    .config()
                    .timeout_global(timeout)
                    .build()
                    .send(*body),
            };
            let mut resp = match result {
                Ok(r) => r,
                Err(e) => {
                    attempt += 1;
                    let wait = self.delay(attempt - 1, None);
                    if attempt >= MAX_ATTEMPTS || wait >= deadline.remaining() {
                        return Err(self.give_up(
                            kr,
                            format!("is unreachable after {attempt} attempt(s): {e}"),
                        ));
                    }
                    std::thread::sleep(wait);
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
                let wait = self.delay(attempt - 1, retry_after.as_deref());
                if attempt < MAX_ATTEMPTS && wait < deadline.remaining() {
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
                            format!("Key Vault {} {what} (HTTP {status}); retrying.", kr.host()),
                        )
                        .prop("vault", kr.host().to_string())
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
                        "Key Vault {vault} denied access (HTTP {status}). The identity needs keys/read \
                         and keys/sign/action on the key (keys/decrypt/action to decrypt): 'Key Vault \
                         Crypto User', or the narrower 'CA Key Signer' custom role, or 'KSP Key \
                         Creator' for keys the provider creates (samples/roles). {detail}"
                    ),
                );
                unavailable(format!(
                    "Key Vault denied access ({status}); the identity needs 'Key Vault Crypto User', \
                     'CA Key Signer' or (for created keys) 'KSP Key Creator' on the key: {detail}"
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

    /// Public key and pinned key id for a configured URI.
    ///
    /// The first lookup pins the version Key Vault returns (for an unversioned URI: the
    /// current one, with a warning). Later refreshes re-read that same version, so a new key
    /// version never silently replaces the CA key within a process.
    fn resolve(
        &self,
        uri: &str,
        deadline: Deadline,
    ) -> Result<std::sync::Arc<CachedKey>, BackendError> {
        let previous = self
            .keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(uri)
            .cloned();
        if let Some(c) = &previous {
            if c.fetched.elapsed() < KEY_CACHE_TTL {
                return Ok(c.clone());
            }
        }
        let configured = KeyRef::parse(uri, self.allow_insecure)?;
        let kr = previous
            .as_ref()
            .map_or(configured.clone(), |c| c.kid.clone());
        let url = format!("{}?api-version={API_VERSION}", kr.base);
        let (status, body) = self.send(&kr, &url, &Method::Get, deadline)?;
        if status != 200 {
            return Err(self.error_for(status, &body, uri));
        }
        let (spki, kid, usage) = parse_key_bundle(&body)?;
        // Never follow a key id to another host: the bearer token goes wherever we POST.
        let kid = KeyRef::parse(&kid, self.allow_insecure)?;
        if kid.host() != kr.host() {
            return Err(unavailable(format!(
                "Key Vault returned a key id on a different host ({}), refusing to use it",
                kid.host()
            )));
        }
        let Some(version) = kid.version.clone() else {
            return Err(unavailable("Key Vault returned a key id without a version"));
        };
        if let Some(pinned) = kr.version.as_deref().filter(|v| *v != version) {
            return Err(unavailable(format!(
                "Key Vault returned version {version} for pinned version {pinned}, refusing to use it"
            )));
        }
        if previous.is_none() && configured.version.is_none() {
            let mut ev = Event::new(
                id::KEY_VERSION_NOT_PINNED,
                "KeyVersionNotPinned",
                Level::Warning,
                format!(
                    "A key in config.json has no version; version {version} (the current one) is \
                     used until the process restarts. Pin the version in config.json so a new key \
                     version in Key Vault cannot change the CA key."
                ),
            )
            .prop("vault", kr.host().to_string())
            .prop("version", version);
            if diag::audit_enabled() {
                ev = ev.prop("keyUri", diag::sanitize(uri));
            }
            diag::emit(ev);
        }
        let cached = std::sync::Arc::new(CachedKey {
            spki,
            usage,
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

/// JWE algorithm name Key Vault expects for an RSA decryption scheme.
pub fn jwe_alg(scheme: DecryptScheme) -> &'static str {
    match scheme {
        DecryptScheme::OaepSha1 => "RSA-OAEP",
        DecryptScheme::OaepSha256 => "RSA-OAEP-256",
        DecryptScheme::Pkcs1 => "RSA1_5",
    }
}

#[derive(Deserialize)]
struct KeyBundle {
    key: Jwk,
    #[serde(default)]
    tags: Option<HashMap<String, String>>,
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

/// Parses a Key Vault key bundle into (SubjectPublicKeyInfo DER, versioned key id, usage).
fn parse_key_bundle(body: &str) -> Result<(Vec<u8>, String, KeyUsage), BackendError> {
    parse_key_bundle_tags(body).map(|(spki, kid, _, usage)| (spki, kid, usage))
}

type Tags = HashMap<String, String>;

/// Like `parse_key_bundle`, with the key's tags.
fn parse_key_bundle_tags(body: &str) -> Result<(Vec<u8>, String, Tags, KeyUsage), BackendError> {
    let bundle: KeyBundle = serde_json::from_str(body)
        .map_err(|e| unavailable(format!("unexpected Key Vault key response: {e}")))?;
    let tags = bundle.tags.unwrap_or_default();
    let usage = KeyUsage::from_ops(bundle.key.key_ops.as_deref());
    let k = bundle.key;
    if let Some(ops) = &k.key_ops {
        if !ops.iter().any(|o| o == "sign" || o == "decrypt") {
            return Err(BackendError::Unsupported(format!(
                "key {} allows neither 'sign' nor 'decrypt' (key_ops: {ops:?})",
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
    Ok((spki, k.kid, tags, usage))
}

/// Key Vault key names: 1-127 of `[0-9a-zA-Z-]`.
pub fn is_key_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 127
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

impl KeyVaultBackend {
    /// `{vault}/keys/{name}` as a validated reference (same host allowlist as config keys).
    fn named(&self, vault: &str, name: &str) -> Result<KeyRef, BackendError> {
        if !is_key_name(name) {
            return Err(BackendError::Unsupported(format!(
                "{name:?} is not a Key Vault key name"
            )));
        }
        KeyRef::parse(
            &format!("{}/keys/{name}", vault.trim_end_matches('/')),
            self.allow_insecure,
        )
    }

    /// A returned key on the vault's own host, with a version.
    fn named_key(&self, kr: &KeyRef, body: &str) -> Result<NamedKey, BackendError> {
        let (spki, kid, tags, usage) = parse_key_bundle_tags(body)?;
        let parsed = KeyRef::parse(&kid, self.allow_insecure)?;
        if parsed.host() != kr.host() || parsed.version.is_none() {
            return Err(unavailable(format!(
                "Key Vault returned an unexpected key id {kid:?}, refusing to use it"
            )));
        }
        Ok(NamedKey {
            kid,
            spki,
            tags,
            usage,
        })
    }
}

impl SignBackend for KeyVaultBackend {
    fn public_key_spki(&self, key_uri: &str) -> Result<Vec<u8>, BackendError> {
        Ok(self
            .resolve(key_uri, Deadline::after(self.budget))?
            .spki
            .clone())
    }

    fn cached_public_key_spki(&self, key_uri: &str) -> Option<Vec<u8>> {
        self.keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key_uri)
            .map(|c| c.spki.clone())
    }

    fn sign_digest(
        &self,
        key_uri: &str,
        scheme: SigScheme,
        digest: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        // One deadline for the whole operation: key lookup, token, retries and the signature.
        let deadline = Deadline::after(self.budget);
        let key = self.resolve(key_uri, deadline)?;
        let url = format!("{}/sign?api-version={API_VERSION}", key.kid.base);
        let body = serde_json::json!({ "alg": jws_alg(scheme), "value": b64(digest) }).to_string();
        let (status, resp) = self.send(&key.kid, &url, &Method::Post(&body), deadline)?;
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

    fn key_usage(&self, key_uri: &str) -> KeyUsage {
        self.keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key_uri)
            .map_or(KeyUsage::SIGN, |c| c.usage)
    }

    fn decrypt(
        &self,
        key_uri: &str,
        scheme: DecryptScheme,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let deadline = Deadline::after(self.budget);
        let key = self.resolve(key_uri, deadline)?;
        let url = format!("{}/decrypt?api-version={API_VERSION}", key.kid.base);
        let body =
            serde_json::json!({ "alg": jwe_alg(scheme), "value": b64(ciphertext) }).to_string();
        let (status, resp) = self.send(&key.kid, &url, &Method::Post(&body), deadline)?;
        if status != 200 {
            return Err(self.error_for(status, &resp, key_uri));
        }
        #[derive(Deserialize)]
        struct Decrypted {
            value: String,
        }
        let d: Decrypted = serde_json::from_str(&resp)
            .map_err(|e| unavailable(format!("unexpected Key Vault decrypt response: {e}")))?;
        unb64(&d.value)
    }

    fn find_key(&self, vault: &str, name: &str) -> Result<Option<NamedKey>, BackendError> {
        let kr = self.named(vault, name)?;
        let url = format!("{}?api-version={API_VERSION}", kr.base);
        let (status, body) = self.send(&kr, &url, &Method::Get, Deadline::after(self.budget))?;
        match status {
            200 => self.named_key(&kr, &body).map(Some),
            // No such key: the normal case before creating one, so no "key not found" event.
            404 => Ok(None),
            _ => Err(self.error_for(status, &body, &kr.base)),
        }
    }

    fn create_key(
        &self,
        vault: &str,
        name: &str,
        spec: &NewKeySpec,
        tags: &[(String, String)],
    ) -> Result<NamedKey, BackendError> {
        let kr = self.named(vault, name)?;
        let url = format!("{}/create?api-version={API_VERSION}", kr.base);
        let mut body = serde_json::json!({
            "kty": spec.kty,
            "key_ops": spec.key_ops,
            "attributes": { "enabled": true },
            "tags": tags.iter().cloned().collect::<HashMap<_, _>>(),
        });
        if let Some(bits) = spec.key_size {
            body["key_size"] = bits.into();
        }
        if let Some(crv) = spec.crv {
            body["crv"] = crv.into();
        }
        let (status, resp) = self.send(
            &kr,
            &url,
            &Method::Post(&body.to_string()),
            Deadline::after(self.budget),
        )?;
        if status != 200 {
            return Err(self.error_for(status, &resp, &kr.base));
        }
        self.named_key(&kr, &resp)
    }

    fn delete_key(&self, kid: &str) -> Result<bool, BackendError> {
        let kr = KeyRef::parse(kid, self.allow_insecure)?;
        // DELETE {vault}/keys/{name}: the whole key, not one version.
        let base = match &kr.version {
            Some(v) => kr
                .base
                .strip_suffix(&format!("/{v}"))
                .unwrap_or(&kr.base)
                .to_string(),
            None => kr.base.clone(),
        };
        let url = format!("{base}?api-version={API_VERSION}");
        let (status, body) = self.send(&kr, &url, &Method::Delete, Deadline::after(self.budget))?;
        match status {
            // Gone already counts as deleted.
            200 | 404 => Ok(true),
            // Least privilege (no keys/delete): the caller keeps the key, no access-denied alarm.
            403 => Ok(false),
            _ => Err(self.error_for(status, &body, &base)),
        }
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

    fn soon() -> Deadline {
        Deadline::after(Duration::from_secs(10))
    }

    /// Counts token fetches and invalidations.
    #[derive(Default)]
    struct CountingToken {
        fetched: AtomicU32,
        invalidated: AtomicU32,
    }

    impl TokenSource for Arc<CountingToken> {
        fn token(&self, _: &str, _: Deadline) -> Result<String, BackendError> {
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
        let k = ok("https://V.vault.azure.net/keys/ca/0123abcd/").unwrap();
        assert_eq!(k.base, "https://v.vault.azure.net/keys/ca/0123abcd");
        assert_eq!(k.version.as_deref(), Some("0123abcd"));
        assert_eq!(
            ok("https://v.vault.azure.net/keys/ca").unwrap().version,
            None
        );
        assert!(ok("https://h.managedhsm.azure.net/keys/ca/1").is_ok());
        for bad in [
            "http://v.vault.azure.net/keys/ca",
            "https://v.vault.azure.net/keys",
            "https://v.vault.azure.net/secrets/ca",
            "https://v.vault.azure.net/keys/ca/v/extra",
            "https://v.vault.azure.net/keys/../ca",
            "https://v.vault.azure.net/keys/ca?x=1",
            "https://v.vault.azure.net/keys/ca#x",
            "https://user@v.vault.azure.net/keys/ca",
            "https://v.vault.azure.net:8443/keys/ca",
            "https:///keys/ca",
            "v.vault.azure.net/keys/ca",
            // Only Key Vault / Managed HSM hosts receive a Key Vault token.
            "https://evil.example/keys/ca",
            "https://v.vault.azure.net.evil.example/keys/ca",
            "https://a.b.vault.azure.net/keys/ca",
            "https://127.0.0.1/keys/ca",
        ] {
            assert!(ok(bad).is_err(), "{bad} should be rejected");
        }
        // Plain http is only ever allowed to loopback, and only when explicitly enabled.
        assert!(KeyRef::parse("http://127.0.0.1:99/keys/ca", false).is_err());
        assert!(KeyRef::parse("http://evil.example:99/keys/ca", true).is_err());
        assert!(KeyRef::parse("http://127.0.0.1.evil.example:99/keys/ca", true).is_err());
        assert!(KeyRef::parse("http://127.0.0.1:99/keys/ca", true).is_ok());
    }

    #[test]
    fn token_resource_comes_from_the_allowlist() {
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
        assert_eq!(
            r("https://a.vault.azure.cn/keys/k"),
            "https://vault.azure.cn"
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
    fn finds_keys_by_name_and_creates_sign_only_keys() {
        let m = Mock::start(|base, r| {
            if r.method == "GET" && r.target.starts_with("/keys/missing?") {
                return json(404, r#"{"error":{"code":"KeyNotFound","message":"nope"}}"#);
            }
            let mut b: serde_json::Value =
                serde_json::from_str(&jwk_rsa(&format!("{base}/keys/dnssec-x/v9"))).unwrap();
            b["tags"] = serde_json::json!({"cng-name": "{X}"});
            json(200, b.to_string())
        });
        let b = backend();
        let (events, missing) = {
            let (r, ev) = with_events(|| b.find_key(&m.base, "missing"));
            (ev, r)
        };
        assert_eq!(missing.unwrap(), None);
        assert!(events.is_empty(), "no KeyNotFound noise: {events:?}");
        let found = b
            .find_key(&format!("{}/", m.base), "dnssec-x")
            .unwrap()
            .unwrap();
        assert_eq!(found.kid, format!("{}/keys/dnssec-x/v9", m.base));
        assert_eq!(found.spki, RSA);
        assert_eq!(found.tags["cng-name"], "{X}");
        assert_eq!(found.usage, KeyUsage::SIGN, "from the bundle's key_ops");

        let spec = NewKeySpec {
            kty: "RSA-HSM",
            key_size: Some(2048),
            crv: None,
            key_ops: vec!["sign", "verify"],
        };
        let tags = vec![("cng-name".to_string(), "{X}".to_string())];
        let made = b.create_key(&m.base, "dnssec-x", &spec, &tags).unwrap();
        assert_eq!(made.kid, format!("{}/keys/dnssec-x/v9", m.base));
        let r = m.requests().pop().unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.target, "/keys/dnssec-x/create?api-version=7.4");
        let body: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(body["kty"], "RSA-HSM");
        assert_eq!(body["key_size"], 2048);
        assert_eq!(body["key_ops"], serde_json::json!(["sign", "verify"]));
        assert_eq!(body["tags"]["cng-name"], "{X}");
        assert!(body.get("crv").is_none());
        // Names Key Vault would reject never reach it.
        for bad in ["", "a_b", "{X}", &"a".repeat(128)] {
            assert!(b.find_key(&m.base, bad).is_err(), "{bad:?}");
            assert!(b.create_key(&m.base, bad, &spec, &tags).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn deletes_whole_keys_and_reports_missing_rights() {
        let m = Mock::start(|_, r| match r.target.as_str() {
            t if t.starts_with("/keys/denied?") => {
                json(403, r#"{"error":{"code":"Forbidden","message":"no"}}"#)
            }
            t if t.starts_with("/keys/gone?") => {
                json(404, r#"{"error":{"code":"KeyNotFound","message":"no"}}"#)
            }
            _ => json(200, "{}"),
        });
        let b = backend();
        assert!(b.delete_key(&format!("{}/keys/k/v1", m.base)).unwrap());
        let r = m.requests().pop().unwrap();
        assert_eq!(
            (r.method.as_str(), r.target.as_str()),
            ("DELETE", "/keys/k?api-version=7.4")
        );
        assert!(b.delete_key(&format!("{}/keys/gone/v1", m.base)).unwrap());
        let (denied, ev) = with_events(|| b.delete_key(&format!("{}/keys/denied/v1", m.base)));
        assert!(!denied.unwrap());
        assert!(ev.is_empty(), "no access-denied alarm: {ev:?}");
    }

    #[test]
    fn decrypts_through_key_vault_and_reads_key_ops() {
        let m = Mock::start(|base, r| {
            if r.method == "POST" {
                return json(
                    200,
                    format!(
                        r#"{{"kid":"{base}/keys/ca/v1","value":"{}"}}"#,
                        b64(b"secret")
                    ),
                );
            }
            let mut b: serde_json::Value =
                serde_json::from_str(&jwk_rsa(&format!("{base}/keys/ca/v1"))).unwrap();
            b["key"]["key_ops"] = serde_json::json!(["decrypt", "encrypt"]);
            json(200, b.to_string())
        });
        let b = backend();
        let uri = format!("{}/keys/ca/v1", m.base);
        // A decrypt-only key is usable (it used to be refused for lacking 'sign').
        assert_eq!(b.public_key_spki(&uri).unwrap(), RSA);
        assert_eq!(
            b.key_usage(&uri),
            KeyUsage {
                sign: false,
                decrypt: true
            }
        );
        assert_eq!(
            b.decrypt(&uri, DecryptScheme::OaepSha256, &[9; 256])
                .unwrap(),
            b"secret"
        );
        let r = m.requests().pop().unwrap();
        assert_eq!(r.target, "/keys/ca/v1/decrypt?api-version=7.4");
        let body: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(body["alg"], "RSA-OAEP-256");
        assert_eq!(body["value"], b64(&[9; 256]));
        assert_eq!(jwe_alg(DecryptScheme::OaepSha1), "RSA-OAEP");
        assert_eq!(jwe_alg(DecryptScheme::Pkcs1), "RSA1_5");
    }

    #[test]
    fn a_created_key_on_another_host_is_refused() {
        let m = Mock::start(|_, _| json(200, jwk_rsa("https://evil.vault.azure.net/keys/k/v1")));
        let spec = NewKeySpec {
            kty: "RSA",
            key_size: Some(2048),
            crv: None,
            key_ops: vec!["sign", "verify"],
        };
        assert!(backend().create_key(&m.base, "k", &spec, &[]).is_err());
        assert!(backend().find_key(&m.base, "k").is_err());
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
        assert!(ev[0].message.contains("keys/decrypt/action"));
        assert!(ev[0].message.contains("'KSP Key Creator'"));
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
            fn token(&self, _: &str, _: Deadline) -> Result<String, BackendError> {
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
        assert_eq!(t.token("https://vault.azure.net", soon()).unwrap(), "abc");
        assert_eq!(t.token("https://vault.azure.net", soon()).unwrap(), "abc");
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
        t.token("https://managedhsm.azure.net", soon()).unwrap();
        assert_eq!(m.requests().len(), 2);
        // Invalidation forces a refetch.
        t.invalidate();
        t.token("https://vault.azure.net", soon()).unwrap();
        assert_eq!(m.requests().len(), 3);
    }

    #[test]
    fn imds_refreshes_tokens_close_to_expiry() {
        let m = imds_mock(60); // inside the refresh margin: never served from cache
        let t = ImdsToken::with_endpoint(build_agent().unwrap(), format!("{}/t", m.base), None);
        t.token("r", soon()).unwrap();
        t.token("r", soon()).unwrap();
        assert_eq!(m.requests().len(), 2);
        assert!(!m.requests()[0].target.contains("client_id"));
    }

    #[test]
    fn imds_errors_are_descriptive() {
        let m = Mock::start(|_, _| json(400, r#"{"error":"invalid_request"}"#));
        let t = ImdsToken::with_endpoint(build_agent().unwrap(), format!("{}/t", m.base), None);
        let e = t.token("r", soon()).unwrap_err();
        assert!(
            e.to_string().contains("400") && e.to_string().contains("invalid_request"),
            "{e}"
        );
        // Nothing listening at all.
        let t =
            ImdsToken::with_endpoint(build_agent().unwrap(), "http://127.0.0.1:1/t".into(), None);
        assert!(t
            .token("r", soon())
            .unwrap_err()
            .to_string()
            .contains("unreachable"));
    }

    #[test]
    fn an_operation_stops_at_its_deadline() {
        // Key Vault asks for a 5 s pause; with a 300 ms budget the provider gives up at once
        // instead of sleeping past the deadline.
        let m = Mock::start(|_, _| Resp {
            status: 429,
            headers: vec![("Retry-After", "5".into())],
            body: "{}".into(),
        });
        let mut b = backend();
        b.budget = Duration::from_millis(300);
        let start = Instant::now();
        let (r, ev) = with_events(|| b.public_key_spki(&format!("{}/keys/ca/v1", m.base)));
        assert!(r.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(m.requests().len(), 1);
        assert!(ev
            .iter()
            .any(|e| e.id == id::KEYVAULT_THROTTLED || e.id == id::KEYVAULT_UNAVAILABLE));
    }

    #[test]
    fn an_expired_deadline_sends_nothing() {
        let m = Mock::start(|base, _| json(200, jwk_rsa(&format!("{base}/keys/ca/v1"))));
        let mut b = backend();
        b.budget = Duration::ZERO;
        let (r, ev) = with_events(|| b.public_key_spki(&format!("{}/keys/ca/v1", m.base)));
        assert!(r.unwrap_err().to_string().contains("operation limit"));
        assert!(m.requests().is_empty());
        assert_eq!(ev[0].id, id::KEYVAULT_UNAVAILABLE);
    }

    #[test]
    fn an_unversioned_key_is_pinned_and_reported_once() {
        let n = Arc::new(AtomicU32::new(0));
        let n2 = n.clone();
        let m = Mock::start(move |base, req| {
            // The "current" version changes on every call, like a rotation would.
            let v = n2.fetch_add(1, Ordering::SeqCst);
            if req.target.starts_with("/keys/ca/ver0") {
                json(200, jwk_rsa(&format!("{base}/keys/ca/ver0")))
            } else {
                json(200, jwk_rsa(&format!("{base}/keys/ca/ver{v}")))
            }
        });
        let b = backend();
        let uri = format!("{}/keys/ca", m.base);
        let (_, ev) = with_events(|| b.public_key_spki(&uri).unwrap());
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(
            (ev[0].id, ev[0].level),
            (id::KEY_VERSION_NOT_PINNED, Level::Warning)
        );
        assert!(ev[0]
            .props
            .iter()
            .any(|(k, v)| *k == "version" && v == "ver0"));
        assert!(
            !ev[0].text().contains("keys/ca"),
            "no key URI without audit"
        );
        // Expire the cache: the refresh asks for the pinned version, not the current one.
        if let Some(c) = b.keys.lock().unwrap().get_mut(&uri) {
            *c = Arc::new(CachedKey {
                usage: KeyUsage::SIGN,
                spki: c.spki.clone(),
                kid: c.kid.clone(),
                fetched: Instant::now() - KEY_CACHE_TTL,
            });
        }
        let (_, ev) = with_events(|| b.public_key_spki(&uri).unwrap());
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(m.requests()[1].target, "/keys/ca/ver0?api-version=7.4");
        assert_eq!(
            b.keys.lock().unwrap()[&uri].kid.version.as_deref(),
            Some("ver0")
        );
    }

    #[test]
    fn a_pinned_version_must_come_back_unchanged() {
        let m = Mock::start(|base, _| json(200, jwk_rsa(&format!("{base}/keys/ca/other"))));
        let e = backend()
            .public_key_spki(&format!("{}/keys/ca/v1", m.base))
            .unwrap_err();
        assert!(e.to_string().contains("pinned version v1"), "{e}");
    }

    #[test]
    fn cached_public_keys_need_no_network() {
        let m = Mock::start(|base, _| json(200, jwk_rsa(&format!("{base}/keys/ca/v1"))));
        let b = backend();
        let uri = format!("{}/keys/ca/v1", m.base);
        assert_eq!(b.cached_public_key_spki(&uri), None);
        b.public_key_spki(&uri).unwrap();
        assert_eq!(b.cached_public_key_spki(&uri).as_deref(), Some(RSA));
        assert_eq!(m.requests().len(), 1);
    }

    #[test]
    fn base64url_decoding_is_lenient_about_padding() {
        assert_eq!(unb64("AQAB").unwrap(), [1, 0, 1]);
        assert_eq!(unb64("AQA=").unwrap(), [1, 0]);
        assert!(unb64("not valid!").is_err());
    }
}
