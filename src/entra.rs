//! Service principal (Entra ID app registration) authentication: OAuth 2.0 client credentials.
//!
//! Supported, but discouraged: unlike a managed identity, a credential has to live on the CA
//! server. Two credential kinds:
//! - a certificate in `LocalMachine\My` (preferred): the provider signs a short-lived JWT
//!   client assertion with the certificate's private key; the key never leaves its provider
//!   (it can be non-exportable, TPM-backed or on a smart card);
//! - a client secret, stored DPAPI-encrypted for the machine (`protect-secret` command).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Deserialize;
use sha2::Digest;

use crate::backend::BackendError;
use crate::keyvault::TokenSource;

pub const DEFAULT_AUTHORITY: &str = "https://login.microsoftonline.com";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const ASSERTION_LIFETIME: Duration = Duration::from_secs(600);
const REFRESH_MARGIN: Duration = Duration::from_secs(300);

/// Signs RS256 client assertions: returns the DER certificate and PKCS#1 v1.5 SHA-256
/// signatures. Implemented over the Windows certificate store; a fake in tests.
pub trait AssertionSigner: Send + Sync {
    fn certificate_der(&self) -> &[u8];
    fn sign_sha256(&self, digest: &[u8; 32]) -> Result<Vec<u8>, BackendError>;
}

pub enum Credential {
    Secret(String),
    Certificate(Box<dyn AssertionSigner>),
}

pub struct ClientCredentialToken {
    agent: ureq::Agent,
    token_url: String,
    client_id: String,
    credential: Credential,
    cache: Mutex<HashMap<String, (String, SystemTime)>>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: Option<String>,
    error_description: Option<String>,
}

fn unavailable(msg: impl Into<String>) -> BackendError {
    BackendError::Unavailable(msg.into())
}

impl ClientCredentialToken {
    pub fn new(
        agent: ureq::Agent,
        authority: Option<&str>,
        tenant_id: &str,
        client_id: &str,
        credential: Credential,
    ) -> Self {
        let authority = authority.unwrap_or(DEFAULT_AUTHORITY).trim_end_matches('/');
        Self {
            agent,
            token_url: format!("{authority}/{tenant_id}/oauth2/v2.0/token"),
            client_id: client_id.to_string(),
            credential,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn fetch(&self, resource: &str) -> Result<(String, SystemTime), BackendError> {
        let scope = format!("{}/.default", resource.trim_end_matches('/'));
        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "client_credentials".into()),
            ("client_id", self.client_id.clone()),
            ("scope", scope),
        ];
        match &self.credential {
            Credential::Secret(s) => form.push(("client_secret", s.clone())),
            Credential::Certificate(signer) => {
                let jwt = client_assertion(
                    signer.as_ref(),
                    &self.client_id,
                    &self.token_url,
                    SystemTime::now(),
                )?;
                form.push(("client_assertion_type", ASSERTION_TYPE.into()));
                form.push(("client_assertion", jwt));
            }
        }
        let mut resp = self
            .agent
            .post(&self.token_url)
            .send_form(form)
            .map_err(|e| unavailable(format!("Entra ID token endpoint unreachable: {e}")))?;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| unavailable(format!("reading Entra ID token response: {e}")))?;
        if status != 200 {
            // AADSTS codes are the useful part; never echo the request (it holds the secret).
            let detail = serde_json::from_str::<ErrorResponse>(&body)
                .ok()
                .map(|e| {
                    let d = e.error_description.unwrap_or_default();
                    let first = d.lines().next().unwrap_or("").to_string();
                    format!("{}: {first}", e.error.unwrap_or_default())
                })
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(unavailable(format!(
                "service principal token request failed ({status}): {detail}"
            )));
        }
        let r: TokenResponse = serde_json::from_str(&body)
            .map_err(|e| unavailable(format!("bad Entra ID token response: {e}")))?;
        let secs = r
            .expires_in
            .as_ref()
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
            .ok_or_else(|| unavailable("Entra ID token response has no expires_in"))?;
        Ok((
            r.access_token,
            SystemTime::now() + Duration::from_secs(secs),
        ))
    }
}

impl TokenSource for ClientCredentialToken {
    fn token(&self, resource: &str) -> Result<String, BackendError> {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((tok, exp)) = cache.get(resource) {
            if exp
                .duration_since(SystemTime::now())
                .is_ok_and(|left| left > REFRESH_MARGIN)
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

/// Builds the signed JWT client assertion Entra ID expects for certificate credentials.
pub fn client_assertion(
    signer: &dyn AssertionSigner,
    client_id: &str,
    audience: &str,
    now: SystemTime,
) -> Result<String, BackendError> {
    let cert = signer.certificate_der();
    let header = serde_json::json!({
        "alg": "RS256",
        "typ": "JWT",
        "x5t": URL_SAFE_NO_PAD.encode(sha1::Sha1::digest(cert)),
        "x5t#S256": URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(cert)),
    });
    let iat = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unavailable("system clock before 1970"))?
        .as_secs();
    let claims = serde_json::json!({
        "aud": audience,
        "iss": client_id,
        "sub": client_id,
        "jti": jti(now),
        "iat": iat,
        "nbf": iat,
        "exp": iat + ASSERTION_LIFETIME.as_secs(),
    });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let digest: [u8; 32] = sha2::Sha256::digest(signing_input.as_bytes()).into();
    let sig = signer.sign_sha256(&digest)?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// Unique assertion id (replay protection on the Entra ID side; not a secret).
fn jti(now: SystemTime) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let h = sha2::Sha256::digest(format!("{nanos}:{}:{n}", std::process::id()));
    h[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Normalises a thumbprint as copied from certlm.msc or PowerShell (spaces, colons, case).
pub fn parse_thumbprint(t: &str) -> Option<[u8; 20]> {
    let hex: String = t
        .chars()
        .filter(|c| !matches!(c, ' ' | ':' | '\u{200e}'))
        .collect();
    if hex.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Decodes the base64 `client_secret_dpapi` value.
pub fn decode_protected(b64: &str) -> Result<Vec<u8>, BackendError> {
    STANDARD
        .decode(b64.trim())
        .map_err(|_| unavailable("auth: client_secret_dpapi is not valid base64"))
}

#[cfg(windows)]
pub use self::windows::{protect_secret, unprotect_secret, StoreCertificate};

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::*;

    const DESCRIPTION: &str = "SECOTRON AKV KSP client secret";

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        }
    }

    /// Encrypts with DPAPI for the local machine: any process on this machine can decrypt
    /// it (the CA service runs as LocalSystem or NETWORK SERVICE), no other machine can.
    /// Protect the config file with NTFS permissions accordingly.
    pub fn protect_secret(secret: &str) -> Result<String, BackendError> {
        let input = blob(secret.as_bytes());
        let desc = crate::wide::to_wide(DESCRIPTION);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        // SAFETY: valid blobs; the output buffer is LocalAlloc'ed by DPAPI and freed below.
        let ok = unsafe {
            CryptProtectData(
                &input,
                desc.as_ptr(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(unavailable(format!(
                "CryptProtectData failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: DPAPI returned cbData bytes at pbData.
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        unsafe { LocalFree(out.pbData as _) };
        Ok(STANDARD.encode(bytes))
    }

    pub fn unprotect_secret(b64: &str) -> Result<String, BackendError> {
        let data = decode_protected(b64)?;
        let input = blob(&data);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        // SAFETY: as above.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(unavailable(format!(
                "auth: client_secret_dpapi could not be decrypted on this machine ({}); run protect-secret on this server",
                std::io::Error::last_os_error()
            )));
        }
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        // Wipe DPAPI's copy before freeing it.
        unsafe {
            std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
            LocalFree(out.pbData as _);
        }
        String::from_utf8(bytes)
            .map_err(|_| unavailable("auth: decrypted client secret is not UTF-8"))
    }

    /// A certificate from `LocalMachine\My` with a CNG private key.
    pub struct StoreCertificate {
        der: Vec<u8>,
        key: usize, // NCRYPT_KEY_HANDLE
    }

    // SAFETY: NCrypt key handles may be used from any thread.
    unsafe impl Send for StoreCertificate {}
    unsafe impl Sync for StoreCertificate {}

    impl StoreCertificate {
        pub fn open(thumbprint: &str) -> Result<Self, BackendError> {
            let hash = parse_thumbprint(thumbprint).ok_or_else(|| {
                unavailable("auth: certificate_thumbprint must be 40 hex characters")
            })?;
            let my = crate::wide::to_wide("MY");
            // SAFETY: plain Win32 calls; every handle is released on every path below.
            unsafe {
                let store = CertOpenStore(
                    CERT_STORE_PROV_SYSTEM_W,
                    0,
                    0,
                    CERT_SYSTEM_STORE_LOCAL_MACHINE
                        | CERT_STORE_READONLY_FLAG
                        | CERT_STORE_OPEN_EXISTING_FLAG,
                    my.as_ptr() as _,
                );
                if store.is_null() {
                    return Err(unavailable(format!(
                        "auth: cannot open LocalMachine\\My: {}",
                        std::io::Error::last_os_error()
                    )));
                }
                let para = blob(&hash);
                let ctx = CertFindCertificateInStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_HASH,
                    &para as *const _ as _,
                    null(),
                );
                if ctx.is_null() {
                    CertCloseStore(store, 0);
                    return Err(unavailable(format!(
                        "auth: certificate {thumbprint} not found in LocalMachine\\My"
                    )));
                }
                let der =
                    std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize)
                        .to_vec();
                let mut key: HCRYPTPROV_OR_NCRYPT_KEY_HANDLE = 0;
                let mut spec: CERT_KEY_SPEC = 0;
                let mut must_free: windows_sys::core::BOOL = 0;
                let ok = CryptAcquireCertificatePrivateKey(
                    ctx,
                    CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
                    null(),
                    &mut key,
                    &mut spec,
                    &mut must_free,
                );
                let err = std::io::Error::last_os_error();
                CertFreeCertificateContext(ctx);
                CertCloseStore(store, 0);
                if ok == 0 || spec != CERT_NCRYPT_KEY_SPEC {
                    return Err(unavailable(format!(
                        "auth: no usable CNG private key for certificate {thumbprint} (does the CA service account have read access to the key?): {err}"
                    )));
                }
                Ok(Self {
                    der,
                    key: key as usize,
                })
            }
        }
    }

    impl Drop for StoreCertificate {
        fn drop(&mut self) {
            // SAFETY: handle obtained from CryptAcquireCertificatePrivateKey with caller-free.
            unsafe { NCryptFreeObject(self.key as _) };
        }
    }

    impl AssertionSigner for StoreCertificate {
        fn certificate_der(&self) -> &[u8] {
            &self.der
        }

        fn sign_sha256(&self, digest: &[u8; 32]) -> Result<Vec<u8>, BackendError> {
            let alg = crate::wide::to_wide("SHA256");
            let pad = BCRYPT_PKCS1_PADDING_INFO {
                pszAlgId: alg.as_ptr(),
            };
            let mut len = 0u32;
            // SAFETY: size query, then the real call into a buffer of that size.
            unsafe {
                let st = NCryptSignHash(
                    self.key as _,
                    &pad as *const _ as _,
                    digest.as_ptr(),
                    32,
                    null_mut(),
                    0,
                    &mut len,
                    BCRYPT_PAD_PKCS1 | NCRYPT_SILENT_FLAG,
                );
                if st != 0 {
                    return Err(unavailable(format!(
                        "auth: signing the client assertion failed: 0x{st:08X}"
                    )));
                }
                let mut sig = vec![0u8; len as usize];
                let st = NCryptSignHash(
                    self.key as _,
                    &pad as *const _ as _,
                    digest.as_ptr(),
                    32,
                    sig.as_mut_ptr(),
                    len,
                    &mut len,
                    BCRYPT_PAD_PKCS1 | NCRYPT_SILENT_FLAG,
                );
                if st != 0 {
                    return Err(unavailable(format!(
                        "auth: signing the client assertion failed: 0x{st:08X}"
                    )));
                }
                sig.truncate(len as usize);
                Ok(sig)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{json, Mock};

    struct FakeSigner;
    impl AssertionSigner for FakeSigner {
        fn certificate_der(&self) -> &[u8] {
            b"not-really-a-certificate"
        }
        fn sign_sha256(&self, digest: &[u8; 32]) -> Result<Vec<u8>, BackendError> {
            Ok(digest.to_vec())
        }
    }

    fn part(jwt: &str, i: usize) -> serde_json::Value {
        let p = jwt.split('.').nth(i).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).unwrap()).unwrap()
    }

    #[test]
    fn assertion_has_the_claims_entra_expects() {
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let jwt =
            client_assertion(&FakeSigner, "app", "https://login/t/oauth2/v2.0/token", now).unwrap();
        assert_eq!(jwt.split('.').count(), 3);
        let h = part(&jwt, 0);
        assert_eq!(h["alg"], "RS256");
        assert_eq!(
            h["x5t"],
            URL_SAFE_NO_PAD.encode(sha1::Sha1::digest(b"not-really-a-certificate"))
        );
        let c = part(&jwt, 1);
        assert_eq!(c["iss"], "app");
        assert_eq!(c["sub"], "app");
        assert_eq!(c["aud"], "https://login/t/oauth2/v2.0/token");
        assert_eq!(c["nbf"], 1_800_000_000u64);
        assert_eq!(c["exp"], 1_800_000_600u64);
        // The fake "signature" is the digest: proves we sign SHA-256 of header.claims.
        let (input, sig) = jwt.rsplit_once('.').unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.decode(sig).unwrap(),
            sha2::Sha256::digest(input.as_bytes()).to_vec()
        );
        // jti is unique per assertion.
        let again = client_assertion(&FakeSigner, "app", "x", now).unwrap();
        assert_ne!(part(&again, 1)["jti"], c["jti"]);
    }

    #[test]
    fn thumbprints_are_normalised() {
        let t = parse_thumbprint("01 23:45 67 89 ab cd ef 01 23 45 67 89 AB CD EF 01 23 45 67")
            .unwrap();
        assert_eq!(t[0], 0x01);
        assert_eq!(t[19], 0x67);
        assert!(parse_thumbprint("0123").is_none());
        assert!(parse_thumbprint("zz23456789abcdef0123456789abcdef01234567").is_none());
    }

    #[test]
    fn secret_flow_posts_the_form_and_caches_the_token() {
        let m = Mock::start(|_, _| {
            json(
                200,
                r#"{"access_token":"tok","expires_in":3599,"token_type":"Bearer"}"#,
            )
        });
        let t = ClientCredentialToken::new(
            crate::keyvault::build_agent().unwrap(),
            Some(&m.base),
            "tenant",
            "app",
            Credential::Secret("s3cret".into()),
        );
        assert_eq!(t.token("https://vault.azure.net").unwrap(), "tok");
        assert_eq!(t.token("https://vault.azure.net").unwrap(), "tok"); // cached: one request
        let reqs = m.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            (reqs[0].method.as_str(), reqs[0].target.as_str()),
            ("POST", "/tenant/oauth2/v2.0/token")
        );
        let b = &reqs[0].body;
        assert!(b.contains("grant_type=client_credentials"), "{b}");
        assert!(
            b.contains("scope=https%3A%2F%2Fvault.azure.net%2F.default"),
            "{b}"
        );
        assert!(b.contains("client_secret=s3cret"), "{b}");
    }

    #[test]
    fn errors_report_the_aadsts_code_but_not_the_secret() {
        let m = Mock::start(|_, _| {
            json(
                401,
                r#"{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"}"#,
            )
        });
        let t = ClientCredentialToken::new(
            crate::keyvault::build_agent().unwrap(),
            Some(&m.base),
            "tenant",
            "app",
            Credential::Secret("s3cret".into()),
        );
        let e = t.token("https://vault.azure.net").unwrap_err().to_string();
        assert!(e.contains("AADSTS7000215"), "{e}");
        assert!(!e.contains("s3cret") && !e.contains("Trace ID"), "{e}");
    }

    #[test]
    fn certificate_flow_sends_a_client_assertion() {
        let m = Mock::start(|_, _| json(200, r#"{"access_token":"tok","expires_in":"3599"}"#));
        let t = ClientCredentialToken::new(
            crate::keyvault::build_agent().unwrap(),
            Some(&m.base),
            "tenant",
            "app",
            Credential::Certificate(Box::new(FakeSigner)),
        );
        assert_eq!(t.token("https://vault.azure.net").unwrap(), "tok");
        let r = &m.requests()[0].body;
        assert!(r.contains("client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"));
        assert!(r.contains("client_assertion=ey"));
        assert!(!r.contains("client_secret"));
    }
}
