use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigScheme {
    /// RSASSA-PKCS1-v1_5 (Key Vault RS256/RS384/RS512)
    RsaPkcs1(HashAlg),
    /// ECDSA over P-256/384/521 (Key Vault ES256/ES384/ES512)
    Ecdsa(HashAlg),
}

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("key not found: {0}")]
    KeyNotFound(String),
    #[error("unsupported scheme for key: {0}")]
    Unsupported(String),
    #[error("backend unavailable: {0}")]
    Unavailable(String),
}

/// RSA decryption schemes Key Vault offers (JWE `alg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptScheme {
    /// RSAES-OAEP with SHA-1 and MGF1-SHA-1 (`RSA-OAEP`).
    OaepSha1,
    /// RSAES-OAEP with SHA-256 and MGF1-SHA-256 (`RSA-OAEP-256`).
    OaepSha256,
    /// RSAES-PKCS1-v1_5 (`RSA1_5`), for old callers only.
    Pkcs1,
}

/// What a key may be used for, from its Key Vault `key_ops`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUsage {
    pub sign: bool,
    pub decrypt: bool,
}

impl KeyUsage {
    pub const SIGN: Self = Self {
        sign: true,
        decrypt: false,
    };
    pub const ALL: Self = Self {
        sign: true,
        decrypt: true,
    };

    /// From Key Vault `key_ops` (absent: every operation the key type allows).
    pub fn from_ops(ops: Option<&[String]>) -> Self {
        match ops {
            None => Self::ALL,
            Some(ops) => Self {
                sign: ops.iter().any(|o| o == "sign"),
                decrypt: ops.iter().any(|o| o == "decrypt"),
            },
        }
    }
}

/// A key the backend created or found by name (key creation, `create` in config.json).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedKey {
    /// Versioned key id.
    pub kid: String,
    /// DER SubjectPublicKeyInfo.
    pub spki: Vec<u8>,
    pub tags: std::collections::HashMap<String, String>,
    /// What the key may do, from its `key_ops`.
    pub usage: KeyUsage,
}

/// What to create: a Key Vault key type with an RSA size or an EC curve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKeySpec {
    /// `RSA`, `RSA-HSM`, `EC` or `EC-HSM`.
    pub kty: &'static str,
    /// RSA modulus bits.
    pub key_size: Option<u32>,
    /// `P-256`, `P-384` or `P-521`.
    pub crv: Option<&'static str>,
    /// Key Vault `key_ops`, e.g. `["sign", "verify"]`.
    pub key_ops: Vec<&'static str>,
}

/// Signing backend. The KSP only ever asks for public key + sign;
/// private key material never leaves Key Vault.
pub trait SignBackend: Send + Sync {
    /// DER SubjectPublicKeyInfo for the key.
    fn public_key_spki(&self, key_uri: &str) -> Result<Vec<u8>, BackendError>;
    /// The public key if it is already known locally; never touches the network. Used where
    /// a network call would be wrong, such as listing keys for a provider enumeration.
    fn cached_public_key_spki(&self, _key_uri: &str) -> Option<Vec<u8>> {
        None
    }
    /// Sign a pre-computed digest.
    fn sign_digest(
        &self,
        key_uri: &str,
        scheme: SigScheme,
        digest: &[u8],
    ) -> Result<Vec<u8>, BackendError>;
    /// What the key may be used for; call after `public_key_spki` (which reads it). Default:
    /// signing only.
    fn key_usage(&self, _key_uri: &str) -> KeyUsage {
        KeyUsage::SIGN
    }
    /// Decrypts an RSA ciphertext with the private key.
    fn decrypt(
        &self,
        _key_uri: &str,
        _scheme: DecryptScheme,
        _ciphertext: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        Err(BackendError::Unsupported("decryption".into()))
    }
    /// The current version of key `name` in `vault` (`https://<host>`), `None` if there is
    /// no such key.
    fn find_key(&self, _vault: &str, _name: &str) -> Result<Option<NamedKey>, BackendError> {
        Err(BackendError::Unsupported("key creation".into()))
    }
    /// Creates key `name` in `vault`: sign/verify only, never exportable. Creating a name that
    /// exists adds a version in Key Vault, so callers check with `find_key` first.
    fn create_key(
        &self,
        _vault: &str,
        _name: &str,
        _spec: &NewKeySpec,
        _tags: &[(String, String)],
    ) -> Result<NamedKey, BackendError> {
        Err(BackendError::Unsupported("key creation".into()))
    }
    /// Deletes the key a versioned key id names (all its versions; Key Vault keeps it
    /// soft-deleted for the vault's retention period). `Ok(false)`: the identity may not
    /// delete keys, nothing changed.
    fn delete_key(&self, _kid: &str) -> Result<bool, BackendError> {
        Err(BackendError::Unsupported("key deletion".into()))
    }
}

/// How long one CNG operation may spend in total, including token fetches, retries and
/// backoff. AD CS calls the provider synchronously, so an outage must fail a request in
/// bounded time instead of stalling the CA service.
pub const OPERATION_BUDGET: std::time::Duration = std::time::Duration::from_secs(45);

/// The point in time by which an operation must finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline(std::time::Instant);

impl Deadline {
    pub fn after(budget: std::time::Duration) -> Self {
        Self(std::time::Instant::now() + budget)
    }

    /// Time left, zero once passed.
    pub fn remaining(&self) -> std::time::Duration {
        self.0.saturating_duration_since(std::time::Instant::now())
    }

    pub fn expired(&self) -> bool {
        self.remaining().is_zero()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn deadlines_count_down_and_expire() {
        let d = Deadline::after(Duration::from_secs(60));
        assert!(!d.expired() && d.remaining() > Duration::from_secs(59));
        let d = Deadline::after(Duration::ZERO);
        assert!(d.expired() && d.remaining().is_zero());
    }
}
