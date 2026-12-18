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

/// Signing backend. The KSP only ever asks for public key + sign;
/// private key material never leaves Key Vault.
pub trait SignBackend: Send + Sync {
    /// DER SubjectPublicKeyInfo for the key.
    fn public_key_spki(&self, key_uri: &str) -> Result<Vec<u8>, BackendError>;
    /// Sign a pre-computed digest.
    fn sign_digest(
        &self,
        key_uri: &str,
        scheme: SigScheme,
        digest: &[u8],
    ) -> Result<Vec<u8>, BackendError>;
}
