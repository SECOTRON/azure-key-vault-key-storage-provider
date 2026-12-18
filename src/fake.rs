//! In-memory `SignBackend` for tests. Returns well-formed but cryptographically
//! meaningless signatures; real signatures are verified in the VM integration tests.

use crate::backend::{BackendError, SigScheme, SignBackend};
use crate::der::{parse_spki, PublicKey};
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Default)]
pub struct FakeBackend {
    keys: HashMap<String, Vec<u8>>,
    /// Whether `cached_public_key_spki` answers (like a backend that fetched them already).
    cached: bool,
    pub calls: Mutex<Vec<(String, SigScheme, Vec<u8>)>>,
}

impl FakeBackend {
    pub fn with_key(mut self, uri: &str, spki: &[u8]) -> Self {
        self.keys.insert(uri.to_string(), spki.to_vec());
        self
    }

    /// Report every key as cached.
    pub fn cached(mut self) -> Self {
        self.cached = true;
        self
    }
}

impl SignBackend for FakeBackend {
    fn public_key_spki(&self, key_uri: &str) -> Result<Vec<u8>, BackendError> {
        self.keys
            .get(key_uri)
            .cloned()
            .ok_or_else(|| BackendError::KeyNotFound(key_uri.to_string()))
    }

    fn cached_public_key_spki(&self, key_uri: &str) -> Option<Vec<u8>> {
        self.cached
            .then(|| self.keys.get(key_uri).cloned())
            .flatten()
    }

    fn sign_digest(
        &self,
        key_uri: &str,
        scheme: SigScheme,
        digest: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let spki = self.public_key_spki(key_uri)?;
        let len = match parse_spki(&spki).map_err(|e| BackendError::Unavailable(e.to_string()))? {
            PublicKey::Rsa { modulus, .. } => modulus.len(),
            PublicKey::Ec { curve, .. } => 2 * curve.coord_len(),
        };
        self.calls
            .lock()
            .unwrap()
            .push((key_uri.to_string(), scheme, digest.to_vec()));
        let mut sig = vec![0xAB; len];
        sig[0] = digest[0];
        Ok(sig)
    }
}
