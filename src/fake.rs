//! In-memory `SignBackend` for tests. Returns well-formed but cryptographically
//! meaningless signatures; real signatures are verified in the VM integration tests.

use crate::backend::{
    BackendError, DecryptScheme, KeyUsage, NamedKey, NewKeySpec, SigScheme, SignBackend,
};
use crate::der::{parse_spki, PublicKey};
use std::collections::HashMap;
use std::sync::Mutex;

/// One `create_key` request: (vault, name, spec, tags).
pub type CreateCall = (String, String, NewKeySpec, Vec<(String, String)>);

#[derive(Default)]
pub struct FakeBackend {
    keys: HashMap<String, Vec<u8>>,
    /// Whether `cached_public_key_spki` answers (like a backend that fetched them already).
    cached: bool,
    pub calls: Mutex<Vec<(String, SigScheme, Vec<u8>)>>,
    /// Keys created by name (`create_key`), by `<vault>/keys/<name>`.
    pub named: Mutex<HashMap<String, NamedKey>>,
    /// Every `create_key` request: (vault, name, spec, tags).
    pub creates: Mutex<Vec<CreateCall>>,
    /// Make `create_key` fail like an unreachable vault.
    pub fail_create: bool,
    /// Answer `delete_key` like an identity without keys/delete.
    pub no_delete: bool,
    /// Usage per key URI; keys not listed may do everything (key_ops absent).
    usages: HashMap<String, KeyUsage>,
    /// Every `decrypt` request: (uri, scheme, ciphertext).
    pub decrypts: Mutex<Vec<(String, DecryptScheme, Vec<u8>)>>,
    /// Names (`<vault>/keys/<name>`) of deleted keys Key Vault still keeps (soft delete):
    /// invisible to `find_key`, and creating the name again is a conflict.
    pub soft_deleted: Mutex<Vec<String>>,
}

/// What the fake "decrypts" any ciphertext to.
pub const PLAINTEXT: &[u8] = b"fake plaintext";

const RSA2048: &[u8] = include_bytes!("../tests/fixtures/rsa2048.spki.der");
const RSA3072: &[u8] = include_bytes!("../tests/fixtures/rsa3072.spki.der");
const RSA4096: &[u8] = include_bytes!("../tests/fixtures/rsa4096.spki.der");
const P256: &[u8] = include_bytes!("../tests/fixtures/p256.spki.der");
const P384: &[u8] = include_bytes!("../tests/fixtures/p384.spki.der");
const P521: &[u8] = include_bytes!("../tests/fixtures/p521.spki.der");

impl FakeBackend {
    pub fn with_key(mut self, uri: &str, spki: &[u8]) -> Self {
        self.keys.insert(uri.to_string(), spki.to_vec());
        self
    }

    /// Give a key a usage other than everything.
    pub fn with_usage(mut self, uri: &str, usage: KeyUsage) -> Self {
        self.usages.insert(uri.to_string(), usage);
        self
    }

    /// Refuse every `delete_key` (no permission).
    pub fn without_delete(mut self) -> Self {
        self.no_delete = true;
        self
    }

    /// Make every `create_key` fail.
    pub fn failing_creates(mut self) -> Self {
        self.fail_create = true;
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
        if let Some(k) = self.keys.get(key_uri) {
            return Ok(k.clone());
        }
        self.named
            .lock()
            .unwrap()
            .values()
            .find(|k| k.kid == key_uri)
            .map(|k| k.spki.clone())
            .ok_or_else(|| BackendError::KeyNotFound(key_uri.to_string()))
    }

    fn find_key(&self, vault: &str, name: &str) -> Result<Option<NamedKey>, BackendError> {
        Ok(self
            .named
            .lock()
            .unwrap()
            .get(&format!("{vault}/keys/{name}"))
            .cloned())
    }

    fn key_usage(&self, key_uri: &str) -> KeyUsage {
        if let Some(u) = self.usages.get(key_uri) {
            return *u;
        }
        let created = self
            .creates
            .lock()
            .unwrap()
            .iter()
            .find(|(v, n, _, _)| key_uri.starts_with(&format!("{v}/keys/{n}/")))
            .map(|(_, _, spec, _)| KeyUsage {
                sign: spec.key_ops.contains(&"sign"),
                decrypt: spec.key_ops.contains(&"decrypt"),
            });
        created.unwrap_or(KeyUsage::ALL)
    }

    fn decrypt(
        &self,
        key_uri: &str,
        scheme: DecryptScheme,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        self.public_key_spki(key_uri)?;
        self.decrypts
            .lock()
            .unwrap()
            .push((key_uri.to_string(), scheme, ciphertext.to_vec()));
        Ok(PLAINTEXT.to_vec())
    }

    fn delete_key(&self, kid: &str) -> Result<bool, BackendError> {
        if self.no_delete {
            return Ok(false);
        }
        let mut named = self.named.lock().unwrap();
        let gone: Vec<String> = named
            .iter()
            .filter(|(_, k)| k.kid == kid)
            .map(|(n, _)| n.clone())
            .collect();
        named.retain(|_, k| k.kid != kid);
        self.soft_deleted.lock().unwrap().extend(gone);
        Ok(true)
    }

    /// Creates a key from the fixtures: RSA 2048/3072/4096, P-256, P-384 or P-521.
    fn create_key(
        &self,
        vault: &str,
        name: &str,
        spec: &NewKeySpec,
        tags: &[(String, String)],
    ) -> Result<NamedKey, BackendError> {
        self.creates.lock().unwrap().push((
            vault.to_string(),
            name.to_string(),
            spec.clone(),
            tags.to_vec(),
        ));
        if self.fail_create {
            return Err(BackendError::Unavailable("vault unreachable".into()));
        }
        let id = format!("{vault}/keys/{name}");
        if self.soft_deleted.lock().unwrap().contains(&id) {
            // What Key Vault answers (HTTP 409) while a deleted key of that name is kept.
            return Err(BackendError::Unavailable(format!(
                "Key Vault returned 409: Conflict: Key {name} is currently in a deleted but \
                 recoverable state, and its name cannot be reused; in this state, the key can \
                 only be recovered or purged."
            )));
        }
        let spki = match (spec.crv, spec.key_size) {
            (None, Some(2048) | None) => RSA2048,
            (None, Some(3072)) => RSA3072,
            (None, Some(4096)) => RSA4096,
            (Some("P-256"), _) => P256,
            (Some("P-384"), _) => P384,
            (Some("P-521"), _) => P521,
            (c, bits) => {
                return Err(BackendError::Unsupported(format!(
                    "fake: no fixture for {c:?} {bits:?}"
                )))
            }
        };
        let k = NamedKey {
            kid: format!("{vault}/keys/{name}/v1"),
            spki: spki.to_vec(),
            tags: tags.iter().cloned().collect(),
            usage: KeyUsage {
                sign: spec.key_ops.contains(&"sign"),
                decrypt: spec.key_ops.contains(&"decrypt"),
            },
        };
        self.named.lock().unwrap().insert(id, k.clone());
        Ok(k)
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
