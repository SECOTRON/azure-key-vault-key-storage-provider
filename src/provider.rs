//! Platform-neutral provider logic. The FFI layer (`ffi`) is a thin shim over this.

use crate::access;
use crate::backend::{HashAlg, SigScheme, SignBackend};
use crate::config::Config;
use crate::created::{self, CreatedKeys};
use crate::der::{self, Curve, PublicKey};
use crate::diag::{self, Event, Level};
use crate::error::KspError;
use crate::wide::to_wide_bytes;
use std::sync::Arc;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_PAD_PKCS1, BCRYPT_PAD_PSS, NCRYPT_ALLOW_SIGNING_FLAG, NCRYPT_IMPL_HARDWARE_FLAG,
    NCRYPT_MACHINE_KEY_FLAG, NCRYPT_SILENT_FLAG,
};

pub const PROVIDER_NAME: &str = "SECOTRON Azure Key Vault Key Storage Provider";
/// File name CNG loads from System32 once the provider is registered.
pub const DLL_NAME: &str = "secotron_akv_ksp.dll";

// Property and blob-type names. A test asserts these equal the windows-sys constants.
pub const PROP_ALGORITHM: &str = "Algorithm Name";
pub const PROP_ALGORITHM_GROUP: &str = "Algorithm Group";
pub const PROP_LENGTH: &str = "Length";
pub const PROP_KEY_USAGE: &str = "Key Usage";
pub const PROP_NAME: &str = "Name";
pub const PROP_UNIQUE_NAME: &str = "Unique Name";
pub const PROP_EXPORT_POLICY: &str = "Export Policy";
pub const PROP_PROVIDER_HANDLE: &str = "Provider Handle";
pub const PROP_IMPL_TYPE: &str = "Impl Type";
pub const PROP_VERSION: &str = "Version";
pub const PROP_MAX_NAME_LENGTH: &str = "Max Name Length";
pub const PROP_SECURITY_DESCR_SUPPORT: &str = "Security Descr Support";
pub const PROP_KEY_TYPE: &str = "Key Type";
pub const PROP_LENGTHS: &str = "Lengths";
pub const PROP_USE_CONTEXT: &str = "Use Context";
pub const PROP_WINDOW_HANDLE: &str = "HWND Handle";
/// NCRYPT_SECURITY_DESCR_PROPERTY: accepted and ignored (see the security model).
pub const PROP_SECURITY_DESCR: &str = "Security Descr";

/// Longest key name accepted (characters). Certificate enrollment and AD CS setup refuse a
/// provider that does not report this.
pub const MAX_NAME_LENGTH: u32 = 255;
pub const BLOB_RSA_PUBLIC: &str = "RSAPUBLICBLOB";
pub const BLOB_ECC_PUBLIC: &str = "ECCPUBLICBLOB";

/// Algorithm ids this provider can sign with (BCRYPT_*_ALGORITHM).
pub const ALGORITHMS: [&str; 4] = ["RSA", "ECDSA_P256", "ECDSA_P384", "ECDSA_P521"];

const PROVIDER_VERSION: u32 = 0x0001_0000;

fn u32_bytes(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

/// File name of the executable this provider is loaded into, for events.
pub fn process_name() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "unknown".into())
}

pub struct Provider {
    backend: Arc<dyn SignBackend>,
    config: Config,
    created: Arc<dyn CreatedKeys>,
}

/// What `CreatePersistedKey` may do with a name.
#[derive(Debug, PartialEq, Eq)]
pub enum Creation {
    /// Listed under `keys`: an existing key; creating it again binds to it (idempotent).
    Existing,
    /// Listed under `new_keys`: invisible until created; creating it records the binding.
    New,
    /// Not in config.json: refused.
    NotConfigured,
}

impl Provider {
    pub fn new(backend: Arc<dyn SignBackend>, config: Config) -> Self {
        Self::with_created(backend, config, created::store())
    }

    pub fn with_created(
        backend: Arc<dyn SignBackend>,
        config: Config,
        created: Arc<dyn CreatedKeys>,
    ) -> Self {
        Self {
            backend,
            config,
            created,
        }
    }

    /// The URI a name opens: a `keys` entry, or a `new_keys` entry once a caller created it
    /// (bound to the same URI that config.json still lists).
    fn resolve(&self, name: &str) -> Option<&str> {
        self.config.key_uri(name).or_else(|| {
            let uri = self.config.new_key_uri(name)?;
            (self.created.uri(name).as_deref() == Some(uri)).then_some(uri)
        })
    }

    /// Refuses callers outside the policy (event 207).
    fn check_caller(&self, name: &str) -> Result<(), KspError> {
        let Err(refused) = access::check_caller(&self.config.allowed_callers) else {
            return Ok(());
        };
        let process = process_name();
        let mut ev = Event::new(
            diag::id::CALLER_NOT_ALLOWED,
            "CallerNotAllowed",
            Level::Warning,
            "A process tried to open a key but its identity is not allowed to use this \
             provider's keys. Allowed: LocalSystem, elevated members of Administrators, and \
             the SIDs in allowed_callers in config.json.",
        )
        .prop("callerSid", diag::sanitize(&refused.user))
        .prop("process", diag::sanitize(&process));
        if diag::audit_enabled() {
            ev = ev.prop("requestedName", diag::sanitize(name));
        }
        diag::emit(ev);
        Err(KspError::AccessDenied)
    }

    fn fetch(&self, name: &str, uri: &str) -> Result<Key, KspError> {
        let spki = self.backend.public_key_spki(uri)?;
        let public = der::parse_spki(&spki)?;
        Ok(Key {
            backend: Arc::clone(&self.backend),
            name: name.to_string(),
            uri: uri.to_string(),
            public,
        })
    }

    /// Checks that the caller may use keys, resolves a CNG key name through the config and
    /// fetches its public key.
    pub fn open_key(&self, name: &str) -> Result<Key, KspError> {
        self.check_caller(name)?;
        let Some(uri) = self.resolve(name) else {
            // A new key that was not created yet does not exist: that is what its creator
            // (AD CS) checks before creating it, so it is no configuration problem.
            if self.config.new_key_uri(name).is_some() {
                return Err(KspError::BadKeyset(name.to_string()));
            }
            // Usually a typo in the application or in config.json; the name itself only with
            // audit on, since callers choose it.
            let mut ev = Event::new(
                diag::id::KEY_NOT_CONFIGURED,
                "KeyNotConfigured",
                Level::Warning,
                "A key was requested that is not listed in config.json (names are \
                 case-sensitive). Turn on diagnostics.audit to log the requested name.",
            )
            .prop("configuredKeys", self.config.keys.len().to_string());
            if diag::audit_enabled() {
                ev = ev.prop("requestedName", diag::sanitize(name));
            }
            diag::emit(ev);
            return Err(KspError::BadKeyset(name.to_string()));
        };
        self.fetch(name, uri)
    }

    /// Whether `CreatePersistedKey` may bind `name`, and how.
    pub fn creation(&self, name: &str) -> Creation {
        if self.config.key_uri(name).is_some() {
            Creation::Existing
        } else if self.config.new_key_uri(name).is_some() {
            Creation::New
        } else {
            Creation::NotConfigured
        }
    }

    /// The configured key a creation request binds to: same caller check as `open_key`,
    /// and a `new_keys` entry is found whether or not it was created before.
    pub fn key_for_creation(&self, name: &str) -> Result<Key, KspError> {
        self.check_caller(name)?;
        let uri = self
            .config
            .key_uri(name)
            .or_else(|| self.config.new_key_uri(name))
            .ok_or_else(|| KspError::BadKeyset(name.to_string()))?;
        self.fetch(name, uri)
    }

    /// Makes a created `new_keys` entry visible to every process from now on.
    pub fn record_creation(&self, key: &Key) -> Result<(), KspError> {
        if self.creation(&key.name) != Creation::New {
            return Ok(());
        }
        self.created
            .record(&key.name, &key.uri)
            .map_err(KspError::Internal)
    }

    /// Key names that exist (`keys`, and `new_keys` that were created), sorted for stable
    /// enumeration.
    pub fn key_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .config
            .keys
            .keys()
            .chain(self.config.new_keys.keys())
            .filter(|n| self.resolve(n).is_some())
            .cloned()
            .collect();
        v.sort();
        v
    }

    /// A configured key's algorithm id if its public key is already cached; no network.
    pub fn cached_algorithm(&self, name: &str) -> Option<&'static str> {
        let spki = self.backend.cached_public_key_spki(self.resolve(name)?)?;
        Some(algorithm_of(&der::parse_spki(&spki).ok()?))
    }

    pub fn property(&self, name: &str) -> Result<Vec<u8>, KspError> {
        match name {
            PROP_IMPL_TYPE => Ok(u32_bytes(NCRYPT_IMPL_HARDWARE_FLAG)),
            PROP_VERSION => Ok(u32_bytes(PROVIDER_VERSION)),
            PROP_NAME => Ok(to_wide_bytes(PROVIDER_NAME)),
            PROP_MAX_NAME_LENGTH => Ok(u32_bytes(MAX_NAME_LENGTH)),
            // Keys live in Key Vault; their access control is Azure RBAC, not a Windows ACL.
            PROP_SECURITY_DESCR_SUPPORT => Ok(u32_bytes(0)),
            _ => Err(KspError::NotSupported("unknown provider property")),
        }
    }

    pub fn is_alg_supported(alg: &str) -> Result<(), KspError> {
        if ALGORITHMS.contains(&alg) {
            Ok(())
        } else {
            Err(KspError::NotSupported("algorithm"))
        }
    }
}

/// BCRYPT_*_ALGORITHM id for a public key.
fn algorithm_of(public: &PublicKey) -> &'static str {
    match public {
        PublicKey::Rsa { .. } => "RSA",
        PublicKey::Ec {
            curve: Curve::P256, ..
        } => "ECDSA_P256",
        PublicKey::Ec {
            curve: Curve::P384, ..
        } => "ECDSA_P384",
        PublicKey::Ec {
            curve: Curve::P521, ..
        } => "ECDSA_P521",
    }
}

/// The hash an RSA PKCS#1 v1.5 caller names in `BCRYPT_PKCS1_PADDING_INFO.pszAlgId`. It
/// must be SHA-256/384/512 and agree with the digest length: Key Vault signs the digest with
/// the algorithm we name, so a mismatch would produce a signature over the wrong DigestInfo.
pub fn rsa_hash(alg_id: Option<&str>, digest_len: usize) -> Result<HashAlg, KspError> {
    let alg_id = alg_id.ok_or(KspError::InvalidParameter(
        "RSA needs BCRYPT_PKCS1_PADDING_INFO with pszAlgId",
    ))?;
    let (hash, len) = match alg_id {
        "SHA256" => (HashAlg::Sha256, 32),
        "SHA384" => (HashAlg::Sha384, 48),
        "SHA512" => (HashAlg::Sha512, 64),
        _ => {
            return Err(KspError::NotSupported(
                "hash algorithm (need SHA256/384/512)",
            ))
        }
    };
    if digest_len != len {
        return Err(KspError::NotSupported(
            "digest length does not match the padding hash algorithm",
        ));
    }
    Ok(hash)
}

pub struct Key {
    backend: Arc<dyn SignBackend>,
    pub name: String,
    pub uri: String,
    pub public: PublicKey,
}

impl Key {
    pub fn bits(&self) -> u32 {
        match &self.public {
            PublicKey::Rsa { modulus, .. } => der::bit_length(modulus),
            PublicKey::Ec { curve, .. } => curve.bits(),
        }
    }

    /// BCRYPT_*_ALGORITHM id for this key.
    pub fn algorithm(&self) -> &'static str {
        algorithm_of(&self.public)
    }

    pub fn algorithm_group(&self) -> &'static str {
        match &self.public {
            PublicKey::Rsa { .. } => "RSA",
            PublicKey::Ec { .. } => "ECDSA",
        }
    }

    pub fn property(&self, name: &str, provider_handle: usize) -> Result<Vec<u8>, KspError> {
        match name {
            PROP_ALGORITHM_GROUP => Ok(to_wide_bytes(self.algorithm_group())),
            PROP_ALGORITHM => Ok(to_wide_bytes(self.algorithm())),
            PROP_LENGTH => Ok(u32_bytes(self.bits())),
            PROP_KEY_USAGE => Ok(u32_bytes(NCRYPT_ALLOW_SIGNING_FLAG)),
            PROP_NAME | PROP_UNIQUE_NAME => Ok(to_wide_bytes(&self.name)),
            PROP_EXPORT_POLICY => Ok(u32_bytes(0)), // never exportable
            PROP_PROVIDER_HANDLE => Ok(provider_handle.to_le_bytes().to_vec()),
            // Keys are machine-wide: every caller on the server sees the same configured keys.
            PROP_KEY_TYPE => Ok(u32_bytes(NCRYPT_MACHINE_KEY_FLAG)),
            PROP_SECURITY_DESCR_SUPPORT => Ok(u32_bytes(0)),
            _ => Err(KspError::NotSupported("unknown key property")),
        }
    }

    pub fn export_public(&self, blob_type: &str) -> Result<Vec<u8>, KspError> {
        match (&self.public, blob_type) {
            (PublicKey::Rsa { modulus, exponent }, BLOB_RSA_PUBLIC) => {
                Ok(der::rsa_public_blob(modulus, exponent))
            }
            (PublicKey::Ec { curve, x, y }, BLOB_ECC_PUBLIC) => {
                Ok(der::ecc_public_blob(*curve, x, y))
            }
            _ => Err(KspError::BadType),
        }
    }

    /// Length in bytes of the signatures this key produces.
    pub fn signature_len(&self) -> usize {
        match &self.public {
            PublicKey::Rsa { modulus, .. } => modulus.len(),
            PublicKey::Ec { curve, .. } => 2 * curve.coord_len(),
        }
    }

    /// Picks the signature scheme. RSA takes the hash from the caller's PKCS#1 padding
    /// information; ECDSA (no padding information in CNG) from the digest length, which Key
    /// Vault pairs with exactly one curve each (ES256/P-256, ES384/P-384, ES512/P-521).
    fn scheme(&self, digest_len: usize, rsa_alg: Option<&str>) -> Result<SigScheme, KspError> {
        match &self.public {
            PublicKey::Rsa { .. } => Ok(SigScheme::RsaPkcs1(rsa_hash(rsa_alg, digest_len)?)),
            PublicKey::Ec { curve, .. } => {
                let (want, hash) = match curve {
                    Curve::P256 => (32, HashAlg::Sha256),
                    Curve::P384 => (48, HashAlg::Sha384),
                    Curve::P521 => (64, HashAlg::Sha512),
                };
                if digest_len == want {
                    Ok(SigScheme::Ecdsa(hash))
                } else {
                    Err(KspError::NotSupported(
                        "digest length does not match EC curve",
                    ))
                }
            }
        }
    }

    /// Signs a digest. `flags` are the NCryptSignHash flags; `rsa_alg` is the
    /// `pszAlgId` of the caller's BCRYPT_PKCS1_PADDING_INFO (RSA only).
    pub fn sign(
        &self,
        digest: &[u8],
        flags: u32,
        rsa_alg: Option<&str>,
    ) -> Result<Vec<u8>, KspError> {
        let rsa = matches!(self.public, PublicKey::Rsa { .. });
        match flags & !NCRYPT_SILENT_FLAG {
            BCRYPT_PAD_PKCS1 if rsa => {}
            0 if !rsa => {}
            0 => {
                return Err(KspError::InvalidParameter(
                    "RSA signing needs BCRYPT_PAD_PKCS1",
                ))
            }
            BCRYPT_PAD_PSS => return Err(KspError::NotSupported("RSA-PSS")),
            _ => return Err(KspError::BadFlags),
        }
        let scheme = self.scheme(digest.len(), rsa_alg)?;
        let started = std::time::Instant::now();
        let signed = self.backend.sign_digest(&self.uri, scheme, digest);
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        // Operational metric for every signature; the key name only when audit is enabled.
        let mut ev = Event::new(
            diag::id::SIGN_AUDIT,
            if signed.is_ok() {
                "SignCompleted"
            } else {
                "SignFailed"
            },
            if signed.is_ok() {
                Level::Info
            } else {
                Level::Error
            },
            if signed.is_ok() {
                "Signature created."
            } else {
                "Signing failed."
            },
        )
        .prop("scheme", format!("{scheme:?}"))
        .measure("durationMs", ms);
        if diag::audit_enabled() {
            ev = ev.prop("key", self.name.clone());
        }
        if let Err(e) = &signed {
            ev.id = diag::id::SIGN_FAILED;
            ev.message = format!("Signing failed: {e}");
        }
        diag::emit(ev);
        let sig = signed?;
        if sig.len() != self.signature_len() {
            return Err(KspError::Internal(format!(
                "backend returned {} byte signature, expected {}",
                sig.len(),
                self.signature_len()
            )));
        }
        Ok(sig)
    }
}

/// A key object that only describes what this provider can do.
///
/// Certificate enrollment and AD CS setup call `NCryptCreatePersistedKey` without a key
/// name for every algorithm, ask the object for its supported lengths, and free it again
/// without finalizing. A template answers those questions; it holds no key material and
/// can never be finalized, because keys are only ever created in Key Vault.
pub struct Template {
    pub algorithm: &'static str,
    length: Option<u32>,
}

impl Template {
    pub fn new(algorithm: &str) -> Result<Self, KspError> {
        let algorithm = ALGORITHMS
            .iter()
            .copied()
            .find(|a| *a == algorithm)
            .ok_or(KspError::NotSupported("algorithm"))?;
        Ok(Self {
            algorithm,
            length: None,
        })
    }

    /// (minimum, maximum, increment, default) in bits. RSA sizes are the ones Key Vault
    /// accepts; an EC curve has exactly one size.
    pub fn lengths(&self) -> (u32, u32, u32, u32) {
        match self.algorithm {
            "RSA" => (2048, 4096, 1024, 2048),
            "ECDSA_P256" => (256, 256, 0, 256),
            "ECDSA_P384" => (384, 384, 0, 384),
            _ => (521, 521, 0, 521),
        }
    }

    fn group(&self) -> &'static str {
        if self.algorithm == "RSA" {
            "RSA"
        } else {
            "ECDSA"
        }
    }

    pub fn property(&self, name: &str) -> Result<Vec<u8>, KspError> {
        let (min, max, inc, default) = self.lengths();
        match name {
            PROP_LENGTHS => Ok([min, max, inc, default]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect()),
            PROP_LENGTH => Ok(u32_bytes(self.length.unwrap_or(default))),
            PROP_ALGORITHM => Ok(to_wide_bytes(self.algorithm)),
            PROP_ALGORITHM_GROUP => Ok(to_wide_bytes(self.group())),
            PROP_KEY_USAGE => Ok(u32_bytes(NCRYPT_ALLOW_SIGNING_FLAG)),
            PROP_EXPORT_POLICY => Ok(u32_bytes(0)),
            PROP_KEY_TYPE => Ok(u32_bytes(NCRYPT_MACHINE_KEY_FLAG)),
            PROP_SECURITY_DESCR_SUPPORT => Ok(u32_bytes(0)),
            _ => Err(KspError::NotSupported("unknown key property")),
        }
    }

    /// Accepts the settings callers make before they would finalize, so capability probing
    /// succeeds; nothing here is ever persisted.
    pub fn set_property(&mut self, name: &str, value: &[u8]) -> Result<(), KspError> {
        let as_u32 = || -> Result<u32, KspError> {
            value
                .get(..4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                .ok_or(KspError::InvalidParameter("property value too short"))
        };
        match name {
            PROP_LENGTH => {
                let bits = as_u32()?;
                let (min, max, inc, _) = self.lengths();
                let step_ok = inc == 0 || (bits - min.min(bits)) % inc == 0;
                if bits < min || bits > max || !step_ok {
                    return Err(KspError::InvalidParameter("unsupported key length"));
                }
                self.length = Some(bits);
                Ok(())
            }
            // Keys are never exportable.
            PROP_EXPORT_POLICY if as_u32()? == 0 => Ok(()),
            PROP_EXPORT_POLICY => Err(KspError::NotSupported("exportable keys")),
            PROP_KEY_USAGE | PROP_USE_CONTEXT | PROP_WINDOW_HANDLE | "Security Descr" => Ok(()),
            _ => Err(KspError::NotSupported("unknown key property")),
        }
    }
}

/// What a caller asked for when it created a key under a configured name.
///
/// `NCryptCreatePersistedKey` with a name that is listed in `config.json` does not generate
/// anything: the handle is bound to that pre-provisioned Key Vault key ("adoption"). This is
/// what AD CS needs to renew a CA certificate with a new key: it creates `<CA name>(1)`, sets
/// the length, finalizes, then signs. `finalize` only succeeds when the caller's request
/// matches the key that is already in Key Vault, so nobody ends up with a CA whose key is not
/// what they asked for.
pub struct Adoption {
    /// The algorithm id passed to `NCryptCreatePersistedKey`.
    requested_algorithm: String,
    /// `NCRYPT_LENGTH_PROPERTY`, if the caller set it.
    length: Option<u32>,
    finalized: bool,
}

/// Why an adoption request does not match the configured key.
#[derive(Debug, PartialEq, Eq)]
pub struct AdoptionMismatch {
    pub requested: String,
    pub actual: String,
}

impl Adoption {
    /// `algorithm` must be one this provider signs with (or the generic `ECDSA`).
    pub fn new(algorithm: &str) -> Result<Self, KspError> {
        if !ALGORITHMS.contains(&algorithm) && algorithm != "ECDSA" {
            return Err(KspError::NotSupported("algorithm"));
        }
        Ok(Self {
            requested_algorithm: algorithm.to_string(),
            length: None,
            finalized: false,
        })
    }

    pub fn finalized(&self) -> bool {
        self.finalized
    }

    /// Properties of a key that is not finalized yet: those of the Key Vault key, except the
    /// length a caller set (CNG reports a pending key's settings back to its creator).
    pub fn property(&self, key: &Key, name: &str, hprov: usize) -> Result<Vec<u8>, KspError> {
        match (name, self.length) {
            (PROP_LENGTH, Some(bits)) if !self.finalized => Ok(u32_bytes(bits)),
            _ => key.property(name, hprov),
        }
    }

    /// Settings a caller makes between create and finalize. Nothing is written to Key Vault;
    /// the values are checked against the key at `finalize`.
    pub fn set_property(&mut self, name: &str, value: &[u8]) -> Result<(), KspError> {
        if self.finalized {
            // Like an opened key: only per-call UI hints.
            return match name {
                PROP_USE_CONTEXT | PROP_WINDOW_HANDLE | PROP_SECURITY_DESCR => Ok(()),
                _ => Err(KspError::NotSupported(
                    "key properties are set in Key Vault",
                )),
            };
        }
        let as_u32 = || -> Result<u32, KspError> {
            value
                .get(..4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                .ok_or(KspError::InvalidParameter("property value too short"))
        };
        match name {
            PROP_LENGTH => {
                self.length = Some(as_u32()?);
                Ok(())
            }
            // Key Vault keys are never exportable.
            PROP_EXPORT_POLICY if as_u32()? == 0 => Ok(()),
            PROP_EXPORT_POLICY => Err(KspError::NotSupported("exportable keys")),
            // Usage is fixed in Key Vault (sign); access control is Azure RBAC plus the
            // provider's caller check, so a Windows security descriptor has nothing to protect.
            PROP_KEY_USAGE | PROP_USE_CONTEXT | PROP_WINDOW_HANDLE | PROP_SECURITY_DESCR => Ok(()),
            _ => Err(KspError::NotSupported("unknown key property")),
        }
    }

    /// Checks the request against the Key Vault key and, if it matches, makes the handle
    /// usable. Idempotent: the key already exists, so nothing is generated or overwritten.
    pub fn finalize(&mut self, key: &Key) -> Result<(), AdoptionMismatch> {
        let alg_ok = self.requested_algorithm == key.algorithm()
            || (self.requested_algorithm == "ECDSA" && key.algorithm_group() == "ECDSA");
        let len_ok = self.length.is_none_or(|bits| bits == key.bits());
        if !(alg_ok && len_ok) {
            let describe = |alg: &str, bits: Option<u32>| match bits {
                Some(b) => format!("{alg} {b} bits"),
                None => alg.to_string(),
            };
            return Err(AdoptionMismatch {
                requested: describe(&self.requested_algorithm, self.length),
                actual: describe(key.algorithm(), Some(key.bits())),
            });
        }
        self.finalized = true;
        Ok(())
    }

    /// Undoes `finalize` when the creation could not be completed.
    pub fn unfinalize(&mut self) {
        self.finalized = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeBackend;
    use crate::wide::from_pcwstr;
    use windows_sys::Win32::Security::Cryptography as c;

    const RSA: &[u8] = include_bytes!("../tests/fixtures/rsa2048.spki.der");
    const P256: &[u8] = include_bytes!("../tests/fixtures/p256.spki.der");
    const P384: &[u8] = include_bytes!("../tests/fixtures/p384.spki.der");

    fn setup() -> (Arc<FakeBackend>, Provider) {
        let backend = Arc::new(
            FakeBackend::default()
                .with_key("https://v/keys/rsa/1", RSA)
                .with_key("https://v/keys/p256/1", P256)
                .with_key("https://v/keys/p384/1", P384),
        );
        let config = Config::parse(
            r#"{"keys":{"RsaCA":"https://v/keys/rsa/1","EcCA":"https://v/keys/p256/1",
                "Ec384":"https://v/keys/p384/1","Dangling":"https://v/keys/gone/1"}}"#,
        )
        .unwrap();
        (backend.clone(), Provider::new(backend, config))
    }

    fn wstr(p: *const u16) -> String {
        unsafe { from_pcwstr(p) }.unwrap()
    }

    #[test]
    fn names_match_windows_sys_constants() {
        assert_eq!(PROP_ALGORITHM, wstr(c::NCRYPT_ALGORITHM_PROPERTY));
        assert_eq!(
            PROP_ALGORITHM_GROUP,
            wstr(c::NCRYPT_ALGORITHM_GROUP_PROPERTY)
        );
        assert_eq!(PROP_LENGTH, wstr(c::NCRYPT_LENGTH_PROPERTY));
        assert_eq!(PROP_KEY_USAGE, wstr(c::NCRYPT_KEY_USAGE_PROPERTY));
        assert_eq!(PROP_NAME, wstr(c::NCRYPT_NAME_PROPERTY));
        assert_eq!(PROP_UNIQUE_NAME, wstr(c::NCRYPT_UNIQUE_NAME_PROPERTY));
        assert_eq!(PROP_EXPORT_POLICY, wstr(c::NCRYPT_EXPORT_POLICY_PROPERTY));
        assert_eq!(
            PROP_PROVIDER_HANDLE,
            wstr(c::NCRYPT_PROVIDER_HANDLE_PROPERTY)
        );
        assert_eq!(PROP_IMPL_TYPE, wstr(c::NCRYPT_IMPL_TYPE_PROPERTY));
        assert_eq!(PROP_VERSION, wstr(c::NCRYPT_VERSION_PROPERTY));
        assert_eq!(
            PROP_MAX_NAME_LENGTH,
            wstr(c::NCRYPT_MAX_NAME_LENGTH_PROPERTY)
        );
        assert_eq!(
            PROP_SECURITY_DESCR_SUPPORT,
            wstr(c::NCRYPT_SECURITY_DESCR_SUPPORT_PROPERTY)
        );
        assert_eq!(PROP_KEY_TYPE, wstr(c::NCRYPT_KEY_TYPE_PROPERTY));
        assert_eq!(PROP_SECURITY_DESCR, wstr(c::NCRYPT_SECURITY_DESCR_PROPERTY));
        assert_eq!(BLOB_RSA_PUBLIC, wstr(c::BCRYPT_RSAPUBLIC_BLOB));
        assert_eq!(BLOB_ECC_PUBLIC, wstr(c::BCRYPT_ECCPUBLIC_BLOB));
        assert_eq!(ALGORITHMS[0], wstr(c::BCRYPT_RSA_ALGORITHM));
        assert_eq!(ALGORITHMS[1], wstr(c::BCRYPT_ECDSA_P256_ALGORITHM));
        assert_eq!(ALGORITHMS[2], wstr(c::BCRYPT_ECDSA_P384_ALGORITHM));
        assert_eq!(ALGORITHMS[3], wstr(c::BCRYPT_ECDSA_P521_ALGORITHM));
    }

    #[test]
    fn open_key_resolves_names() {
        let (_, p) = setup();
        let k = p.open_key("RsaCA").unwrap();
        assert_eq!(
            (k.bits(), k.algorithm(), k.algorithm_group()),
            (2048, "RSA", "RSA")
        );
        let k = p.open_key("Ec384").unwrap();
        assert_eq!(
            (k.bits(), k.algorithm(), k.algorithm_group()),
            (384, "ECDSA_P384", "ECDSA")
        );
    }

    #[test]
    fn open_key_errors() {
        let (_, p) = setup();
        assert!(matches!(p.open_key("nope"), Err(KspError::BadKeyset(_))));
        // In config but missing from the backend.
        assert!(matches!(
            p.open_key("Dangling"),
            Err(KspError::BadKeyset(_))
        ));
    }

    #[test]
    fn key_names_sorted() {
        let (_, p) = setup();
        assert_eq!(p.key_names(), ["Dangling", "Ec384", "EcCA", "RsaCA"]);
    }

    #[test]
    fn key_properties() {
        let (_, p) = setup();
        let k = p.open_key("RsaCA").unwrap();
        assert_eq!(k.property(PROP_LENGTH, 7).unwrap(), 2048u32.to_le_bytes());
        assert_eq!(k.property(PROP_KEY_USAGE, 7).unwrap(), 2u32.to_le_bytes());
        assert_eq!(
            k.property(PROP_EXPORT_POLICY, 7).unwrap(),
            0u32.to_le_bytes()
        );
        assert_eq!(k.property(PROP_ALGORITHM, 7).unwrap(), to_wide_bytes("RSA"));
        assert_eq!(k.property(PROP_NAME, 7).unwrap(), to_wide_bytes("RsaCA"));
        assert_eq!(
            k.property(PROP_PROVIDER_HANDLE, 7).unwrap(),
            7usize.to_le_bytes()
        );
        assert!(matches!(
            k.property("Bogus", 7),
            Err(KspError::NotSupported(_))
        ));
    }

    #[test]
    fn provider_properties() {
        let (_, p) = setup();
        assert_eq!(p.property(PROP_IMPL_TYPE).unwrap(), 1u32.to_le_bytes());
        // Required by certificate enrollment / AD CS setup before they list the provider.
        assert_eq!(
            p.property(PROP_MAX_NAME_LENGTH).unwrap(),
            255u32.to_le_bytes()
        );
        assert_eq!(p.property(PROP_NAME).unwrap(), to_wide_bytes(PROVIDER_NAME));
        assert_eq!(
            p.property(PROP_SECURITY_DESCR_SUPPORT).unwrap(),
            0u32.to_le_bytes()
        );
        let k = p.open_key("RsaCA").unwrap();
        assert_eq!(k.property(PROP_KEY_TYPE, 7).unwrap(), 0x20u32.to_le_bytes());
        assert!(p.property("Bogus").is_err());
        assert!(Provider::is_alg_supported("RSA").is_ok());
        assert!(Provider::is_alg_supported("ECDSA_P521").is_ok());
        assert!(Provider::is_alg_supported("AES").is_err());
    }

    #[test]
    fn export_blobs() {
        let (_, p) = setup();
        let rsa = p.open_key("RsaCA").unwrap();
        let blob = rsa.export_public(BLOB_RSA_PUBLIC).unwrap();
        assert_eq!(&blob[0..4], b"RSA1");
        assert!(matches!(
            rsa.export_public(BLOB_ECC_PUBLIC),
            Err(KspError::BadType)
        ));
        let ec = p.open_key("EcCA").unwrap();
        assert_eq!(&ec.export_public(BLOB_ECC_PUBLIC).unwrap()[0..4], b"ECS1");
        assert!(matches!(
            ec.export_public(BLOB_RSA_PUBLIC),
            Err(KspError::BadType)
        ));
    }

    #[test]
    fn rsa_sign_uses_the_padding_hash() {
        let (backend, p) = setup();
        let k = p.open_key("RsaCA").unwrap();
        assert_eq!(k.signature_len(), 256);
        for (len, hash, name) in [
            (32, HashAlg::Sha256, "SHA256"),
            (48, HashAlg::Sha384, "SHA384"),
            (64, HashAlg::Sha512, "SHA512"),
        ] {
            let sig = k
                .sign(&vec![len as u8; len], BCRYPT_PAD_PKCS1, Some(name))
                .unwrap();
            assert_eq!(sig.len(), 256);
            let calls = backend.calls.lock().unwrap();
            let (uri, scheme, digest) = calls.last().unwrap();
            assert_eq!(uri, "https://v/keys/rsa/1");
            assert_eq!(*scheme, SigScheme::RsaPkcs1(hash));
            assert_eq!(digest.len(), len);
        }
    }

    #[test]
    fn ec_sign_requires_matching_digest() {
        let (backend, p) = setup();
        let k = p.open_key("EcCA").unwrap();
        assert_eq!(k.signature_len(), 64);
        assert_eq!(k.sign(&[1; 32], 0, None).unwrap().len(), 64);
        assert_eq!(
            backend.calls.lock().unwrap().last().unwrap().1,
            SigScheme::Ecdsa(HashAlg::Sha256)
        );
        assert!(matches!(
            k.sign(&[1; 48], 0, None),
            Err(KspError::NotSupported(_))
        ));
        let k384 = p.open_key("Ec384").unwrap();
        assert_eq!(k384.sign(&[1; 48], 0, None).unwrap().len(), 96);
    }

    #[test]
    fn signing_emits_a_metric_and_only_names_the_key_when_audit_is_on() {
        use crate::diag::testing::Collect;
        let (_, p) = setup();
        let k = p.open_key("RsaCA").unwrap();
        let sink = Arc::new(Collect::default());
        diag::with_local_sinks(vec![sink.clone()], || {
            diag::set_audit(false);
            k.sign(&[1; 32], BCRYPT_PAD_PKCS1, Some("SHA256")).unwrap();
            diag::set_audit(true);
            k.sign(&[1; 32], BCRYPT_PAD_PKCS1, Some("SHA256")).unwrap();
            diag::set_audit(false);
        });

        let ev = sink.events();
        assert_eq!(ev.len(), 2);
        assert!(ev
            .iter()
            .all(|e| e.id == diag::id::SIGN_AUDIT && e.level == Level::Info));
        assert!(
            ev[0].props.iter().all(|(k, _)| *k != "key"),
            "no key name unless audit is on"
        );
        assert!(ev[1].props.iter().any(|(k, v)| *k == "key" && v == "RsaCA"));
        assert!(ev[0].measurements.iter().any(|(k, _)| *k == "durationMs"));
    }

    #[test]
    fn sign_rejects_bad_input() {
        let (backend, p) = setup();
        let k = p.open_key("RsaCA").unwrap();
        let pkcs1 = |digest: &[u8], alg: Option<&str>| k.sign(digest, BCRYPT_PAD_PKCS1, alg);
        assert!(matches!(
            pkcs1(&[1; 20], Some("SHA1")),
            Err(KspError::NotSupported(_))
        ));
        // The named hash must agree with the digest, and must be named at all.
        assert!(matches!(
            pkcs1(&[1; 32], Some("SHA512")),
            Err(KspError::NotSupported(_))
        ));
        assert!(matches!(
            pkcs1(&[1; 32], Some("MD5")),
            Err(KspError::NotSupported(_))
        ));
        assert!(matches!(
            pkcs1(&[1; 32], None),
            Err(KspError::InvalidParameter(_))
        ));
        assert!(matches!(
            k.sign(&[1; 32], 0, Some("SHA256")),
            Err(KspError::InvalidParameter(_))
        ));
        assert!(matches!(
            k.sign(&[1; 32], BCRYPT_PAD_PSS, Some("SHA256")),
            Err(KspError::NotSupported(_))
        ));
        assert!(matches!(
            k.sign(&[1; 32], 0x1234, Some("SHA256")),
            Err(KspError::BadFlags)
        ));
        assert!(
            backend.calls.lock().unwrap().is_empty(),
            "nothing reached Key Vault"
        );
        assert!(k
            .sign(
                &[1; 32],
                BCRYPT_PAD_PKCS1 | NCRYPT_SILENT_FLAG,
                Some("SHA256")
            )
            .is_ok());
        // PKCS#1 padding flag is meaningless for ECDSA.
        let ec = p.open_key("EcCA").unwrap();
        assert!(matches!(
            ec.sign(&[1; 32], BCRYPT_PAD_PKCS1, Some("SHA256")),
            Err(KspError::BadFlags)
        ));
    }

    #[test]
    fn rsa_hash_names_and_lengths() {
        assert_eq!(rsa_hash(Some("SHA384"), 48).unwrap(), HashAlg::Sha384);
        assert!(rsa_hash(Some("sha256"), 32).is_err(), "CNG ids are exact");
        assert!(rsa_hash(Some("SHA256"), 48).is_err());
        assert!(rsa_hash(None, 32).is_err());
    }

    #[test]
    fn callers_outside_the_policy_cannot_open_keys() {
        use crate::diag::testing::Collect;
        let (backend, p) = setup();
        let user = "S-1-5-21-7-7-7-1001";
        let sink = Arc::new(Collect::default());
        let r = diag::with_local_sinks(vec![sink.clone()], || {
            access::testing::as_caller(&[user, "S-1-5-32-545"], || p.open_key("RsaCA"))
        });
        assert!(matches!(r, Err(KspError::AccessDenied)));
        let ev = sink.events();
        assert_eq!(ev.len(), 1);
        assert_eq!(
            (ev[0].id, ev[0].level),
            (diag::id::CALLER_NOT_ALLOWED, Level::Warning)
        );
        assert!(ev[0]
            .props
            .iter()
            .any(|(k, v)| *k == "callerSid" && v == user));
        assert!(!ev[0].text().contains("RsaCA"), "no key name without audit");
        // Not even the public key was fetched for a refused caller.
        assert!(backend.calls.lock().unwrap().is_empty());

        // LocalSystem and administrators are allowed; extra SIDs come from the config.
        access::testing::as_caller(&[crate::access::SYSTEM], || p.open_key("RsaCA")).unwrap();
        access::testing::as_caller(&[user, crate::access::ADMINISTRATORS], || {
            p.open_key("RsaCA")
        })
        .unwrap();
        let config = Config::parse(&format!(
            r#"{{"keys":{{"RsaCA":"https://v/keys/rsa/1"}},"allowed_callers":["{user}"]}}"#
        ))
        .unwrap();
        let p2 = Provider::new(backend, config);
        access::testing::as_caller(&[user], || p2.open_key("RsaCA")).unwrap();
    }

    #[test]
    fn unknown_key_names_are_only_logged_with_audit() {
        use crate::diag::testing::Collect;
        let (_, p) = setup();
        let sink = Arc::new(Collect::default());
        diag::with_local_sinks(vec![sink.clone()], || {
            let _ = p.open_key("Typo\r\nInjected: yes");
        });
        let ev = sink.events();
        assert_eq!(ev[0].id, diag::id::KEY_NOT_CONFIGURED);
        assert!(!ev[0].text().contains("Typo"), "{}", ev[0].text());
    }

    #[test]
    fn algorithms_are_listed_only_from_the_cache() {
        let (_, p) = setup();
        // FakeBackend has no cache: nothing is known without a network lookup.
        assert_eq!(p.cached_algorithm("EcCA"), None);
        assert_eq!(p.cached_algorithm("NotConfigured"), None);
        let config = Config::parse(r#"{"keys":{"EcCA":"https://v/keys/p256/1"}}"#).unwrap();
        let cached = Provider::new(
            Arc::new(
                FakeBackend::default()
                    .with_key("https://v/keys/p256/1", P256)
                    .cached(),
            ),
            config,
        );
        assert_eq!(cached.cached_algorithm("EcCA"), Some("ECDSA_P256"));
    }

    #[test]
    fn new_keys_stay_hidden_until_created() {
        use crate::created::Memory;
        use crate::diag::testing::Collect;
        let backend = Arc::new(
            FakeBackend::default()
                .with_key("https://v/keys/rsa/1", RSA)
                .with_key("https://v/keys/rsa-k1/1", RSA),
        );
        let config = Config::parse(
            r#"{"keys":{"CA":"https://v/keys/rsa/1"},"new_keys":{"CA(1)":"https://v/keys/rsa-k1/1"}}"#,
        )
        .unwrap();
        let created = Arc::new(Memory::default());
        let p = Provider::with_created(backend.clone(), config, created.clone());
        let sink = Arc::new(Collect::default());
        let r = diag::with_local_sinks(vec![sink.clone()], || p.open_key("CA(1)"));
        // Not there yet (what AD CS checks before creating it), and no "not configured" noise.
        assert!(matches!(r, Err(KspError::BadKeyset(_))));
        assert!(sink.events().is_empty(), "{:?}", sink.events());
        assert_eq!(p.key_names(), ["CA"]);
        assert_eq!(p.creation("CA"), Creation::Existing);
        assert_eq!(p.creation("CA(1)"), Creation::New);
        assert_eq!(p.creation("CA(2)"), Creation::NotConfigured);
        // Creating binds it; recording makes it visible.
        let k = p.key_for_creation("CA(1)").unwrap();
        assert_eq!(k.uri, "https://v/keys/rsa-k1/1");
        p.record_creation(&k).unwrap();
        assert_eq!(
            created.uri("CA(1)").as_deref(),
            Some("https://v/keys/rsa-k1/1")
        );
        assert_eq!(p.open_key("CA(1)").unwrap().uri, "https://v/keys/rsa-k1/1");
        assert_eq!(p.key_names(), ["CA", "CA(1)"]);
        // Existing keys are never recorded.
        p.record_creation(&p.open_key("CA").unwrap()).unwrap();
        assert_eq!(created.uri("CA"), None);
        // A record for another URI (config.json changed since) does not count.
        let moved = Config::parse(
            r#"{"keys":{"CA":"https://v/keys/rsa/1"},"new_keys":{"CA(1)":"https://v/keys/rsa/1"}}"#,
        )
        .unwrap();
        let p2 = Provider::with_created(backend, moved, created);
        assert!(matches!(p2.open_key("CA(1)"), Err(KspError::BadKeyset(_))));
    }

    #[test]
    fn creation_applies_the_caller_check() {
        let (_, p) = setup();
        let r =
            access::testing::as_caller(&["S-1-5-21-7-7-7-1001"], || p.key_for_creation("RsaCA"));
        assert!(matches!(r, Err(KspError::AccessDenied)));
    }

    #[test]
    fn templates_describe_supported_lengths() {
        let lengths = |alg: &str| {
            let b = Template::new(alg).unwrap().property(PROP_LENGTHS).unwrap();
            b.chunks(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect::<Vec<_>>()
        };
        assert_eq!(lengths("RSA"), [2048, 4096, 1024, 2048]);
        assert_eq!(lengths("ECDSA_P384"), [384, 384, 0, 384]);
        assert!(matches!(
            Template::new("AES"),
            Err(KspError::NotSupported(_))
        ));
        let t = Template::new("ECDSA_P256").unwrap();
        assert_eq!(
            t.property(PROP_ALGORITHM_GROUP).unwrap(),
            to_wide_bytes("ECDSA")
        );
        assert_eq!(t.property(PROP_LENGTH).unwrap(), 256u32.to_le_bytes());
    }

    #[test]
    fn templates_accept_only_sensible_settings() {
        let mut t = Template::new("RSA").unwrap();
        t.set_property(PROP_LENGTH, &3072u32.to_le_bytes()).unwrap();
        assert_eq!(t.property(PROP_LENGTH).unwrap(), 3072u32.to_le_bytes());
        for bad in [1024u32, 2500, 8192] {
            assert!(
                t.set_property(PROP_LENGTH, &bad.to_le_bytes()).is_err(),
                "{bad}"
            );
        }
        assert!(t
            .set_property(PROP_EXPORT_POLICY, &0u32.to_le_bytes())
            .is_ok());
        assert!(matches!(
            t.set_property(PROP_EXPORT_POLICY, &1u32.to_le_bytes()),
            Err(KspError::NotSupported(_))
        ));
        assert!(t.set_property(PROP_USE_CONTEXT, &[0, 0]).is_ok());
        assert!(t.set_property(PROP_LENGTH, &[1]).is_err());
        assert!(t.set_property("Bogus", &[]).is_err());
    }
}
