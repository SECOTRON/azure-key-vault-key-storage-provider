//! Platform-neutral provider logic. The FFI layer (`ffi`) is a thin shim over this.

use crate::backend::{HashAlg, SigScheme, SignBackend};
use crate::config::Config;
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

pub struct Provider {
    backend: Arc<dyn SignBackend>,
    config: Config,
}

impl Provider {
    pub fn new(backend: Arc<dyn SignBackend>, config: Config) -> Self {
        Self { backend, config }
    }

    /// Resolves a CNG key name through the config and fetches its public key.
    pub fn open_key(&self, name: &str) -> Result<Key, KspError> {
        let Some(uri) = self.config.key_uri(name) else {
            // Usually a typo in the application or in config.json; say which name was asked for.
            diag::emit(
                Event::new(
                    diag::id::KEY_NOT_CONFIGURED,
                    "KeyNotConfigured",
                    Level::Warning,
                    format!("Key {name:?} was requested but is not listed in config.json."),
                )
                .prop("requestedName", name)
                .prop("configuredKeys", self.config.keys.len().to_string()),
            );
            return Err(KspError::BadKeyset(name.to_string()));
        };
        let uri = uri.to_string();
        let spki = self.backend.public_key_spki(&uri)?;
        let public = der::parse_spki(&spki)?;
        Ok(Key {
            backend: Arc::clone(&self.backend),
            name: name.to_string(),
            uri,
            public,
        })
    }

    /// Configured key names, sorted for stable enumeration.
    pub fn key_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.config.keys.keys().cloned().collect();
        v.sort();
        v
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
        match &self.public {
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

    /// Picks the signature scheme. The hash is inferred from the digest length, since
    /// Key Vault signs a pre-computed digest and CNG gives no other reliable hint.
    fn scheme(&self, digest_len: usize) -> Result<SigScheme, KspError> {
        let hash = match digest_len {
            32 => HashAlg::Sha256,
            48 => HashAlg::Sha384,
            64 => HashAlg::Sha512,
            _ => {
                return Err(KspError::NotSupported(
                    "digest length (need SHA-256/384/512)",
                ))
            }
        };
        match &self.public {
            PublicKey::Rsa { .. } => Ok(SigScheme::RsaPkcs1(hash)),
            PublicKey::Ec { curve, .. } => {
                // Key Vault ES256/ES384/ES512 pair each curve with exactly one hash.
                let want = match curve {
                    Curve::P256 => 32,
                    Curve::P384 => 48,
                    Curve::P521 => 64,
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

    pub fn sign(&self, digest: &[u8], flags: u32) -> Result<Vec<u8>, KspError> {
        match flags & !NCRYPT_SILENT_FLAG {
            0 => {}
            BCRYPT_PAD_PKCS1 if matches!(self.public, PublicKey::Rsa { .. }) => {}
            BCRYPT_PAD_PSS => return Err(KspError::NotSupported("RSA-PSS")),
            _ => return Err(KspError::BadFlags),
        }
        let scheme = self.scheme(digest.len())?;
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
    fn rsa_sign_dispatches_scheme_by_digest_length() {
        let (backend, p) = setup();
        let k = p.open_key("RsaCA").unwrap();
        assert_eq!(k.signature_len(), 256);
        for (len, hash) in [
            (32, HashAlg::Sha256),
            (48, HashAlg::Sha384),
            (64, HashAlg::Sha512),
        ] {
            let sig = k.sign(&vec![len as u8; len], BCRYPT_PAD_PKCS1).unwrap();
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
        assert_eq!(k.sign(&[1; 32], 0).unwrap().len(), 64);
        assert_eq!(
            backend.calls.lock().unwrap().last().unwrap().1,
            SigScheme::Ecdsa(HashAlg::Sha256)
        );
        assert!(matches!(
            k.sign(&[1; 48], 0),
            Err(KspError::NotSupported(_))
        ));
        let k384 = p.open_key("Ec384").unwrap();
        assert_eq!(k384.sign(&[1; 48], 0).unwrap().len(), 96);
    }

    #[test]
    fn signing_emits_a_metric_and_only_names_the_key_when_audit_is_on() {
        use crate::diag::testing::Collect;
        let (_, p) = setup();
        let k = p.open_key("RsaCA").unwrap();
        let sink = Arc::new(Collect::default());
        diag::with_local_sinks(vec![sink.clone()], || {
            diag::set_audit(false);
            k.sign(&[1; 32], 0).unwrap();
            diag::set_audit(true);
            k.sign(&[1; 32], 0).unwrap();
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
        let (_, p) = setup();
        let k = p.open_key("RsaCA").unwrap();
        assert!(matches!(
            k.sign(&[1; 20], 0),
            Err(KspError::NotSupported(_))
        )); // SHA-1
        assert!(matches!(
            k.sign(&[1; 32], BCRYPT_PAD_PSS),
            Err(KspError::NotSupported(_))
        ));
        assert!(matches!(k.sign(&[1; 32], 0x1234), Err(KspError::BadFlags)));
        assert!(k.sign(&[1; 32], NCRYPT_SILENT_FLAG).is_ok());
        // PKCS#1 padding flag is meaningless for ECDSA.
        let ec = p.open_key("EcCA").unwrap();
        assert!(matches!(
            ec.sign(&[1; 32], BCRYPT_PAD_PKCS1),
            Err(KspError::BadFlags)
        ));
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
