//! Live checks against Key Vault, with the identity and code paths the provider uses: a
//! token for the vault, the key (exists, enabled, `key_ops`), and a test signature.

use crate::backend::{HashAlg, SigScheme, SignBackend};
use crate::config::{create_vault_host, Config};
use crate::der::{parse_spki, Curve, PublicKey};
use crate::keyvault::KeyRef;
use sha2::Digest;

/// Name looked up in a `create` vault: it need not exist, the answer shows whether the
/// identity can read keys there.
pub const PROBE_NAME: &str = "secotron-akv-ksp-configure-probe";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok(String),
    Warn(String),
    Fail(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub subject: String,
    pub outcome: Outcome,
}

impl Check {
    pub fn failed(&self) -> bool {
        matches!(self.outcome, Outcome::Fail(_))
    }
}

impl std::fmt::Display for Check {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (tag, text) = match &self.outcome {
            Outcome::Ok(t) => ("OK  ", t),
            Outcome::Warn(t) => ("WARN", t),
            Outcome::Fail(t) => ("FAIL", t),
        };
        write!(f, "[{tag}] {}: {text}", self.subject)
    }
}

fn describe(pk: &PublicKey) -> String {
    match pk {
        PublicKey::Rsa { modulus, .. } => format!("RSA {}", crate::der::bit_length(modulus)),
        PublicKey::Ec { curve, .. } => format!("EC P-{}", curve.bits()),
    }
}

/// The scheme, digest and expected signature length of the test signature.
fn test_signature(pk: &PublicKey) -> (SigScheme, Vec<u8>, usize) {
    const MSG: &[u8] = b"secotron-akv-ksp configure test signature";
    match pk {
        PublicKey::Rsa { modulus, .. } => (
            SigScheme::RsaPkcs1(HashAlg::Sha256),
            sha2::Sha256::digest(MSG).to_vec(),
            modulus.len(),
        ),
        PublicKey::Ec { curve, .. } => {
            let (alg, digest) = match curve {
                Curve::P256 => (HashAlg::Sha256, sha2::Sha256::digest(MSG).to_vec()),
                Curve::P384 => (HashAlg::Sha384, sha2::Sha384::digest(MSG).to_vec()),
                Curve::P521 => (HashAlg::Sha512, sha2::Sha512::digest(MSG).to_vec()),
            };
            (SigScheme::Ecdsa(alg), digest, 2 * curve.coord_len())
        }
    }
}

fn check_key(backend: &dyn SignBackend, uri: &str, sign_test: bool) -> Outcome {
    let spki = match backend.public_key_spki(uri) {
        Ok(s) => s,
        Err(e) => return Outcome::Fail(e.to_string()),
    };
    let pk = match parse_spki(&spki) {
        Ok(pk) => pk,
        Err(e) => return Outcome::Fail(format!("unusable public key: {e}")),
    };
    let what = describe(&pk);
    let usage = backend.key_usage(uri);
    if !usage.sign && !usage.decrypt {
        return Outcome::Fail(format!(
            "{what}: the key's key_ops allow neither sign nor decrypt"
        ));
    }
    let pinned = KeyRef::parse(uri, false).is_ok_and(|k| k.version.is_some());
    let mut notes = Vec::new();
    if usage.sign && sign_test {
        let (scheme, digest, len) = test_signature(&pk);
        match backend.sign_digest(uri, scheme, &digest) {
            Ok(sig) if sig.len() == len => notes.push(format!(
                "test signature {}",
                crate::keyvault::jws_alg(scheme)
            )),
            Ok(sig) => {
                return Outcome::Fail(format!(
                    "{what}: test signature has {} bytes, expected {len}",
                    sig.len()
                ))
            }
            Err(e) => return Outcome::Fail(format!("{what}: test signature failed: {e}")),
        }
    } else if usage.sign {
        notes.push("sign not tested (--no-sign-test)".into());
    }
    if usage.decrypt {
        notes.push("decrypt allowed by key_ops, not tested".into());
    }
    let text = format!("{what}, {}", notes.join(", "));
    if pinned {
        Outcome::Ok(text)
    } else {
        Outcome::Warn(format!(
            "{text}; the URI has no version: pin it so a new key version cannot change the key \
             (event 205)"
        ))
    }
}

/// Every check for a configuration: each `keys` / `new_keys` entry, then each `create` vault.
pub fn run(cfg: &Config, backend: &dyn SignBackend, sign_test: bool) -> Vec<Check> {
    let mut out = Vec::new();
    for (section, map) in [("keys", &cfg.keys), ("new_keys", &cfg.new_keys)] {
        let mut names: Vec<&String> = map.keys().collect();
        names.sort();
        for name in names {
            out.push(Check {
                subject: format!("{section} {name:?}"),
                outcome: check_key(backend, &map[name], sign_test),
            });
        }
    }
    let mut processes: Vec<&String> = cfg.create.keys().collect();
    processes.sort();
    for process in processes {
        let vault = &cfg.create[process].vault;
        let outcome = match create_vault_host(vault) {
            Err(e) => Outcome::Fail(e),
            Ok(host) => match backend.find_key(&host, PROBE_NAME) {
                Ok(_) => Outcome::Ok(format!(
                    "{host} reachable and keys readable; keys/create is not tested (no key is created)"
                )),
                Err(e) => Outcome::Fail(e.to_string()),
            },
        };
        out.push(Check {
            subject: format!("create {process:?}"),
            outcome,
        });
    }
    out
}

/// The URI with the key's current version, for an unversioned URI (a versioned one is
/// returned as is).
pub fn pin(backend: &dyn SignBackend, uri: &str) -> Result<String, String> {
    let kr = KeyRef::parse(uri, false).map_err(|e| e.to_string())?;
    if kr.version.is_some() {
        return Ok(uri.to_string());
    }
    let name = kr.base.rsplit('/').next().unwrap_or_default().to_string();
    let vault = format!("https://{}", kr.host());
    match backend.find_key(&vault, &name).map_err(|e| e.to_string())? {
        Some(k) => Ok(k.kid),
        None => Err(format!("key {name:?} not found in {vault}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{BackendError, KeyUsage, NamedKey};
    use crate::fake::FakeBackend;

    const RSA2048: &[u8] = include_bytes!("../../tests/fixtures/rsa2048.spki.der");
    const P384: &[u8] = include_bytes!("../../tests/fixtures/p384.spki.der");
    const URI: &str = "https://kv-pki.vault.azure.net/keys/root/0123456789abcdef0123456789abcdef";
    const EC: &str = "https://kv-pki.vault.azure.net/keys/ocsp/0123456789abcdef0123456789abcdef";
    const UNPINNED: &str = "https://kv-pki.vault.azure.net/keys/root";

    fn cfg(json: &str) -> Config {
        Config::load(json).unwrap()
    }

    #[test]
    fn signs_a_test_digest_per_key_with_its_algorithm() {
        let b = FakeBackend::default()
            .with_key(URI, RSA2048)
            .with_key(EC, P384);
        let c = cfg(&format!(r#"{{"keys":{{"CA":"{URI}","OCSP":"{EC}"}}}}"#));
        let checks = run(&c, &b, true);
        assert_eq!(checks.len(), 2);
        assert!(
            checks.iter().all(|c| matches!(c.outcome, Outcome::Ok(_))),
            "{checks:?}"
        );
        assert!(
            checks[0]
                .to_string()
                .contains("RSA 2048, test signature RS256"),
            "{}",
            checks[0]
        );
        assert!(
            checks[1]
                .to_string()
                .contains("EC P-384, test signature ES384"),
            "{}",
            checks[1]
        );
        let calls = b.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].2.len(), 48);
    }

    #[test]
    fn a_missing_key_fails_and_sign_test_can_be_skipped() {
        let b = FakeBackend::default().with_key(URI, RSA2048);
        let c = cfg(&format!(r#"{{"keys":{{"CA":"{URI}","Gone":"{EC}"}}}}"#));
        let checks = run(&c, &b, false);
        assert!(!checks[0].failed());
        assert!(checks[0].to_string().contains("sign not tested"));
        assert!(checks[1].failed(), "{}", checks[1]);
        assert!(b.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn decrypt_only_and_unusable_keys() {
        let b = FakeBackend::default()
            .with_key(URI, RSA2048)
            .with_usage(
                URI,
                KeyUsage {
                    sign: false,
                    decrypt: true,
                },
            )
            .with_key(EC, P384)
            .with_usage(
                EC,
                KeyUsage {
                    sign: false,
                    decrypt: false,
                },
            );
        let c = cfg(&format!(r#"{{"keys":{{"A":"{URI}","B":"{EC}"}}}}"#));
        let checks = run(&c, &b, true);
        assert!(checks[0]
            .to_string()
            .contains("decrypt allowed by key_ops, not tested"));
        assert!(checks[1].failed());
    }

    #[test]
    fn unpinned_keys_warn_and_can_be_pinned() {
        let kid = "https://kv-pki.vault.azure.net/keys/root/0123456789abcdef0123456789abcdef";
        let b = FakeBackend::default().with_key(UNPINNED, RSA2048);
        b.named.lock().unwrap().insert(
            "https://kv-pki.vault.azure.net/keys/root".into(),
            NamedKey {
                kid: kid.into(),
                spki: RSA2048.to_vec(),
                tags: Default::default(),
                usage: KeyUsage::ALL,
            },
        );
        let c = cfg(&format!(r#"{{"keys":{{"CA":"{UNPINNED}"}}}}"#));
        assert!(matches!(run(&c, &b, true)[0].outcome, Outcome::Warn(_)));
        assert_eq!(pin(&b, UNPINNED).unwrap(), kid);
        assert_eq!(pin(&b, kid).unwrap(), kid);
        assert!(pin(&b, "https://kv-pki.vault.azure.net/keys/nope").is_err());
    }

    struct Denied;
    impl SignBackend for Denied {
        fn public_key_spki(&self, _: &str) -> Result<Vec<u8>, BackendError> {
            Err(BackendError::Unavailable(
                "Key Vault denied access (403)".into(),
            ))
        }
        fn sign_digest(&self, _: &str, _: SigScheme, _: &[u8]) -> Result<Vec<u8>, BackendError> {
            unreachable!()
        }
        fn find_key(&self, _: &str, _: &str) -> Result<Option<NamedKey>, BackendError> {
            Err(BackendError::Unavailable(
                "Key Vault denied access (403)".into(),
            ))
        }
    }

    #[test]
    fn create_vaults_are_probed_without_creating() {
        let c = cfg(&format!(
            r#"{{"keys":{{"CA":"{URI}"}},"create":{{"dns.exe":{{"vault":"https://kv-dnssec.vault.azure.net","kty":["RSA-HSM"]}}}}}}"#
        ));
        let b = FakeBackend::default().with_key(URI, RSA2048);
        let checks = run(&c, &b, true);
        assert!(
            checks[1].to_string().contains("keys/create is not tested"),
            "{}",
            checks[1]
        );
        assert!(b.creates.lock().unwrap().is_empty());
        let checks = run(&c, &Denied, true);
        assert!(checks.iter().all(Check::failed));
        assert!(checks[0].to_string().contains("403"));
    }
}
