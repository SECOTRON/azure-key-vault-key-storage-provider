//! Platform-neutral provider logic. The FFI layer (`ffi`) is a thin shim over this.

use crate::access;
use crate::backend::{DecryptScheme, HashAlg, KeyUsage, NewKeySpec, SigScheme, SignBackend};
use crate::config::{Config, CreatePolicy};
use crate::created::{self, CreatedKeys};
use crate::der::{self, Curve, PublicKey};
use crate::diag::{self, Event, Level};
use crate::error::KspError;
use crate::wide::to_wide_bytes;
use std::sync::Arc;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_PAD_PKCS1, BCRYPT_PAD_PSS, NCRYPT_ALLOW_ALL_USAGES, NCRYPT_ALLOW_DECRYPT_FLAG,
    NCRYPT_ALLOW_SIGNING_FLAG, NCRYPT_IMPL_HARDWARE_FLAG, NCRYPT_MACHINE_KEY_FLAG,
    NCRYPT_PAD_OAEP_FLAG, NCRYPT_PAD_PKCS1_FLAG, NCRYPT_SILENT_FLAG,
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

/// Name of this computer, for the tags of created keys.
pub fn host_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into())
}

pub struct Provider {
    backend: Arc<dyn SignBackend>,
    config: Config,
    created: Arc<dyn CreatedKeys>,
    /// Keys this provider created in Key Vault (`create`), by CNG name.
    generated: Arc<dyn CreatedKeys>,
    /// Executable file name of this process (matched against `create`).
    process: String,
}

/// What `CreatePersistedKey` may do with a name.
#[derive(Debug, PartialEq, Eq)]
pub enum Creation {
    /// Listed under `keys`: an existing key; creating it again binds to it (idempotent).
    Existing,
    /// Listed under `new_keys`: invisible until created; creating it records the binding.
    New,
    /// Not in config.json, but this process may create keys in Key Vault (`create`).
    Generate,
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
            generated: created::generated_store(),
            process: process_name(),
        }
    }

    /// Replaces the record of created keys (tests).
    pub fn with_generated(mut self, generated: Arc<dyn CreatedKeys>) -> Self {
        self.generated = generated;
        self
    }

    /// Acts as if loaded into `process` (tests).
    pub fn as_process(mut self, process: &str) -> Self {
        self.process = process.to_string();
        self
    }

    /// The URI a name opens: a `keys` entry, a `new_keys` entry once a caller created it
    /// (bound to the same URI that config.json still lists), or a key this provider created in
    /// a vault that is still listed under `create`.
    fn resolve(&self, name: &str) -> Option<String> {
        if let Some(uri) = self.config.key_uri(name) {
            return Some(uri.to_string());
        }
        if let Some(uri) = self.config.new_key_uri(name) {
            return (self.created.uri(name).as_deref() == Some(uri)).then(|| uri.to_string());
        }
        self.generated_uri(name)
    }

    /// The key id of a key this provider created under `name`, if its vault is still listed.
    fn generated_uri(&self, name: &str) -> Option<String> {
        self.generated
            .uri(name)
            .filter(|uri| self.config.is_create_vault(uri))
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
        let usage = self.backend.key_usage(uri);
        Ok(Key::new(
            Arc::clone(&self.backend),
            name.to_string(),
            uri.to_string(),
            public,
            usage,
        ))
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
        self.fetch(name, &uri)
    }

    /// Whether `CreatePersistedKey` may bind `name`, and how.
    pub fn creation(&self, name: &str) -> Creation {
        if self.config.key_uri(name).is_some() {
            Creation::Existing
        } else if self.config.new_key_uri(name).is_some() {
            Creation::New
        } else if self.config.create_policy(&self.process).is_some() {
            Creation::Generate
        } else {
            Creation::NotConfigured
        }
    }

    /// Starts creating a new key `name` in Key Vault for this process (`create`). Same caller
    /// check as `open_key`. A name that exists already is refused: nothing is ever replaced.
    pub fn start_generation(
        &self,
        name: &str,
        algorithm: &str,
        overwrite: bool,
    ) -> Result<Generation, KspError> {
        let policy = self
            .config
            .create_policy(&self.process)
            .ok_or(KspError::NotSupported("key creation"))?;
        self.check_caller(name)?;
        if self.resolve(name).is_some() {
            if overwrite {
                return Err(self.refuse_generation(
                    name,
                    "it would replace an existing key with the same name; this provider never \
                     replaces existing keys",
                ));
            }
            return Err(KspError::Exists);
        }
        let template = Template::new(algorithm).map_err(|_| {
            self.refuse_generation(
                name,
                &format!(
                    "algorithm {} is not supported (RSA, ECDSA_P256, ECDSA_P384, ECDSA_P521)",
                    diag::sanitize(algorithm)
                ),
            )
        })?;
        let family_ok = policy
            .kty
            .iter()
            .any(|k| k.is_rsa() == (algorithm == "RSA"));
        if !family_ok {
            return Err(self.refuse_generation(
                name,
                &format!(
                    "{algorithm} keys are not allowed: kty for this process lists {}",
                    kty_list(policy)
                ),
            ));
        }
        Ok(Generation {
            name: name.to_string(),
            policy: policy.clone(),
            template,
        })
    }

    /// Reports a creation request a listed process may not make (event 210).
    pub fn refuse_generation(&self, name: &str, why: &str) -> KspError {
        let mut ev = Event::new(
            diag::id::KEY_CREATE_REFUSED,
            "KeyCreateRefused",
            Level::Warning,
            format!("A new key was not created in Key Vault: {why}."),
        )
        .prop("process", diag::sanitize(&self.process));
        if diag::audit_enabled() {
            ev = ev.prop("key", diag::sanitize(name));
        }
        diag::emit(ev);
        KspError::NotSupported("key creation")
    }

    /// Creates the key in Key Vault (or finds the one an earlier, interrupted attempt for the
    /// same name created there) and records the binding for every process.
    pub fn generate(&self, g: &Generation) -> Result<Key, KspError> {
        let spec = g
            .spec()
            .map_err(|why| self.refuse_generation(&g.name, &why))?;
        let kv_name = key_vault_name(&g.policy.prefix, &g.name);
        let vault = g.policy.vault.trim_end_matches('/');
        let host = host_name();
        let fail = |what: String| {
            let mut ev = Event::new(
                diag::id::KEY_CREATE_FAILED,
                "KeyCreateFailed",
                Level::Error,
                format!("A new key could not be created in Key Vault {vault}: {what}"),
            )
            .prop("process", diag::sanitize(&self.process))
            .prop("keyVaultKey", kv_name.clone());
            if diag::audit_enabled() {
                ev = ev.prop("key", diag::sanitize(&g.name));
            }
            diag::emit(ev);
        };
        let existing = self
            .backend
            .find_key(vault, &kv_name)
            .inspect_err(|e| fail(format!("looking up {kv_name} failed: {e}")))?;
        let (made, reused) = match existing {
            // An earlier attempt for this name on this computer created it: use it.
            Some(k)
                if k.tags.get("cng-name") == Some(&g.name) && k.tags.get("host") == Some(&host) =>
            {
                // It must also allow what this request asks for, no more and no less: a key
                // created for signing is not silently handed out for decryption (or back).
                let wanted = spec_usage(&spec);
                if k.usage != wanted {
                    fail(format!(
                        "{kv_name} exists from an earlier attempt for this key name, but it {} \
                         and this request asks that it {}; nothing was changed",
                        usage_text(k.usage),
                        usage_text(wanted)
                    ));
                    return Err(KspError::Exists);
                }
                (k, true)
            }
            Some(_) => {
                fail(format!(
                    "a key named {kv_name} exists already for another key name or computer; \
                     nothing was changed"
                ));
                return Err(KspError::Exists);
            }
            None => {
                let mut tags: Vec<(String, String)> = g
                    .policy
                    .tags
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                tags.extend([
                    ("cng-name".into(), g.name.clone()),
                    ("host".into(), host.clone()),
                    ("process".into(), self.process.clone()),
                    (
                        "created-by".into(),
                        format!("{PROVIDER_NAME} {}", env!("CARGO_PKG_VERSION")),
                    ),
                ]);
                let k = self
                    .backend
                    .create_key(vault, &kv_name, &spec, &tags)
                    .inspect_err(|e| fail(format!("creating {kv_name} failed: {e}")))?;
                (k, false)
            }
        };
        let public = der::parse_spki(&made.spki)?;
        let key = Key::new(
            Arc::clone(&self.backend),
            g.name.clone(),
            made.kid.clone(),
            public,
            spec_usage(&spec),
        );
        if let Err(why) = g.matches(&key) {
            fail(format!("{kv_name} is {why}, not what was requested"));
            return Err(KspError::Internal(format!(
                "{kv_name} does not match the request"
            )));
        }
        if let Err(e) = self.generated.record(&g.name, &made.kid) {
            fail(format!(
                "{kv_name} was created but could not be recorded ({e}); retrying with the same \
                 key name uses it"
            ));
            return Err(KspError::Internal(e));
        }
        let mut ev = Event::new(
            diag::id::KEY_CREATED,
            "KeyCreated",
            Level::Info,
            format!(
                "{} a {} {}-bit key in Key Vault: {} (key_ops {}, not exportable).",
                if reused {
                    "Used the key an earlier attempt created,"
                } else {
                    "Created"
                },
                spec.kty,
                key.bits(),
                made.kid,
                spec.key_ops.join("/")
            ),
        )
        .prop("process", diag::sanitize(&self.process))
        .prop("keyVaultKey", made.kid.clone());
        if diag::audit_enabled() {
            ev = ev.prop("key", diag::sanitize(&g.name));
        }
        diag::emit(ev);
        Ok(key)
    }

    /// Whether `name` is a key this provider created in Key Vault.
    pub fn is_generated(&self, name: &str) -> bool {
        self.config.key_uri(name).is_none()
            && self.config.new_key_uri(name).is_none()
            && self.generated_uri(name).is_some()
    }

    /// `NCryptDeleteKey` of a created key: deletes it in Key Vault (soft delete: recoverable
    /// for the vault's retention period, and never purged by this provider), then forgets the
    /// name. Whether that is allowed is the vault's RBAC decision: without keys/delete the call
    /// fails with access denied and nothing changes, as does a Key Vault outage.
    pub fn delete_generated(&self, name: &str) -> Result<(), KspError> {
        let uri = self
            .generated_uri(name)
            .ok_or_else(|| KspError::BadKeyset(name.to_string()))?;
        let with_name = |mut ev: Event| {
            ev = ev
                .prop("process", diag::sanitize(&self.process))
                .prop("keyVaultKey", uri.clone());
            if diag::audit_enabled() {
                ev = ev.prop("key", diag::sanitize(name));
            }
            ev
        };
        let deleted = self.backend.delete_key(&uri).inspect_err(|e| {
            diag::emit(with_name(Event::new(
                diag::id::KEY_CREATE_FAILED,
                "KeyDeleteFailed",
                Level::Error,
                format!("A created key could not be deleted in Key Vault ({e}); nothing changed."),
            )))
        })?;
        if !deleted {
            diag::emit(with_name(Event::new(
                diag::id::KEY_CREATE_REFUSED,
                "KeyDeleteRefused",
                Level::Warning,
                "A created key was not deleted: Key Vault denied the delete (the identity has \
                 no Microsoft.KeyVault/vaults/keys/delete). Nothing changed; the key still opens. \
                 Grant keys/delete on the vault if deleting through CNG should remove keys.",
            )));
            return Err(KspError::AccessDenied);
        }
        if let Err(e) = self.generated.remove(name) {
            // Key Vault deleted the key but the name still points at it: opening it fails
            // until the record is removed by hand.
            diag::emit(with_name(Event::new(
                diag::id::KEY_CREATE_FAILED,
                "KeyDeleteFailed",
                Level::Error,
                format!(
                    "A created key was deleted in Key Vault ({uri} is soft-deleted), but its \
                     record could not be removed ({e}): the key name now points at a deleted \
                     key. Remove the value from HKLM\\{} by hand.",
                    created::GENERATED_REGISTRY_KEY
                ),
            )));
            return Err(KspError::Internal(e));
        }
        diag::emit(with_name(Event::new(
            diag::id::KEY_CREATED,
            "KeyDeleted",
            Level::Info,
            format!(
                "A created key was deleted through CNG and in Key Vault: {uri} is soft-deleted \
                 (recoverable during the vault's retention period)."
            ),
        )));
        Ok(())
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

    /// Key names that exist (`keys`, `new_keys` that were created, and keys this provider
    /// created), sorted for stable enumeration.
    pub fn key_names(&self) -> Vec<String> {
        let generated = if self.config.create.is_empty() {
            Vec::new()
        } else {
            self.generated.names()
        };
        let mut v: Vec<String> = self
            .config
            .keys
            .keys()
            .chain(self.config.new_keys.keys())
            .cloned()
            .chain(generated)
            .filter(|n| self.resolve(n).is_some())
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// A configured key's algorithm id if its public key is already cached; no network.
    pub fn cached_algorithm(&self, name: &str) -> Option<&'static str> {
        let spki = self.backend.cached_public_key_spki(&self.resolve(name)?)?;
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

fn kty_list(policy: &CreatePolicy) -> String {
    policy
        .kty
        .iter()
        .map(|k| k.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The Key Vault key name for a created key: `prefix` + the CNG name with every run of
/// characters Key Vault does not allow (`[0-9a-zA-Z-]` only) replaced by `-`. If that changed
/// the name, or it had to be shortened to 127 characters, the first 8 hex digits of the
/// SHA-256 of the exact CNG name are appended, so different CNG names never share a key name.
/// `{EE60E711-...}` becomes `<prefix>EE60E711-...-<hash>`.
pub fn key_vault_name(prefix: &str, cng_name: &str) -> String {
    use sha2::{Digest, Sha256};
    const MAX: usize = 127;
    let mut core = String::with_capacity(cng_name.len());
    for c in cng_name.chars() {
        if c.is_ascii_alphanumeric() {
            core.push(c);
        } else if !core.ends_with('-') {
            core.push('-');
        }
    }
    let core = core.trim_matches('-');
    if core == cng_name && prefix.len() + core.len() <= MAX {
        return format!("{prefix}{core}");
    }
    let hash: String = Sha256::digest(cng_name.as_bytes())[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let room = MAX - prefix.len() - hash.len() - 1;
    let core = core[..core.len().min(room)].trim_end_matches('-');
    if core.is_empty() {
        format!("{prefix}{hash}")
    } else {
        format!("{prefix}{core}-{hash}")
    }
}

/// A new key a listed process (`create`) is creating: the caller's settings until
/// `NCryptFinalizeKey` creates it in Key Vault.
pub struct Generation {
    pub name: String,
    policy: CreatePolicy,
    template: Template,
}

impl Generation {
    pub fn algorithm(&self) -> &'static str {
        self.template.algorithm
    }

    /// Properties before finalizing: the caller's settings.
    pub fn property(&self, name: &str) -> Result<Vec<u8>, KspError> {
        match name {
            PROP_NAME | PROP_UNIQUE_NAME => Ok(to_wide_bytes(&self.name)),
            _ => self.template.property(name),
        }
    }

    /// Settings between create and finalize (length checked against Key Vault's sizes;
    /// never exportable).
    pub fn set_property(&mut self, name: &str, value: &[u8]) -> Result<(), KspError> {
        self.template.set_property(name, value)
    }

    /// What to ask Key Vault for: the first allowed key type of the requested family.
    pub fn spec(&self) -> Result<NewKeySpec, String> {
        let rsa = self.template.algorithm == "RSA";
        let kty = self
            .policy
            .kty
            .iter()
            .copied()
            .find(|k| k.is_rsa() == rsa)
            .ok_or_else(|| {
                format!(
                    "{} keys are not allowed: kty lists {}",
                    self.template.algorithm,
                    kty_list(&self.policy)
                )
            })?;
        let bits = self.template.length.unwrap_or(self.template.lengths().3);
        let kty = kty.as_str();
        let key_ops = self.key_ops()?;
        Ok(if rsa {
            NewKeySpec {
                kty,
                key_size: Some(bits),
                crv: None,
                key_ops,
            }
        } else {
            NewKeySpec {
                kty,
                key_size: None,
                crv: Some(match self.template.algorithm {
                    "ECDSA_P256" => "P-256",
                    "ECDSA_P384" => "P-384",
                    _ => "P-521",
                }),
                key_ops,
            }
        })
    }

    /// Key Vault `key_ops` for the caller's NCRYPT_KEY_USAGE_PROPERTY: signing when it is not
    /// set (least privilege), decryption only when asked for and only for RSA. Key agreement
    /// alone is refused: Key Vault has no key agreement operation.
    fn key_ops(&self) -> Result<Vec<&'static str>, String> {
        let rsa = self.template.algorithm == "RSA";
        let usage = self.template.usage.unwrap_or(NCRYPT_ALLOW_SIGNING_FLAG);
        let all = usage & NCRYPT_ALLOW_ALL_USAGES == NCRYPT_ALLOW_ALL_USAGES;
        let mut ops = Vec::new();
        if all || usage & NCRYPT_ALLOW_SIGNING_FLAG != 0 {
            ops.extend(["sign", "verify"]);
        }
        if rsa && (all || usage & NCRYPT_ALLOW_DECRYPT_FLAG != 0) {
            ops.extend(["encrypt", "decrypt"]);
        }
        if ops.is_empty() {
            return Err(format!(
                "key usage 0x{usage:X} is not available for a {} key in Key Vault (it signs, \
                 and decrypts with RSA; it has no key agreement)",
                self.template.algorithm
            ));
        }
        Ok(ops)
    }

    /// Whether a Key Vault key is what was requested; `Err` describes it if not.
    fn matches(&self, key: &Key) -> Result<(), String> {
        let bits = self.template.length.unwrap_or(self.template.lengths().3);
        if key.algorithm() == self.template.algorithm && key.bits() == bits {
            Ok(())
        } else {
            Err(format!("{} {} bits", key.algorithm(), key.bits()))
        }
    }
}

/// What a created key may do, from the `key_ops` it was created with.
fn spec_usage(spec: &NewKeySpec) -> KeyUsage {
    KeyUsage {
        sign: spec.key_ops.contains(&"sign"),
        decrypt: spec.key_ops.contains(&"decrypt"),
    }
}

/// What a usage allows, for messages.
fn usage_text(usage: KeyUsage) -> &'static str {
    match (usage.sign, usage.decrypt) {
        (true, true) => "signs and decrypts",
        (true, false) => "only signs",
        (false, true) => "only decrypts",
        (false, false) => "neither signs nor decrypts",
    }
}

/// NCRYPT_KEY_USAGE_PROPERTY value for a key.
fn usage_flags(usage: KeyUsage) -> u32 {
    let mut v = 0;
    if usage.sign {
        v |= NCRYPT_ALLOW_SIGNING_FLAG;
    }
    if usage.decrypt {
        v |= NCRYPT_ALLOW_DECRYPT_FLAG;
    }
    v
}

/// The Key Vault scheme for an NCryptDecrypt request: `flags` without NCRYPT_SILENT_FLAG,
/// `oaep_hash` the `pszAlgId` of BCRYPT_OAEP_PADDING_INFO, `label_len` its `cbLabel`.
pub fn decrypt_scheme(
    flags: u32,
    oaep_hash: Option<&str>,
    label_len: u32,
) -> Result<DecryptScheme, KspError> {
    match flags & !NCRYPT_SILENT_FLAG {
        NCRYPT_PAD_OAEP_FLAG => {
            if label_len != 0 {
                return Err(KspError::NotSupported("an OAEP label (Key Vault has none)"));
            }
            match oaep_hash {
                Some("SHA1") => Ok(DecryptScheme::OaepSha1),
                Some("SHA256") => Ok(DecryptScheme::OaepSha256),
                Some(_) => Err(KspError::NotSupported(
                    "OAEP hash (Key Vault: SHA1 or SHA256)",
                )),
                None => Err(KspError::InvalidParameter(
                    "OAEP needs BCRYPT_OAEP_PADDING_INFO with pszAlgId",
                )),
            }
        }
        NCRYPT_PAD_PKCS1_FLAG => Ok(DecryptScheme::Pkcs1),
        0 => Err(KspError::InvalidParameter(
            "RSA decryption needs a padding flag",
        )),
        _ => Err(KspError::NotSupported(
            "padding (Key Vault: OAEP or PKCS#1)",
        )),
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
    /// From the Key Vault key's `key_ops`; EC keys never decrypt.
    pub usage: KeyUsage,
}

impl Key {
    fn new(
        backend: Arc<dyn SignBackend>,
        name: String,
        uri: String,
        public: PublicKey,
        usage: KeyUsage,
    ) -> Self {
        let rsa = matches!(public, PublicKey::Rsa { .. });
        Self {
            backend,
            name,
            uri,
            public,
            usage: KeyUsage {
                decrypt: usage.decrypt && rsa,
                ..usage
            },
        }
    }

    /// Decrypts an RSA ciphertext in Key Vault (`scheme` from `decrypt_scheme`).
    pub fn decrypt(&self, ciphertext: &[u8], scheme: DecryptScheme) -> Result<Vec<u8>, KspError> {
        if !matches!(self.public, PublicKey::Rsa { .. }) {
            return Err(KspError::NotSupported("decryption with an EC key"));
        }
        if !self.usage.decrypt {
            return Err(KspError::NotSupported(
                "the Key Vault key does not allow decrypt (key_ops)",
            ));
        }
        if ciphertext.len() != self.signature_len() {
            return Err(KspError::InvalidParameter(
                "ciphertext length differs from the key length",
            ));
        }
        let started = std::time::Instant::now();
        let plain = self.backend.decrypt(&self.uri, scheme, ciphertext);
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let mut ev = match &plain {
            Ok(_) => Event::new(
                diag::id::DECRYPT_AUDIT,
                "DecryptCompleted",
                Level::Info,
                "Decryption completed.",
            ),
            Err(e) => Event::new(
                diag::id::DECRYPT_FAILED,
                "DecryptFailed",
                Level::Error,
                format!("Decryption failed: {e}"),
            ),
        }
        .prop("scheme", format!("{scheme:?}"))
        .measure("durationMs", ms);
        if diag::audit_enabled() {
            ev = ev.prop("key", self.name.clone());
        }
        diag::emit(ev);
        Ok(plain?)
    }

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
            PROP_KEY_USAGE => Ok(u32_bytes(usage_flags(self.usage))),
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
        if !self.usage.sign {
            return Err(KspError::NotSupported(
                "the Key Vault key does not allow sign (key_ops)",
            ));
        }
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
    /// NCRYPT_KEY_USAGE_PROPERTY, if the caller set it.
    usage: Option<u32>,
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
            usage: None,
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
            PROP_KEY_USAGE => Ok(u32_bytes(self.usage.unwrap_or(NCRYPT_ALLOW_SIGNING_FLAG))),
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
            PROP_KEY_USAGE => {
                self.usage = Some(as_u32()?);
                Ok(())
            }
            PROP_USE_CONTEXT | PROP_WINDOW_HANDLE | "Security Descr" => Ok(()),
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
        // key_ops absent (the fake): RSA signs and decrypts.
        assert_eq!(k.property(PROP_KEY_USAGE, 7).unwrap(), 3u32.to_le_bytes());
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
            diag::testing::with_audit(false, || {
                k.sign(&[1; 32], BCRYPT_PAD_PKCS1, Some("SHA256")).unwrap()
            });
            diag::testing::with_audit(true, || {
                k.sign(&[1; 32], BCRYPT_PAD_PKCS1, Some("SHA256")).unwrap()
            });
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

    const VAULT: &str = "https://kv-dnssec.vault.azure.net";

    fn creating(extra: &str) -> (Arc<FakeBackend>, Arc<crate::created::Memory>, Provider) {
        let backend = Arc::new(
            FakeBackend::default().with_key("https://kv-ca.vault.azure.net/keys/ca/1", RSA),
        );
        let config = Config::load(&format!(
            r#"{{"keys":{{"CA":"https://kv-ca.vault.azure.net/keys/ca/1"}},
                "create":{{"dns.exe":{{"vault":"{VAULT}","kty":["RSA-HSM","EC"],"prefix":"dnssec-"{extra}}}}}}}"#
        ))
        .unwrap();
        let generated = Arc::new(crate::created::Memory::default());
        let p = Provider::with_created(
            backend.clone(),
            config,
            Arc::new(crate::created::Memory::default()),
        )
        .with_generated(generated.clone())
        .as_process("dns.exe");
        (backend, generated, p)
    }

    const GUID: &str = "{EE60E711-1C3B-4F6B-9D0A-1234567890AB}";

    #[test]
    fn key_vault_names_are_valid_deterministic_and_distinct() {
        let n = key_vault_name("dnssec-", GUID);
        assert!(
            n.starts_with("dnssec-EE60E711-1C3B-4F6B-9D0A-1234567890AB-"),
            "{n}"
        );
        assert_eq!(n, key_vault_name("dnssec-", GUID), "deterministic");
        assert!(crate::keyvault::is_key_name(&n), "{n}");
        // Already valid: kept as is.
        assert_eq!(key_vault_name("", "dns-ksk-1"), "dns-ksk-1");
        // Names that sanitise alike still differ.
        assert_ne!(key_vault_name("", "a b"), key_vault_name("", "a_b"));
        assert_ne!(key_vault_name("", "a b"), "a-b");
        for name in [
            "{}",
            "___",
            &"x".repeat(255),
            &"é".repeat(200),
            "CA(1)",
            "-a-",
        ] {
            let k = key_vault_name("dnssec-", name);
            assert!(crate::keyvault::is_key_name(&k), "{name:?} -> {k:?}");
            assert!(k.len() <= 127);
        }
        let long = key_vault_name(&"p".repeat(40), &"x".repeat(255));
        assert_eq!(long.len(), 127);
        // Exactly 127 characters with the longest prefix: kept as is, no hash.
        let exact = "y".repeat(127 - 40);
        assert_eq!(
            key_vault_name(&"p".repeat(40), &exact),
            format!("{}{exact}", "p".repeat(40))
        );
        // One more: shortened to 127 with a hash.
        let over = key_vault_name(&"p".repeat(40), &"y".repeat(88));
        assert_eq!(over.len(), 127);
        assert_ne!(over, key_vault_name(&"p".repeat(40), &"y".repeat(89)));
    }

    #[test]
    fn a_listed_process_creates_a_tagged_key_in_its_vault_and_records_it() {
        use crate::diag::testing::Collect;
        let (backend, generated, p) = creating(r#","tags":{"purpose":"dnssec"}"#);
        assert_eq!(p.creation(GUID), Creation::Generate);
        assert_eq!(p.creation("CA"), Creation::Existing);
        let sink = Arc::new(Collect::default());
        let key = diag::with_local_sinks(vec![sink.clone()], || {
            let mut g = p.start_generation(GUID, "RSA", false).unwrap();
            g.set_property(PROP_LENGTH, &2048u32.to_le_bytes()).unwrap();
            assert_eq!(g.property(PROP_NAME).unwrap(), to_wide_bytes(GUID));
            p.generate(&g).unwrap()
        });
        let kv = key_vault_name("dnssec-", GUID);
        assert_eq!(key.uri, format!("{VAULT}/keys/{kv}/v1"));
        assert_eq!((key.algorithm(), key.bits()), ("RSA", 2048));
        let creates = backend.creates.lock().unwrap();
        let (vault, name, spec, tags) = &creates[0];
        assert_eq!((vault.as_str(), name.as_str()), (VAULT, kv.as_str()));
        assert_eq!(
            spec,
            &NewKeySpec {
                kty: "RSA-HSM",
                key_size: Some(2048),
                crv: None,
                key_ops: vec!["sign", "verify"],
            }
        );
        let tag = |k: &str| tags.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(tag("cng-name"), Some(GUID));
        assert_eq!(tag("process"), Some("dns.exe"));
        assert_eq!(tag("purpose"), Some("dnssec"));
        assert!(tag("host").is_some() && tag("created-by").is_some());
        drop(creates);
        // Recorded for every process: another process opens it by name.
        assert_eq!(generated.uri(GUID), Some(key.uri.clone()));
        let other = Provider::with_created(
            backend.clone(),
            p.config.clone(),
            Arc::new(crate::created::Memory::default()),
        )
        .with_generated(generated.clone())
        .as_process("lsass.exe");
        assert_eq!(other.open_key(GUID).unwrap().uri, key.uri);
        assert_eq!(other.key_names(), ["CA", GUID]);
        let ev = sink.events();
        assert!(
            ev.iter()
                .any(|e| e.id == diag::id::KEY_CREATED && e.level == Level::Info),
            "{ev:?}"
        );
        assert!(
            !ev.iter()
                .any(|e| e.text().contains("EE60E711-1C3B-4F6B-9D0A-1234567890AB}")),
            "no CNG name without audit"
        );
        // Creating the same name again is refused: nothing is replaced.
        assert!(matches!(
            p.start_generation(GUID, "RSA", false),
            Err(KspError::Exists)
        ));
        assert!(matches!(
            p.start_generation(GUID, "RSA", true),
            Err(KspError::NotSupported(_))
        ));
        // A vault no longer listed under create hides the key again.
        let gone = Provider::with_created(
            backend,
            Config::default(),
            Arc::new(crate::created::Memory::default()),
        )
        .with_generated(generated);
        assert!(gone.open_key(GUID).is_err());
        assert!(gone.key_names().is_empty());
    }

    #[test]
    fn only_listed_processes_create_and_only_allowed_key_types() {
        use crate::diag::testing::Collect;
        let (backend, _, p) = creating("");
        let certreq = Provider::with_created(
            backend.clone(),
            p.config.clone(),
            Arc::new(crate::created::Memory::default()),
        )
        .as_process("certreq.exe");
        assert_eq!(certreq.creation(GUID), Creation::NotConfigured);
        assert!(certreq.start_generation(GUID, "RSA", false).is_err());
        // EC: P-256 from the curve in the algorithm id, with the EC type allowed.
        let g = p.start_generation("{P256}", "ECDSA_P256", false).unwrap();
        assert_eq!(
            g.spec().unwrap(),
            NewKeySpec {
                kty: "EC",
                key_size: None,
                crv: Some("P-256"),
                key_ops: vec!["sign", "verify"],
            }
        );
        // Not an allowed family, or not a signing algorithm: event 210.
        let (_, _, rsa_only) = {
            let backend = Arc::new(FakeBackend::default());
            let config = Config::load(&format!(
                r#"{{"keys":{{}},"create":{{"dns.exe":{{"vault":"{VAULT}","kty":["RSA"]}}}}}}"#
            ))
            .unwrap();
            let generated = Arc::new(crate::created::Memory::default());
            (
                backend.clone(),
                generated.clone(),
                Provider::with_created(
                    backend,
                    config,
                    Arc::new(crate::created::Memory::default()),
                )
                .with_generated(generated)
                .as_process("dns.exe"),
            )
        };
        let sink = Arc::new(Collect::default());
        diag::with_local_sinks(vec![sink.clone()], || {
            assert!(rsa_only
                .start_generation("{E}", "ECDSA_P384", false)
                .is_err());
            assert!(rsa_only.start_generation("{E}", "DH", false).is_err());
        });
        let ev = sink.events();
        assert_eq!(ev.len(), 2, "{ev:?}");
        assert!(ev
            .iter()
            .all(|e| e.id == diag::id::KEY_CREATE_REFUSED && e.level == Level::Warning));
        assert!(ev[0].text().contains("kty"), "{}", ev[0].text());
        // Lengths Key Vault does not create are refused before anything is sent.
        let mut g = p.start_generation("{R}", "RSA", false).unwrap();
        assert!(g.set_property(PROP_LENGTH, &1024u32.to_le_bytes()).is_err());
        assert!(g
            .set_property(PROP_EXPORT_POLICY, &1u32.to_le_bytes())
            .is_err());
        assert!(backend.creates.lock().unwrap().is_empty());
        // The caller check applies as for opening keys.
        let r = access::testing::as_caller(&["S-1-5-21-7-7-7-1001"], || {
            p.start_generation("{X}", "RSA", false)
        });
        assert!(matches!(r, Err(KspError::AccessDenied)));
    }

    #[test]
    fn creation_is_idempotent_and_never_takes_over_another_key() {
        use crate::diag::testing::Collect;
        let (backend, generated, p) = creating("");
        let g = p.start_generation(GUID, "RSA", false).unwrap();
        let first = p.generate(&g).unwrap();
        // The record was lost (say the first attempt failed to write it): a retry for the
        // same name on the same computer finds the key it created instead of making another.
        generated.remove(GUID).unwrap();
        let g = p.start_generation(GUID, "RSA", false).unwrap();
        let again = p.generate(&g).unwrap();
        assert_eq!(again.uri, first.uri);
        assert_eq!(backend.creates.lock().unwrap().len(), 1);
        // A Key Vault key of that name created for another CNG name is never used.
        let kv = key_vault_name("dnssec-", "{OTHER}");
        backend.named.lock().unwrap().insert(
            format!("{VAULT}/keys/{kv}"),
            crate::backend::NamedKey {
                kid: format!("{VAULT}/keys/{kv}/v7"),
                spki: RSA.to_vec(),
                tags: [("cng-name".to_string(), "{SOMETHING-ELSE}".to_string())].into(),
                usage: KeyUsage::SIGN,
            },
        );
        let sink = Arc::new(Collect::default());
        let r = diag::with_local_sinks(vec![sink.clone()], || {
            p.generate(&p.start_generation("{OTHER}", "RSA", false).unwrap())
        });
        assert!(matches!(r, Err(KspError::Exists)));
        assert_eq!(sink.events()[0].id, diag::id::KEY_CREATE_FAILED);
        assert_eq!(generated.uri("{OTHER}"), None);
    }

    #[test]
    fn an_earlier_key_with_other_key_ops_is_not_reused() {
        use crate::diag::testing::Collect;
        let (backend, generated, p) = creating("");
        // An earlier attempt for this name on this computer created a sign-only key.
        let kv = key_vault_name("dnssec-", GUID);
        backend.named.lock().unwrap().insert(
            format!("{VAULT}/keys/{kv}"),
            crate::backend::NamedKey {
                kid: format!("{VAULT}/keys/{kv}/v3"),
                spki: RSA.to_vec(),
                tags: [
                    ("cng-name".to_string(), GUID.to_string()),
                    ("host".to_string(), host_name()),
                ]
                .into(),
                usage: KeyUsage::SIGN,
            },
        );
        let mut g = p.start_generation(GUID, "RSA", false).unwrap();
        g.set_property(PROP_KEY_USAGE, &NCRYPT_ALLOW_ALL_USAGES.to_le_bytes())
            .unwrap();
        let sink = Arc::new(Collect::default());
        let r = diag::with_local_sinks(vec![sink.clone()], || p.generate(&g));
        assert!(matches!(r, Err(KspError::Exists)), "{:?}", r.err());
        let ev = sink.events();
        assert_eq!(
            (ev[0].id, ev[0].level),
            (diag::id::KEY_CREATE_FAILED, Level::Error)
        );
        assert!(ev[0].text().contains("only signs"), "{}", ev[0].text());
        assert!(backend.creates.lock().unwrap().is_empty());
        assert_eq!(generated.uri(GUID), None);
        // The same usage as before is reused.
        let g = p.start_generation(GUID, "RSA", false).unwrap();
        assert_eq!(p.generate(&g).unwrap().uri, format!("{VAULT}/keys/{kv}/v3"));
    }

    #[test]
    fn a_created_key_that_cannot_be_recorded_is_reported() {
        use crate::created::testing::FailingStore;
        use crate::diag::testing::Collect;
        let (backend, _, p) = creating("");
        let p = p.with_generated(Arc::new(FailingStore {
            fail_record: true,
            ..Default::default()
        }));
        let sink = Arc::new(Collect::default());
        let r = diag::with_local_sinks(vec![sink.clone()], || {
            p.generate(&p.start_generation(GUID, "RSA", false).unwrap())
        });
        assert!(matches!(r, Err(KspError::Internal(_))));
        let ev = sink.events();
        assert!(
            ev.iter().any(|e| e.id == diag::id::KEY_CREATE_FAILED
                && e.level == Level::Error
                && e.text().contains("was created but could not be recorded")),
            "{ev:?}"
        );
        assert!(!ev.iter().any(|e| e.id == diag::id::KEY_CREATED));
        // The key exists in Key Vault; a retry finds it (see the idempotency test).
        assert_eq!(backend.named.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_deleted_key_whose_record_cannot_be_removed_is_reported() {
        use crate::created::testing::FailingStore;
        use crate::diag::testing::Collect;
        let (backend, _, p) = creating("");
        let store = Arc::new(FailingStore {
            fail_remove: true,
            ..Default::default()
        });
        let p = p.with_generated(store.clone());
        let key = p
            .generate(&p.start_generation(GUID, "RSA", false).unwrap())
            .unwrap();
        let sink = Arc::new(Collect::default());
        let r = diag::with_local_sinks(vec![sink.clone()], || p.delete_generated(GUID));
        assert!(matches!(r, Err(KspError::Internal(_))));
        assert!(
            !backend
                .named
                .lock()
                .unwrap()
                .values()
                .any(|k| k.kid == key.uri),
            "deleted in Key Vault"
        );
        assert_eq!(store.uri(GUID).as_deref(), Some(key.uri.as_str()));
        let ev = sink.events();
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert!(
            ev[0].id == diag::id::KEY_CREATE_FAILED
                && ev[0].name == "KeyDeleteFailed"
                && ev[0].level == Level::Error
                && ev[0].text().contains("points at a deleted key"),
            "{ev:?}"
        );
    }

    #[test]
    fn every_key_vault_size_and_curve_is_created() {
        let (backend, _, p) = creating("");
        for (i, (alg, bits)) in [
            ("RSA", 2048u32),
            ("RSA", 3072),
            ("RSA", 4096),
            ("ECDSA_P256", 256),
            ("ECDSA_P384", 384),
            ("ECDSA_P521", 521),
        ]
        .into_iter()
        .enumerate()
        {
            let mut g = p
                .start_generation(&format!("{{K{i}}}"), alg, false)
                .unwrap();
            if alg == "RSA" {
                g.set_property(PROP_LENGTH, &bits.to_le_bytes()).unwrap();
            }
            let k = p.generate(&g).unwrap();
            assert_eq!((k.algorithm(), k.bits()), (alg, bits));
            let creates = backend.creates.lock().unwrap();
            let spec = &creates.last().unwrap().2;
            if alg == "RSA" {
                assert_eq!((spec.kty, spec.key_size), ("RSA-HSM", Some(bits)));
            } else {
                assert_eq!(spec.kty, "EC");
                assert_eq!(spec.crv.map(|c| c[2..].parse::<u32>().unwrap()), Some(bits));
            }
        }
    }

    #[test]
    fn re_creating_a_soft_deleted_name_fails_and_records_nothing() {
        use crate::diag::testing::Collect;
        let (_, generated, p) = creating("");
        p.generate(&p.start_generation(GUID, "RSA", false).unwrap())
            .unwrap();
        p.delete_generated(GUID).unwrap();
        // Key Vault keeps the deleted key: the same Key Vault name cannot be created again.
        let sink = Arc::new(Collect::default());
        let r = diag::with_local_sinks(vec![sink.clone()], || {
            p.generate(&p.start_generation(GUID, "RSA", false).unwrap())
        });
        assert!(r.is_err());
        let ev = sink.events();
        assert!(
            ev[0].id == diag::id::KEY_CREATE_FAILED
                && ev[0].level == Level::Error
                && ev[0].text().contains("409"),
            "{ev:?}"
        );
        assert_eq!(generated.uri(GUID), None);
        assert!(p.key_names().iter().all(|n| n != GUID));
    }

    #[test]
    fn generated_keys_are_listed_while_their_vault_is() {
        let (backend, generated, p) = creating("");
        p.generate(&p.start_generation(GUID, "RSA", false).unwrap())
            .unwrap();
        p.generate(
            &p.start_generation("dns-ksk-1", "ECDSA_P256", false)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(p.key_names(), ["CA", "dns-ksk-1", GUID]);
        // config.json without the create section: the keys stay in Key Vault but are hidden.
        let without = Provider::with_created(
            backend,
            Config::load(r#"{"keys":{"CA":"https://kv-ca.vault.azure.net/keys/ca/1"}}"#).unwrap(),
            Arc::new(crate::created::Memory::default()),
        )
        .with_generated(generated.clone());
        assert_eq!(without.key_names(), ["CA"]);
        assert_eq!(generated.names().len(), 2, "records kept");
    }

    #[test]
    fn a_failed_creation_reports_and_records_nothing() {
        use crate::diag::testing::Collect;
        let backend = Arc::new(FakeBackend::default().failing_creates());
        let config = Config::load(&format!(
            r#"{{"keys":{{}},"create":{{"dns.exe":{{"vault":"{VAULT}","kty":["RSA"]}}}}}}"#
        ))
        .unwrap();
        let generated = Arc::new(crate::created::Memory::default());
        let p =
            Provider::with_created(backend, config, Arc::new(crate::created::Memory::default()))
                .with_generated(generated.clone())
                .as_process("dns.exe");
        let sink = Arc::new(Collect::default());
        let r = diag::with_local_sinks(vec![sink.clone()], || {
            p.generate(&p.start_generation(GUID, "RSA", false).unwrap())
        });
        assert!(r.is_err());
        assert!(sink
            .events()
            .iter()
            .any(|e| e.id == diag::id::KEY_CREATE_FAILED && e.level == Level::Error));
        assert!(generated.names().is_empty());
    }

    #[test]
    fn deleting_a_created_key_deletes_it_in_key_vault_when_allowed() {
        use crate::diag::testing::Collect;
        let (backend, generated, p) = creating("");
        let key = p
            .generate(&p.start_generation(GUID, "RSA", false).unwrap())
            .unwrap();
        assert!(p.is_generated(GUID));
        assert!(!p.is_generated("CA"));
        let sink = Arc::new(Collect::default());
        diag::with_local_sinks(vec![sink.clone()], || p.delete_generated(GUID)).unwrap();
        assert_eq!(generated.uri(GUID), None);
        assert!(p.open_key(GUID).is_err());
        let in_vault = |uri: &str| backend.named.lock().unwrap().values().any(|k| k.kid == uri);
        assert!(!in_vault(&key.uri), "deleted in Key Vault");
        let ev = sink.events();
        assert!(
            ev[0].id == diag::id::KEY_CREATED
                && ev[0].name == "KeyDeleted"
                && ev[0].text().contains(&key.uri),
            "{ev:?}"
        );
        assert!(matches!(
            p.delete_generated(GUID),
            Err(KspError::BadKeyset(_))
        ));
        // Keys listed in config.json are never deleted through this path.
        assert!(matches!(
            p.delete_generated("CA"),
            Err(KspError::BadKeyset(_))
        ));
    }

    #[test]
    fn without_delete_rights_deleting_fails_and_changes_nothing() {
        use crate::diag::testing::Collect;
        let backend = Arc::new(FakeBackend::default().without_delete());
        let config = Config::load(&format!(
            r#"{{"keys":{{}},"create":{{"*":{{"vault":"{VAULT}","kty":["RSA"]}}}}}}"#
        ))
        .unwrap();
        let generated = Arc::new(crate::created::Memory::default());
        // "*": any process the caller check allows.
        let p = Provider::with_created(
            backend.clone(),
            config,
            Arc::new(crate::created::Memory::default()),
        )
        .with_generated(generated.clone())
        .as_process("certreq.exe");
        assert_eq!(p.creation(GUID), Creation::Generate);
        let key = p
            .generate(&p.start_generation(GUID, "RSA", false).unwrap())
            .unwrap();
        let sink = Arc::new(Collect::default());
        let r = diag::with_local_sinks(vec![sink.clone()], || p.delete_generated(GUID));
        assert!(matches!(r, Err(KspError::AccessDenied)));
        assert_eq!(generated.uri(GUID).as_deref(), Some(key.uri.as_str()));
        assert_eq!(p.open_key(GUID).unwrap().uri, key.uri, "still opens");
        assert!(
            backend
                .named
                .lock()
                .unwrap()
                .values()
                .any(|k| k.kid == key.uri),
            "kept"
        );
        let ev = sink.events();
        assert!(
            ev[0].name == "KeyDeleteRefused"
                && ev[0].level == Level::Warning
                && ev[0].text().contains("keys/delete"),
            "{ev:?}"
        );
    }

    #[test]
    fn decryption_goes_to_key_vault_with_the_requested_scheme() {
        use crate::diag::testing::Collect;
        let backend = Arc::new(
            FakeBackend::default()
                .with_key("https://v/keys/rsa/1", RSA)
                .with_key("https://v/keys/sign-only/1", RSA)
                .with_key("https://v/keys/p256/1", P256)
                .with_usage("https://v/keys/sign-only/1", KeyUsage::SIGN),
        );
        let config = Config::parse(
            r#"{"keys":{"Rsa":"https://v/keys/rsa/1","SignOnly":"https://v/keys/sign-only/1","Ec":"https://v/keys/p256/1"}}"#,
        )
        .unwrap();
        let p = Provider::new(backend.clone(), config);
        let k = p.open_key("Rsa").unwrap();
        let sink = Arc::new(Collect::default());
        let plain = diag::with_local_sinks(vec![sink.clone()], || {
            diag::testing::with_audit(true, || k.decrypt(&[5; 256], DecryptScheme::OaepSha256))
        })
        .unwrap();
        assert_eq!(plain, crate::fake::PLAINTEXT);
        let calls = backend.decrypts.lock().unwrap();
        assert_eq!(calls[0].0, "https://v/keys/rsa/1");
        assert_eq!(calls[0].1, DecryptScheme::OaepSha256);
        drop(calls);
        let ev = sink.events();
        assert_eq!(
            (ev[0].id, ev[0].level),
            (diag::id::DECRYPT_AUDIT, Level::Info)
        );
        assert!(ev[0].props.iter().any(|(k, v)| *k == "key" && v == "Rsa"));
        // A ciphertext that is not one key length long never reaches Key Vault.
        assert!(matches!(
            k.decrypt(&[5; 255], DecryptScheme::Pkcs1),
            Err(KspError::InvalidParameter(_))
        ));
        // key_ops without decrypt (or sign) are honoured locally; EC keys never decrypt.
        let so = p.open_key("SignOnly").unwrap();
        assert_eq!(so.property(PROP_KEY_USAGE, 7).unwrap(), 2u32.to_le_bytes());
        assert!(matches!(
            so.decrypt(&[5; 256], DecryptScheme::OaepSha1),
            Err(KspError::NotSupported(_))
        ));
        let ec = p.open_key("Ec").unwrap();
        assert_eq!(ec.property(PROP_KEY_USAGE, 7).unwrap(), 2u32.to_le_bytes());
        assert!(ec.decrypt(&[5; 64], DecryptScheme::OaepSha1).is_err());
        assert_eq!(backend.decrypts.lock().unwrap().len(), 1);
        let decrypt_only = Arc::new(
            FakeBackend::default()
                .with_key("https://v/keys/d/1", RSA)
                .with_usage(
                    "https://v/keys/d/1",
                    KeyUsage {
                        sign: false,
                        decrypt: true,
                    },
                ),
        );
        let p = Provider::new(
            decrypt_only,
            Config::parse(r#"{"keys":{"D":"https://v/keys/d/1"}}"#).unwrap(),
        );
        let d = p.open_key("D").unwrap();
        assert!(matches!(
            d.sign(&[1; 32], BCRYPT_PAD_PKCS1, Some("SHA256")),
            Err(KspError::NotSupported(_))
        ));
    }

    #[test]
    fn decrypt_schemes_follow_the_padding_flags() {
        use windows_sys::Win32::Security::Cryptography::NCRYPT_NO_PADDING_FLAG;
        let s = |flags, hash: Option<&str>, label| decrypt_scheme(flags, hash, label);
        assert_eq!(
            s(NCRYPT_PAD_OAEP_FLAG, Some("SHA1"), 0).unwrap(),
            DecryptScheme::OaepSha1
        );
        assert_eq!(
            s(NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG, Some("SHA256"), 0).unwrap(),
            DecryptScheme::OaepSha256
        );
        assert_eq!(
            s(NCRYPT_PAD_PKCS1_FLAG, None, 0).unwrap(),
            DecryptScheme::Pkcs1
        );
        assert!(matches!(
            s(NCRYPT_PAD_OAEP_FLAG, Some("SHA384"), 0),
            Err(KspError::NotSupported(_))
        ));
        assert!(matches!(
            s(NCRYPT_PAD_OAEP_FLAG, Some("SHA256"), 4),
            Err(KspError::NotSupported(_))
        ));
        assert!(matches!(
            s(NCRYPT_PAD_OAEP_FLAG, None, 0),
            Err(KspError::InvalidParameter(_))
        ));
        assert!(matches!(
            s(NCRYPT_NO_PADDING_FLAG, None, 0),
            Err(KspError::NotSupported(_))
        ));
        assert!(matches!(s(0, None, 0), Err(KspError::InvalidParameter(_))));
    }

    #[test]
    fn created_keys_get_the_key_ops_of_the_requested_usage() {
        let (backend, _, p) = creating("");
        let ops = |alg: &str, usage: Option<u32>| {
            let mut g = p.start_generation("{U}", alg, false).unwrap();
            if let Some(u) = usage {
                g.set_property(PROP_KEY_USAGE, &u.to_le_bytes()).unwrap();
            }
            g.spec().map(|s| s.key_ops)
        };
        // Not set: signing only (least privilege).
        assert_eq!(ops("RSA", None).unwrap(), ["sign", "verify"]);
        assert_eq!(
            ops("RSA", Some(NCRYPT_ALLOW_DECRYPT_FLAG)).unwrap(),
            ["encrypt", "decrypt"]
        );
        assert_eq!(
            ops("RSA", Some(NCRYPT_ALLOW_ALL_USAGES)).unwrap(),
            ["sign", "verify", "encrypt", "decrypt"]
        );
        // EC keys only sign; key agreement alone does not exist in Key Vault.
        assert_eq!(
            ops("ECDSA_P256", Some(NCRYPT_ALLOW_ALL_USAGES)).unwrap(),
            ["sign", "verify"]
        );
        assert!(ops("ECDSA_P256", Some(NCRYPT_ALLOW_DECRYPT_FLAG)).is_err());
        assert!(ops("RSA", Some(4)).unwrap_err().contains("key agreement"));
        // The created key carries them and reports them.
        let mut g = p.start_generation("{DEC}", "RSA", false).unwrap();
        g.set_property(PROP_KEY_USAGE, &NCRYPT_ALLOW_ALL_USAGES.to_le_bytes())
            .unwrap();
        let sink = Arc::new(crate::diag::testing::Collect::default());
        let k = diag::with_local_sinks(vec![sink.clone()], || p.generate(&g)).unwrap();
        assert_eq!(k.property(PROP_KEY_USAGE, 7).unwrap(), 3u32.to_le_bytes());
        let created = sink
            .events()
            .into_iter()
            .find(|e| e.id == diag::id::KEY_CREATED)
            .unwrap();
        assert!(
            created
                .text()
                .contains("(key_ops sign/verify/encrypt/decrypt, not exportable)"),
            "{}",
            created.text()
        );
        assert!(!created.text().contains("sign and verify only"));
        let creates = backend.creates.lock().unwrap();
        assert_eq!(
            creates.last().unwrap().2.key_ops,
            ["sign", "verify", "encrypt", "decrypt"]
        );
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
