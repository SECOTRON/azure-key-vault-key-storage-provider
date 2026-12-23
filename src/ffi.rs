//! CNG key storage provider entry points (`GetKeyStorageInterface` and the function table).
//!
//! Everything here is a thin shim: validate pointers, map handles, call `provider`, copy
//! results out. No panic may unwind into ncrypt, so each entry point goes through `run`.

use crate::diag::{self, id, Event, Level};
use crate::error::{KspError, STATUS_OK};
use crate::provider::{
    Adoption, Creation, Generation, Key, Provider, Template, ALGORITHMS, PROVIDER_NAME,
};
use crate::runtime;
use crate::wide::{from_pcwstr, to_wide};
use std::any::Any;
use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use windows_sys::core::PCWSTR;
use windows_sys::Win32::Foundation::{
    HANDLE, NTE_INTERNAL_ERROR, NTE_INVALID_PARAMETER, NTE_NOT_SUPPORTED, NTSTATUS,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptBufferDesc, NCryptAlgorithmName, NCryptKeyName, AT_KEYEXCHANGE, AT_SIGNATURE,
    BCRYPT_INTERFACE_VERSION, BCRYPT_OAEP_PADDING_INFO, BCRYPT_PAD_PKCS1, BCRYPT_PAD_PSS,
    BCRYPT_PKCS1_PADDING_INFO, NCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE,
    NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION, NCRYPT_KEY_HANDLE, NCRYPT_KEY_STORAGE_FUNCTION_TABLE,
    NCRYPT_MACHINE_KEY_FLAG, NCRYPT_OVERWRITE_KEY_FLAG, NCRYPT_PAD_OAEP_FLAG,
    NCRYPT_PERSIST_ONLY_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE, NCRYPT_SIGNATURE_INTERFACE,
    NCRYPT_SIGNATURE_OPERATION, NCRYPT_SILENT_FLAG,
};

// ---------------------------------------------------------------------------------------
// Handle tables and allocation registry
//
// ncrypt hands our handles back verbatim, and a buggy caller could pass garbage. Handles
// are therefore opaque counters looked up in a table, never raw pointers.
// ---------------------------------------------------------------------------------------

struct HandleTable<T> {
    next: AtomicUsize,
    map: OnceLock<Mutex<HashMap<usize, Arc<T>>>>,
}

impl<T> HandleTable<T> {
    const fn new() -> Self {
        Self {
            next: AtomicUsize::new(1),
            map: OnceLock::new(),
        }
    }

    fn map(&self) -> MutexGuard<'_, HashMap<usize, Arc<T>>> {
        self.map
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn insert(&self, v: T) -> usize {
        let h = self.next.fetch_add(1, Ordering::Relaxed);
        self.map().insert(h, Arc::new(v));
        h
    }

    fn get(&self, h: usize) -> Result<Arc<T>, KspError> {
        self.map().get(&h).cloned().ok_or(KspError::InvalidHandle)
    }

    fn remove(&self, h: usize) -> Result<(), KspError> {
        self.map()
            .remove(&h)
            .map(|_| ())
            .ok_or(KspError::InvalidHandle)
    }

    fn retain(&self, keep: impl Fn(&T) -> bool) {
        self.map().retain(|_, v| keep(v));
    }
}

/// A key handle is a real Key Vault key (opened, or created under a configured name and
/// therefore bound to it), or a capability-probing template.
enum KeyObj {
    Real(Key),
    Template(Mutex<Template>),
    /// From `CreatePersistedKey` with a configured name; usable once finalized.
    Adopted(Key, Mutex<Adoption>),
    /// From `CreatePersistedKey` in a process listed under `create`: finalizing creates the
    /// key in Key Vault, after which it is usable.
    Generated(Mutex<Generation>, OnceLock<Key>),
}

struct KeyEntry {
    provider: usize,
    obj: KeyObj,
}

impl KeyEntry {
    /// The Key Vault key behind this handle; templates have no key material.
    fn key(&self) -> Result<&Key, KspError> {
        match &self.obj {
            KeyObj::Real(k) => Ok(k),
            KeyObj::Adopted(k, a) if lock(a).finalized() => Ok(k),
            KeyObj::Adopted(..) => Err(KspError::NotSupported("key is not finalized")),
            KeyObj::Generated(_, k) => k
                .get()
                .ok_or(KspError::NotSupported("key is not finalized")),
            KeyObj::Template(_) => Err(KspError::NotSupported("key template has no key material")),
        }
    }

    fn label(&self) -> String {
        match &self.obj {
            KeyObj::Real(k) | KeyObj::Adopted(k, _) => format!("{:?}", diag::sanitize(&k.name)),
            KeyObj::Generated(g, _) => format!("{:?} (new)", diag::sanitize(&lock(g).name)),
            KeyObj::Template(t) => format!(
                "<template {}>",
                t.lock().map(|t| t.algorithm).unwrap_or("?")
            ),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

static PROVIDERS: HandleTable<Provider> = HandleTable::new();
static KEYS: HandleTable<KeyEntry> = HandleTable::new();

/// Memory handed to ncrypt (key names, algorithm lists, enumeration state) stays owned
/// here until ncrypt calls `NCryptFreeBuffer` with the same pointer.
struct Alloc(Box<dyn Any>);
// SAFETY: the registry is only touched under its mutex; the raw pointers inside the boxed
// values point into heap buffers owned by the same value.
unsafe impl Send for Alloc {}

static ALLOCS: Mutex<Option<HashMap<usize, Alloc>>> = Mutex::new(None);

fn allocs() -> MutexGuard<'static, Option<HashMap<usize, Alloc>>> {
    ALLOCS.lock().unwrap_or_else(|e| e.into_inner())
}

fn register(addr: usize, value: Box<dyn Any>) {
    allocs()
        .get_or_insert_with(HashMap::new)
        .insert(addr, Alloc(value));
}

#[repr(C)]
struct KeyNameAlloc {
    name: NCryptKeyName, // first field: the struct's address is the NCryptKeyName's address
    _name_w: Vec<u16>,
    _alg_w: Vec<u16>,
}

struct AlgListAlloc {
    _list: Vec<NCryptAlgorithmName>,
    _strings: Vec<Vec<u16>>,
}

struct EnumState {
    provider: usize,
    names: Vec<String>,
    next: usize,
}

// ---------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------

/// Runs an entry point body: panics and errors become status codes.
fn run(what: &str, f: impl FnOnce() -> Result<(), KspError>) -> i32 {
    let status = run_inner(what, f);
    diag::trace(what, status);
    status
}

fn run_inner(what: &str, f: impl FnOnce() -> Result<(), KspError>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => STATUS_OK,
        Ok(Err(e)) => {
            match &e {
                KspError::NoMoreItems => {}
                // Backend problems are reported with detail where they happen; this covers
                // the rest of the internal failures (e.g. an unreadable config at load).
                KspError::Internal(m) if what == "OpenProvider" => runtime::report_startup_error(
                    format!("The Azure Key Vault KSP could not start: {m}"),
                ),
                other => diag::debug(&format!("{what}: {other}")),
            }
            e.status()
        }
        Err(_) => {
            diag::emit(Event::new(
                id::INTERNAL_ERROR,
                "InternalError",
                Level::Error,
                format!("Unexpected internal error in {what}; the operation was failed safely."),
            ));
            NTE_INTERNAL_ERROR
        }
    }
}

/// Copies `data` to a caller buffer using the CNG size-query convention.
///
/// # Safety
/// `pcb` must be writable; `pb` must be null or valid for `cb` bytes.
unsafe fn write_out(data: &[u8], pb: *mut u8, cb: u32, pcb: *mut u32) -> Result<(), KspError> {
    if pcb.is_null() {
        return Err(KspError::InvalidParameter("pcbResult"));
    }
    // SAFETY: checked non-null above.
    unsafe { *pcb = data.len() as u32 };
    if pb.is_null() {
        return Ok(());
    }
    if (cb as usize) < data.len() {
        return Err(KspError::BufferTooSmall);
    }
    // SAFETY: caller guarantees `pb` is valid for `cb >= data.len()` bytes.
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), pb, data.len()) };
    Ok(())
}

fn pcwstr(p: PCWSTR, what: &'static str) -> Result<String, KspError> {
    // SAFETY: ncrypt passes NUL-terminated strings for string parameters.
    unsafe { from_pcwstr(p) }.ok_or(KspError::InvalidParameter(what))
}

// ---------------------------------------------------------------------------------------
// Implemented entry points
// ---------------------------------------------------------------------------------------

unsafe extern "system" fn open_provider(
    ph: *mut NCRYPT_PROV_HANDLE,
    name: PCWSTR,
    _flags: u32,
) -> i32 {
    run("OpenProvider", || {
        if ph.is_null() {
            return Err(KspError::InvalidParameter("phProvider"));
        }
        // SAFETY: ncrypt passes a NUL-terminated name or null.
        if let Some(n) = unsafe { from_pcwstr(name) } {
            if !n.eq_ignore_ascii_case(PROVIDER_NAME) {
                return Err(KspError::InvalidParameter("provider name"));
            }
        }
        let config = runtime::config()?;
        runtime::init_diagnostics(&config);
        let keys = config.keys.len();
        // No credentials are touched until a key is opened (see runtime::deferred_backend).
        let provider = Provider::new(runtime::deferred_backend(&config), config);
        // Applications open the provider once per key operation; announce it once per process.
        static ANNOUNCED: std::sync::Once = std::sync::Once::new();
        ANNOUNCED.call_once(|| {
            diag::emit(
                Event::new(
                    id::PROVIDER_LOADED,
                    "ProviderLoaded",
                    Level::Info,
                    format!("{PROVIDER_NAME} loaded with {keys} configured key(s)."),
                )
                .prop("version", env!("CARGO_PKG_VERSION"))
                .prop("process", diag::sanitize(&crate::provider::process_name()))
                .measure("keys", keys as f64),
            )
        });
        // SAFETY: checked non-null above.
        unsafe { *ph = PROVIDERS.insert(provider) };
        Ok(())
    })
}

unsafe extern "system" fn free_provider(hprov: NCRYPT_PROV_HANDLE) -> i32 {
    run("FreeProvider", || {
        PROVIDERS.remove(hprov)?;
        // Key handles do not outlive their provider handle.
        KEYS.retain(|k| k.provider != hprov);
        Ok(())
    })
}

unsafe extern "system" fn open_key(
    hprov: NCRYPT_PROV_HANDLE,
    phkey: *mut NCRYPT_KEY_HANDLE,
    name: PCWSTR,
    key_spec: u32,
    flags: u32,
) -> i32 {
    run("OpenKey", || {
        let provider = PROVIDERS.get(hprov)?;
        if phkey.is_null() {
            return Err(KspError::InvalidParameter("phKey"));
        }
        if flags & !(NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG | NCRYPT_PERSIST_ONLY_FLAG) != 0 {
            diag::detail(|| format!("unsupported flags=0x{flags:X}"));
            return Err(KspError::BadFlags);
        }
        if ![0, AT_KEYEXCHANGE, AT_SIGNATURE].contains(&key_spec) {
            return Err(KspError::InvalidParameter("dwLegacyKeySpec"));
        }
        let name = pcwstr(name, "pszKeyName")?;
        diag::detail(|| {
            format!(
                "name={:?} legacyKeySpec={key_spec} flags=0x{flags:X}",
                diag::sanitize(&name)
            )
        });
        let key = provider.open_key(&name).inspect_err(|e| {
            diag::debug(&format!(
                "OpenKey({:?}, spec={key_spec}, flags=0x{flags:X}) refused: {e}",
                diag::sanitize(&name)
            ))
        })?;
        let h = KEYS.insert(KeyEntry {
            provider: hprov,
            obj: KeyObj::Real(key),
        });
        // SAFETY: checked non-null above.
        unsafe { *phkey = h };
        Ok(())
    })
}

unsafe extern "system" fn free_key(hprov: NCRYPT_PROV_HANDLE, hkey: NCRYPT_KEY_HANDLE) -> i32 {
    run("FreeKey", || {
        // Only the provider handle that opened a key may free it.
        key_entry(hprov, hkey)?;
        KEYS.remove(hkey)
    })
}

unsafe extern "system" fn free_buffer(p: *mut c_void) -> i32 {
    run("FreeBuffer", || {
        if p.is_null() {
            return Ok(());
        }
        match allocs().as_mut().and_then(|m| m.remove(&(p as usize))) {
            Some(_) => Ok(()),
            None => Err(KspError::InvalidParameter(
                "pvInput not allocated by this provider",
            )),
        }
    })
}

unsafe extern "system" fn get_provider_property(
    hprov: NCRYPT_PROV_HANDLE,
    prop: PCWSTR,
    pb: *mut u8,
    cb: u32,
    pcb: *mut u32,
    _flags: u32,
) -> i32 {
    run("GetProviderProperty", || {
        let provider = PROVIDERS.get(hprov)?;
        let prop = pcwstr(prop, "pszProperty")?;
        diag::detail(|| format!("property={:?}", diag::sanitize(&prop)));
        let data = provider.property(&prop)?;
        // SAFETY: pointer contract is ncrypt's.
        unsafe { write_out(&data, pb, cb, pcb) }
    })
}

unsafe extern "system" fn get_key_property(
    hprov: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    prop: PCWSTR,
    pb: *mut u8,
    cb: u32,
    pcb: *mut u32,
    _flags: u32,
) -> i32 {
    run("GetKeyProperty", || {
        let entry = key_entry(hprov, hkey)?;
        let prop = pcwstr(prop, "pszProperty")?;
        diag::detail(|| {
            format!(
                "key={} property={:?} flags=0x{_flags:X}",
                entry.label(),
                diag::sanitize(&prop)
            )
        });
        let data = match &entry.obj {
            KeyObj::Real(k) => k.property(&prop, hprov)?,
            KeyObj::Adopted(k, a) => lock(a).property(k, &prop, hprov)?,
            KeyObj::Template(t) => lock(t).property(&prop)?,
            KeyObj::Generated(_, k) if k.get().is_some() => {
                k.get().unwrap().property(&prop, hprov)?
            }
            KeyObj::Generated(g, _) => lock(g).property(&prop)?,
        };
        // SAFETY: pointer contract is ncrypt's.
        unsafe { write_out(&data, pb, cb, pcb) }
    })
}

fn key_entry(
    hprov: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
) -> Result<Arc<KeyEntry>, KspError> {
    PROVIDERS.get(hprov)?;
    let e = KEYS.get(hkey)?;
    if e.provider != hprov {
        return Err(KspError::InvalidHandle);
    }
    Ok(e)
}

unsafe extern "system" fn is_alg_supported(
    hprov: NCRYPT_PROV_HANDLE,
    alg: PCWSTR,
    _flags: u32,
) -> i32 {
    run("IsAlgSupported", || {
        PROVIDERS.get(hprov)?;
        let alg = pcwstr(alg, "pszAlgId")?;
        diag::detail(|| format!("alg={:?}", diag::sanitize(&alg)));
        Provider::is_alg_supported(&alg)
    })
}

unsafe extern "system" fn enum_algorithms(
    hprov: NCRYPT_PROV_HANDLE,
    operations: u32,
    pcount: *mut u32,
    pplist: *mut *mut NCryptAlgorithmName,
    _flags: u32,
) -> i32 {
    run("EnumAlgorithms", || {
        PROVIDERS.get(hprov)?;
        diag::detail(|| format!("operations=0x{operations:X} flags=0x{_flags:X}"));
        if pcount.is_null() || pplist.is_null() {
            return Err(KspError::InvalidParameter("output pointer"));
        }
        // SAFETY: checked non-null above.
        unsafe {
            *pcount = 0;
            *pplist = std::ptr::null_mut();
        }
        // RSA signs and encrypts/decrypts; ECDSA only signs (no key agreement in Key Vault).
        let ops_of = |alg: &str| {
            if alg == "RSA" {
                NCRYPT_SIGNATURE_OPERATION | NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION
            } else {
                NCRYPT_SIGNATURE_OPERATION
            }
        };
        let algs: Vec<&str> = ALGORITHMS
            .iter()
            .copied()
            .filter(|a| operations == 0 || ops_of(a) & operations != 0)
            .collect();
        if algs.is_empty() {
            return Ok(());
        }
        // Report classes the way Microsoft's KSPs do: RSA under asymmetric encryption, ECDSA
        // under signature. Certificate enrollment and AD CS group providers by these classes.
        let strings: Vec<Vec<u16>> = algs.iter().map(|a| to_wide(a)).collect();
        let list: Vec<NCryptAlgorithmName> = algs
            .iter()
            .zip(&strings)
            .map(|(alg, s)| NCryptAlgorithmName {
                pszName: s.as_ptr() as *mut u16,
                dwClass: if *alg == "RSA" {
                    NCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE
                } else {
                    NCRYPT_SIGNATURE_INTERFACE
                },
                dwAlgOperations: ops_of(alg),
                dwFlags: 0,
            })
            .collect();
        let mut alloc = Box::new(AlgListAlloc {
            _list: list,
            _strings: strings,
        });
        let ptr = alloc._list.as_mut_ptr();
        let count = alloc._list.len() as u32;
        register(ptr as usize, alloc);
        // SAFETY: checked non-null above.
        unsafe {
            *pcount = count;
            *pplist = ptr;
        }
        Ok(())
    })
}

unsafe extern "system" fn enum_keys(
    hprov: NCRYPT_PROV_HANDLE,
    scope: PCWSTR,
    ppkeyname: *mut *mut NCryptKeyName,
    ppstate: *mut *mut c_void,
    _flags: u32,
) -> i32 {
    run("EnumKeys", || {
        let provider = PROVIDERS.get(hprov)?;
        if !scope.is_null() {
            return Err(KspError::InvalidParameter("pszScope must be null"));
        }
        if ppkeyname.is_null() || ppstate.is_null() {
            return Err(KspError::InvalidParameter("output pointer"));
        }
        // SAFETY: checked non-null above.
        if unsafe { (*ppstate).is_null() } {
            let mut state = Box::new(EnumState {
                provider: hprov,
                names: provider.key_names(),
                next: 0,
            });
            let addr = &mut *state as *mut EnumState as usize;
            register(addr, state);
            // SAFETY: checked non-null above.
            unsafe { *ppstate = addr as *mut c_void };
        }
        // SAFETY: checked non-null above.
        let addr = unsafe { *ppstate } as usize;
        let name = {
            let mut g = allocs();
            let state = g
                .as_mut()
                .and_then(|m| m.get_mut(&addr))
                .and_then(|a| a.0.downcast_mut::<EnumState>())
                .ok_or(KspError::InvalidParameter("unknown enumeration state"))?;
            if state.provider != hprov {
                return Err(KspError::InvalidHandle);
            }
            let n = state
                .names
                .get(state.next)
                .cloned()
                .ok_or(KspError::NoMoreItems)?;
            state.next += 1;
            n
        };
        // Enumeration never calls Key Vault (it runs for every user that lists providers):
        // the algorithm comes from the public-key cache, else RSA, the common CA key type.
        let alg = provider.cached_algorithm(&name).unwrap_or("RSA");
        let (name_w, alg_w) = (to_wide(&name), to_wide(alg));
        let mut kn = Box::new(KeyNameAlloc {
            name: NCryptKeyName {
                pszName: name_w.as_ptr() as *mut u16,
                pszAlgid: alg_w.as_ptr() as *mut u16,
                dwLegacyKeySpec: 0,
                dwFlags: 0,
            },
            _name_w: name_w,
            _alg_w: alg_w,
        });
        let ptr = &mut kn.name as *mut NCryptKeyName;
        register(ptr as usize, kn);
        // SAFETY: checked non-null above.
        unsafe { *ppkeyname = ptr };
        Ok(())
    })
}

unsafe extern "system" fn export_key(
    hprov: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    hexport: NCRYPT_KEY_HANDLE,
    blob_type: PCWSTR,
    _params: *const BCryptBufferDesc,
    pb: *mut u8,
    cb: u32,
    pcb: *mut u32,
    _flags: u32,
) -> i32 {
    run("ExportKey", || {
        let entry = key_entry(hprov, hkey)?;
        if hexport != 0 {
            return Err(KspError::NotSupported("wrapped export"));
        }
        let data = entry
            .key()?
            .export_public(&pcwstr(blob_type, "pszBlobType")?)?;
        // SAFETY: pointer contract is ncrypt's.
        unsafe { write_out(&data, pb, cb, pcb) }
    })
}

/// `pszAlgId` from a `BCRYPT_PKCS1_PADDING_INFO`, when the caller asked for PKCS#1 padding.
///
/// # Safety
/// With BCRYPT_PAD_PKCS1 in `flags`, `padding` must be null or point to a
/// BCRYPT_PKCS1_PADDING_INFO (the NCrypt contract).
unsafe fn pkcs1_hash_id(padding: *const c_void, flags: u32) -> Option<String> {
    if flags & BCRYPT_PAD_PKCS1 == 0 || padding.is_null() {
        return None;
    }
    // SAFETY: per the contract above.
    unsafe { from_pcwstr((*(padding as *const BCRYPT_PKCS1_PADDING_INFO)).pszAlgId) }
}

unsafe extern "system" fn sign_hash(
    hprov: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    padding: *const c_void,
    pbhash: *const u8,
    cbhash: u32,
    pbsig: *mut u8,
    cbsig: u32,
    pcb: *mut u32,
    flags: u32,
) -> i32 {
    run("SignHash", || {
        let entry = key_entry(hprov, hkey)?;
        if pcb.is_null() {
            return Err(KspError::InvalidParameter("pcbResult"));
        }
        // Size query: no hash needed, no Key Vault round trip.
        if pbsig.is_null() {
            // SAFETY: checked non-null above.
            unsafe { *pcb = entry.key()?.signature_len() as u32 };
            return Ok(());
        }
        // Reject a short buffer before signing: a Key Vault call is slow, metered and throttled.
        let len = entry.key()?.signature_len();
        if (cbsig as usize) < len {
            // SAFETY: checked non-null above.
            unsafe { *pcb = len as u32 };
            return Err(KspError::BufferTooSmall);
        }
        if pbhash.is_null() || cbhash == 0 {
            return Err(KspError::InvalidParameter("pbHashValue"));
        }
        // SAFETY: ncrypt guarantees `pbhash` is valid for `cbhash` bytes.
        let digest = unsafe { std::slice::from_raw_parts(pbhash, cbhash as usize) };
        // SAFETY: NCrypt contract for pPaddingInfo.
        let hash_id = unsafe { pkcs1_hash_id(padding, flags) };
        let sig = entry.key()?.sign(digest, flags, hash_id.as_deref())?;
        // SAFETY: pointer contract is ncrypt's.
        unsafe { write_out(&sig, pbsig, cbsig, pcb) }
    })
}

/// `pszAlgId` and `cbLabel` from a `BCRYPT_OAEP_PADDING_INFO`, when the caller asked for OAEP.
///
/// # Safety
/// With NCRYPT_PAD_OAEP_FLAG in `flags`, `padding` must be null or point to a
/// BCRYPT_OAEP_PADDING_INFO (the NCrypt contract).
unsafe fn oaep_info(padding: *const c_void, flags: u32) -> (Option<String>, u32) {
    if flags & NCRYPT_PAD_OAEP_FLAG == 0 || padding.is_null() {
        return (None, 0);
    }
    // SAFETY: per the contract above.
    unsafe {
        let p = &*(padding as *const BCRYPT_OAEP_PADDING_INFO);
        (from_pcwstr(p.pszAlgId), p.cbLabel)
    }
}

/// RSA decryption in Key Vault (`keys/decrypt`): OAEP with SHA-1 or SHA-256, or PKCS#1 v1.5.
/// The plaintext length is only known afterwards, so a size query answers the key length (as
/// Microsoft's sample KSP does).
unsafe extern "system" fn decrypt(
    hprov: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    pbinput: *const u8,
    cbinput: u32,
    padding: *const c_void,
    pboutput: *mut u8,
    cboutput: u32,
    pcb: *mut u32,
    flags: u32,
) -> i32 {
    run("Decrypt", || {
        let entry = key_entry(hprov, hkey)?;
        if pcb.is_null() {
            return Err(KspError::InvalidParameter("pcbResult"));
        }
        let key = entry.key()?;
        // SAFETY: NCrypt contract for pPaddingInfo.
        let (hash, label) = unsafe { oaep_info(padding, flags) };
        let scheme = crate::provider::decrypt_scheme(flags, hash.as_deref(), label)?;
        diag::detail(|| format!("key={} scheme={scheme:?} size={cbinput}", entry.label()));
        if pboutput.is_null() {
            // SAFETY: checked non-null above.
            unsafe { *pcb = key.signature_len() as u32 };
            return Ok(());
        }
        if pbinput.is_null() || cbinput == 0 {
            return Err(KspError::InvalidParameter("pbInput"));
        }
        // SAFETY: ncrypt guarantees `pbinput` is valid for `cbinput` bytes.
        let input = unsafe { std::slice::from_raw_parts(pbinput, cbinput as usize) };
        let mut plain = key.decrypt(input, scheme)?;
        // SAFETY: pointer contract is ncrypt's.
        let r = unsafe { write_out(&plain, pboutput, cboutput, pcb) };
        plain.fill(0);
        r
    })
}

/// RSA encryption needs only the public key, so it runs locally (BCrypt), like verification.
unsafe extern "system" fn encrypt(
    hprov: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    pbinput: *const u8,
    cbinput: u32,
    padding: *const c_void,
    pboutput: *mut u8,
    cboutput: u32,
    pcb: *mut u32,
    flags: u32,
) -> i32 {
    run("Encrypt", || {
        let entry = key_entry(hprov, hkey)?;
        if pcb.is_null() {
            return Err(KspError::InvalidParameter("pcbResult"));
        }
        let key = entry.key()?;
        if key.algorithm_group() != "RSA" {
            return Err(KspError::NotSupported("encryption with an EC key"));
        }
        // Same schemes as decryption, so whatever is encrypted here Key Vault can decrypt.
        // SAFETY: NCrypt contract for pPaddingInfo.
        let (hash, label) = unsafe { oaep_info(padding, flags) };
        let scheme = crate::provider::decrypt_scheme(flags, hash.as_deref(), label)?;
        if pboutput.is_null() {
            // SAFETY: checked non-null above.
            unsafe { *pcb = key.signature_len() as u32 };
            return Ok(());
        }
        let input: &[u8] = if pbinput.is_null() || cbinput == 0 {
            &[]
        } else {
            // SAFETY: ncrypt guarantees `pbinput` is valid for `cbinput` bytes.
            unsafe { std::slice::from_raw_parts(pbinput, cbinput as usize) }
        };
        let out = encrypt_local(key, scheme, input)?;
        // SAFETY: pointer contract is ncrypt's.
        unsafe { write_out(&out, pboutput, cboutput, pcb) }
    })
}

#[cfg(windows)]
fn encrypt_local(
    key: &Key,
    scheme: crate::backend::DecryptScheme,
    input: &[u8],
) -> Result<Vec<u8>, KspError> {
    use crate::backend::DecryptScheme;
    use windows_sys::Win32::Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptEncrypt, BCryptImportKeyPair,
        BCryptOpenAlgorithmProvider, BCRYPT_PAD_OAEP,
    };
    let blob = key.export_public(crate::provider::BLOB_RSA_PUBLIC)?;
    let alg = to_wide("RSA");
    let blob_type = to_wide(crate::provider::BLOB_RSA_PUBLIC);
    let hash = to_wide(if scheme == DecryptScheme::OaepSha256 {
        "SHA256"
    } else {
        "SHA1"
    });
    // Our own padding information: never hand a caller pointer on to BCrypt.
    let oaep = BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: hash.as_ptr(),
        pbLabel: std::ptr::null_mut(),
        cbLabel: 0,
    };
    let (pad, pad_flags) = match scheme {
        DecryptScheme::Pkcs1 => (std::ptr::null(), BCRYPT_PAD_PKCS1),
        _ => (&oaep as *const _ as *const c_void, BCRYPT_PAD_OAEP),
    };
    // SAFETY: plain BCrypt calls on local buffers; handles are released on every path.
    unsafe {
        let mut halg = std::ptr::null_mut();
        let st = BCryptOpenAlgorithmProvider(&mut halg, alg.as_ptr(), std::ptr::null(), 0);
        if st != 0 {
            return Err(KspError::Internal(format!(
                "BCryptOpenAlgorithmProvider: 0x{st:08X}"
            )));
        }
        let mut hkey = std::ptr::null_mut();
        let st = BCryptImportKeyPair(
            halg,
            std::ptr::null_mut(),
            blob_type.as_ptr(),
            &mut hkey,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        );
        if st != 0 {
            BCryptCloseAlgorithmProvider(halg, 0);
            return Err(KspError::Internal(format!(
                "BCryptImportKeyPair: 0x{st:08X}"
            )));
        }
        let mut out = vec![0u8; key.signature_len()];
        let mut n = 0u32;
        let st = BCryptEncrypt(
            hkey,
            input.as_ptr(),
            input.len() as u32,
            pad,
            std::ptr::null_mut(),
            0,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut n,
            pad_flags,
        );
        BCryptDestroyKey(hkey);
        BCryptCloseAlgorithmProvider(halg, 0);
        if st != 0 {
            // Typically a message too long for the key and padding.
            return Err(KspError::InvalidParameter(
                "BCryptEncrypt refused the input (too long for the key and padding?)",
            ));
        }
        out.truncate(n as usize);
        Ok(out)
    }
}

#[cfg(not(windows))]
fn encrypt_local(
    _key: &Key,
    _scheme: crate::backend::DecryptScheme,
    _input: &[u8],
) -> Result<Vec<u8>, KspError> {
    Err(KspError::NotSupported("encryption needs Windows BCrypt"))
}

/// Verification needs only the public key, so it runs locally (BCrypt), never in Key Vault.
/// Callers such as .NET `RSACng.VerifyData` or `certutil -verifykeys` use it on our keys.
unsafe extern "system" fn verify_signature(
    hprov: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    padding: *const c_void,
    pbhash: *const u8,
    cbhash: u32,
    pbsig: *const u8,
    cbsig: u32,
    flags: u32,
) -> i32 {
    run("VerifySignature", || {
        let entry = key_entry(hprov, hkey)?;
        if pbhash.is_null() || cbhash == 0 || pbsig.is_null() || cbsig == 0 {
            return Err(KspError::InvalidParameter("pbHashValue / pbSignature"));
        }
        // SAFETY: ncrypt guarantees the buffers are valid for the given lengths.
        let (digest, sig) = unsafe {
            (
                std::slice::from_raw_parts(pbhash, cbhash as usize),
                std::slice::from_raw_parts(pbsig, cbsig as usize),
            )
        };
        let key = entry.key()?;
        // Same rules as signing: RSA is PKCS#1 v1.5 with a named SHA-2 hash that matches the
        // digest; ECDSA takes no padding.
        let flags = flags & !NCRYPT_SILENT_FLAG;
        let hash = if key.algorithm_group() == "RSA" {
            match flags {
                BCRYPT_PAD_PKCS1 => {}
                BCRYPT_PAD_PSS => return Err(KspError::NotSupported("RSA-PSS")),
                0 => return Err(KspError::InvalidParameter("RSA needs BCRYPT_PAD_PKCS1")),
                _ => return Err(KspError::BadFlags),
            }
            // SAFETY: NCrypt contract for pPaddingInfo.
            let id = unsafe { pkcs1_hash_id(padding, flags) };
            Some(crate::provider::rsa_hash(id.as_deref(), digest.len())?)
        } else {
            if flags != 0 {
                return Err(KspError::BadFlags);
            }
            None
        };
        verify_local(key, hash, digest, sig)
    })
}

#[cfg(windows)]
fn verify_local(
    key: &Key,
    hash: Option<crate::backend::HashAlg>,
    digest: &[u8],
    sig: &[u8],
) -> Result<(), KspError> {
    use crate::backend::HashAlg;
    use windows_sys::Win32::Foundation::STATUS_INVALID_SIGNATURE;
    use windows_sys::Win32::Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptImportKeyPair,
        BCryptOpenAlgorithmProvider, BCryptVerifySignature,
    };
    let rsa = key.algorithm_group() == "RSA";
    let blob_name = if rsa {
        crate::provider::BLOB_RSA_PUBLIC
    } else {
        crate::provider::BLOB_ECC_PUBLIC
    };
    let blob = key.export_public(blob_name)?;
    let alg = to_wide(key.algorithm());
    let blob_type = to_wide(blob_name);
    // Our own padding information: never hand a caller pointer on to BCrypt.
    let hash_name = to_wide(match hash {
        Some(HashAlg::Sha384) => "SHA384",
        Some(HashAlg::Sha512) => "SHA512",
        _ => "SHA256",
    });
    let pad_info = BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: hash_name.as_ptr(),
    };
    let (pad, pad_flags) = if rsa {
        (&pad_info as *const _ as *const c_void, BCRYPT_PAD_PKCS1)
    } else {
        (std::ptr::null(), 0)
    };
    // SAFETY: plain BCrypt calls on local buffers; handles are released on every path.
    unsafe {
        let mut halg = std::ptr::null_mut();
        let st = BCryptOpenAlgorithmProvider(&mut halg, alg.as_ptr(), std::ptr::null(), 0);
        if st != 0 {
            return Err(KspError::Internal(format!(
                "BCryptOpenAlgorithmProvider: 0x{st:08X}"
            )));
        }
        let mut hkey = std::ptr::null_mut();
        let st = BCryptImportKeyPair(
            halg,
            std::ptr::null_mut(),
            blob_type.as_ptr(),
            &mut hkey,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        );
        if st != 0 {
            BCryptCloseAlgorithmProvider(halg, 0);
            return Err(KspError::Internal(format!(
                "BCryptImportKeyPair: 0x{st:08X}"
            )));
        }
        let st = BCryptVerifySignature(
            hkey,
            pad,
            digest.as_ptr(),
            digest.len() as u32,
            sig.as_ptr(),
            sig.len() as u32,
            pad_flags,
        );
        BCryptDestroyKey(hkey);
        BCryptCloseAlgorithmProvider(halg, 0);
        match st {
            0 => Ok(()),
            STATUS_INVALID_SIGNATURE => Err(KspError::BadSignature),
            other => Err(KspError::Internal(format!(
                "BCryptVerifySignature: 0x{other:08X}"
            ))),
        }
    }
}

#[cfg(not(windows))]
fn verify_local(
    _key: &Key,
    _hash: Option<crate::backend::HashAlg>,
    _digest: &[u8],
    _sig: &[u8],
) -> Result<(), KspError> {
    Err(KspError::NotSupported(
        "signature verification needs Windows BCrypt",
    ))
}

// ---------------------------------------------------------------------------------------
// Key creation. Keys are only ever created in Key Vault. CreatePersistedKey gives a
// capability-probing template (no name); for a name listed in config.json, a handle bound to
// that pre-provisioned key (adoption, used by AD CS to renew a CA with a new key); and in a
// process listed under `create`, a new key that FinalizeKey creates in Key Vault.
// ---------------------------------------------------------------------------------------

/// `what` names the operation; `name` (caller-chosen) is only logged with audit on.
fn refuse_creation(what: &str, name: Option<&str>) -> KspError {
    let audit_name = name.filter(|_| diag::audit_enabled()).map(diag::sanitize);
    let add = match &audit_name {
        Some(n) => format!("add '{n}' to config.json"),
        None => "add the requested name to config.json (turn on diagnostics.audit to log it)"
            .to_string(),
    };
    let mut ev = Event::new(
        id::KEY_CREATION_REFUSED,
        "KeyCreationRefused",
        Level::Warning,
        format!(
            "{what} was refused: this provider only uses keys that already exist in Azure Key \
             Vault, unless the process ({}) is listed under create in config.json. Create the \
             key in Key Vault and {add} with its key id (under new_keys for a \
             key a caller creates), then restart the service (for AD CS setup: select it as an \
             existing key, -KeyContainerName; for a \
             CA renewal with a new key the name is the CA name followed by the number of CA \
             certificates so far (certutil -cainfo certcount), e.g. 'SECOTRON Root CA R1(1)').",
            diag::sanitize(&crate::provider::process_name())
        ),
    )
    .prop("process", diag::sanitize(&crate::provider::process_name()));
    if let Some(n) = audit_name {
        ev = ev.prop("requestedName", n);
    }
    diag::emit(ev);
    KspError::NotSupported("key creation")
}

/// Flags `NCryptCreatePersistedKey` may pass. NCRYPT_OVERWRITE_KEY_FLAG is accepted and has no
/// effect on adoption: an adopted key is never generated or replaced, so there is nothing to
/// overwrite. A created key is never replaced either: overwriting an existing name is refused.
const CREATE_FLAGS: u32 = NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG | NCRYPT_OVERWRITE_KEY_FLAG;

unsafe extern "system" fn create_persisted_key(
    hprov: NCRYPT_PROV_HANDLE,
    phkey: *mut NCRYPT_KEY_HANDLE,
    alg: PCWSTR,
    name: PCWSTR,
    key_spec: u32,
    flags: u32,
) -> i32 {
    run("CreatePersistedKey", || {
        let provider = PROVIDERS.get(hprov)?;
        if phkey.is_null() {
            return Err(KspError::InvalidParameter("phKey"));
        }
        let alg = pcwstr(alg, "pszAlgId")?;
        // SAFETY: ncrypt passes a NUL-terminated name or null.
        let name = unsafe { from_pcwstr(name) };
        diag::detail(|| {
            format!(
                "alg={:?} name={:?} legacyKeySpec={key_spec} flags=0x{flags:X}",
                diag::sanitize(&alg),
                name.as_deref().map(diag::sanitize)
            )
        });
        if flags & !CREATE_FLAGS != 0 {
            return Err(KspError::BadFlags);
        }
        let obj = match name {
            // No name: a template that only answers capability questions.
            None => KeyObj::Template(Mutex::new(Template::new(&alg)?)),
            // A configured name (keys or new_keys): bind to that Key Vault key. Same caller
            // check as OpenKey.
            Some(n) => match provider.creation(&n) {
                Creation::Existing | Creation::New => {
                    let adoption = Adoption::new(&alg)?;
                    let key = provider.key_for_creation(&n)?;
                    KeyObj::Adopted(key, Mutex::new(adoption))
                }
                // A process listed under `create`: FinalizeKey creates it in Key Vault.
                Creation::Generate => {
                    let overwrite = flags & NCRYPT_OVERWRITE_KEY_FLAG != 0;
                    let g = provider.start_generation(&n, &alg, overwrite)?;
                    KeyObj::Generated(Mutex::new(g), OnceLock::new())
                }
                // Any other name would have to be generated and persisted: only in Key Vault.
                Creation::NotConfigured => {
                    return Err(refuse_creation(
                        &format!("Creating a named {} key", diag::sanitize(&alg)),
                        Some(&n),
                    ))
                }
            },
        };
        let h = KEYS.insert(KeyEntry {
            provider: hprov,
            obj,
        });
        // SAFETY: checked non-null above.
        unsafe { *phkey = h };
        Ok(())
    })
}

unsafe extern "system" fn set_key_property(
    hprov: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    prop: PCWSTR,
    pb: *const u8,
    cb: u32,
    _flags: u32,
) -> i32 {
    run("SetKeyProperty", || {
        let entry = key_entry(hprov, hkey)?;
        let prop = pcwstr(prop, "pszProperty")?;
        diag::detail(|| {
            format!(
                "key={} property={:?} size={cb}",
                entry.label(),
                diag::sanitize(&prop)
            )
        });
        let value: &[u8] = if pb.is_null() || cb == 0 {
            &[]
        } else {
            // SAFETY: ncrypt guarantees `pb` is valid for `cb` bytes.
            unsafe { std::slice::from_raw_parts(pb, cb as usize) }
        };
        match &entry.obj {
            KeyObj::Template(t) => lock(t).set_property(&prop, value),
            KeyObj::Adopted(_, a) => lock(a).set_property(&prop, value),
            KeyObj::Generated(g, k) if k.get().is_none() => {
                let mut g = lock(g);
                // The caller will not finalize after this: say why in the Event Log.
                g.set_property(&prop, value).inspect_err(|e| {
                    let why = format!(
                        "the caller set {:?} to a value it does not support ({e})",
                        diag::sanitize(&prop)
                    );
                    if let Ok(p) = PROVIDERS.get(hprov) {
                        p.refuse_generation(&g.name, &why);
                    }
                })
            }
            // Real keys are configured in Key Vault; only per-call UI hints are accepted.
            // A Windows security descriptor has nothing to protect here (access is Azure RBAC
            // plus the caller check); AD CS sets one on its CA keys and must not fail on it.
            KeyObj::Real(_) | KeyObj::Generated(..)
                if prop == "Use Context" || prop == "HWND Handle" || prop == "Security Descr" =>
            {
                Ok(())
            }
            KeyObj::Real(_) | KeyObj::Generated(..) => Err(KspError::NotSupported(
                "key properties are set in Key Vault",
            )),
        }
    })
}

unsafe extern "system" fn finalize_key(
    hprov: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    _flags: u32,
) -> i32 {
    run("FinalizeKey", || {
        let entry = key_entry(hprov, hkey)?;
        diag::detail(|| format!("key={} flags=0x{_flags:X}", entry.label()));
        match &entry.obj {
            KeyObj::Adopted(key, a) => finalize_adopted(&*PROVIDERS.get(hprov)?, key, &mut lock(a)),
            KeyObj::Generated(g, k) => {
                // One creation at a time per handle: the lock is held across the Key Vault call.
                let g = lock(g);
                if k.get().is_some() {
                    return Err(KspError::InvalidParameter("key is already finalized"));
                }
                let key = PROVIDERS.get(hprov)?.generate(&g)?;
                let _ = k.set(key);
                Ok(())
            }
            KeyObj::Real(_) => Err(KspError::InvalidParameter("key is already finalized")),
            KeyObj::Template(_) => Err(refuse_creation("Finalizing a new key", None)),
        }
    })
}

fn finalize_adopted(
    provider: &Provider,
    key: &Key,
    adoption: &mut Adoption,
) -> Result<(), KspError> {
    if adoption.finalized() {
        return Err(KspError::InvalidParameter("key is already finalized"));
    }
    let with_name = |mut ev: Event| {
        if diag::audit_enabled() {
            ev = ev.prop("key", diag::sanitize(&key.name));
        }
        ev
    };
    match adoption.finalize(key) {
        Ok(()) => {
            // A new_keys entry exists from now on, for every process (the CA service too).
            if let Err(e) = provider.record_creation(key) {
                adoption.unfinalize();
                diag::emit(Event::new(
                    id::INTERNAL_ERROR,
                    "KeyCreationNotRecorded",
                    Level::Error,
                    format!(
                        "A new key was bound to its Key Vault key but could not be recorded \
                         ({e}); the key was not created. Run the operation elevated."
                    ),
                ));
                return Err(e);
            }
            diag::emit(with_name(
                Event::new(
                    id::KEY_ADOPTED,
                    "KeyAdopted",
                    Level::Info,
                    format!(
                        "A new key was requested under a name listed in config.json; it was \
                         bound to that existing {} {}-bit Key Vault key (nothing was generated).",
                        key.algorithm(),
                        key.bits()
                    ),
                )
                .prop("process", diag::sanitize(&crate::provider::process_name())),
            ));
            Ok(())
        }
        Err(m) => {
            diag::emit(with_name(Event::new(
                id::KEY_CREATION_REFUSED,
                "KeyAdoptionRefused",
                Level::Warning,
                format!(
                    "A new key was requested under a name listed in config.json, but the request \
                     ({}) does not match the Key Vault key configured under that name ({}). \
                     Create a Key Vault key with the requested algorithm and size and point \
                     config.json at it, or request the size of the existing key.",
                    m.requested, m.actual
                ),
            )));
            Err(KspError::InvalidParameter(
                "requested algorithm or length differs from the Key Vault key",
            ))
        }
    }
}

unsafe extern "system" fn delete_key(
    hprov: NCRYPT_PROV_HANDLE,
    hkey: NCRYPT_KEY_HANDLE,
    _flags: u32,
) -> i32 {
    run("DeleteKey", || {
        let entry = key_entry(hprov, hkey)?;
        diag::detail(|| format!("key={}", entry.label()));
        match &entry.obj {
            // Deleting a template, or a create that was never finalized (a caller cleaning up
            // after a failure), just discards the handle. Key Vault is never touched.
            KeyObj::Template(_) => KEYS.remove(hkey),
            KeyObj::Adopted(_, a) if !lock(a).finalized() => KEYS.remove(hkey),
            KeyObj::Generated(_, k) if k.get().is_none() => KEYS.remove(hkey),
            // A key this provider created: deleted in Key Vault (soft delete) and its name
            // forgotten; access denied and nothing changed if the identity may not delete.
            // (DNS server key rollover and zone unsigning delete their old keys.)
            KeyObj::Generated(_, k) => {
                let name = &k.get().expect("finalized").name;
                PROVIDERS.get(hprov)?.delete_generated(name)?;
                KEYS.remove(hkey)
            }
            KeyObj::Real(k) if PROVIDERS.get(hprov)?.is_generated(&k.name) => {
                PROVIDERS.get(hprov)?.delete_generated(&k.name)?;
                KEYS.remove(hkey)
            }
            // Keys listed in config.json are managed there and in Key Vault, never deleted
            // through CNG (config.json would still point at them).
            KeyObj::Real(_) | KeyObj::Adopted(..) => Err(KspError::NotSupported(
                "keys are deleted in Key Vault, not through CNG",
            )),
        }
    })
}

// ---------------------------------------------------------------------------------------
// Unsupported entry points: keys live in Key Vault (import, export of private keys, key
// agreement and provider properties are not offered).
// ---------------------------------------------------------------------------------------

macro_rules! unsupported {
    ($($name:ident($($ty:ty),*);)*) => {$(
        unsafe extern "system" fn $name($(_: $ty),*) -> i32 {
            diag::trace(stringify!($name), NTE_NOT_SUPPORTED);
            NTE_NOT_SUPPORTED
        }
    )*};
}

unsupported! {
    set_provider_property(NCRYPT_PROV_HANDLE, PCWSTR, *const u8, u32, u32);
    import_key(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE, PCWSTR, *const BCryptBufferDesc, *mut NCRYPT_KEY_HANDLE, *const u8, u32, u32);
    prompt_user(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE, PCWSTR, u32);
    notify_change_key(NCRYPT_PROV_HANDLE, *mut HANDLE, u32);
    // Key Vault has no key agreement (ECDH) operation on its keys.
    secret_agreement(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_KEY_HANDLE, *mut NCRYPT_SECRET_HANDLE, u32);
    derive_key(NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE, PCWSTR, *const BCryptBufferDesc, *mut u8, u32, *mut u32, u32);
    free_secret(NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE);
}

// ---------------------------------------------------------------------------------------
// Function table and export
// ---------------------------------------------------------------------------------------

static TABLE: NCRYPT_KEY_STORAGE_FUNCTION_TABLE = NCRYPT_KEY_STORAGE_FUNCTION_TABLE {
    // BCRYPT_MAKE_INTERFACE_VERSION(1, 0)
    Version: BCRYPT_INTERFACE_VERSION {
        MajorVersion: 1,
        MinorVersion: 0,
    },
    OpenProvider: Some(open_provider),
    OpenKey: Some(open_key),
    CreatePersistedKey: Some(create_persisted_key),
    GetProviderProperty: Some(get_provider_property),
    GetKeyProperty: Some(get_key_property),
    SetProviderProperty: Some(set_provider_property),
    SetKeyProperty: Some(set_key_property),
    FinalizeKey: Some(finalize_key),
    DeleteKey: Some(delete_key),
    FreeProvider: Some(free_provider),
    FreeKey: Some(free_key),
    FreeBuffer: Some(free_buffer),
    Encrypt: Some(encrypt),
    Decrypt: Some(decrypt),
    IsAlgSupported: Some(is_alg_supported),
    EnumAlgorithms: Some(enum_algorithms),
    EnumKeys: Some(enum_keys),
    ImportKey: Some(import_key),
    ExportKey: Some(export_key),
    SignHash: Some(sign_hash),
    VerifySignature: Some(verify_signature),
    PromptUser: Some(prompt_user),
    NotifyChangeKey: Some(notify_change_key),
    SecretAgreement: Some(secret_agreement),
    DeriveKey: Some(derive_key),
    FreeSecret: Some(free_secret),
    // Newer table entries (key derivation, attestation claims) are not offered.
    KeyDerivation: None,
    CreateClaim: None,
    VerifyClaim: None,
};

/// The only symbol ncrypt needs from a key storage provider DLL.
///
/// # Safety
/// `pp_function_table` must be null or writable.
#[no_mangle]
pub unsafe extern "system" fn GetKeyStorageInterface(
    _provider_name: PCWSTR,
    pp_function_table: *mut *const NCRYPT_KEY_STORAGE_FUNCTION_TABLE,
    _flags: u32,
) -> NTSTATUS {
    if pp_function_table.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null above.
    unsafe { *pp_function_table = &TABLE };
    STATUS_OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::fake::FakeBackend;
    use windows_sys::Win32::Foundation::{
        NTE_BAD_FLAGS, NTE_BAD_KEYSET, NTE_BUFFER_TOO_SMALL, NTE_INVALID_HANDLE, NTE_NO_MORE_ITEMS,
    };
    use windows_sys::Win32::Security::Cryptography::NCRYPT_KEY_STORAGE_INTERFACE;

    const RSA: &[u8] = include_bytes!("../tests/fixtures/rsa2048.spki.der");
    const P256: &[u8] = include_bytes!("../tests/fixtures/p256.spki.der");

    /// The runtime override is process-global, so tests using it run one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());

    struct Env<'a> {
        _guard: MutexGuard<'a, ()>,
        t: &'static NCRYPT_KEY_STORAGE_FUNCTION_TABLE,
        backend: Arc<FakeBackend>,
    }

    impl Drop for Env<'_> {
        fn drop(&mut self) {
            runtime::set_override(None);
        }
    }

    fn env() -> Env<'static> {
        env_with(r#"{"keys":{"RsaCA":"https://v/keys/rsa/1","EcCA":"https://v/keys/ec/1"}}"#)
    }

    fn env_with(config: &str) -> Env<'static> {
        env_with_backend(
            config,
            FakeBackend::default()
                .with_key("https://v/keys/rsa/1", RSA)
                .with_key("https://v/keys/rsa-k1/1", RSA)
                .with_key("https://v/keys/ec/1", P256)
                .cached(),
        )
    }

    fn env_with_backend(config: &str, backend: FakeBackend) -> Env<'static> {
        let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let backend = Arc::new(backend);
        let config = Config::parse(config).unwrap();
        runtime::set_override(Some((backend.clone(), config)));
        let mut p: *const NCRYPT_KEY_STORAGE_FUNCTION_TABLE = std::ptr::null();
        assert_eq!(
            unsafe { GetKeyStorageInterface(std::ptr::null(), &mut p, 0) },
            0
        );
        Env {
            _guard: guard,
            // SAFETY: GetKeyStorageInterface returned success and set `p`.
            t: unsafe { p.as_ref() }.expect("function table"),
            backend,
        }
    }

    fn open(e: &Env, key: &str) -> (NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE) {
        let name = to_wide(PROVIDER_NAME);
        let (mut hp, mut hk) = (0, 0);
        unsafe {
            assert_eq!((e.t.OpenProvider.unwrap())(&mut hp, name.as_ptr(), 0), 0);
            let k = to_wide(key);
            assert_eq!((e.t.OpenKey.unwrap())(hp, &mut hk, k.as_ptr(), 0, 0), 0);
        }
        (hp, hk)
    }

    #[test]
    fn table_version_and_required_entries() {
        let e = env();
        assert_eq!((e.t.Version.MajorVersion, e.t.Version.MinorVersion), (1, 0));
        // 1.0 of the key storage interface == BCRYPT_MAKE_INTERFACE_VERSION(1, 0) == 0x00010001 packed
        assert_eq!(NCRYPT_KEY_STORAGE_INTERFACE, 65537);
        assert!(e.t.OpenProvider.is_some() && e.t.SignHash.is_some() && e.t.FreeBuffer.is_some());
        let status = unsafe { GetKeyStorageInterface(std::ptr::null(), std::ptr::null_mut(), 0) };
        assert_eq!(status, NTE_INVALID_PARAMETER);
    }

    #[test]
    fn open_provider_checks_name() {
        let e = env();
        let wrong = to_wide("Microsoft Software Key Storage Provider");
        let mut hp = 0;
        assert_eq!(
            unsafe { (e.t.OpenProvider.unwrap())(&mut hp, wrong.as_ptr(), 0) },
            NTE_INVALID_PARAMETER
        );
        let (hp, _) = open(&e, "RsaCA");
        assert_eq!(unsafe { (e.t.FreeProvider.unwrap())(hp) }, 0);
        assert_eq!(
            unsafe { (e.t.FreeProvider.unwrap())(hp) },
            NTE_INVALID_HANDLE
        );
    }

    #[test]
    fn open_key_errors_and_handles() {
        let e = env();
        let (hp, hk) = open(&e, "RsaCA");
        let mut out = 0;
        let missing = to_wide("nope");
        unsafe {
            assert_eq!(
                (e.t.OpenKey.unwrap())(hp, &mut out, missing.as_ptr(), 0, 0),
                NTE_BAD_KEYSET
            );
            assert_eq!(
                (e.t.OpenKey.unwrap())(hp, &mut out, missing.as_ptr(), 0, 0x1),
                NTE_BAD_FLAGS
            );
            assert_eq!((e.t.FreeKey.unwrap())(hp, hk), 0);
            assert_eq!((e.t.FreeKey.unwrap())(hp, hk), NTE_INVALID_HANDLE);
            assert_eq!((e.t.FreeKey.unwrap())(9999, hk), NTE_INVALID_HANDLE);
        }
    }

    #[test]
    fn key_property_size_query_then_fetch() {
        let e = env();
        let (hp, hk) = open(&e, "RsaCA");
        let prop = to_wide("Length");
        let mut n = 0u32;
        let mut buf = [0u8; 4];
        unsafe {
            let f = e.t.GetKeyProperty.unwrap();
            assert_eq!(
                f(hp, hk, prop.as_ptr(), std::ptr::null_mut(), 0, &mut n, 0),
                0
            );
            assert_eq!(n, 4);
            assert_eq!(
                f(hp, hk, prop.as_ptr(), buf.as_mut_ptr(), 2, &mut n, 0),
                NTE_BUFFER_TOO_SMALL
            );
            assert_eq!(f(hp, hk, prop.as_ptr(), buf.as_mut_ptr(), 4, &mut n, 0), 0);
            let bogus = to_wide("Bogus");
            assert_eq!(
                f(hp, hk, bogus.as_ptr(), buf.as_mut_ptr(), 4, &mut n, 0),
                NTE_NOT_SUPPORTED
            );
        }
        assert_eq!(u32::from_le_bytes(buf), 2048);
    }

    /// BCRYPT_PKCS1_PADDING_INFO naming `alg`; keep the returned buffer alive while in use.
    fn pkcs1(alg: &str) -> (Vec<u16>, BCRYPT_PKCS1_PADDING_INFO) {
        let w = to_wide(alg);
        let info = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: w.as_ptr(),
        };
        (w, info)
    }

    #[test]
    fn sign_hash_size_query_buffer_checks_and_success() {
        let e = env();
        let (hp, hk) = open(&e, "RsaCA");
        let digest = [7u8; 32];
        let (_w, pad) = pkcs1("SHA256");
        let pad = &pad as *const _ as *const c_void;
        let mut n = 0u32;
        let mut sig = vec![0u8; 256];
        unsafe {
            let f = e.t.SignHash.unwrap();
            let q = f(
                hp,
                hk,
                pad,
                digest.as_ptr(),
                32,
                std::ptr::null_mut(),
                0,
                &mut n,
                BCRYPT_PAD_PKCS1,
            );
            assert_eq!((q, n), (0, 256));
            assert!(
                e.backend.calls.lock().unwrap().is_empty(),
                "size query must not call Key Vault"
            );
            let small = f(
                hp,
                hk,
                pad,
                digest.as_ptr(),
                32,
                sig.as_mut_ptr(),
                10,
                &mut n,
                BCRYPT_PAD_PKCS1,
            );
            assert_eq!(small, NTE_BUFFER_TOO_SMALL);
            let ok = f(
                hp,
                hk,
                pad,
                digest.as_ptr(),
                32,
                sig.as_mut_ptr(),
                256,
                &mut n,
                BCRYPT_PAD_PKCS1,
            );
            assert_eq!((ok, n), (0, 256));
            let bad_len = f(
                hp,
                hk,
                pad,
                digest.as_ptr(),
                20,
                sig.as_mut_ptr(),
                256,
                &mut n,
                BCRYPT_PAD_PKCS1,
            );
            assert_eq!(bad_len, NTE_NOT_SUPPORTED);
        }
        assert_eq!(sig[0], 7); // FakeBackend marker: first byte echoes digest[0]
        assert_eq!(e.backend.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn sign_hash_requires_a_matching_rsa_padding_hash() {
        let e = env();
        let (hp, hk) = open(&e, "RsaCA");
        let digest = [7u8; 32];
        let mut sig = vec![0u8; 256];
        let mut n = 0u32;
        let mut sign = |pad: *const c_void, flags: u32| unsafe {
            (e.t.SignHash.unwrap())(
                hp,
                hk,
                pad,
                digest.as_ptr(),
                32,
                sig.as_mut_ptr(),
                256,
                &mut n,
                flags,
            )
        };
        let (_a, sha512) = pkcs1("SHA512");
        let (_b, sha1) = pkcs1("SHA1");
        let null_alg = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: std::ptr::null(),
        };
        let p = |x: &BCRYPT_PKCS1_PADDING_INFO| x as *const _ as *const c_void;
        assert_eq!(
            sign(std::ptr::null(), BCRYPT_PAD_PKCS1),
            NTE_INVALID_PARAMETER
        );
        assert_eq!(sign(p(&null_alg), BCRYPT_PAD_PKCS1), NTE_INVALID_PARAMETER);
        assert_eq!(sign(p(&sha512), BCRYPT_PAD_PKCS1), NTE_NOT_SUPPORTED);
        assert_eq!(sign(p(&sha1), BCRYPT_PAD_PKCS1), NTE_NOT_SUPPORTED);
        assert_eq!(sign(std::ptr::null(), 0), NTE_INVALID_PARAMETER);
        assert!(e.backend.calls.lock().unwrap().is_empty());
        // ECDSA ignores padding information entirely.
        let (hp2, hk2) = open(&e, "EcCA");
        let s = unsafe {
            (e.t.SignHash.unwrap())(
                hp2,
                hk2,
                std::ptr::null(),
                digest.as_ptr(),
                32,
                sig.as_mut_ptr(),
                256,
                &mut n,
                0,
            )
        };
        assert_eq!((s, n), (0, 64));
    }

    #[test]
    fn verify_signature_applies_the_same_padding_rules() {
        let e = env();
        let (hp, hk) = open(&e, "RsaCA");
        let digest = [7u8; 32];
        let sig = [1u8; 256];
        let verify = |pad: *const c_void, flags: u32| unsafe {
            (e.t.VerifySignature.unwrap())(
                hp,
                hk,
                pad,
                digest.as_ptr(),
                32,
                sig.as_ptr(),
                256,
                flags,
            )
        };
        let (_a, sha384) = pkcs1("SHA384");
        assert_eq!(
            verify(std::ptr::null(), BCRYPT_PAD_PKCS1),
            NTE_INVALID_PARAMETER
        );
        assert_eq!(
            verify(&sha384 as *const _ as *const c_void, BCRYPT_PAD_PKCS1),
            NTE_NOT_SUPPORTED
        );
        assert_eq!(verify(std::ptr::null(), 0), NTE_INVALID_PARAMETER);
        let (_b, sha256) = pkcs1("SHA256");
        let s = verify(&sha256 as *const _ as *const c_void, BCRYPT_PAD_PKCS1);
        // A made-up signature: invalid on Windows (BCrypt), unsupported elsewhere.
        let expected = if cfg!(windows) {
            windows_sys::Win32::Foundation::NTE_BAD_SIGNATURE
        } else {
            NTE_NOT_SUPPORTED
        };
        assert_eq!(s, expected);
    }

    #[test]
    fn refused_callers_get_nte_perm() {
        let e = env();
        let name = to_wide(PROVIDER_NAME);
        let key = to_wide("RsaCA");
        let (mut hp, mut hk) = (0, 0);
        let s = crate::access::testing::as_caller(&["S-1-5-21-5-5-5-1001"], || unsafe {
            // Opening the provider (enumeration) stays open to everyone.
            assert_eq!((e.t.OpenProvider.unwrap())(&mut hp, name.as_ptr(), 0), 0);
            (e.t.OpenKey.unwrap())(hp, &mut hk, key.as_ptr(), 0, 0)
        });
        assert_eq!(s, windows_sys::Win32::Foundation::NTE_PERM);
    }

    #[test]
    fn key_handles_belong_to_their_provider_handle() {
        let e = env();
        let (hp1, hk1) = open(&e, "RsaCA");
        let (hp2, hk2) = open(&e, "EcCA");
        unsafe {
            // Another provider handle cannot free (or use) this key.
            assert_eq!((e.t.FreeKey.unwrap())(hp2, hk1), NTE_INVALID_HANDLE);
            // Freeing a provider releases its keys.
            assert_eq!((e.t.FreeProvider.unwrap())(hp1), 0);
            assert_eq!((e.t.FreeKey.unwrap())(hp1, hk1), NTE_INVALID_HANDLE);
            assert!(KEYS.get(hk1).is_err());
            assert_eq!((e.t.FreeKey.unwrap())(hp2, hk2), 0);
        }
    }

    #[test]
    fn export_key_rsa_blob() {
        let e = env();
        let (hp, hk) = open(&e, "RsaCA");
        let ty = to_wide("RSAPUBLICBLOB");
        let mut n = 0u32;
        unsafe {
            let f = e.t.ExportKey.unwrap();
            assert_eq!(
                f(
                    hp,
                    hk,
                    0 as _,
                    ty.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    0,
                    &mut n,
                    0
                ),
                0
            );
            assert_eq!(n, 24 + 3 + 256);
            let mut buf = vec![0u8; n as usize];
            assert_eq!(
                f(
                    hp,
                    hk,
                    0 as _,
                    ty.as_ptr(),
                    std::ptr::null(),
                    buf.as_mut_ptr(),
                    n,
                    &mut n,
                    0
                ),
                0
            );
            assert_eq!(&buf[0..4], b"RSA1");
            let wrong = to_wide("ECCPUBLICBLOB");
            assert_eq!(
                f(
                    hp,
                    hk,
                    0 as _,
                    wrong.as_ptr(),
                    std::ptr::null(),
                    buf.as_mut_ptr(),
                    n,
                    &mut n,
                    0
                ),
                windows_sys::Win32::Foundation::NTE_BAD_TYPE
            );
        }
    }

    #[test]
    fn enum_keys_walks_config_then_ends_and_frees() {
        let e = env();
        let (hp, _) = open(&e, "RsaCA");
        let mut state: *mut c_void = std::ptr::null_mut();
        let mut seen = Vec::new();
        unsafe {
            loop {
                let mut kn: *mut NCryptKeyName = std::ptr::null_mut();
                let s = (e.t.EnumKeys.unwrap())(hp, std::ptr::null(), &mut kn, &mut state, 0);
                if s == NTE_NO_MORE_ITEMS {
                    break;
                }
                assert_eq!(s, 0);
                let k = kn.as_ref().expect("EnumKeys returned a key name");
                let name = from_pcwstr(k.pszName).unwrap();
                let alg = from_pcwstr(k.pszAlgid).unwrap();
                seen.push((name, alg));
                assert_eq!((e.t.FreeBuffer.unwrap())(kn as *mut c_void), 0);
            }
            assert_eq!((e.t.FreeBuffer.unwrap())(state), 0);
            // Freeing something we never handed out is an error, not UB.
            assert_eq!(
                (e.t.FreeBuffer.unwrap())(0x1234 as *mut c_void),
                NTE_INVALID_PARAMETER
            );
        }
        assert_eq!(
            seen,
            [
                ("EcCA".into(), "ECDSA_P256".into()),
                ("RsaCA".into(), "RSA".into())
            ]
        );
    }

    #[test]
    fn enum_and_check_algorithms() {
        let e = env();
        let (hp, _) = open(&e, "RsaCA");
        let (mut n, mut list) = (0u32, std::ptr::null_mut());
        unsafe {
            assert_eq!(
                (e.t.EnumAlgorithms.unwrap())(hp, 0, &mut n, &mut list, 0),
                0
            );
            assert_eq!(n, 4);
            assert!(!list.is_null());
            let algs = std::slice::from_raw_parts(list, n as usize);
            assert_eq!(from_pcwstr(algs[0].pszName).unwrap(), "RSA");
            assert_eq!(algs[0].dwClass, NCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE);
            assert_eq!(algs[1].dwClass, NCRYPT_SIGNATURE_INTERFACE);
            assert_eq!(
                algs[0].dwAlgOperations,
                NCRYPT_SIGNATURE_OPERATION | NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION
            );
            assert_eq!(algs[1].dwAlgOperations, NCRYPT_SIGNATURE_OPERATION);
            assert_eq!((e.t.FreeBuffer.unwrap())(list as *mut c_void), 0);
            list = std::ptr::null_mut();
            // Asymmetric encryption: RSA only.
            assert_eq!(
                (e.t.EnumAlgorithms.unwrap())(
                    hp,
                    NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION,
                    &mut n,
                    &mut list,
                    0
                ),
                0
            );
            assert!(n == 1 && !list.is_null());
            let rsa_only = std::slice::from_raw_parts(list, n as usize);
            assert_eq!(from_pcwstr(rsa_only[0].pszName).unwrap(), "RSA");
            assert_eq!((e.t.FreeBuffer.unwrap())(list as *mut c_void), 0);
            list = std::ptr::null_mut();
            // Symmetric ciphers and key agreement: nothing to offer.
            for op in [1, 8] {
                assert_eq!(
                    (e.t.EnumAlgorithms.unwrap())(hp, op, &mut n, &mut list, 0),
                    0
                );
                assert_eq!((n, list.is_null()), (0, true));
            }
            let ok = to_wide("ECDSA_P384");
            let no = to_wide("AES");
            assert_eq!((e.t.IsAlgSupported.unwrap())(hp, ok.as_ptr(), 0), 0);
            assert_eq!(
                (e.t.IsAlgSupported.unwrap())(hp, no.as_ptr(), 0),
                NTE_NOT_SUPPORTED
            );
        }
    }

    #[test]
    fn unnamed_create_gives_a_capability_template() {
        let e = env();
        let (hp, hk) = open(&e, "RsaCA");
        let alg = to_wide("RSA");
        let mut ht = 0;
        unsafe {
            assert_eq!(
                (e.t.CreatePersistedKey.unwrap())(
                    hp,
                    &mut ht,
                    alg.as_ptr(),
                    std::ptr::null(),
                    0,
                    0
                ),
                0
            );
            let lengths = to_wide("Lengths");
            let mut buf = [0u8; 16];
            let mut n = 0u32;
            assert_eq!(
                (e.t.GetKeyProperty.unwrap())(
                    hp,
                    ht,
                    lengths.as_ptr(),
                    buf.as_mut_ptr(),
                    16,
                    &mut n,
                    0
                ),
                0
            );
            assert_eq!(&buf[..4], 2048u32.to_le_bytes());
            let len = to_wide("Length");
            let v = 4096u32.to_le_bytes();
            assert_eq!(
                (e.t.SetKeyProperty.unwrap())(hp, ht, len.as_ptr(), v.as_ptr(), 4, 0),
                0
            );
            // It can never become a key, and has nothing to sign with.
            assert_eq!((e.t.FinalizeKey.unwrap())(hp, ht, 0), NTE_NOT_SUPPORTED);
            let digest = [1u8; 32];
            let mut sig = [0u8; 512];
            let s = (e.t.SignHash.unwrap())(
                hp,
                ht,
                std::ptr::null(),
                digest.as_ptr(),
                32,
                sig.as_mut_ptr(),
                512,
                &mut n,
                0,
            );
            assert_eq!(s, NTE_NOT_SUPPORTED);
            // Deleting a template only discards it.
            assert_eq!((e.t.DeleteKey.unwrap())(hp, ht, 0), 0);
            assert_eq!((e.t.FreeKey.unwrap())(hp, ht), NTE_INVALID_HANDLE);
            // Real keys are never deleted or reconfigured through CNG.
            assert_eq!((e.t.DeleteKey.unwrap())(hp, hk, 0), NTE_NOT_SUPPORTED);
            assert_eq!(
                (e.t.SetKeyProperty.unwrap())(hp, hk, len.as_ptr(), v.as_ptr(), 4, 0),
                NTE_NOT_SUPPORTED
            );
            let ctx = to_wide("Use Context");
            assert_eq!(
                (e.t.SetKeyProperty.unwrap())(hp, hk, ctx.as_ptr(), v.as_ptr(), 4, 0),
                0
            );
        }
    }

    #[test]
    fn named_key_creation_is_refused_with_an_event() {
        let e = env();
        let (hp, _) = open(&e, "RsaCA");
        let alg = to_wide("RSA");
        let name = to_wide("NewCAKey");
        let mut ht = 0;
        let sink = Arc::new(crate::diag::testing::Collect::default());
        let s = diag::with_local_sinks(vec![sink.clone()], || unsafe {
            (e.t.CreatePersistedKey.unwrap())(hp, &mut ht, alg.as_ptr(), name.as_ptr(), 0, 0)
        });
        assert_eq!(s, NTE_NOT_SUPPORTED);
        let ev = sink.events();
        assert!(
            ev.iter()
                .any(|x| x.id == id::KEY_CREATION_REFUSED && !x.text().contains("NewCAKey")),
            "the requested name is only logged with audit on: {ev:?}"
        );
        // Unknown algorithms are refused too.
        let aes = to_wide("AES");
        assert_eq!(
            unsafe {
                (e.t.CreatePersistedKey.unwrap())(hp, &mut ht, aes.as_ptr(), std::ptr::null(), 0, 0)
            },
            NTE_NOT_SUPPORTED
        );
    }

    /// CreatePersistedKey through the table: (status, handle).
    fn create(e: &Env, hp: usize, alg: &str, name: Option<&str>, flags: u32) -> (i32, usize) {
        let alg = to_wide(alg);
        let name = name.map(to_wide);
        let mut hk = 0;
        let s = unsafe {
            (e.t.CreatePersistedKey.unwrap())(
                hp,
                &mut hk,
                alg.as_ptr(),
                name.as_ref().map_or(std::ptr::null(), |n| n.as_ptr()),
                0,
                flags,
            )
        };
        (s, hk)
    }

    fn set_u32(e: &Env, hp: usize, hk: usize, prop: &str, v: u32) -> i32 {
        let prop = to_wide(prop);
        let v = v.to_le_bytes();
        unsafe { (e.t.SetKeyProperty.unwrap())(hp, hk, prop.as_ptr(), v.as_ptr(), 4, 0) }
    }

    fn get_u32(e: &Env, hp: usize, hk: usize, prop: &str) -> (i32, u32) {
        let prop = to_wide(prop);
        let mut buf = [0u8; 4];
        let mut n = 0u32;
        let s = unsafe {
            (e.t.GetKeyProperty.unwrap())(hp, hk, prop.as_ptr(), buf.as_mut_ptr(), 4, &mut n, 0)
        };
        (s, u32::from_le_bytes(buf))
    }

    fn sign_rsa(e: &Env, hp: usize, hk: usize) -> i32 {
        let digest = [9u8; 32];
        let (_w, pad) = pkcs1("SHA256");
        let mut sig = vec![0u8; 256];
        let mut n = 0u32;
        unsafe {
            (e.t.SignHash.unwrap())(
                hp,
                hk,
                &pad as *const _ as *const c_void,
                digest.as_ptr(),
                32,
                sig.as_mut_ptr(),
                256,
                &mut n,
                BCRYPT_PAD_PKCS1,
            )
        }
    }

    const MACHINE_OVERWRITE: u32 = NCRYPT_MACHINE_KEY_FLAG | NCRYPT_OVERWRITE_KEY_FLAG;

    #[test]
    fn creating_a_configured_name_adopts_the_key_vault_key() {
        let e = env();
        let (hp, _) = open(&e, "EcCA");
        let sink = Arc::new(crate::diag::testing::Collect::default());
        let (s, hk) = diag::with_local_sinks(vec![sink.clone()], || {
            // What AD CS does to renew "RsaCA" with a new key, with the name it would use.
            let (s, hk) = create(&e, hp, "RSA", Some("RsaCA"), MACHINE_OVERWRITE);
            assert_eq!(s, 0);
            // Not usable before it is finalized: no signature, no public key.
            assert_eq!(sign_rsa(&e, hp, hk), NTE_NOT_SUPPORTED);
            let ty = to_wide("RSAPUBLICBLOB");
            let mut n = 0u32;
            let x = unsafe {
                (e.t.ExportKey.unwrap())(
                    hp,
                    hk,
                    0,
                    ty.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    0,
                    &mut n,
                    0,
                )
            };
            assert_eq!(x, NTE_NOT_SUPPORTED);
            // The settings AD CS makes before finalizing are accepted.
            assert_eq!(set_u32(&e, hp, hk, "Length", 2048), 0);
            assert_eq!(set_u32(&e, hp, hk, "Export Policy", 0), 0);
            assert_eq!(set_u32(&e, hp, hk, "Key Usage", 0x00FF_FFFF), 0);
            assert_eq!(set_u32(&e, hp, hk, "Security Descr", 0), 0);
            assert_eq!(get_u32(&e, hp, hk, "Length"), (0, 2048));
            let f = unsafe { (e.t.FinalizeKey.unwrap())(hp, hk, 0) };
            (f, hk)
        });
        assert_eq!(s, 0);
        assert!(
            e.backend.calls.lock().unwrap().is_empty(),
            "nothing signed yet"
        );
        // Now it signs with the configured Key Vault key.
        assert_eq!(sign_rsa(&e, hp, hk), 0);
        assert_eq!(e.backend.calls.lock().unwrap()[0].0, "https://v/keys/rsa/1");
        let ev = sink.events();
        assert!(
            ev.iter()
                .any(|x| x.id == id::KEY_ADOPTED && x.level == Level::Info),
            "{ev:?}"
        );
        assert!(
            !ev.iter().any(|x| x.text().contains("RsaCA")),
            "no name without audit"
        );
        unsafe {
            // Finalized once only; afterwards it is an ordinary key: no deletion, no settings.
            assert_eq!((e.t.FinalizeKey.unwrap())(hp, hk, 0), NTE_INVALID_PARAMETER);
            assert_eq!((e.t.DeleteKey.unwrap())(hp, hk, 0), NTE_NOT_SUPPORTED);
            assert_eq!(set_u32(&e, hp, hk, "Length", 2048), NTE_NOT_SUPPORTED);
            assert_eq!(set_u32(&e, hp, hk, "Use Context", 0), 0);
            // AD CS sets the CA key's security descriptor after finalizing it.
            assert_eq!(set_u32(&e, hp, hk, "Security Descr", 0), 0);
            assert_eq!((e.t.FreeKey.unwrap())(hp, hk), 0);
        }
    }

    #[test]
    fn adoption_is_idempotent_and_ignores_the_overwrite_flag() {
        let e = env();
        let (hp, _) = open(&e, "RsaCA");
        for flags in [
            0,
            NCRYPT_MACHINE_KEY_FLAG,
            MACHINE_OVERWRITE | NCRYPT_SILENT_FLAG,
        ] {
            let (s, hk) = create(&e, hp, "ECDSA_P256", Some("EcCA"), flags);
            assert_eq!(s, 0, "flags 0x{flags:X}");
            assert_eq!(unsafe { (e.t.FinalizeKey.unwrap())(hp, hk, 0) }, 0);
        }
        // The generic ECDSA id (curve chosen by property) matches any EC key.
        let (s, hk) = create(&e, hp, "ECDSA", Some("EcCA"), 0);
        assert_eq!(s, 0);
        assert_eq!(unsafe { (e.t.FinalizeKey.unwrap())(hp, hk, 0) }, 0);
        // Flags CreatePersistedKey does not define are refused, named or not.
        assert_eq!(create(&e, hp, "RSA", Some("RsaCA"), 0x1).0, NTE_BAD_FLAGS);
        assert_eq!(create(&e, hp, "RSA", None, 0x1).0, NTE_BAD_FLAGS);
        // An algorithm the provider cannot sign with is refused before Key Vault is asked.
        assert_eq!(create(&e, hp, "AES", Some("RsaCA"), 0).0, NTE_NOT_SUPPORTED);
    }

    #[test]
    fn adoption_refuses_a_request_that_differs_from_the_key() {
        let e = env();
        let (hp, _) = open(&e, "RsaCA");
        let sink = Arc::new(crate::diag::testing::Collect::default());
        diag::with_local_sinks(vec![sink.clone()], || unsafe {
            // Wrong size.
            let (s, hk) = create(&e, hp, "RSA", Some("RsaCA"), 0);
            assert_eq!(s, 0);
            assert_eq!(set_u32(&e, hp, hk, "Length", 4096), 0);
            assert_eq!(get_u32(&e, hp, hk, "Length"), (0, 4096));
            assert_eq!((e.t.FinalizeKey.unwrap())(hp, hk, 0), NTE_INVALID_PARAMETER);
            assert_eq!(sign_rsa(&e, hp, hk), NTE_NOT_SUPPORTED);
            // A caller cleaning up after the failure: the handle goes, Key Vault is untouched.
            assert_eq!((e.t.DeleteKey.unwrap())(hp, hk, 0), 0);
            assert_eq!((e.t.FreeKey.unwrap())(hp, hk), NTE_INVALID_HANDLE);
            // Wrong algorithm or curve.
            for alg in ["RSA", "ECDSA_P384"] {
                let (s, hk) = create(&e, hp, alg, Some("EcCA"), 0);
                assert_eq!(s, 0);
                assert_eq!(
                    (e.t.FinalizeKey.unwrap())(hp, hk, 0),
                    NTE_INVALID_PARAMETER,
                    "{alg}"
                );
            }
            // Exportable keys are never offered.
            let (_, hk) = create(&e, hp, "RSA", Some("RsaCA"), 0);
            assert_eq!(set_u32(&e, hp, hk, "Export Policy", 1), NTE_NOT_SUPPORTED);
            assert_eq!(set_u32(&e, hp, hk, "Bogus", 1), NTE_NOT_SUPPORTED);
        });
        let refused: Vec<_> = sink
            .events()
            .into_iter()
            .filter(|x| x.id == id::KEY_CREATION_REFUSED)
            .collect();
        assert_eq!(refused.len(), 3);
        assert!(
            refused[0].message.contains("RSA 4096 bits")
                && refused[0].message.contains("RSA 2048 bits"),
            "{}",
            refused[0].message
        );
        assert!(refused[1].message.contains("ECDSA_P256 256 bits"));
        assert!(e.backend.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn adoption_applies_the_caller_check() {
        let e = env();
        let (hp, _) = open(&e, "RsaCA");
        let (s, hk) = crate::access::testing::as_caller(&["S-1-5-21-5-5-5-1001"], || {
            create(&e, hp, "RSA", Some("RsaCA"), 0)
        });
        assert_eq!(s, windows_sys::Win32::Foundation::NTE_PERM);
        assert_eq!(hk, 0);
        // Templates stay available to everyone (certificate enrollment probes with them).
        let (s, _) = crate::access::testing::as_caller(&["S-1-5-21-5-5-5-1001"], || {
            create(&e, hp, "RSA", None, 0)
        });
        assert_eq!(s, 0);
    }

    #[test]
    fn refused_creation_names_the_key_with_audit_on() {
        let e = env();
        let (hp, _) = open(&e, "RsaCA");
        let sink = Arc::new(crate::diag::testing::Collect::default());
        let s = diag::with_local_sinks(vec![sink.clone()], || {
            diag::testing::with_audit(true, || {
                create(&e, hp, "RSA", Some("RsaCA(1)"), MACHINE_OVERWRITE).0
            })
        });
        assert_eq!(s, NTE_NOT_SUPPORTED);
        let ev = sink.events();
        let ev = ev
            .iter()
            .find(|x| x.id == id::KEY_CREATION_REFUSED)
            .unwrap();
        assert!(
            ev.message.contains("add 'RsaCA(1)' to config.json"),
            "{}",
            ev.message
        );
    }

    #[test]
    fn a_new_key_appears_once_created_as_ad_cs_renews_with_a_new_key() {
        // Names unique to this test: the record of created keys is process-wide.
        let e = env_with(
            r#"{"keys":{"Renew CA":"https://v/keys/rsa/1"},
                "new_keys":{"Renew CA(1)":"https://v/keys/rsa-k1/1","Renew CA(2)":"https://v/keys/rsa-k1/1"}}"#,
        );
        let name = to_wide(PROVIDER_NAME);
        let open_new = |key: &str| {
            let (mut hp, mut hk) = (0, 0);
            let k = to_wide(key);
            unsafe {
                assert_eq!((e.t.OpenProvider.unwrap())(&mut hp, name.as_ptr(), 0), 0);
                (e.t.OpenKey.unwrap())(hp, &mut hk, k.as_ptr(), 0, 0x60)
            }
        };
        let (hp, _) = open(&e, "Renew CA");
        // 1. AD CS checks that the new key does not exist yet.
        assert_eq!(open_new("Renew CA(1)"), NTE_BAD_KEYSET);
        // 2. It creates it, sets the length, finalizes.
        let (s, hk) = create(&e, hp, "RSA", Some("Renew CA(1)"), NCRYPT_MACHINE_KEY_FLAG);
        assert_eq!(s, 0);
        assert_eq!(set_u32(&e, hp, hk, "Length", 2048), 0);
        assert_eq!(unsafe { (e.t.FinalizeKey.unwrap())(hp, hk, 0) }, 0);
        assert_eq!(sign_rsa(&e, hp, hk), 0);
        assert_eq!(
            e.backend.calls.lock().unwrap()[0].0,
            "https://v/keys/rsa-k1/1"
        );
        // 3. From now on every process (the CA service) opens it.
        assert_eq!(open_new("Renew CA(1)"), 0);
        // A request that does not match the key creates nothing.
        let (s, hk) = create(&e, hp, "ECDSA_P256", Some("Renew CA(2)"), 0);
        assert_eq!(s, 0);
        assert_eq!(
            unsafe { (e.t.FinalizeKey.unwrap())(hp, hk, 0) },
            NTE_INVALID_PARAMETER
        );
        assert_eq!(open_new("Renew CA(2)"), NTE_BAD_KEYSET);
    }

    #[test]
    fn a_listed_process_creates_its_key_in_key_vault_as_the_dns_server_does() {
        use windows_sys::Win32::Foundation::{NTE_BAD_KEYSET, NTE_EXISTS};
        let vault = "https://kv-dnssec-ffi.vault.azure.net";
        let config = serde_json::json!({
            "keys": { "RsaCA": "https://v/keys/rsa/1" },
            "create": { crate::provider::process_name(): { "vault": vault, "kty": ["RSA-HSM"] } }
        });
        let e = env_with(&config.to_string());
        // Unique to this test: the record of created keys is process-wide.
        let guid = "{0D1E2F30-FFI0-4000-8000-000000000001}";
        let (hp, _) = open(&e, "RsaCA");
        let open_name = |key: &str| {
            let mut hk = 0;
            let k = to_wide(key);
            let s = unsafe { (e.t.OpenKey.unwrap())(hp, &mut hk, k.as_ptr(), 0, 0x20) };
            (s, hk)
        };
        // The DNS server's key master: a new key under a random name, length, finalize.
        assert_eq!(open_name(guid).0, NTE_BAD_KEYSET);
        let (s, hk) = create(&e, hp, "RSA", Some(guid), NCRYPT_MACHINE_KEY_FLAG);
        assert_eq!(s, 0);
        assert_eq!(set_u32(&e, hp, hk, "Length", 2048), 0);
        assert_eq!(set_u32(&e, hp, hk, "Export Policy", 0), 0);
        assert_eq!(get_u32(&e, hp, hk, "Length"), (0, 2048));
        assert_eq!(
            sign_rsa(&e, hp, hk),
            NTE_NOT_SUPPORTED,
            "not before finalizing"
        );
        assert!(
            e.backend.creates.lock().unwrap().is_empty(),
            "nothing created yet"
        );
        assert_eq!(unsafe { (e.t.FinalizeKey.unwrap())(hp, hk, 0) }, 0);
        let kv = crate::provider::key_vault_name("", guid);
        let kid = format!("{vault}/keys/{kv}/v1");
        assert_eq!(e.backend.creates.lock().unwrap().len(), 1);
        // Signs through Key Vault with the new key; settings are fixed from now on.
        assert_eq!(sign_rsa(&e, hp, hk), 0);
        assert_eq!(e.backend.calls.lock().unwrap().last().unwrap().0, kid);
        assert_eq!(
            unsafe { (e.t.FinalizeKey.unwrap())(hp, hk, 0) },
            NTE_INVALID_PARAMETER
        );
        assert_eq!(set_u32(&e, hp, hk, "Length", 4096), NTE_NOT_SUPPORTED);
        assert_eq!(set_u32(&e, hp, hk, "Use Context", 0), 0);
        // Later opens by name find it; creating it again is refused.
        let (s, hk2) = open_name(guid);
        assert_eq!(s, 0);
        assert_eq!(create(&e, hp, "RSA", Some(guid), 0).0, NTE_EXISTS);
        assert_eq!(
            create(&e, hp, "RSA", Some(guid), NCRYPT_OVERWRITE_KEY_FLAG).0,
            NTE_NOT_SUPPORTED
        );
        assert_eq!(e.backend.creates.lock().unwrap().len(), 1);
        // A create that is abandoned before finalizing creates nothing.
        let (s, h3) = create(
            &e,
            hp,
            "RSA",
            Some("{0D1E2F30-FFI0-4000-8000-000000000002}"),
            0,
        );
        assert_eq!(s, 0);
        assert_eq!(unsafe { (e.t.DeleteKey.unwrap())(hp, h3, 0) }, 0);
        assert_eq!(e.backend.creates.lock().unwrap().len(), 1);
        // Deleting (key rollover, unsigning) deletes it in Key Vault and forgets the name.
        assert_eq!(unsafe { (e.t.DeleteKey.unwrap())(hp, hk2, 0) }, 0);
        assert_eq!(open_name(guid).0, NTE_BAD_KEYSET);
        assert!(!e
            .backend
            .named
            .lock()
            .unwrap()
            .values()
            .any(|k| k.kid == kid));
        // Configured keys are still never deleted.
        let (_, hca) = open_name("RsaCA");
        assert_eq!(
            unsafe { (e.t.DeleteKey.unwrap())(hp, hca, 0) },
            NTE_NOT_SUPPORTED
        );
    }

    #[test]
    fn decrypt_size_query_padding_and_key_vault_call() {
        let e = env();
        let (hp, hk) = open(&e, "RsaCA");
        let sha256 = to_wide("SHA256");
        let oaep = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: sha256.as_ptr(),
            pbLabel: std::ptr::null_mut(),
            cbLabel: 0,
        };
        let pad = &oaep as *const _ as *const c_void;
        let ct = [3u8; 256];
        let mut out = [0u8; 256];
        let mut n = 0u32;
        let dec = |input: &[u8], pad: *const c_void, out: *mut u8, cb: u32, n: &mut u32, flags| unsafe {
            (e.t.Decrypt.unwrap())(
                hp,
                hk,
                input.as_ptr(),
                input.len() as u32,
                pad,
                out,
                cb,
                n,
                flags,
            )
        };
        // Size query: the key length, nothing sent to Key Vault.
        assert_eq!(
            dec(
                &ct,
                pad,
                std::ptr::null_mut(),
                0,
                &mut n,
                NCRYPT_PAD_OAEP_FLAG
            ),
            0
        );
        assert_eq!(n, 256);
        assert!(e.backend.decrypts.lock().unwrap().is_empty());
        assert_eq!(
            dec(
                &ct,
                pad,
                out.as_mut_ptr(),
                256,
                &mut n,
                NCRYPT_PAD_OAEP_FLAG
            ),
            0
        );
        assert_eq!(&out[..n as usize], crate::fake::PLAINTEXT);
        let calls = e.backend.decrypts.lock().unwrap().clone();
        assert_eq!(calls[0].0, "https://v/keys/rsa/1");
        assert_eq!(calls[0].1, crate::backend::DecryptScheme::OaepSha256);
        // PKCS#1 v1.5; no padding, a label, or no padding info are refused before Key Vault.
        assert_eq!(
            dec(&ct, std::ptr::null(), out.as_mut_ptr(), 256, &mut n, 2),
            0
        );
        assert_eq!(
            dec(&ct, std::ptr::null(), out.as_mut_ptr(), 256, &mut n, 1),
            NTE_NOT_SUPPORTED
        );
        assert_eq!(
            dec(
                &ct,
                std::ptr::null(),
                out.as_mut_ptr(),
                256,
                &mut n,
                NCRYPT_PAD_OAEP_FLAG
            ),
            NTE_INVALID_PARAMETER
        );
        let mut label = [1u8; 4];
        let labelled = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: sha256.as_ptr(),
            pbLabel: label.as_mut_ptr(),
            cbLabel: 4,
        };
        assert_eq!(
            dec(
                &ct,
                &labelled as *const _ as *const c_void,
                out.as_mut_ptr(),
                256,
                &mut n,
                NCRYPT_PAD_OAEP_FLAG
            ),
            NTE_NOT_SUPPORTED
        );
        assert_eq!(e.backend.decrypts.lock().unwrap().len(), 2);
        // EC keys neither decrypt nor encrypt.
        let (hp2, hec) = open(&e, "EcCA");
        let r = unsafe {
            (e.t.Decrypt.unwrap())(
                hp2,
                hec,
                ct.as_ptr(),
                64,
                std::ptr::null(),
                out.as_mut_ptr(),
                256,
                &mut n,
                2,
            )
        };
        assert_eq!(r, NTE_NOT_SUPPORTED);
        let r = unsafe {
            (e.t.Encrypt.unwrap())(
                hp2,
                hec,
                ct.as_ptr(),
                8,
                std::ptr::null(),
                std::ptr::null_mut(),
                0,
                &mut n,
                2,
            )
        };
        assert_eq!(r, NTE_NOT_SUPPORTED);
        // Encryption size query for RSA: the key length.
        let r = unsafe {
            (e.t.Encrypt.unwrap())(
                hp,
                hk,
                ct.as_ptr(),
                8,
                pad,
                std::ptr::null_mut(),
                0,
                &mut n,
                NCRYPT_PAD_OAEP_FLAG,
            )
        };
        assert_eq!((r, n), (0, 256));
    }

    /// Verification and encryption run locally through BCrypt, so these need Windows.
    #[cfg(windows)]
    mod bcrypt {
        use super::*;

        // Test-only key pairs (tests/fixtures/test-only-*): real signatures made with openssl over
        // SHA-256 of MESSAGE, so verification and encryption run through BCrypt for real.
        const TEST_RSA: &[u8] = include_bytes!("../tests/fixtures/test-only-rsa2048.spki.der");
        const TEST_RSA_SIG: &[u8] =
            include_bytes!("../tests/fixtures/test-only-rsa2048.sha256.sig");
        const TEST_P256: &[u8] = include_bytes!("../tests/fixtures/test-only-p256.spki.der");
        /// ECDSA P-256 signature as r || s (the CNG format), not DER.
        const TEST_P256_SIG: &[u8] = include_bytes!("../tests/fixtures/test-only-p256.sha256.sig");
        const MESSAGE: &[u8] = b"SECOTRON AKV KSP test message";

        fn env_test_keys() -> Env<'static> {
            env_with_backend(
                r#"{"keys":{"TestRsa":"https://v/keys/test-rsa/1","TestEc":"https://v/keys/test-ec/1"}}"#,
                FakeBackend::default()
                    .with_key("https://v/keys/test-rsa/1", TEST_RSA)
                    .with_key("https://v/keys/test-ec/1", TEST_P256),
            )
        }

        fn verify(e: &Env, key: &str, pad: *const c_void, sig: &[u8], flags: u32) -> i32 {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(MESSAGE);
            let (hp, hk) = open(e, key);
            unsafe {
                (e.t.VerifySignature.unwrap())(
                    hp,
                    hk,
                    pad,
                    digest.as_ptr(),
                    digest.len() as u32,
                    sig.as_ptr(),
                    sig.len() as u32,
                    flags,
                )
            }
        }

        #[test]
        fn verify_signature_accepts_real_signatures_and_rejects_tampered_ones() {
            use windows_sys::Win32::Foundation::NTE_BAD_SIGNATURE;
            let e = env_test_keys();
            let (_w, sha256) = pkcs1("SHA256");
            let pad = &sha256 as *const _ as *const c_void;
            assert_eq!(
                verify(&e, "TestRsa", pad, TEST_RSA_SIG, BCRYPT_PAD_PKCS1),
                0
            );
            let mut bad = TEST_RSA_SIG.to_vec();
            bad[100] ^= 1;
            assert_eq!(
                verify(&e, "TestRsa", pad, &bad, BCRYPT_PAD_PKCS1),
                NTE_BAD_SIGNATURE
            );
            assert_eq!(verify(&e, "TestEc", std::ptr::null(), TEST_P256_SIG, 0), 0);
            let mut bad = TEST_P256_SIG.to_vec();
            bad[40] ^= 1;
            assert_eq!(
                verify(&e, "TestEc", std::ptr::null(), &bad, 0),
                NTE_BAD_SIGNATURE
            );
            // Verification never reaches Key Vault.
            assert!(e.backend.calls.lock().unwrap().is_empty());
        }

        #[test]
        fn encrypt_runs_locally_for_every_padding() {
            let e = env_test_keys();
            let (hp, hk) = open(&e, "TestRsa");
            let encrypt = |input: &[u8], pad: *const c_void, flags: u32| {
                let mut out = vec![0u8; 512];
                let mut n = 0u32;
                let s = unsafe {
                    (e.t.Encrypt.unwrap())(
                        hp,
                        hk,
                        input.as_ptr(),
                        input.len() as u32,
                        pad,
                        out.as_mut_ptr(),
                        out.len() as u32,
                        &mut n,
                        flags,
                    )
                };
                out.truncate(n as usize);
                (s, out)
            };
            let oaep = |hash: &[u16]| BCRYPT_OAEP_PADDING_INFO {
                pszAlgId: hash.as_ptr(),
                pbLabel: std::ptr::null_mut(),
                cbLabel: 0,
            };
            let (sha256, sha1) = (to_wide("SHA256"), to_wide("SHA1"));
            let (o256, o1) = (oaep(&sha256), oaep(&sha1));
            let p256 = &o256 as *const _ as *const c_void;
            let p1 = &o1 as *const _ as *const c_void;
            let (s, a) = encrypt(b"session key", p256, NCRYPT_PAD_OAEP_FLAG);
            assert_eq!((s, a.len()), (0, 256));
            let (s, b) = encrypt(b"session key", p256, NCRYPT_PAD_OAEP_FLAG);
            assert_eq!((s, b.len()), (0, 256));
            assert_ne!(a, b, "OAEP is randomised");
            let (s, c) = encrypt(b"session key", p1, NCRYPT_PAD_OAEP_FLAG);
            assert_eq!((s, c.len()), (0, 256));
            let (s, d) = encrypt(b"session key", std::ptr::null(), 2);
            assert_eq!((s, d.len()), (0, 256));
            // OAEP-SHA-256 fits at most 256 - 2*32 - 2 = 190 bytes in a 2048-bit key.
            assert_eq!(encrypt(&[1; 190], p256, NCRYPT_PAD_OAEP_FLAG).0, 0);
            assert_eq!(
                encrypt(&[1; 191], p256, NCRYPT_PAD_OAEP_FLAG).0,
                NTE_INVALID_PARAMETER
            );
            assert_eq!(
                encrypt(&[1; 300], std::ptr::null(), 2).0,
                NTE_INVALID_PARAMETER
            );
            // Encryption needs only the public key: Key Vault is never asked.
            assert!(e.backend.decrypts.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn decrypt_into_a_too_small_buffer_reports_the_plaintext_length() {
        let e = env();
        let (hp, hk) = open(&e, "RsaCA");
        let ct = [3u8; 256];
        let mut out = [0u8; 4];
        let mut n = 0u32;
        let s = unsafe {
            (e.t.Decrypt.unwrap())(
                hp,
                hk,
                ct.as_ptr(),
                256,
                std::ptr::null(),
                out.as_mut_ptr(),
                out.len() as u32,
                &mut n,
                2,
            )
        };
        assert_eq!(s, NTE_BUFFER_TOO_SMALL);
        assert_eq!(n as usize, crate::fake::PLAINTEXT.len());
        assert_eq!(out, [0; 4], "nothing written");
        // The plaintext length is only known after Key Vault decrypted it, so the caller's
        // retry with a large enough buffer costs a second Key Vault call.
        assert_eq!(e.backend.decrypts.lock().unwrap().len(), 1);
    }

    #[test]
    fn deleting_the_finalized_creation_handle_deletes_the_key() {
        use windows_sys::Win32::Foundation::NTE_BAD_KEYSET;
        let vault = "https://kv-dnssec-ffi-delete.vault.azure.net";
        let config = serde_json::json!({
            "keys": { "RsaCA": "https://v/keys/rsa/1" },
            "create": { crate::provider::process_name(): { "vault": vault, "kty": ["EC"] } }
        });
        let e = env_with(&config.to_string());
        // Unique to this test: the record of created keys is process-wide.
        let guid = "{0D1E2F30-FFI0-4000-8000-000000000003}";
        let (hp, _) = open(&e, "RsaCA");
        let (s, hk) = create(&e, hp, "ECDSA_P256", Some(guid), NCRYPT_MACHINE_KEY_FLAG);
        assert_eq!(s, 0);
        assert_eq!(unsafe { (e.t.FinalizeKey.unwrap())(hp, hk, 0) }, 0);
        let kid = format!(
            "{vault}/keys/{}/v1",
            crate::provider::key_vault_name("", guid)
        );
        assert!(e
            .backend
            .named
            .lock()
            .unwrap()
            .values()
            .any(|k| k.kid == kid));
        // The same handle, without reopening by name.
        assert_eq!(unsafe { (e.t.DeleteKey.unwrap())(hp, hk, 0) }, 0);
        assert!(!e
            .backend
            .named
            .lock()
            .unwrap()
            .values()
            .any(|k| k.kid == kid));
        let mut h = 0;
        let name = to_wide(guid);
        assert_eq!(
            unsafe { (e.t.OpenKey.unwrap())(hp, &mut h, name.as_ptr(), 0, 0) },
            NTE_BAD_KEYSET
        );
        // The handle is gone with the key.
        assert_eq!(
            unsafe { (e.t.FreeKey.unwrap())(hp, hk) },
            NTE_INVALID_HANDLE
        );
    }
}
