//! Azure Key Vault CNG Key Storage Provider (sign-only).
//!
//! Layout:
//! - `backend`: the `SignBackend` trait (Key Vault REST in prod, fake in tests)
//! - `config`:  maps CNG key names to Key Vault key URIs
//! - `provider`: platform-neutral key and signing logic
//! - `ffi`: NCRYPT_KEY_STORAGE_FUNCTION_TABLE and the `GetKeyStorageInterface` export
//! - `runtime`: backend and config wiring
//! - `keyvault`, `arc`, `entra`: Key Vault REST and the token sources (Azure VM, Azure Arc,
//!   service principal)
//! - `access`, `secure_config`, `lsa`: who may use keys, where the config lives and how it
//!   is protected, and where a service principal secret is kept

pub mod access;
pub mod appinsights;
pub mod arc;
pub mod backend;
pub mod config;
pub mod configure;
pub mod created;
pub mod der;
pub mod diag;
pub mod entra;
pub mod error;
pub mod eventlog;
pub mod fake;
pub mod ffi;
pub mod health;
pub mod keyvault;
pub mod lsa;
pub mod provider;
pub mod runtime;
pub mod secure_config;
#[cfg(test)]
mod testutil;
pub mod token_cache;
pub mod update;
pub mod url;
pub mod wide;
