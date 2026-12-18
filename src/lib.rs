//! Azure Key Vault CNG Key Storage Provider (sign-only).
//!
//! Layout:
//! - `backend`: the `SignBackend` trait (Key Vault REST in prod, fake in tests)
//! - `config`:  maps CNG key names to Key Vault key URIs
//! - `provider`: platform-neutral key and signing logic
//! - `ffi`: NCRYPT_KEY_STORAGE_FUNCTION_TABLE and the `GetKeyStorageInterface` export
//! - `runtime`: backend and config wiring

pub mod appinsights;
pub mod backend;
pub mod config;
pub mod der;
pub mod diag;
pub mod entra;
pub mod error;
pub mod eventlog;
pub mod fake;
pub mod ffi;
pub mod health;
pub mod keyvault;
pub mod provider;
pub mod runtime;
#[cfg(test)]
mod testutil;
pub mod update;
pub mod wide;
