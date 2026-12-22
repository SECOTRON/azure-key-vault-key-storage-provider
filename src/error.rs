use crate::backend::BackendError;
use crate::der::DerError;
use thiserror::Error;
use windows_sys::Win32::Foundation::{
    NTE_BAD_FLAGS, NTE_BAD_KEYSET, NTE_BAD_SIGNATURE, NTE_BAD_TYPE, NTE_BUFFER_TOO_SMALL,
    NTE_EXISTS, NTE_INTERNAL_ERROR, NTE_INVALID_HANDLE, NTE_INVALID_PARAMETER, NTE_NOT_SUPPORTED,
    NTE_NO_MORE_ITEMS, NTE_PERM,
};

/// ERROR_SUCCESS / S_OK.
pub const STATUS_OK: i32 = 0;

#[derive(Debug, Error)]
pub enum KspError {
    #[error("no such key: {0}")]
    BadKeyset(String),
    #[error("not supported: {0}")]
    NotSupported(&'static str),
    #[error("rejected by backend: {0}")]
    Rejected(String),
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
    #[error("invalid handle")]
    InvalidHandle,
    #[error("buffer too small")]
    BufferTooSmall,
    #[error("bad flags")]
    BadFlags,
    #[error("bad blob type")]
    BadType,
    #[error("no more items")]
    NoMoreItems,
    #[error("signature does not verify")]
    BadSignature,
    #[error("internal error: {0}")]
    Internal(String),
    #[error("the caller is not allowed to use this provider's keys")]
    AccessDenied,
    #[error("a key with this name exists already")]
    Exists,
}

impl KspError {
    /// SECURITY_STATUS / HRESULT returned to ncrypt.
    pub fn status(&self) -> i32 {
        match self {
            KspError::BadKeyset(_) => NTE_BAD_KEYSET,
            KspError::NotSupported(_) | KspError::Rejected(_) => NTE_NOT_SUPPORTED,
            KspError::InvalidParameter(_) => NTE_INVALID_PARAMETER,
            KspError::InvalidHandle => NTE_INVALID_HANDLE,
            KspError::BufferTooSmall => NTE_BUFFER_TOO_SMALL,
            KspError::BadFlags => NTE_BAD_FLAGS,
            KspError::BadType => NTE_BAD_TYPE,
            KspError::NoMoreItems => NTE_NO_MORE_ITEMS,
            KspError::BadSignature => NTE_BAD_SIGNATURE,
            KspError::Internal(_) => NTE_INTERNAL_ERROR,
            KspError::AccessDenied => NTE_PERM,
            KspError::Exists => NTE_EXISTS,
        }
    }
}

impl From<BackendError> for KspError {
    fn from(e: BackendError) -> Self {
        match e {
            BackendError::KeyNotFound(k) => KspError::BadKeyset(k),
            BackendError::Unsupported(m) => KspError::Rejected(m),
            BackendError::Unavailable(m) => KspError::Internal(m),
        }
    }
}

impl From<DerError> for KspError {
    fn from(e: DerError) -> Self {
        KspError::Internal(e.to_string())
    }
}
