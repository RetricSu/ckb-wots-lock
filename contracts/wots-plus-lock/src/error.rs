use ckb_std::error::SysError;

/// Error codes returned by `wots-plus-lock` (see `docs/spec.md` Section 3.5).
#[repr(i8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Error {
    IndexOutOfBound = 5,
    ItemMissing = 6,
    LengthNotEnough = 7,
    Encoding = 8,
    /// `script.args` length is not 32 bytes.
    InvalidArgsLength = 10,
    /// `WitnessArgs.lock` is `None`.
    EmptyWitnessLock = 11,
    /// `WitnessArgs.lock` length is not 2,176 bytes (`pub_seed || sig`).
    InvalidWitnessLockLength = 12,
    /// Recovered `SHA256(pk_root || pub_seed)` does not match `script.args`.
    SignatureVerificationFailed = 13,
    /// Failed to build `CKB_TX_MESSAGE_ALL` (RFC 446) digest.
    CkbTxMessageAll = 14,
}

impl From<SysError> for Error {
    fn from(err: SysError) -> Self {
        match err {
            SysError::IndexOutOfBound => Self::IndexOutOfBound,
            SysError::ItemMissing => Self::ItemMissing,
            SysError::LengthNotEnough(_) => Self::LengthNotEnough,
            SysError::Encoding => Self::Encoding,
            SysError::Unknown(err_code) => panic!("unexpected sys error {}", err_code),
            other => panic!("unexpected sys error {:?}", other),
        }
    }
}
