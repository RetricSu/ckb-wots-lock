#![no_std]
#![forbid(unsafe_code)]

//! Shared `no_std` transaction digest (`CKB_TX_MESSAGE_ALL` from RFC PR #446 Proposal &
//! `PartialSingle`), witness framing, and error codes for `wots-plus-lock` and `wots-c-lock`.

extern crate alloc;

use ckb_std::{
    ckb_constants::Source,
    ckb_types::{packed::WitnessArgsReader, prelude::*},
    error::SysError,
    high_level, syscalls,
};
use sha2::{Digest, Sha256};

/// 16-byte domain tag for SHA-256 `CKB_TX_MESSAGE_ALL` (RFC PR #446 Proposal).
const MSG_DOMAIN_ALL: &[u8; 16] = b"ckb-wots-msg----";
/// 16-byte domain tag for Lock-level Partial Sighash (`SIGHASH_SINGLE | ANYONECANPAY`).
const MSG_DOMAIN_PARTIAL: &[u8; 16] = b"ckb-wots-part---";

/// Streaming batch buffer size (32 KiB) to bound memory usage under CKB-VM's 4 MiB limit.
const LOAD_BATCH_LENGTH: usize = 32 * 1024;

/// Error codes returned by `wots-plus-lock` and `wots-c-lock`.
#[repr(i8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    IndexOutOfBound = 5,
    ItemMissing = 6,
    LengthNotEnough = 7,
    Encoding = 8,
    /// `script.args` length is not 32 bytes.
    InvalidArgsLength = 10,
    /// `WitnessArgs.lock` is `None`.
    EmptyWitnessLock = 11,
    /// `WitnessArgs.lock` length does not match expected raw or mode-prefixed payload length.
    InvalidWitnessLockLength = 12,
    /// Signature verification failed against `script.args`.
    SignatureVerificationFailed = 13,
    /// Failed to construct `CKB_TX_MESSAGE_ALL` / Partial Sighash digest.
    CkbTxMessageAll = 14,
    /// Unrecognized `SighashMode` prefix byte.
    InvalidSighashMode = 15,
    /// `Output[0]` is missing in `PartialSingle` mode.
    MissingTargetOutput = 16,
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

/// Sighash coverage mode encoded optionally as a 1-byte prefix in `WitnessArgs.lock`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SighashMode {
    /// Full transaction coverage (`CKB_TX_MESSAGE_ALL`, RFC PR #446 Proposal).
    All = 0x00,
    /// Partial coverage (`SIGHASH_SINGLE | ANYONECANPAY`): binds `GroupInput` cells,
    /// global `Output[0]`, and `GroupInput` witnesses; allows external fee-sponsor inputs & change.
    PartialSingle = 0x01,
}

impl TryFrom<u8> for SighashMode {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::All),
            0x01 => Ok(Self::PartialSingle),
            _ => Err(Error::InvalidSighashMode),
        }
    }
}

#[inline]
fn write_length(length: usize, hasher: &mut Sha256) -> Result<(), Error> {
    let length: u32 = length.try_into().map_err(|_| Error::CkbTxMessageAll)?;
    hasher.update(length.to_le_bytes());
    Ok(())
}

/// Streams a CKB syscall item into `hasher` using a reusable 32 KiB buffer.
///
/// Returns `Ok(true)` if the item existed and was hashed, or `Ok(false)` on `IndexOutOfBound`.
fn load_and_hash_item<F>(
    load_fn: F,
    index: usize,
    source: Source,
    buf: &mut [u8; LOAD_BATCH_LENGTH],
    hasher: &mut Sha256,
    hash_length_prefix: bool,
) -> Result<bool, Error>
where
    F: Fn(&mut [u8], usize, usize, Source) -> Result<usize, SysError>,
{
    let full_length = match load_fn(buf, 0, index, source) {
        Ok(len) => len,
        Err(SysError::LengthNotEnough(len)) => len,
        Err(SysError::IndexOutOfBound) => return Ok(false),
        Err(e) => return Err(e.into()),
    };

    if hash_length_prefix {
        write_length(full_length, hasher)?;
    }

    let first_chunk = full_length.min(LOAD_BATCH_LENGTH);
    hasher.update(&buf[..first_chunk]);

    let mut offset = first_chunk;
    while offset < full_length {
        match load_fn(buf, offset, index, source) {
            Ok(loaded) => {
                hasher.update(&buf[..loaded]);
                offset += loaded;
            }
            Err(SysError::LengthNotEnough(_)) => {
                hasher.update(&buf[..]);
                offset += LOAD_BATCH_LENGTH;
            }
            Err(e) => return Err(e.into()),
        }
    }

    Ok(true)
}

fn hash_group_witnesses(
    first_witness: WitnessArgsReader<'_>,
    buf: &mut [u8; LOAD_BATCH_LENGTH],
    hasher: &mut Sha256,
) -> Result<(), Error> {
    let input_type = first_witness.input_type().as_slice();
    let output_type = first_witness.output_type().as_slice();
    write_length(input_type.len(), hasher)?;
    hasher.update(input_type);
    write_length(output_type.len(), hasher)?;
    hasher.update(output_type);

    let mut group_idx = 1usize;
    while load_and_hash_item(
        syscalls::load_witness,
        group_idx,
        Source::GroupInput,
        buf,
        hasher,
        true,
    )? {
        group_idx += 1;
    }

    Ok(())
}

/// Computes SHA-256 `CKB_TX_MESSAGE_ALL` (RFC PR #446 Proposal).
fn compute_all_message(first_witness: WitnessArgsReader<'_>) -> Result<[u8; 32], Error> {
    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_ALL);

    let tx_hash = high_level::load_tx_hash()?;
    hasher.update(tx_hash);

    let mut buf = [0u8; LOAD_BATCH_LENGTH];

    let mut input_cell_count = 0usize;
    loop {
        if !load_and_hash_item(
            syscalls::load_cell,
            input_cell_count,
            Source::Input,
            &mut buf,
            &mut hasher,
            false,
        )? {
            break;
        }
        if !load_and_hash_item(
            syscalls::load_cell_data,
            input_cell_count,
            Source::Input,
            &mut buf,
            &mut hasher,
            true,
        )? {
            return Err(Error::ItemMissing);
        }
        input_cell_count += 1;
    }

    hash_group_witnesses(first_witness, &mut buf, &mut hasher)?;

    let mut trailing_idx = input_cell_count;
    while load_and_hash_item(
        syscalls::load_witness,
        trailing_idx,
        Source::Input,
        &mut buf,
        &mut hasher,
        true,
    )? {
        trailing_idx += 1;
    }

    Ok(hasher.finalize().into())
}

/// Computes SHA-256 `PartialSingle` (`SIGHASH_SINGLE | ANYONECANPAY`) digest.
fn compute_partial_message(first_witness: WitnessArgsReader<'_>) -> Result<[u8; 32], Error> {
    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_PARTIAL);

    let mut buf = [0u8; LOAD_BATCH_LENGTH];

    // 1. Bind every CellInput + CellOutput + CellData in current GroupInput
    let mut g = 0usize;
    loop {
        if !load_and_hash_item(
            syscalls::load_input,
            g,
            Source::GroupInput,
            &mut buf,
            &mut hasher,
            false,
        )? {
            break;
        }
        if !load_and_hash_item(
            syscalls::load_cell,
            g,
            Source::GroupInput,
            &mut buf,
            &mut hasher,
            false,
        )? {
            return Err(Error::ItemMissing);
        }
        if !load_and_hash_item(
            syscalls::load_cell_data,
            g,
            Source::GroupInput,
            &mut buf,
            &mut hasher,
            true,
        )? {
            return Err(Error::ItemMissing);
        }
        g += 1;
    }

    // 2. Bind global target Output[0] (Source::Output index 0, NOT group-relative or input-aligned; must exist)
    if !load_and_hash_item(
        syscalls::load_cell,
        0,
        Source::Output,
        &mut buf,
        &mut hasher,
        false,
    )? {
        return Err(Error::MissingTargetOutput);
    }
    if !load_and_hash_item(
        syscalls::load_cell_data,
        0,
        Source::Output,
        &mut buf,
        &mut hasher,
        true,
    )? {
        return Err(Error::MissingTargetOutput);
    }

    // 3. Bind GroupInput witnesses (excluding witness[0].lock)
    hash_group_witnesses(first_witness, &mut buf, &mut hasher)?;

    Ok(hasher.finalize().into())
}

/// Parses `WitnessArgs.lock` supporting both legacy raw length (`All`) and `mode (1 B) || raw`.
pub fn parse_witness_payload(
    raw_len: usize,
    lock_bytes: &[u8],
) -> Result<(SighashMode, &[u8]), Error> {
    if lock_bytes.len() == raw_len {
        Ok((SighashMode::All, lock_bytes))
    } else if lock_bytes.len() == raw_len + 1 {
        let mode = SighashMode::try_from(lock_bytes[0])?;
        Ok((mode, &lock_bytes[1..]))
    } else {
        Err(Error::InvalidWitnessLockLength)
    }
}

/// Computes the 32-byte signing digest for the selected `SighashMode`.
pub fn compute_sighash(
    mode: SighashMode,
    first_witness: WitnessArgsReader<'_>,
) -> Result<[u8; 32], Error> {
    match mode {
        SighashMode::All => compute_all_message(first_witness),
        SighashMode::PartialSingle => compute_partial_message(first_witness),
    }
}

/// Shared entry runner for `wots-plus-lock` and `wots-c-lock`.
pub fn run_lock<F>(expected_raw_len: usize, verify_fn: F) -> i8
where
    F: FnOnce(&[u8; 32], &[u8], &[u8; 32]) -> bool,
{
    match run_lock_inner(expected_raw_len, verify_fn) {
        Ok(()) => 0,
        Err(err) => {
            ckb_std::debug!("wots lock verification failed: {:?}", err);
            err as i8
        }
    }
}

fn run_lock_inner<F>(expected_raw_len: usize, verify_fn: F) -> Result<(), Error>
where
    F: FnOnce(&[u8; 32], &[u8], &[u8; 32]) -> bool,
{
    let script = high_level::load_script()?;
    let args = script.args().raw_data();
    let expected_args: [u8; 32] = args
        .as_ref()
        .try_into()
        .map_err(|_| Error::InvalidArgsLength)?;

    let first_witness_data = high_level::load_witness(0, Source::GroupInput).map_err(|e| match e {
        SysError::IndexOutOfBound | SysError::ItemMissing => Error::ItemMissing,
        other => Error::from(other),
    })?;
    let first_witness =
        WitnessArgsReader::from_slice(&first_witness_data).map_err(|_| Error::Encoding)?;

    let lock_bytes = first_witness
        .lock()
        .to_opt()
        .ok_or(Error::EmptyWitnessLock)?
        .raw_data();
    let (mode, payload) = parse_witness_payload(expected_raw_len, lock_bytes)?;
    let msg = compute_sighash(mode, first_witness)?;

    if !verify_fn(&expected_args, payload, &msg) {
        return Err(Error::SignatureVerificationFailed);
    }

    Ok(())
}
