#![cfg_attr(not(any(feature = "library", test)), no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(any(feature = "library", test))]
extern crate alloc;

mod error;

use ckb_std::{
    ckb_constants::Source,
    ckb_types::{packed::WitnessArgsReader, prelude::*},
    error::SysError,
    high_level, syscalls,
};
use error::Error;
use sha2::{Digest, Sha256};
use wots_plus::{LOCK_ARGS_BYTES, decode_witness_lock, verify};

#[cfg(not(any(feature = "library", test)))]
ckb_std::entry!(program_entry);
#[cfg(not(any(feature = "library", test)))]
// By default, the following heap configuration is used:
// * 16KB fixed heap
// * 1.2MB(rounded up to be 16-byte aligned) dynamic heap
// * Minimal memory block in dynamic heap is 64 bytes
// For more details, please refer to ckb-std's default_alloc macro
// and the buddy-alloc alloc implementation.
ckb_std::default_alloc!(16384, 1258306, 64);

/// 16-byte domain tag for SHA-256 `CKB_TX_MESSAGE_ALL` (RFC 446).
const MSG_DOMAIN_TAG: &[u8; 16] = b"ckb-wots-msg----";

/// Streaming batch buffer size (32 KiB) to bound memory usage under CKB-VM's 4 MiB limit.
const LOAD_BATCH_LENGTH: usize = 32 * 1024;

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

/// Computes the 32-byte SHA-256 `CKB_TX_MESSAGE_ALL` (RFC 446) digest.
fn compute_ckb_tx_message_all(first_witness: WitnessArgsReader<'_>) -> Result<[u8; 32], Error> {
    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_TAG);

    // 1. Transaction hash.
    let tx_hash = high_level::load_tx_hash()?;
    hasher.update(tx_hash);

    // Reusable 32 KiB streaming buffer.
    let mut buf = [0u8; LOAD_BATCH_LENGTH];

    // 2. All input cells: CellOutput || len(CellData) || CellData.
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

    // 3. First witness of current group: len(input_type) || input_type ||
    //    len(output_type) || output_type (`lock` field deliberately excluded).
    let input_type = first_witness.input_type().as_slice();
    let output_type = first_witness.output_type().as_slice();
    write_length(input_type.len(), &mut hasher)?;
    hasher.update(input_type);
    write_length(output_type.len(), &mut hasher)?;
    hasher.update(output_type);

    // 4. Remaining witnesses in current script group.
    let mut group_idx = 1usize;
    while load_and_hash_item(
        syscalls::load_witness,
        group_idx,
        Source::GroupInput,
        &mut buf,
        &mut hasher,
        true,
    )? {
        group_idx += 1;
    }

    // 5. Trailing witnesses without matching input cells.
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

fn run() -> Result<(), Error> {
    let script = high_level::load_script()?;
    let args = script.args().raw_data();
    let expected_args: [u8; LOCK_ARGS_BYTES] = args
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
    let (pub_seed, sig) =
        decode_witness_lock(lock_bytes).ok_or(Error::InvalidWitnessLockLength)?;

    let msg = compute_ckb_tx_message_all(first_witness)?;
    if !verify(&expected_args, pub_seed, sig, &msg) {
        return Err(Error::SignatureVerificationFailed);
    }

    Ok(())
}

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(err) => {
            ckb_std::debug!("wots-plus-lock verification failed: {:?}", err);
            err as i8
        }
    }
}
