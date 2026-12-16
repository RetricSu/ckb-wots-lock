#![cfg_attr(not(any(feature = "library", test)), no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(any(feature = "library", test))]
extern crate alloc;

use wots_lock_common::run_lock;
use wots_plus::{WITNESS_LOCK_BYTES, decode_witness_lock, verify};

#[cfg(not(any(feature = "library", test)))]
ckb_std::entry!(program_entry);
#[cfg(not(any(feature = "library", test)))]
ckb_std::default_alloc!(16384, 1258306, 64);

pub fn program_entry() -> i8 {
    run_lock(WITNESS_LOCK_BYTES, |expected_args, payload, msg| {
        let Some((pub_seed, sig)) = decode_witness_lock(payload) else {
            return false;
        };
        verify(expected_args, pub_seed, sig, msg)
    })
}
