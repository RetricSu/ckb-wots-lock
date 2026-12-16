#![cfg_attr(not(any(feature = "library", test)), no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(any(feature = "library", test))]
extern crate alloc;

use wots_lock_common::run_lock;
use wots_plus::wots_c::{SIG_BYTES, verify};

#[cfg(not(any(feature = "library", test)))]
ckb_std::entry!(program_entry);
#[cfg(not(any(feature = "library", test)))]
ckb_std::default_alloc!(16384, 1258306, 64);

pub fn program_entry() -> i8 {
    run_lock(SIG_BYTES, |expected_args, payload, msg| {
        let Ok(sig) = payload.try_into() else {
            return false;
        };
        verify(expected_args, sig, msg)
    })
}
