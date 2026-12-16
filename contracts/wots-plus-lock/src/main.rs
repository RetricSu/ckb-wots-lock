#![cfg_attr(not(any(feature = "library", test)), no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(any(feature = "library", test))]
extern crate alloc;

mod error;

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

pub fn program_entry() -> i8 {
    // TODO(M3): Implement on-chain WOTS+ lock verification per docs/spec.md:
    // 1. Load `script.args` and check `args.len() == 32` (`Error::InvalidArgsLength`).
    // 2. Load witness[0] in `Source::GroupInput`, parse `WitnessArgs`, and extract `lock`
    //    (`Error::EmptyWitnessLock` / `Error::InvalidWitnessLockLength` if != 2,176 bytes).
    // 3. Streamingly compute SHA-256 `CKB_TX_MESSAGE_ALL` (RFC 446) across `tx_hash`,
    //    all input cells (`CellOutput || len || CellData`), witness[0] (`input_type` &
    //    `output_type` only, excluding `lock`), remaining group witnesses, and trailing witnesses.
    // 4. Parse `(pub_seed, sig)` and run `wots_plus::verify(&expected_args, pub_seed, sig, &msg)`.
    // 5. Return `0` on success or `Error::SignatureVerificationFailed as i8` on mismatch.
    let _ = error::Error::SignatureVerificationFailed;
    ckb_std::debug!("wots-plus-lock scaffold initialized");

    0
}
