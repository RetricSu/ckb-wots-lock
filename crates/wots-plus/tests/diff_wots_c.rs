//! Bidirectional differential tests comparing `wots_plus::wots_c` against
//! `XuJiandong/shrincs-rs` (`SHRINCS_B` WOTS+C, 292 B) across 100 test cases.

use sha2::{Digest, Sha256};
use shrincs_rs::SHRINCS_B;
use shrincs_rs::hash::Sha256Ctx;
use shrincs_rs::wots_c as ref_wots;
use wots_plus::wots_c::{self, N, R_LEN, SIG_BYTES};

fn prng_bytes<const K: usize>(seed: u64, tag: u8) -> [u8; K] {
    let mut out = [0u8; K];
    let mut offset = 0usize;
    let mut counter = 0u32;
    while offset < K {
        let mut h = Sha256::new();
        h.update(seed.to_le_bytes());
        h.update([tag]);
        h.update(counter.to_le_bytes());
        let block: [u8; 32] = h.finalize().into();
        let take = (K - offset).min(32);
        out[offset..offset + take].copy_from_slice(&block[..take]);
        offset += take;
        counter += 1;
    }
    out
}

#[test]
fn test_differential_100_cases_against_shrincs_rs() {
    for case_idx in 0u64..100 {
        let sk_seed: [u8; N] = prng_bytes(case_idx, 1);
        let pk_seed: [u8; N] = prng_bytes(case_idx, 2);
        let sk_prf: [u8; N] = prng_bytes(case_idx, 3);
        let r: [u8; R_LEN] = prng_bytes(case_idx, 4);
        let msg: [u8; 32] = prng_bytes(case_idx, 5);

        // 1. Keygen parity: our pk_root MUST equal shrincs::wots_c::wots_pk_gen bit-for-bit
        let (our_pk_root, lock_args) = wots_c::keygen(&sk_seed, &pk_seed);

        let ref_ctx = Sha256Ctx::new()
            .add_to_ctx(&pk_seed)
            .add_to_ctx(&[0u8; 48]);
        let mut ref_adrs = [0u8; 32];
        let ref_pk_root =
            ref_wots::wots_pk_gen::<SHRINCS_B>(&sk_seed, &ref_ctx, &mut ref_adrs, 0, true);
        assert_eq!(our_pk_root, ref_pk_root, "keygen mismatch at case {case_idx}");

        // 2. Our signature -> verified by shrincs-rs
        let (our_sig, _) = wots_c::sign_with_randomizer(&sk_seed, &pk_seed, &r, &msg)
            .expect("our sign_with_randomizer must succeed");
        let mut verify_adrs = [0u8; 32];
        let ref_recovered = ref_wots::wots_pk_from_sig::<SHRINCS_B>(
            &our_sig,
            &msg,
            &ref_pk_root,
            &ref_ctx,
            &mut verify_adrs,
            0,
            true,
            false,
        )
        .expect("shrincs-rs must accept our signature");
        assert_eq!(
            ref_recovered, our_pk_root,
            "shrincs-rs pk_root recovery mismatch at case {case_idx}"
        );

        // 3. shrincs-rs signature -> verified by our wots_c::verify
        let mut sign_adrs = [0u8; 32];
        let ref_sig_vec = ref_wots::wots_sign::<SHRINCS_B>(
            &msg,
            &sk_seed,
            &sk_prf,
            &pk_seed,
            &ref_pk_root,
            &ref_ctx,
            &mut sign_adrs,
            0,
            true,
            false,
        )
        .expect("shrincs-rs wots_sign must succeed");
        let ref_sig: [u8; SIG_BYTES] = ref_sig_vec
            .try_into()
            .expect("shrincs-rs signature length must be 292 bytes");
        assert!(
            wots_c::verify(&lock_args, &ref_sig, &msg),
            "our verify must accept shrincs-rs signature at case {case_idx}"
        );

        // 4. Tamper check on both sides
        let mut tampered_sig = our_sig;
        tampered_sig[40] ^= 0x01;
        assert!(!wots_c::verify(&lock_args, &tampered_sig, &msg));
        let mut tamper_adrs = [0u8; 32];
        let tamper_res = ref_wots::wots_pk_from_sig::<SHRINCS_B>(
            &tampered_sig,
            &msg,
            &ref_pk_root,
            &ref_ctx,
            &mut tamper_adrs,
            0,
            true,
            false,
        );
        if let Ok(pk) = tamper_res {
            assert_ne!(pk, ref_pk_root);
        }
    }
}
