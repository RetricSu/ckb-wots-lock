//! Pure `no_std`, zero-alloc, zero-`unsafe` One-Off `WOTS+C` (`292 B`) implementation
//! compatible with `XuJiandong/shrincs-rs` (`SHRINCS_B` `wots_c`: `N = 16`, `W = 256`,
//! `L = 16`, `SWN = 2040`).
//!
//! Compared to RFC 8391 WOTS+ (`2,144 B`, 3 hashes/step, L-tree):
//! - Uses `N = 16` + 32-byte randomizer `r` to resist multi-target & birthday attacks.
//! - Uses `W = 256` (`L = 16` chains) and grinds a 4-byte counter `ctr` so the byte sum
//!   equals `SWN = 2040`, eliminating checksum chains entirely (`292 B` total signature).
//! - Uses Simple Tweakable Hash with a pre-keyed `Sha256` base block (`pk_seed || [0; 48]`),
//!   reducing each chain step from 3 SHA-256 calls to 1 cloned SHA-256 continuation.
//! - Compresses all 16 leaf nodes in a single flat `SHA256` call (no L-tree).

use sha2::{Digest, Sha256};

/// Digest & key seed length in bytes (`N = 16`, 128-bit hash output): ~2^128 classical preimage
/// work and ~2^64 generic Grover query lower bound (before NIST MAXDEPTH / parallelization
/// overhead). A Category-1-class design target only — not 128-bit PQ security, and formal
/// NIST Category 1 equivalence of the full WOTS+C scheme is not established here.
pub const N: usize = 16;
/// Randomizer length in bytes (`R_LEN = 32`): mitigates multi-target grinding reuse, not single-target quantum preimage.
pub const R_LEN: usize = 32;
/// Winternitz base (`W = 256`, 8 bits per chain).
pub const W: usize = 256;
/// Number of Winternitz chains (`L = 16`).
pub const L: usize = 16;
/// Target constant sum for all `L` chain digits (`SWN = 2040`).
pub const SWN: u32 = 2040;
/// Raw WOTS+C signature length in bytes (`32 (r) + 4 (ctr) + 16 * 16 = 292`).
pub const SIG_BYTES: usize = R_LEN + 4 + L * N;
/// CKB `lock.args` length (`pk_seed (16 B) || pk_root (16 B)` = 32 bytes).
pub const LOCK_ARGS_BYTES: usize = N * 2;

const SF_WOTS_HASH: u32 = 0x00;
const SF_WOTS_PK: u32 = 0x01;
const SF_WOTS_GRIND: u32 = 0x03;
const SF_H_MSG: u32 = 0x04;
const SF_WOTS_PRF: u32 = 0x05;

/// 32-byte big-endian SHRINCS/WOTS+C domain-separation address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Adrs {
    bytes: [u8; 32],
}

impl Adrs {
    #[inline]
    fn set_type_and_clear(&mut self, ty: u32) {
        self.bytes[16..20].copy_from_slice(&ty.to_be_bytes());
        self.bytes[20..32].fill(0);
    }

    #[inline]
    fn set_chain_address(&mut self, chain: u32) {
        self.bytes[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    #[inline]
    fn set_hash_address(&mut self, hash: u32) {
        self.bytes[28..32].copy_from_slice(&hash.to_be_bytes());
    }
}

/// Pre-keys a `Sha256` state with the full 64-byte block `pk_seed (16 B) || [0u8; 48]`.
#[inline]
fn base_ctx(pk_seed: &[u8; N]) -> Sha256 {
    let mut ctx = Sha256::new();
    ctx.update(pk_seed);
    ctx.update([0u8; 48]);
    ctx
}

#[inline]
fn finalize_16(ctx: Sha256) -> [u8; N] {
    let full: [u8; 32] = ctx.finalize().into();
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

#[inline]
fn chain(
    node: &[u8; N],
    start: u8,
    steps: u8,
    base: &Sha256,
    adrs: &mut Adrs,
) -> [u8; N] {
    let mut cur = *node;
    let end = start as u32 + steps as u32;
    for step in (start as u32)..end {
        adrs.set_hash_address(step);
        let mut ctx = base.clone();
        ctx.update(adrs.bytes);
        ctx.update(cur);
        cur = finalize_16(ctx);
    }
    cur
}

#[inline]
fn derive_sk_node(sk_seed: &[u8; N], base: &Sha256, adrs: &mut Adrs, chain_idx: u32) -> [u8; N] {
    adrs.set_type_and_clear(SF_WOTS_PRF);
    adrs.set_chain_address(chain_idx);
    let mut ctx = base.clone();
    ctx.update(adrs.bytes);
    ctx.update(sk_seed);
    finalize_16(ctx)
}

#[inline]
fn compress_pk(pk_nodes: &[[u8; N]; L], base: &Sha256, adrs: &mut Adrs) -> [u8; N] {
    adrs.set_type_and_clear(SF_WOTS_PK);
    let mut ctx = base.clone();
    ctx.update(adrs.bytes);
    for node in pk_nodes {
        ctx.update(node);
    }
    finalize_16(ctx)
}

#[inline]
fn hash_message(
    base: &Sha256,
    adrs: &mut Adrs,
    r: &[u8; R_LEN],
    pk_root: &[u8; N],
    msg: &[u8],
) -> [u8; N] {
    adrs.set_type_and_clear(SF_H_MSG);
    let mut ctx = base.clone();
    ctx.update(adrs.bytes);
    ctx.update(r);
    ctx.update(pk_root);
    ctx.update(msg);
    finalize_16(ctx)
}

#[inline]
fn eval_digest_ctr(
    base: &Sha256,
    adrs: &mut Adrs,
    digest: &[u8; N],
    ctr: u32,
) -> Option<[u8; L]> {
    adrs.set_type_and_clear(SF_WOTS_GRIND);
    let mut ctx = base.clone();
    ctx.update(adrs.bytes);
    ctx.update(digest);
    ctx.update(ctr.to_be_bytes());
    let digits = finalize_16(ctx);
    let sum: u32 = digits.iter().map(|&b| b as u32).sum();
    if sum == SWN { Some(digits) } else { None }
}

/// Generates `(pk_root, lock_args)` where `lock_args = pk_seed (16 B) || pk_root (16 B)`.
pub fn keygen(sk_seed: &[u8; N], pk_seed: &[u8; N]) -> ([u8; N], [u8; LOCK_ARGS_BYTES]) {
    let base = base_ctx(pk_seed);
    let mut adrs = Adrs::default();
    let mut pk_nodes = [[0u8; N]; L];

    for (i, slot) in pk_nodes.iter_mut().enumerate() {
        #[allow(unused_mut)]
        let mut sk_i = derive_sk_node(sk_seed, &base, &mut adrs, i as u32);
        adrs.set_type_and_clear(SF_WOTS_HASH);
        adrs.set_chain_address(i as u32);
        *slot = chain(&sk_i, 0, (W - 1) as u8, &base, &mut adrs);
        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(&mut sk_i);
    }

    let pk_root = compress_pk(&pk_nodes, &base, &mut adrs);
    let mut lock_args = [0u8; LOCK_ARGS_BYTES];
    lock_args[..N].copy_from_slice(pk_seed);
    lock_args[N..].copy_from_slice(&pk_root);
    (pk_root, lock_args)
}

/// Grinds `ctr` using public parameters `(pk_seed, pk_root, r, msg)` until the 16 digits
/// sum to `SWN = 2040`, returning `(ctr, digits)`.
pub fn grind_preview(
    pk_seed: &[u8; N],
    pk_root: &[u8; N],
    r: &[u8; R_LEN],
    msg: &[u8],
) -> Option<(u32, [u8; L])> {
    let base = base_ctx(pk_seed);
    let mut adrs = Adrs::default();
    let digest = hash_message(&base, &mut adrs, r, pk_root, msg);

    adrs.set_type_and_clear(SF_WOTS_GRIND);
    let mut grind_prefix = base;
    grind_prefix.update(adrs.bytes);
    grind_prefix.update(digest);

    for ctr in 0..=u32::MAX {
        let mut ctx = grind_prefix.clone();
        ctx.update(ctr.to_be_bytes());
        let digits = finalize_16(ctx);
        let sum: u32 = digits.iter().map(|&b| b as u32).sum();
        if sum == SWN {
            return Some((ctr, digits));
        }
    }
    None
}

/// Signs `msg` using an explicit 32-byte randomizer `r`, grinding `ctr` until the 16 digits
/// sum to `SWN = 2040`.
///
/// Returns `(sig_292_bytes, ctr)` or `None` if no valid counter exists in `u32` (astronomically
/// negligible). WARNING: never reuse `(sk_seed, pk_seed)` across two distinct messages.
pub fn sign_with_randomizer(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    r: &[u8; R_LEN],
    msg: &[u8],
) -> Option<([u8; SIG_BYTES], u32)> {
    let (pk_root, _) = keygen(sk_seed, pk_seed);
    let (ctr, digits) = grind_preview(pk_seed, &pk_root, r, msg)?;
    let base = base_ctx(pk_seed);
    let mut adrs = Adrs::default();

    let mut sig = [0u8; SIG_BYTES];
    sig[..R_LEN].copy_from_slice(r);
    sig[R_LEN..R_LEN + 4].copy_from_slice(&ctr.to_be_bytes());

    let mut offset = R_LEN + 4;
    for (i, &digit) in digits.iter().enumerate() {
        #[allow(unused_mut)]
        let mut sk_i = derive_sk_node(sk_seed, &base, &mut adrs, i as u32);
        adrs.set_type_and_clear(SF_WOTS_HASH);
        adrs.set_chain_address(i as u32);
        let node = chain(&sk_i, 0, digit, &base, &mut adrs);
        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(&mut sk_i);
        sig[offset..offset + N].copy_from_slice(&node);
        offset += N;
    }

    Some((sig, ctr))
}

/// Inspects a 292-byte WOTS+C signature against `(lock_args, msg)`, returning `(digits, ctr)`
/// if the constant-sum `SWN = 2040` check passes.
pub fn inspect_signature(
    lock_args: &[u8; LOCK_ARGS_BYTES],
    sig: &[u8; SIG_BYTES],
    msg: &[u8],
) -> Option<([u8; L], u32)> {
    let pk_seed: &[u8; N] = lock_args[..N].try_into().ok()?;
    let pk_root: &[u8; N] = lock_args[N..].try_into().ok()?;
    let r: &[u8; R_LEN] = sig[..R_LEN].try_into().ok()?;
    let ctr = u32::from_be_bytes(sig[R_LEN..R_LEN + 4].try_into().ok()?);

    let base = base_ctx(pk_seed);
    let mut adrs = Adrs::default();
    let digest = hash_message(&base, &mut adrs, r, pk_root, msg);
    let digits = eval_digest_ctr(&base, &mut adrs, &digest, ctr)?;
    Some((digits, ctr))
}

/// Verifies a 292-byte WOTS+C signature against `lock_args = pk_seed || pk_root`.
pub fn verify(lock_args: &[u8; LOCK_ARGS_BYTES], sig: &[u8; SIG_BYTES], msg: &[u8]) -> bool {
    let pk_seed: &[u8; N] = lock_args[..N].try_into().expect("slice matches N");
    let expected_root: &[u8; N] = lock_args[N..].try_into().expect("slice matches N");
    let r: &[u8; R_LEN] = sig[..R_LEN].try_into().expect("slice matches R_LEN");
    let ctr = u32::from_be_bytes(sig[R_LEN..R_LEN + 4].try_into().expect("4 bytes"));

    let base = base_ctx(pk_seed);
    let mut adrs = Adrs::default();
    let digest = hash_message(&base, &mut adrs, r, expected_root, msg);

    let Some(digits) = eval_digest_ctr(&base, &mut adrs, &digest, ctr) else {
        return false;
    };

    let mut pk_nodes = [[0u8; N]; L];
    let mut offset = R_LEN + 4;
    for (i, &digit) in digits.iter().enumerate() {
        adrs.set_type_and_clear(SF_WOTS_HASH);
        adrs.set_chain_address(i as u32);
        let sig_i: &[u8; N] = sig[offset..offset + N].try_into().expect("slice matches N");
        let remaining = ((W - 1) as u8) - digit;
        pk_nodes[i] = chain(sig_i, digit, remaining, &base, &mut adrs);
        offset += N;
    }

    let recovered_root = compress_pk(&pk_nodes, &base, &mut adrs);
    let mut diff = 0u8;
    for i in 0..N {
        diff |= recovered_root[i] ^ expected_root[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_wots_c_inputs() -> ([u8; N], [u8; N], [u8; R_LEN]) {
        let mut sk_seed = [0u8; N];
        let mut pk_seed = [0u8; N];
        let mut r = [0u8; R_LEN];
        for i in 0..N {
            sk_seed[i] = (i as u8).wrapping_mul(19).wrapping_add(3);
            pk_seed[i] = (i as u8).wrapping_mul(29).wrapping_add(11);
        }
        for (i, b) in r.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(41).wrapping_add(5);
        }
        (sk_seed, pk_seed, r)
    }

    #[test]
    fn test_wots_c_roundtrip_and_constant_sum_2040() {
        let (sk_seed, pk_seed, r) = sample_wots_c_inputs();
        let (_, lock_args) = keygen(&sk_seed, &pk_seed);
        let msg = [0x42u8; 32];

        let (sig, ctr) = sign_with_randomizer(&sk_seed, &pk_seed, &r, &msg).expect("sign");
        let (digits, insp_ctr) =
            inspect_signature(&lock_args, &sig, &msg).expect("valid constant sum");
        assert_eq!(ctr, insp_ctr);
        assert_eq!(digits.iter().map(|&d| d as u32).sum::<u32>(), SWN);
        assert!(verify(&lock_args, &sig, &msg));
    }

    #[test]
    fn test_wots_c_tamper_rejection() {
        let (sk_seed, pk_seed, r) = sample_wots_c_inputs();
        let (_, lock_args) = keygen(&sk_seed, &pk_seed);
        let msg = [0x55u8; 32];
        let (sig, _) = sign_with_randomizer(&sk_seed, &pk_seed, &r, &msg).expect("sign");

        // Tamper message
        let mut bad_msg = msg;
        bad_msg[0] ^= 0x01;
        assert!(!verify(&lock_args, &sig, &bad_msg));

        // Tamper randomizer r
        let mut bad_r = sig;
        bad_r[0] ^= 0x01;
        assert!(!verify(&lock_args, &bad_r, &msg));

        // Tamper counter ctr
        let mut bad_ctr = sig;
        bad_ctr[R_LEN + 3] ^= 0x01;
        assert!(!verify(&lock_args, &bad_ctr, &msg));

        // Tamper chain node
        let mut bad_chain = sig;
        bad_chain[R_LEN + 4 + 17] ^= 0x80;
        assert!(!verify(&lock_args, &bad_chain, &msg));

        // Tamper pk_seed / pk_root in lock_args
        let mut bad_args = lock_args;
        bad_args[0] ^= 0x01;
        assert!(!verify(&bad_args, &sig, &msg));
        let mut bad_root = lock_args;
        bad_root[N] ^= 0x01;
        assert!(!verify(&bad_root, &sig, &msg));
    }
}
