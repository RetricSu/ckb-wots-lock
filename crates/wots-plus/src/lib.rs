#![no_std]
#![forbid(unsafe_code)]

//! Pure `no_std`, zero-alloc, zero-`unsafe` implementation of RFC 8391 WOTS+
//! (`WOTSP-SHA2_256`, `n = 32`, `w = 16`) with NIST SP 800-208 `PRF_keygen`.
//!
//! Designed for one-off Nervos CKB lock scripts where each Cell is spent at most once,
//! eliminating XMSS state-management hazards while keeping signature size at 2,144 bytes.

pub mod wots_c;

use sha2::{Digest, Sha256};

/// Hash digest length in bytes (`n = 32` for SHA2-256).
pub const N: usize = 32;
/// Winternitz parameter (`w = 16`, 4 bits per digit).
pub const W: usize = 16;
/// Number of message base-16 digits (`256 / 4 = 64`).
pub const LEN1: usize = 64;
/// Number of checksum base-16 digits (`floor(log_16(64 * 15)) + 1 = 3`).
pub const LEN2: usize = 3;
/// Total number of Winternitz chains (`LEN1 + LEN2 = 67`).
pub const LEN: usize = LEN1 + LEN2;
/// Raw WOTS+ signature length in bytes (`67 * 32 = 2144`).
pub const SIG_BYTES: usize = LEN * N;
/// CKB lock script args length (`SHA256(pk_root || pub_seed)`).
pub const LOCK_ARGS_BYTES: usize = N;
/// CKB `WitnessArgs.lock` payload length (`pub_seed (32B) || signature (2144B)`).
pub const WITNESS_LOCK_BYTES: usize = N + SIG_BYTES;

const ADRS_TYPE_OTS: u32 = 0;
const ADRS_TYPE_LTREE: u32 = 1;

const DOMAIN_F: u8 = 0;
const DOMAIN_H: u8 = 1;
const DOMAIN_PRF: u8 = 3;
const DOMAIN_PRF_KEYGEN: u8 = 4;

/// RFC 8391 Section 2.5 32-byte big-endian Address (`ADRS`) structure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Adrs {
    words: [u32; 8],
}

impl Adrs {
    /// Creates a zero-initialized 32-byte `ADRS`.
    pub const fn new() -> Self {
        Self { words: [0u32; 8] }
    }

    /// Sets the address type (Word 3) and zeroes Words 4..7 per RFC 8391 Section 2.5.
    pub fn set_type(&mut self, adrs_type: u32) {
        self.words[3] = adrs_type;
        self.words[4] = 0;
        self.words[5] = 0;
        self.words[6] = 0;
        self.words[7] = 0;
    }

    /// Sets `OTS address` (Word 4) for OTS hash addresses.
    pub fn set_ots_address(&mut self, ots: u32) {
        self.words[4] = ots;
    }

    /// Sets `chain address` (Word 5) for OTS hash addresses.
    pub fn set_chain_address(&mut self, chain: u32) {
        self.words[5] = chain;
    }

    /// Sets `hash address` (Word 6) for OTS hash addresses.
    pub fn set_hash_address(&mut self, hash: u32) {
        self.words[6] = hash;
    }

    /// Sets `L-tree address` (Word 4) for L-tree addresses.
    pub fn set_ltree_address(&mut self, ltree: u32) {
        self.words[4] = ltree;
    }

    /// Sets `tree height` (Word 5) for L-tree addresses.
    pub fn set_tree_height(&mut self, height: u32) {
        self.words[5] = height;
    }

    /// Sets `tree index` (Word 6) for L-tree addresses.
    pub fn set_tree_index(&mut self, index: u32) {
        self.words[6] = index;
    }

    /// Sets `keyAndMask` (Word 7).
    pub fn set_key_and_mask(&mut self, km: u32) {
        self.words[7] = km;
    }

    /// Serializes the `ADRS` as 32 big-endian bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, word) in self.words.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[inline]
fn to_byte_32(domain: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[31] = domain;
    out
}

/// RFC 8391 Section 5.1 `F(KEY, M) = SHA2-256(toByte(0, 32) || KEY || M)`.
fn f_hash(key: &[u8; N], m: &[u8; N]) -> [u8; N] {
    let mut hasher = Sha256::new();
    hasher.update(to_byte_32(DOMAIN_F));
    hasher.update(key);
    hasher.update(m);
    hasher.finalize().into()
}

/// RFC 8391 Section 5.1 `H(KEY, M) = SHA2-256(toByte(1, 32) || KEY || M)`.
fn h_hash(key: &[u8; N], left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    let mut hasher = Sha256::new();
    hasher.update(to_byte_32(DOMAIN_H));
    hasher.update(key);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// RFC 8391 Section 5.1 `PRF(KEY, M) = SHA2-256(toByte(3, 32) || KEY || M)`.
pub fn prf(key: &[u8; N], m: &[u8; 32]) -> [u8; N] {
    let mut hasher = Sha256::new();
    hasher.update(to_byte_32(DOMAIN_PRF));
    hasher.update(key);
    hasher.update(m);
    hasher.finalize().into()
}

/// NIST SP 800-208 / `xmss-reference` `PRF_keygen(sk_seed, pub_seed || ADRS)` using `toByte(4, 32)`.
pub fn prf_keygen(sk_seed: &[u8; N], pub_seed: &[u8; N], adrs: &[u8; 32]) -> [u8; N] {
    let mut hasher = Sha256::new();
    hasher.update(to_byte_32(DOMAIN_PRF_KEYGEN));
    hasher.update(sk_seed);
    hasher.update(pub_seed);
    hasher.update(adrs);
    hasher.finalize().into()
}

#[inline]
fn xor_n(a: &[u8; N], b: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// RFC 8391 Algorithm 2: WOTS+ chaining function.
///
/// Iterates `F` starting at step `start` for `steps` iterations.
pub fn chain(
    x: &[u8; N],
    start: u8,
    steps: u8,
    pub_seed: &[u8; N],
    adrs: &mut Adrs,
) -> [u8; N] {
    assert!(
        (start as usize) + (steps as usize) < W,
        "chain bounds exceeded: start + steps must be < W"
    );

    let mut tmp = *x;
    for step in start..(start + steps) {
        adrs.set_hash_address(step as u32);
        adrs.set_key_and_mask(0);
        let key = prf(pub_seed, &adrs.to_bytes());
        adrs.set_key_and_mask(1);
        let bm = prf(pub_seed, &adrs.to_bytes());
        let masked = xor_n(&tmp, &bm);
        tmp = f_hash(&key, &masked);
    }
    tmp
}

/// RFC 8391 Algorithm 7: Randomized tree hash `RAND_HASH(LEFT, RIGHT, SEED, ADRS)`.
fn rand_hash(left: &[u8; N], right: &[u8; N], pub_seed: &[u8; N], adrs: &mut Adrs) -> [u8; N] {
    adrs.set_key_and_mask(0);
    let key = prf(pub_seed, &adrs.to_bytes());
    adrs.set_key_and_mask(1);
    let bm0 = prf(pub_seed, &adrs.to_bytes());
    adrs.set_key_and_mask(2);
    let bm1 = prf(pub_seed, &adrs.to_bytes());

    let masked_left = xor_n(left, &bm0);
    let masked_right = xor_n(right, &bm1);
    h_hash(&key, &masked_left, &masked_right)
}

/// RFC 8391 Algorithm 8: L-tree compression of `LEN` public key nodes into a 32-byte root.
pub fn ltree(pk: &mut [[u8; N]; LEN], pub_seed: &[u8; N]) -> [u8; N] {
    let mut adrs = Adrs::new();
    adrs.set_type(ADRS_TYPE_LTREE);
    adrs.set_ltree_address(0);

    let mut len = LEN;
    let mut height: u32 = 0;

    while len > 1 {
        adrs.set_tree_height(height);
        let pairs = len / 2;
        for i in 0..pairs {
            adrs.set_tree_index(i as u32);
            pk[i] = rand_hash(&pk[2 * i], &pk[2 * i + 1], pub_seed, &mut adrs);
        }
        if len % 2 == 1 {
            pk[pairs] = pk[len - 1];
        }
        len = len.div_ceil(2);
        height += 1;
    }

    pk[0]
}

/// Converts a 32-byte digest into `LEN1 = 64` base-16 digits and appends `LEN2 = 3` checksum digits
/// per RFC 8391 Algorithms 1, 5, and 6.
pub fn base_w_with_checksum(msg: &[u8; N]) -> [u8; LEN] {
    let mut digits = [0u8; LEN];
    let mut csum: u32 = 0;

    for (i, &byte) in msg.iter().enumerate() {
        let hi = (byte >> 4) & 0x0f;
        let lo = byte & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (W as u32 - 1) - (hi as u32);
        csum += (W as u32 - 1) - (lo as u32);
    }

    // csum <= 64 * 15 = 960, fits in 12 bits (3 nibbles).
    digits[LEN1] = ((csum >> 8) & 0x0f) as u8;
    digits[LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
    digits[LEN1 + 2] = (csum & 0x0f) as u8;
    digits
}

/// Derives the `LEN = 67` secret key chains from `(sk_seed, pub_seed)`
/// per RFC 8391 / NIST SP 800-208 (`XMSS/xmss-reference` `expand_seed`).
pub fn derive_sk(sk_seed: &[u8; N], pub_seed: &[u8; N]) -> [[u8; N]; LEN] {
    let mut sk = [[0u8; N]; LEN];
    let mut adrs = Adrs::new();
    adrs.set_type(ADRS_TYPE_OTS);
    adrs.set_ots_address(0);
    adrs.set_hash_address(0);
    adrs.set_key_and_mask(0);

    for (i, slot) in sk.iter_mut().enumerate() {
        adrs.set_chain_address(i as u32);
        *slot = prf_keygen(sk_seed, pub_seed, &adrs.to_bytes());
    }
    sk
}

/// Computes `lock_args = SHA256(pk_root || pub_seed)` (32 bytes for 128-bit PQ security).
pub fn compute_lock_args(pk_root: &[u8; N], pub_seed: &[u8; N]) -> [u8; LOCK_ARGS_BYTES] {
    let mut hasher = Sha256::new();
    hasher.update(pk_root);
    hasher.update(pub_seed);
    hasher.finalize().into()
}

/// Generates `(pk_root, lock_args)` for a WOTS+ keypair from `(sk_seed, pub_seed)`.
pub fn keygen(sk_seed: &[u8; N], pub_seed: &[u8; N]) -> ([u8; N], [u8; LOCK_ARGS_BYTES]) {
    #[allow(unused_mut)]
    let mut sk = derive_sk(sk_seed, pub_seed);
    let mut pk = [[0u8; N]; LEN];

    let mut adrs = Adrs::new();
    adrs.set_type(ADRS_TYPE_OTS);
    adrs.set_ots_address(0);

    for i in 0..LEN {
        adrs.set_chain_address(i as u32);
        pk[i] = chain(&sk[i], 0, (W - 1) as u8, pub_seed, &mut adrs);
    }
    #[cfg(feature = "zeroize")]
    for slot in &mut sk {
        zeroize::Zeroize::zeroize(slot);
    }

    let pk_root = ltree(&mut pk, pub_seed);
    let lock_args = compute_lock_args(&pk_root, pub_seed);
    (pk_root, lock_args)
}

/// Signs a 32-byte message digest using `(sk_seed, pub_seed)`.
///
/// WARNING: A WOTS+ key MUST NEVER sign two distinct messages. Reusing a key leaks
/// intermediate hash chain values and enables signature forgery.
pub fn sign(sk_seed: &[u8; N], pub_seed: &[u8; N], msg: &[u8; N]) -> [u8; SIG_BYTES] {
    #[allow(unused_mut)]
    let mut sk = derive_sk(sk_seed, pub_seed);
    let digits = base_w_with_checksum(msg);
    let mut sig = [0u8; SIG_BYTES];

    let mut adrs = Adrs::new();
    adrs.set_type(ADRS_TYPE_OTS);
    adrs.set_ots_address(0);

    for i in 0..LEN {
        adrs.set_chain_address(i as u32);
        let node = chain(&sk[i], 0, digits[i], pub_seed, &mut adrs);
        sig[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    #[cfg(feature = "zeroize")]
    for slot in &mut sk {
        zeroize::Zeroize::zeroize(slot);
    }
    sig
}

/// Recovers the 32-byte L-tree public key root from `(pub_seed, sig, msg)`.
pub fn recover_pk_root(pub_seed: &[u8; N], sig: &[u8; SIG_BYTES], msg: &[u8; N]) -> [u8; N] {
    let digits = base_w_with_checksum(msg);
    let mut pk = [[0u8; N]; LEN];

    let mut adrs = Adrs::new();
    adrs.set_type(ADRS_TYPE_OTS);
    adrs.set_ots_address(0);

    for i in 0..LEN {
        adrs.set_chain_address(i as u32);
        let sig_node: &[u8; N] = sig[i * N..(i + 1) * N]
            .try_into()
            .expect("slice length matches N");
        let remaining = (W as u8 - 1) - digits[i];
        pk[i] = chain(sig_node, digits[i], remaining, pub_seed, &mut adrs);
    }

    ltree(&mut pk, pub_seed)
}

/// Recovers the 32-byte CKB `lock.args` commitment from `(pub_seed, sig, msg)`.
pub fn recover_lock_args(
    pub_seed: &[u8; N],
    sig: &[u8; SIG_BYTES],
    msg: &[u8; N],
) -> [u8; LOCK_ARGS_BYTES] {
    let pk_root = recover_pk_root(pub_seed, sig, msg);
    compute_lock_args(&pk_root, pub_seed)
}

/// Verifies a WOTS+ signature against an expected 32-byte CKB `lock.args`.
pub fn verify(
    expected_lock_args: &[u8; LOCK_ARGS_BYTES],
    pub_seed: &[u8; N],
    sig: &[u8; SIG_BYTES],
    msg: &[u8; N],
) -> bool {
    let recovered = recover_lock_args(pub_seed, sig, msg);
    let mut diff = 0u8;
    for i in 0..LOCK_ARGS_BYTES {
        diff |= recovered[i] ^ expected_lock_args[i];
    }
    diff == 0
}

/// Encodes `(pub_seed, sig)` into the 2,176-byte `WitnessArgs.lock` payload.
pub fn encode_witness_lock(
    pub_seed: &[u8; N],
    sig: &[u8; SIG_BYTES],
) -> [u8; WITNESS_LOCK_BYTES] {
    let mut out = [0u8; WITNESS_LOCK_BYTES];
    out[..N].copy_from_slice(pub_seed);
    out[N..].copy_from_slice(sig);
    out
}

/// Decodes a 2,176-byte `WitnessArgs.lock` payload into `(&pub_seed, &sig)`.
pub fn decode_witness_lock(bytes: &[u8]) -> Option<(&[u8; N], &[u8; SIG_BYTES])> {
    if bytes.len() != WITNESS_LOCK_BYTES {
        return None;
    }
    let pub_seed: &[u8; N] = bytes[..N].try_into().ok()?;
    let sig: &[u8; SIG_BYTES] = bytes[N..].try_into().ok()?;
    Some((pub_seed, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_seeds() -> ([u8; N], [u8; N]) {
        let mut sk_seed = [0u8; N];
        let mut pub_seed = [0u8; N];
        for i in 0..N {
            sk_seed[i] = (i as u8).wrapping_mul(17).wrapping_add(1);
            pub_seed[i] = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        (sk_seed, pub_seed)
    }

    #[test]
    fn test_adrs_layout_and_set_type_zeroes_lower_words() {
        let mut adrs = Adrs::new();
        adrs.set_type(ADRS_TYPE_OTS);
        adrs.set_ots_address(0x01020304);
        adrs.set_chain_address(42);
        adrs.set_hash_address(11);
        adrs.set_key_and_mask(1);

        let bytes = adrs.to_bytes();
        assert_eq!(&bytes[12..16], &0u32.to_be_bytes());
        assert_eq!(&bytes[16..20], &0x01020304u32.to_be_bytes());
        assert_eq!(&bytes[20..24], &42u32.to_be_bytes());
        assert_eq!(&bytes[24..28], &11u32.to_be_bytes());
        assert_eq!(&bytes[28..32], &1u32.to_be_bytes());

        // RFC 8391 Section 2.5: set_type must zero words 4..7
        adrs.set_type(ADRS_TYPE_LTREE);
        let reset = adrs.to_bytes();
        assert_eq!(&reset[12..16], &1u32.to_be_bytes());
        assert_eq!(&reset[16..32], &[0u8; 16]);
    }

    #[test]
    fn test_base_w_with_checksum_boundaries() {
        let zeros = [0x00u8; N];
        let d_zeros = base_w_with_checksum(&zeros);
        assert!(d_zeros[..LEN1].iter().all(|&d| d == 0));
        // csum = 64 * 15 = 960 = 0x3C0 -> [3, 12, 0]
        assert_eq!(&d_zeros[LEN1..], &[3, 12, 0]);

        let ones = [0xffu8; N];
        let d_ones = base_w_with_checksum(&ones);
        assert!(d_ones[..LEN1].iter().all(|&d| d == 15));
        // csum = 0 -> [0, 0, 0]
        assert_eq!(&d_ones[LEN1..], &[0, 0, 0]);

        let mut mixed = [0u8; N];
        mixed[0] = 0xab;
        let d_mixed = base_w_with_checksum(&mixed);
        assert_eq!(d_mixed[0], 0x0a);
        assert_eq!(d_mixed[1], 0x0b);
        let expected_csum = 960u32 - 0x0a - 0x0b; // 939 = 0x3AB
        assert_eq!(&d_mixed[LEN1..], &[3, 10, 11]);
        assert_eq!(
            ((d_mixed[LEN1] as u32) << 8)
                | ((d_mixed[LEN1 + 1] as u32) << 4)
                | (d_mixed[LEN1 + 2] as u32),
            expected_csum
        );
    }

    #[test]
    fn test_keygen_sign_verify_roundtrip() {
        let (sk_seed, pub_seed) = sample_seeds();
        let (pk_root, lock_args) = keygen(&sk_seed, &pub_seed);
        let msg = [0x42u8; N];

        let sig = sign(&sk_seed, &pub_seed, &msg);
        assert_eq!(recover_pk_root(&pub_seed, &sig, &msg), pk_root);
        assert!(verify(&lock_args, &pub_seed, &sig, &msg));

        let encoded = encode_witness_lock(&pub_seed, &sig);
        let (dec_seed, dec_sig) = decode_witness_lock(&encoded).expect("valid witness lock");
        assert_eq!(dec_seed, &pub_seed);
        assert_eq!(dec_sig, &sig);
        assert!(decode_witness_lock(&encoded[..WITNESS_LOCK_BYTES - 1]).is_none());
    }

    #[test]
    fn test_single_bit_avalanche_tamper_rejection() {
        let (sk_seed, pub_seed) = sample_seeds();
        let (_, lock_args) = keygen(&sk_seed, &pub_seed);
        let msg = [0x55u8; N];
        let sig = sign(&sk_seed, &pub_seed, &msg);

        // Tamper message
        let mut bad_msg = msg;
        bad_msg[0] ^= 0x01;
        assert!(!verify(&lock_args, &pub_seed, &sig, &bad_msg));

        // Tamper signature
        let mut bad_sig = sig;
        bad_sig[100] ^= 0x80;
        assert!(!verify(&lock_args, &pub_seed, &bad_sig, &msg));

        // Tamper pub_seed
        let mut bad_seed = pub_seed;
        bad_seed[0] ^= 0x01;
        assert!(!verify(&lock_args, &bad_seed, &sig, &msg));

        // Tamper lock_args
        let mut bad_args = lock_args;
        bad_args[31] ^= 0x01;
        assert!(!verify(&bad_args, &pub_seed, &sig, &msg));
    }

    #[test]
    fn test_checksum_prevents_single_signature_chain_advancement() {
        let (sk_seed, pub_seed) = sample_seeds();
        let (_, lock_args) = keygen(&sk_seed, &pub_seed);

        let msg1 = [0x11u8; N];
        let sig1 = sign(&sk_seed, &pub_seed, &msg1);
        let d1 = base_w_with_checksum(&msg1);

        let mut msg2 = msg1;
        msg2[0] = 0x22;
        let d2 = base_w_with_checksum(&msg2);

        let mut forged = sig1;
        let mut adrs = Adrs::new();
        adrs.set_type(ADRS_TYPE_OTS);
        for i in 0..LEN {
            if d2[i] > d1[i] {
                adrs.set_chain_address(i as u32);
                let cur: &[u8; N] = forged[i * N..(i + 1) * N].try_into().unwrap();
                let advanced = chain(cur, d1[i], d2[i] - d1[i], &pub_seed, &mut adrs);
                forged[i * N..(i + 1) * N].copy_from_slice(&advanced);
            }
        }
        assert!((LEN1..LEN).any(|i| d2[i] < d1[i]));
        assert!(!verify(&lock_args, &pub_seed, &forged, &msg2));
    }

    #[test]
    fn test_double_sign_enables_forgery_without_sk() {
        let (sk_seed, pub_seed) = sample_seeds();
        let (_, lock_args) = keygen(&sk_seed, &pub_seed);

        // m1 = 0x01..01 -> digits (0, 1), csum = 928 = [3, 10, 0]
        // m2 = 0xfe..fe -> digits (15, 14), csum = 32 = [0, 2, 0]
        // min(d1, d2) -> message digits (0, 1), checksum digits [0, 2, 0]
        // m3 = 0xef..ef -> digits (14, 15), csum = 32 = [0, 2, 0], which dominates min(d1, d2) everywhere!
        let m1 = [0x01u8; N];
        let m2 = [0xfeu8; N];
        let m3 = [0xefu8; N];

        let sig1 = sign(&sk_seed, &pub_seed, &m1);
        let sig2 = sign(&sk_seed, &pub_seed, &m2);
        let d1 = base_w_with_checksum(&m1);
        let d2 = base_w_with_checksum(&m2);
        let d3 = base_w_with_checksum(&m3);
        assert!((0..LEN).all(|i| d3[i] >= d1[i].min(d2[i])));

        let mut forged_sig = [0u8; SIG_BYTES];
        let mut adrs = Adrs::new();
        adrs.set_type(ADRS_TYPE_OTS);

        for i in 0..LEN {
            adrs.set_chain_address(i as u32);
            let (base_node, base_digit) = if d1[i] <= d2[i] {
                (&sig1[i * N..(i + 1) * N], d1[i])
            } else {
                (&sig2[i * N..(i + 1) * N], d2[i])
            };
            let base_arr: &[u8; N] = base_node.try_into().unwrap();
            let forged_node = chain(base_arr, base_digit, d3[i] - base_digit, &pub_seed, &mut adrs);
            forged_sig[i * N..(i + 1) * N].copy_from_slice(&forged_node);
        }

        assert!(
            verify(&lock_args, &pub_seed, &forged_sig, &m3),
            "forged signature for m3 must verify without sk_seed"
        );
    }
}
