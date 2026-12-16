#![no_std]
#![allow(unused_variables)]

//! Pure `no_std` skeleton for RFC 8391 WOTS+ (`WOTSP-SHA2_256`, `n = 32`, `w = 16`).
//!
//! See `docs/spec.md` for the full cryptographic and CKB Lock Script specification.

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

    /// Serializes the `ADRS` as 32 big-endian bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, word) in self.words.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Derives the `LEN = 67` secret key chains from a 32-byte `sk_seed` (RFC 8391 Section 3.1.7).
pub fn derive_sk(sk_seed: &[u8; N]) -> [[u8; N]; LEN] {
    todo!("implement per docs/spec.md")
}

/// Generates `(pk_root, lock_args)` for a WOTS+ keypair from `(sk_seed, pub_seed)`.
pub fn keygen(sk_seed: &[u8; N], pub_seed: &[u8; N]) -> ([u8; N], [u8; LOCK_ARGS_BYTES]) {
    todo!("implement per docs/spec.md")
}

/// Signs a 32-byte message digest using `(sk_seed, pub_seed)`.
///
/// WARNING: A WOTS+ key MUST NEVER sign two distinct messages.
pub fn sign(sk_seed: &[u8; N], pub_seed: &[u8; N], msg: &[u8; N]) -> [u8; SIG_BYTES] {
    todo!("implement per docs/spec.md")
}

/// Recovers the 32-byte L-tree public key root from `(pub_seed, sig, msg)`.
pub fn recover_pk_root(pub_seed: &[u8; N], sig: &[u8; SIG_BYTES], msg: &[u8; N]) -> [u8; N] {
    todo!("implement per docs/spec.md")
}

/// Recovers the 32-byte CKB `lock.args` commitment from `(pub_seed, sig, msg)`.
pub fn recover_lock_args(
    pub_seed: &[u8; N],
    sig: &[u8; SIG_BYTES],
    msg: &[u8; N],
) -> [u8; LOCK_ARGS_BYTES] {
    todo!("implement per docs/spec.md")
}

/// Verifies a WOTS+ signature against an expected 32-byte CKB `lock.args`.
pub fn verify(
    expected_lock_args: &[u8; LOCK_ARGS_BYTES],
    pub_seed: &[u8; N],
    sig: &[u8; SIG_BYTES],
    msg: &[u8; N],
) -> bool {
    todo!("implement per docs/spec.md")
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
