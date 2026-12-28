use crate::chain::{apply_broadcast_outcome, apply_tx_observation};
use crate::guard::{
    DeviceGuardState, compute_patch_content_hash_hex, sighash_mode_wire_str, variant_wire_str,
};
use crate::vault::{
    BurnLifecycle, BurnReceiptUpdate, BurnRecord, ChainSafetyReport, DualChainInspection,
    LockedSweepIntent, SighashModeArg, SignRequest, SignVaultResult, VaultChainObservation,
    VaultInfo, VaultVariant, WalletSnapshot, decode_hex_32, default_true, encode_0x,
    inspect_message_with_mode, inspect_wots_c_message,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use wots_plus::{N, encode_witness_lock, keygen, sign, verify, wots_c};
use zeroize::{Zeroize, Zeroizing};

const ENVELOPE_FORMAT: &str = "woov-keystore";
const ENVELOPE_VERSION: u32 = 1;
const CIPHER_NAME: &str = "aes-256-gcm";
pub const MIN_PASSPHRASE_LEN: usize = 12;

const WEAK_PASSPHRASE_SUBSTRINGS: &[&str] = &[
    "password",
    "qwerty",
    "12345678",
    "letmein",
    "admin123",
    "woovvault",
    "changeme",
    "iloveyou",
];

fn has_sequential_run_12(lower: &str) -> bool {
    const SEQUENCES: &[&str] = &[
        "01234567890123456789",
        "0123456789abcdef",
        "abcdefghijklmnopqrstuvwxyz",
        "98765432109876543210",
        "fedcba9876543210",
        "zyxwvutsrqponmlkjihgfedcba",
    ];
    let chars: Vec<char> = lower.chars().collect();
    if chars.len() < MIN_PASSPHRASE_LEN {
        return false;
    }
    for win in chars.windows(MIN_PASSPHRASE_LEN) {
        if !win.iter().all(|c| c.is_ascii()) {
            continue;
        }
        let s: String = win.iter().collect();
        if SEQUENCES.iter().any(|seq| seq.contains(&s)) {
            return true;
        }
        let bytes = s.as_bytes();
        let asc = bytes.windows(2).all(|w| w[1] == w[0].wrapping_add(1));
        let desc = bytes.windows(2).all(|w| w[0] == w[1].wrapping_add(1));
        if asc || desc {
            return true;
        }
    }
    false
}

/// Validates a **new** passphrase (creation or passphrase change).
///
/// NEVER call this on `unlock`, `unlock_with_meta`, `EncryptedEnvelope::open`,
/// `verify_passphrase`, or `import_backup_transactional` so existing 8–11 char `.woov`
/// files remain 100% unlockable and importable.
pub fn validate_new_passphrase(passphrase: &str) -> Result<(), String> {
    let chars: Vec<char> = passphrase.chars().collect();
    if chars.len() < MIN_PASSPHRASE_LEN {
        return Err(format!(
            "passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
        ));
    }
    if chars.iter().all(|&c| c == chars[0]) {
        return Err("passphrase is too weak (all characters are identical)".into());
    }
    for period in 1..=3 {
        if chars.len() > period && chars.iter().enumerate().all(|(i, &c)| c == chars[i % period]) {
            return Err("passphrase is too weak (repeating short pattern)".into());
        }
    }
    let lower = passphrase.to_ascii_lowercase();
    if has_sequential_run_12(&lower) {
        return Err("passphrase is too weak (contains a sequential ASCII run)".into());
    }
    let stripped_alpha: String = lower.chars().filter(|c| c.is_ascii_alphabetic()).collect();
    let stripped_alnum: String = lower.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    for weak in WEAK_PASSPHRASE_SUBSTRINGS {
        if (chars.len() < 16 && lower.contains(weak))
            || stripped_alpha == *weak
            || stripped_alnum == *weak
        {
            return Err("passphrase is too weak (matches a common weak phrase)".into());
        }
    }
    Ok(())
}

/// Disables OS core dumps for this process on Unix to prevent memory-resident secret leakage.
#[cfg(unix)]
pub fn disable_core_dumps() {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Passing a valid pointer to a stack-allocated `libc::rlimit` struct for `RLIMIT_CORE`.
    unsafe {
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
}

#[cfg(not(unix))]
pub fn disable_core_dumps() {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfParams {
    pub algorithm: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
}

impl KdfParams {
    fn new_random() -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        #[cfg(not(test))]
        let (m_cost, t_cost, p_cost) = (65_536, 3, 1);
        #[cfg(test)]
        let (m_cost, t_cost, p_cost) = (4_096, 1, 1);

        Self {
            algorithm: "argon2id".into(),
            m_cost,
            t_cost,
            p_cost,
            salt_b64: B64.encode(salt),
        }
    }

    fn derive_key(&self, passphrase: &str) -> Result<Zeroizing<[u8; 32]>, String> {
        if self.algorithm != "argon2id" {
            return Err(format!("unsupported KDF algorithm: {}", self.algorithm));
        }
        if self.m_cost < 1024 || self.t_cost < 1 || self.p_cost < 1 {
            return Err("invalid Argon2id parameters".into());
        }
        let salt = B64
            .decode(self.salt_b64.trim())
            .map_err(|e| format!("invalid keystore salt: {e}"))?;
        if salt.len() < 8 {
            return Err("keystore salt too short".into());
        }
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| format!("invalid Argon2id params: {e}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(passphrase.as_bytes(), &salt, &mut *out)
            .map_err(|e| format!("key derivation failed: {e}"))?;
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeMetadata {
    pub revision: u64,
    pub updated_at_unix: u64,
    pub last_device_id: String,
    pub last_device_name: String,
    pub vault_count: usize,
    pub guard_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedVaultPatch {
    pub variant: VaultVariant,
    pub index: u32,
    pub lock_args_hex: String,
    pub created_at_unix: u64,
    pub nonce_b64: String,
    pub patch_cipher_b64: String,
    pub content_hash_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PublicBurnReceipt {
    pub variant: VaultVariant,
    pub index: u32,
    pub lock_args_hex: String,
    #[serde(default)]
    pub pk_root_hex: String,
    #[serde(default)]
    pub pub_seed_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub randomizer_hex: Option<String>,
    #[serde(default)]
    pub created_at_unix: u64,
    #[serde(default)]
    pub tombstone_nonce_b64: String,
    #[serde(default)]
    pub tombstone_cipher_b64: String,
    pub burn_record: BurnRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BurnTombstonePayload {
    pub variant: VaultVariant,
    pub index: u32,
    pub lock_args_hex: String,
    pub pk_root_hex: String,
    pub pub_seed_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub randomizer_hex: Option<String>,
    pub created_at_unix: u64,
    pub burn_record: BurnRecord,
}

pub fn compact_burn_record_for_sync(record: &BurnRecord) -> BurnRecord {
    let mut compact = record.clone();
    compact.prepared_tx_json = None;
    compact.signed_tx_bytes_hex = None;
    compact.burn_synced_to_guard = true;
    compact.lifecycle = BurnLifecycle::ConfirmedOnChain;
    compact.broadcast_completed = true;
    if compact.sighash_mode == SighashModeArg::All
        || compact
            .witness_lock_hex
            .as_ref()
            .is_some_and(|w| w.len() > 700)
    {
        compact.witness_lock_hex = None;
    }
    compact
}

fn burn_tombstone_aad_bytes(
    kdf_salt_b64: &str,
    variant: VaultVariant,
    index: u32,
    lock_args_hex: &str,
) -> Vec<u8> {
    format!(
        "woov-burn-v1|{}|{}|{}|{}",
        kdf_salt_b64.trim(),
        variant_wire_str(variant),
        index,
        lock_args_hex.trim().to_lowercase()
    )
    .into_bytes()
}

/// v2 compact tombstone: 5-byte plaintext `[0x02, signed_at_unix u32le]` + 16B GCM tag = 21B ciphertext.
/// All public receipt fields (variant, index, lock_args, created_at, tx_hash, mode, broadcast_completed)
/// are bound cryptographically via AAD so tampering any outer field fails AEAD verification.
pub const COMPACT_TOMBSTONE_CT_LEN: usize = 21;
/// Tag 0x03: sealed ONLY after uncached committed + >=6 confirmations.
const COMPACT_TOMBSTONE_PT_TAG: u8 = 0x03;
const LEGACY_COMPACT_TOMBSTONE_PT_TAG: u8 = 0x02;

#[allow(clippy::too_many_arguments)]
fn burn_tombstone_aad_v2_bytes(
    kdf_salt_b64: &str,
    variant: VaultVariant,
    index: u32,
    created_at_unix: u64,
    lock_args_hex: &str,
    tx_hash_hex: &str,
    mode: SighashModeArg,
    broadcast_completed: bool,
) -> Vec<u8> {
    format!(
        "woov-burn-v2|{}|{}|{}|{}|{}|{}|{}|{}",
        kdf_salt_b64.trim(),
        variant_wire_str(variant),
        index,
        created_at_unix,
        lock_args_hex.trim().to_lowercase(),
        tx_hash_hex.trim().to_lowercase(),
        sighash_mode_wire_str(mode),
        broadcast_completed
    )
    .into_bytes()
}

fn deterministic_public_placeholder(domain: &[u8], lock_args_hex: &str, byte_len: usize) -> String {
    let mut out = Vec::with_capacity(byte_len);
    let mut counter = 0u8;
    while out.len() < byte_len {
        let mut h = Sha256::new();
        h.update(domain);
        h.update([counter]);
        h.update(lock_args_hex.trim().to_lowercase().as_bytes());
        out.extend_from_slice(&h.finalize());
        counter = counter.wrapping_add(1);
    }
    out.truncate(byte_len);
    encode_0x(&out)
}

pub fn seal_burn_tombstone(
    entry: &VaultEntry,
    record: &BurnRecord,
    key: &[u8; 32],
    kdf_salt_b64: &str,
) -> Result<(String, String), String> {
    if record.lifecycle != BurnLifecycle::ConfirmedOnChain {
        return Err(
            "cannot seal burn tombstone before uncached chain confirmation (confirmed_on_chain)".into(),
        );
    }
    let signed_at_u32 = u32::try_from(record.signed_at_unix)
        .map_err(|_| "burn signed_at_unix exceeds compact u32 range".to_string())?;
    let mut pt = [0u8; 5];
    pt[0] = COMPACT_TOMBSTONE_PT_TAG;
    pt[1..5].copy_from_slice(&signed_at_u32.to_le_bytes());

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce_b64 = B64.encode(nonce_bytes);
    let aad = burn_tombstone_aad_v2_bytes(
        kdf_salt_b64,
        entry.variant,
        entry.index,
        entry.created_at_unix,
        &entry.lock_args_hex,
        &record.tx_hash,
        record.sighash_mode,
        true,
    );
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("burn tombstone cipher init failed: {e}"))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload { msg: &pt, aad: &aad },
        )
        .map_err(|_| "failed encrypting burn tombstone".to_string())?;
    Ok((nonce_b64, B64.encode(ct)))
}

pub fn open_burn_tombstone(
    receipt: &PublicBurnReceipt,
    key: &[u8; 32],
    kdf_salt_b64: &str,
) -> Result<BurnTombstonePayload, String> {
    if receipt.tombstone_nonce_b64.trim().is_empty()
        || receipt.tombstone_cipher_b64.trim().is_empty()
    {
        return Err(format!(
            "tampered or unauthenticated burn receipt for vault #{}: missing AEAD tombstone",
            receipt.index
        ));
    }
    let nonce_raw = B64
        .decode(receipt.tombstone_nonce_b64.trim())
        .map_err(|e| format!("invalid burn tombstone nonce: {e}"))?;
    if nonce_raw.len() != 12 {
        return Err("invalid burn tombstone AES-GCM nonce length".into());
    }
    let ct = B64
        .decode(receipt.tombstone_cipher_b64.trim())
        .map_err(|e| format!("invalid burn tombstone ciphertext: {e}"))?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("burn tombstone cipher init failed: {e}"))?;

    if ct.len() == COMPACT_TOMBSTONE_CT_LEN {
        let aad = burn_tombstone_aad_v2_bytes(
            kdf_salt_b64,
            receipt.variant,
            receipt.index,
            receipt.created_at_unix,
            &receipt.lock_args_hex,
            &receipt.burn_record.tx_hash,
            receipt.burn_record.sighash_mode,
            receipt.burn_record.broadcast_completed,
        );
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce_raw), Payload { msg: &ct, aad: &aad })
            .map_err(|_| {
                format!(
                    "tampered or unauthenticated burn receipt for vault #{} (AEAD tag failed)",
                    receipt.index
                )
            })?;
        let confirmed_tombstone = pt[0] == COMPACT_TOMBSTONE_PT_TAG;
        if pt.len() != 5
            || (!confirmed_tombstone && pt[0] != LEGACY_COMPACT_TOMBSTONE_PT_TAG)
        {
            return Err(format!(
                "corrupt compact burn tombstone payload for vault #{}",
                receipt.index
            ));
        }
        if !receipt.burn_record.broadcast_completed {
            return Err(format!(
                "burn tombstone for vault #{} is not marked broadcast_completed",
                receipt.index
            ));
        }
        let signed_at_unix = u64::from(u32::from_le_bytes([pt[1], pt[2], pt[3], pt[4]]));
        let la_lower = receipt.lock_args_hex.trim().to_lowercase();
        let tx_hash_norm = receipt.burn_record.tx_hash.trim().to_lowercase();
        let witness_base = match receipt.variant {
            VaultVariant::WotsC => 292,
            VaultVariant::WotsPlus => 2176,
        } + usize::from(receipt.burn_record.sighash_mode.is_partial());
        // Outer pk_root/pub_seed/randomizer are NOT covered by compact v2 AEAD AAD (wire format may
        // carry them unauthenticated) -> always synthesize deterministic placeholders for compact v2;
        // only base plaintext or AEAD-encrypted legacy v1 tombstone JSON supplies authoritative public params.
        let pk_root_hex = deterministic_public_placeholder(
            b"woov-burn-v2-pkroot",
            &la_lower,
            match receipt.variant {
                VaultVariant::WotsC => 16,
                VaultVariant::WotsPlus => 32,
            },
        );
        let pub_seed_hex = deterministic_public_placeholder(
            b"woov-burn-v2-pubseed",
            &la_lower,
            match receipt.variant {
                VaultVariant::WotsC => 16,
                VaultVariant::WotsPlus => 32,
            },
        );
        let randomizer_hex = if receipt.variant == VaultVariant::WotsC {
            Some(deterministic_public_placeholder(b"woov-burn-v2-r", &la_lower, 32))
        } else {
            None
        };

        return Ok(BurnTombstonePayload {
            variant: receipt.variant,
            index: receipt.index,
            lock_args_hex: la_lower,
            pk_root_hex,
            pub_seed_hex,
            randomizer_hex,
            created_at_unix: receipt.created_at_unix,
            burn_record: BurnRecord {
                index: receipt.index,
                message_digest_hex: tx_hash_norm.clone(),
                tx_hash: tx_hash_norm,
                // Compact v2 AEAD AAD covers tx_hash/mode/lock_args/index/created_at/broadcast_completed,
                // NOT outer JSON destination/cycles/fee — never treat outer values as authenticated.
                destination: String::new(),
                cycles: None,
                witness_bytes: witness_base,
                signed_at_unix,
                variant: receipt.variant,
                sighash_mode: receipt.burn_record.sighash_mode,
                witness_lock_hex: None,
                ctr: None,
                bump_count: 0,
                last_fee_shannons: None,
                partial_inputs: vec![],
                partial_output_shannons: None,
                burn_synced_to_guard: true,
                prepared_tx_json: None,
                signed_tx_bytes_hex: None,
                lifecycle: if confirmed_tombstone {
                    BurnLifecycle::ConfirmedOnChain
                } else {
                    BurnLifecycle::RpcAcceptedPending
                },
                last_observed_status: if confirmed_tombstone {
                    Some("committed".into())
                } else {
                    Some("unknown".into())
                },
                confirmations: None,
                confirmed_at_unix: None,
                broadcast_completed: confirmed_tombstone,
            },
        });
    }

    // Legacy v1 JSON tombstone compatibility (read-only for previously exported backups).
    let aad = burn_tombstone_aad_bytes(
        kdf_salt_b64,
        receipt.variant,
        receipt.index,
        &receipt.lock_args_hex,
    );
    let pt_bytes = cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload { msg: &ct, aad: &aad },
        )
        .map_err(|_| {
            format!(
                "tampered or unauthenticated burn receipt for vault #{} (AEAD tag failed)",
                receipt.index
            )
        })?;
    let payload: BurnTombstonePayload = serde_json::from_slice(&pt_bytes)
        .map_err(|e| format!("corrupt burn tombstone payload: {e}"))?;
    if payload.variant != receipt.variant
        || payload.index != receipt.index
        || !payload
            .lock_args_hex
            .eq_ignore_ascii_case(&receipt.lock_args_hex)
    {
        return Err(format!(
            "tampered or unauthenticated burn receipt for vault #{}: header mismatch",
            receipt.index
        ));
    }
    if payload.burn_record.variant != payload.variant {
        return Err(format!(
            "tampered or unauthenticated burn receipt for vault #{}: inner burn variant mismatch",
            receipt.index
        ));
    }
    if !payload.burn_record.broadcast_completed {
        return Err(format!(
            "burn tombstone for vault #{} is not marked broadcast_completed",
            receipt.index
        ));
    }
    Ok(payload)
}

fn patch_aad_bytes(
    kdf_salt_b64: &str,
    variant: VaultVariant,
    index: u32,
    lock_args_hex: &str,
) -> Vec<u8> {
    format!(
        "woov-patch-v1|{}|{}|{}|{}",
        kdf_salt_b64.trim(),
        variant_wire_str(variant),
        index,
        lock_args_hex.trim().to_lowercase()
    )
    .into_bytes()
}

fn patch_aad_v2_bytes(
    kdf_salt_b64: &str,
    variant: VaultVariant,
    index: u32,
    created_at_unix: u64,
    lock_args_hex: &str,
) -> Vec<u8> {
    format!(
        "woov-patch-v2|{}|{}|{}|{}|{}",
        kdf_salt_b64.trim(),
        variant_wire_str(variant),
        index,
        created_at_unix,
        lock_args_hex.trim().to_lowercase()
    )
    .into_bytes()
}

/// Compact v2 binary patch plaintext: `[0x02]` + `sk_seed` (16B v2 / 32B v1) + `pub_seed` (16B v2 / 32B v1)
/// + `r` (32B v2 only) = **65 bytes** plaintext -> **81 bytes** AES-256-GCM ciphertext for both variants.
pub const COMPACT_PATCH_PLAIN_LEN: usize = 65;
pub const COMPACT_PATCH_CT_LEN: usize = COMPACT_PATCH_PLAIN_LEN + 16;
const COMPACT_PATCH_PT_TAG: u8 = 0x02;

pub fn seal_vault_patch(
    entry: &VaultEntry,
    key: &[u8; 32],
    kdf_salt_b64: &str,
) -> Result<EncryptedVaultPatch, String> {
    let sk_hex = entry
        .sk_seed_hex
        .as_deref()
        .ok_or_else(|| format!("cannot seal patch for vault #{} without secret key", entry.index))?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(COMPACT_PATCH_PLAIN_LEN));
    plaintext.push(COMPACT_PATCH_PT_TAG);
    match entry.variant {
        VaultVariant::WotsC => {
            let sk = decode_hex_16_zeroizing(sk_hex)?;
            let pk_seed = decode_hex_16(&entry.pub_seed_hex)?;
            let r_hex = entry
                .randomizer_hex
                .as_deref()
                .ok_or_else(|| "missing WOTS+C randomizer for patch".to_string())?;
            let r = decode_hex_32_zeroizing(r_hex)?;
            plaintext.extend_from_slice(&sk[..]);
            plaintext.extend_from_slice(&pk_seed);
            plaintext.extend_from_slice(&r[..]);
        }
        VaultVariant::WotsPlus => {
            let sk = decode_hex_32_zeroizing(sk_hex)?;
            let pub_seed = decode_hex_32(&entry.pub_seed_hex)?;
            plaintext.extend_from_slice(&sk[..]);
            plaintext.extend_from_slice(&pub_seed);
        }
    }
    debug_assert_eq!(plaintext.len(), COMPACT_PATCH_PLAIN_LEN);

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce_b64 = B64.encode(nonce_bytes);
    let lock_args_lower = entry.lock_args_hex.trim().to_lowercase();
    let aad = patch_aad_v2_bytes(
        kdf_salt_b64,
        entry.variant,
        entry.index,
        entry.created_at_unix,
        &lock_args_lower,
    );

    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| format!("patch cipher init failed: {e}"))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "failed encrypting vault patch".to_string())?;
    let patch_cipher_b64 = B64.encode(ct);
    let content_hash_hex = compute_patch_content_hash_hex(
        entry.variant,
        entry.index,
        &lock_args_lower,
        &nonce_b64,
        &patch_cipher_b64,
    );

    Ok(EncryptedVaultPatch {
        variant: entry.variant,
        index: entry.index,
        lock_args_hex: lock_args_lower,
        created_at_unix: entry.created_at_unix,
        nonce_b64,
        patch_cipher_b64,
        content_hash_hex,
    })
}

fn open_binary_vault_patch(
    pt: &[u8],
    patch: &EncryptedVaultPatch,
) -> Result<VaultEntry, String> {
    if pt.len() != COMPACT_PATCH_PLAIN_LEN || pt[0] != COMPACT_PATCH_PT_TAG {
        return Err(format!("malformed compact binary patch #{} length/tag", patch.index));
    }
    let (pk_root_hex, pub_seed_hex, randomizer_hex, sk_seed_hex, computed_lock_args) = match patch.variant {
        VaultVariant::WotsC => {
            let mut sk = Zeroizing::new([0u8; 16]);
            sk.copy_from_slice(&pt[1..17]);
            let mut pk_seed = [0u8; 16];
            pk_seed.copy_from_slice(&pt[17..33]);
            let r = &pt[33..65];
            let (pk_root, lock_args) = wots_c::keygen(&sk, &pk_seed);
            (
                encode_0x(&pk_root),
                encode_0x(&pk_seed),
                Some(encode_0x(r)),
                encode_0x(&sk[..]),
                encode_0x(&lock_args),
            )
        }
        VaultVariant::WotsPlus => {
            let mut sk = Zeroizing::new([0u8; 32]);
            sk.copy_from_slice(&pt[1..33]);
            let mut pub_seed = [0u8; 32];
            pub_seed.copy_from_slice(&pt[33..65]);
            let (pk_root, lock_args) = keygen(&sk, &pub_seed);
            (
                encode_0x(&pk_root),
                encode_0x(&pub_seed),
                None,
                encode_0x(&sk[..]),
                encode_0x(&lock_args),
            )
        }
    };
    if !computed_lock_args.eq_ignore_ascii_case(&patch.lock_args_hex) {
        return Err(format!(
            "compact binary patch #{} lock_args does not match derived keypair",
            patch.index
        ));
    }
    Ok(VaultEntry {
        index: patch.index,
        variant: patch.variant,
        lock_args_hex: patch.lock_args_hex.trim().to_lowercase(),
        pk_root_hex,
        pub_seed_hex,
        randomizer_hex,
        sk_seed_hex: Some(sk_seed_hex),
        burn_record: None,
        locked_intent: None,
        created_at_unix: patch.created_at_unix,
        backup_confirmed: true,
        guard_backup_verified: true,
        local_backup_exported_at: None,
        unbacked_risk_acknowledged: false,
        pending_backup_patch: None,
        chain_unverified: false,
        restored_from_backup: false,
        chain_verified_script_ids: Vec::new(),
        chain_confirmed_script_ids: Vec::new(),

    })
}

fn open_vault_patch(
    patch: &EncryptedVaultPatch,
    key: &[u8; 32],
    kdf_salt_b64: &str,
) -> Result<VaultEntry, String> {
    let expected_hash = compute_patch_content_hash_hex(
        patch.variant,
        patch.index,
        &patch.lock_args_hex,
        &patch.nonce_b64,
        &patch.patch_cipher_b64,
    );
    if !expected_hash.eq_ignore_ascii_case(patch.content_hash_hex.trim()) {
        return Err(format!(
            "incremental vault patch #{} content hash mismatch",
            patch.index
        ));
    }

    let nonce_raw = B64
        .decode(patch.nonce_b64.trim())
        .map_err(|e| format!("invalid patch nonce: {e}"))?;
    if nonce_raw.len() != 12 {
        return Err("invalid patch AES-GCM nonce length".into());
    }
    let ct = B64
        .decode(patch.patch_cipher_b64.trim())
        .map_err(|e| format!("invalid patch ciphertext: {e}"))?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| format!("patch cipher init failed: {e}"))?;

    // 1) Try compact v2 binary patch (AAD `woov-patch-v2`, 65B binary plaintext).
    if ct.len() == COMPACT_PATCH_CT_LEN {
        let aad_v2 = patch_aad_v2_bytes(
            kdf_salt_b64,
            patch.variant,
            patch.index,
            patch.created_at_unix,
            &patch.lock_args_hex,
        );
        if let Ok(pt) = cipher.decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload { msg: &ct, aad: &aad_v2 },
        ) {
            let mut pt_z = Zeroizing::new(pt);
            let res = open_binary_vault_patch(&pt_z, patch);
            pt_z.zeroize();
            return res;
        }
    }

    // 2) Legacy v1 JSON VaultEntry patch compatibility.
    let aad = patch_aad_bytes(kdf_salt_b64, patch.variant, patch.index, &patch.lock_args_hex);
    let mut pt_bytes = cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload { msg: &ct, aad: &aad },
        )
        .map_err(|_| {
            format!(
                "failed decrypting incremental vault patch #{} (wrong key or tampered AAD)",
                patch.index
            )
        })?;
    let parsed: Result<VaultEntry, String> = serde_json::from_slice(&pt_bytes)
        .map_err(|e| format!("corrupt incremental vault patch payload: {e}"));
    pt_bytes.zeroize();
    let mut entry = parsed?;
    if entry.variant != patch.variant
        || entry.index != patch.index
        || !entry.lock_args_hex.eq_ignore_ascii_case(&patch.lock_args_hex)
    {
        entry.wipe_secret();
        return Err("incremental vault patch metadata mismatch".into());
    }
    entry.backup_confirmed = true;
    entry.pending_backup_patch = None;
    entry.chain_unverified = false;
    entry.chain_verified_script_ids.clear();
    Ok(entry)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedEnvelope {
    pub format: String,
    pub version: u32,
    pub kdf: KdfParams,
    pub cipher: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<EnvelopeMetadata>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incremental_patches: Vec<EncryptedVaultPatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_burn_receipts: Vec<PublicBurnReceipt>,
}

impl EncryptedEnvelope {
    fn aad_bytes(&self) -> Vec<u8> {
        format!(
            "{}-v{}|{}|{}|{}|{}",
            self.format, self.version, self.kdf.m_cost, self.kdf.t_cost, self.kdf.p_cost, self.kdf.salt_b64
        )
        .into_bytes()
    }

    fn seal(
        plaintext: &KeystorePlaintext,
        key: &[u8; 32],
        kdf: &KdfParams,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<Self, String> {
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);

        let mut env = Self {
            format: ENVELOPE_FORMAT.into(),
            version: ENVELOPE_VERSION,
            kdf: kdf.clone(),
            cipher: CIPHER_NAME.into(),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: String::new(),
            meta,
            incremental_patches: Vec::new(),
            public_burn_receipts: Vec::new(),
        };

        let mut json_bytes = serde_json::to_vec(plaintext)
            .map_err(|e| format!("failed serializing keystore: {e}"))?;
        let aad = env.aad_bytes();
        let cipher =
            Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init failed: {e}"))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &json_bytes,
                    aad: &aad,
                },
            )
            .map_err(|_| "failed encrypting keystore".to_string());
        json_bytes.zeroize();
        env.ciphertext_b64 = B64.encode(ct?);
        Ok(env)
    }

    fn open(&self, passphrase: &str) -> Result<(KeystorePlaintext, Zeroizing<[u8; 32]>), String> {
        if self.format != ENVELOPE_FORMAT {
            return Err(format!("invalid keystore format: {}", self.format));
        }
        if self.version != ENVELOPE_VERSION {
            return Err(format!("unsupported keystore version: {}", self.version));
        }
        if self.cipher != CIPHER_NAME {
            return Err(format!("unsupported cipher: {}", self.cipher));
        }
        let key = self.kdf.derive_key(passphrase)?;
        let plaintext = self.open_with_key(&key)?;
        Ok((plaintext, key))
    }

    /// Decrypts the envelope with an already-derived `enc_key` (AEAD-authenticated with the
    /// envelope's KDF salt/parameters as AAD) and merges authenticated patches/burn tombstones.
    fn open_with_key(&self, key: &[u8; 32]) -> Result<KeystorePlaintext, String> {
        if self.format != ENVELOPE_FORMAT {
            return Err(format!("invalid keystore format: {}", self.format));
        }
        if self.version != ENVELOPE_VERSION {
            return Err(format!("unsupported keystore version: {}", self.version));
        }
        if self.cipher != CIPHER_NAME {
            return Err(format!("unsupported cipher: {}", self.cipher));
        }
        let nonce_raw = B64
            .decode(self.nonce_b64.trim())
            .map_err(|e| format!("invalid keystore nonce: {e}"))?;
        if nonce_raw.len() != 12 {
            return Err("invalid AES-GCM nonce length".into());
        }
        let ct = B64
            .decode(self.ciphertext_b64.trim())
            .map_err(|e| format!("invalid keystore ciphertext: {e}"))?;

        let aad = self.aad_bytes();
        let cipher =
            Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init failed: {e}"))?;
        let mut pt_bytes = cipher
            .decrypt(
                Nonce::from_slice(&nonce_raw),
                Payload { msg: &ct, aad: &aad },
            )
            .map_err(|_| "incorrect passphrase or corrupted keystore".to_string())?;

        let parsed: Result<KeystorePlaintext, String> = serde_json::from_slice(&pt_bytes)
            .map_err(|e| format!("corrupt keystore payload: {e}"));
        pt_bytes.zeroize();
        let mut plaintext = parsed?;

        // Merge any Mobile Guard incremental encrypted vault patches (fail-closed on conflicts).
        for patch in &self.incremental_patches {
            let mut entry = open_vault_patch(patch, key, &self.kdf.salt_b64)?;
            let list = match entry.variant {
                VaultVariant::WotsC => &mut plaintext.entries_c,
                VaultVariant::WotsPlus => &mut plaintext.entries_plus,
            };
            if let Some(existing) = list
                .iter_mut()
                .find(|e| e.lock_args_hex.eq_ignore_ascii_case(&entry.lock_args_hex))
            {
                if existing.variant != entry.variant {
                    return Err(format!("patch variant mismatch for lock_args {}", entry.lock_args_hex));
                }
                check_entry_public_consistency(existing, &entry)?;
                if let (Some(a), Some(b)) = (existing.sk_seed_hex.as_ref(), entry.sk_seed_hex.as_ref())
                    && a != b
                {
                    return Err(format!("conflicting secret keys between base and patch for {}", entry.lock_args_hex));
                }
                // Never resurrect a secret key that was already burned in the base envelope.
                if existing.burn_record.is_none() && existing.sk_seed_hex.is_some() {
                    existing.backup_confirmed = true;
                    existing.pending_backup_patch = None;
                }
            } else {
                entry.index = alloc_noncolliding_index(list, entry.index)?;
                list.push(entry);
                list.sort_by_key(|e| e.index);
            }
        }

        // Decrypt & AEAD-authenticate ALL tombstones FIRST, then validate/fold external receipts per
        // lock_args independently (conflicting external receipts ALWAYS fail closed, even if base burned).
        let mut ext_groups: std::collections::BTreeMap<String, Vec<BurnTombstonePayload>> =
            std::collections::BTreeMap::new();
        for receipt in &self.public_burn_receipts {
            let tombstone = open_burn_tombstone(receipt, key, &self.kdf.salt_b64)?;
            let key_la = normalize_hex_0x(&tombstone.lock_args_hex);
            ext_groups.entry(key_la).or_default().push(tombstone);
        }

        for group in ext_groups.values() {
            let t0 = &group[0];
            for t in group {
                if t.variant != t0.variant {
                    return Err(format!("burn tombstone variant mismatch for {}", t0.lock_args_hex));
                }
            }
            let ext_burns: Vec<BurnRecord> = group.iter().map(|t| t.burn_record.clone()).collect();
            let mut ext_rec = fold_external_burn_records(&ext_burns)
                .map_err(|e| format!("envelope external receipt conflict for {}: {e}", t0.lock_args_hex))?;
            let group_confirmed = group
                .iter()
                .any(|t| t.burn_record.lifecycle.is_confirmed_or_archived());
            ext_rec.burn_synced_to_guard = group_confirmed;
            ext_rec.lifecycle = if group_confirmed {
                BurnLifecycle::GuardBurnArchived
            } else {
                BurnLifecycle::RpcAcceptedPending
            };
            ext_rec.broadcast_completed = group_confirmed;

            let list = match t0.variant {
                VaultVariant::WotsC => &mut plaintext.entries_c,
                VaultVariant::WotsPlus => &mut plaintext.entries_plus,
            };
            let target_idx = list
                .iter()
                .position(|e| e.lock_args_hex.eq_ignore_ascii_case(&t0.lock_args_hex));
            if !group_confirmed {
                // Legacy tag 0x02 / v1 tombstone: authenticated but unverified on chain.
                // Never brick import, never wipe a still-present secret, never discard
                // local frozen recovery material. Keep any live secret quarantined.
                if let Some(pos) = target_idx {
                    let entry = &mut list[pos];
                    if entry.sk_seed_hex.is_some() {
                        entry.chain_unverified = true;
                        entry.restored_from_backup = true;
                        entry.chain_verified_script_ids.clear();
                        entry.chain_confirmed_script_ids.clear();
                    }
                }
                continue;
            }

            if let Some(pos) = target_idx {
                let entry = &mut list[pos];
                entry.wipe_secret();
                entry.backup_confirmed = true;
                entry.pending_backup_patch = None;
                entry.chain_unverified = false;
                entry.chain_verified_script_ids.clear();
                entry.chain_confirmed_script_ids.clear();

                if let Some(base_rec) = entry.burn_record.take() {
                    if normalize_hex_0x(&base_rec.tx_hash) == normalize_hex_0x(&ext_rec.tx_hash) {
                        // Same transaction: preserve fuller desktop record, advance factual progress
                        // (broadcast_completed OR, burn_synced_to_guard OR) from phone receipt.
                        let mut merged = merge_base_with_external_burn(base_rec, ext_rec)?;
                        merged.index = entry.index;
                        merged.lifecycle = BurnLifecycle::GuardBurnArchived;
                        merged.broadcast_completed = true;
                        entry.burn_record = Some(merged);
                    } else {
                        // Divergent tx_hash (e.g. desktop fee bump vs older phone receipt): prefer the
                        // broadcast-confirmed record; on tie prefer exported base's record. Never expose secret.
                        let base_done = base_rec.broadcast_completed;
                        let ext_done = ext_rec.broadcast_completed;
                        let mut rec = if ext_done && !base_done { ext_rec } else { base_rec };
                        rec.index = entry.index;
                        entry.burn_record = Some(rec);
                    }
                } else {
                    ext_rec.index = entry.index;
                    entry.burn_record = Some(ext_rec);
                }
            } else if !t0.pk_root_hex.trim().is_empty() && !t0.pub_seed_hex.trim().is_empty() {
                let new_idx = alloc_noncolliding_index(list, t0.index)?;
                ext_rec.index = new_idx;
                list.push(VaultEntry {
                    index: new_idx,
                    variant: t0.variant,
                    lock_args_hex: t0.lock_args_hex.trim().to_lowercase(),
                    pk_root_hex: t0.pk_root_hex.clone(),
                    pub_seed_hex: t0.pub_seed_hex.clone(),
                    randomizer_hex: t0.randomizer_hex.clone(),
                    sk_seed_hex: None,
                    burn_record: Some(ext_rec),
                    locked_intent: None,
                    created_at_unix: t0.created_at_unix,
                    backup_confirmed: true,
                    guard_backup_verified: true,
                    local_backup_exported_at: None,
                    unbacked_risk_acknowledged: false,
                    pending_backup_patch: None,
                    chain_unverified: false,
                    restored_from_backup: false,
                    chain_verified_script_ids: Vec::new(),
                    chain_confirmed_script_ids: Vec::new(),
                });
                list.sort_by_key(|e| e.index);
            }
        }

        Ok(plaintext)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultEntry {
    pub index: u32,
    pub variant: VaultVariant,
    pub lock_args_hex: String,
    pub pk_root_hex: String,
    pub pub_seed_hex: String,
    #[serde(default)]
    pub randomizer_hex: Option<String>,
    #[serde(default)]
    pub sk_seed_hex: Option<String>,
    #[serde(default)]
    pub burn_record: Option<BurnRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_intent: Option<LockedSweepIntent>,
    #[serde(default)]
    pub created_at_unix: u64,
    #[serde(default = "default_true")]
    pub backup_confirmed: bool,
    #[serde(default)]
    pub guard_backup_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_backup_exported_at: Option<u64>,
    #[serde(default)]
    pub unbacked_risk_acknowledged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_backup_patch: Option<EncryptedVaultPatch>,
    /// Fail-closed quarantine flag for secrets restored from a backup/import: signing is
    /// blocked until an online chain-spend check clears or wipes this key.
    #[serde(default)]
    pub chain_unverified: bool,
    /// True only for vaults whose secrets were restored from an imported `.woov` backup.
    /// Distinguishes native local vaults (never quarantined / script-scoped) from restored ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restored_from_backup: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain_verified_script_ids: Vec<String>,
    /// Scripts on which the user has EXPLICITLY confirmed restored chain status. Signing on a
    /// restored vault requires current script to be in BOTH verified and confirmed lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain_confirmed_script_ids: Vec<String>,
}

impl VaultEntry {
    /// Removes `sk_seed` from this active entry after zeroizing the in-memory hex buffer.
    /// Persisted by re-encrypting the active keystore under the unchanged passphrase-derived
    /// `enc_key` (atomic rename): NOT physical media erasure or per-vault DEK crypto-shredding.
    fn wipe_secret(&mut self) {
        if let Some(ref mut sk_hex) = self.sk_seed_hex {
            sk_hex.zeroize();
        }
        self.sk_seed_hex = None;
    }

    fn to_info(&self) -> VaultInfo {
        VaultInfo {
            index: self.index,
            variant: self.variant,
            lock_args_hex: self.lock_args_hex.clone(),
            pk_root_hex: self.pk_root_hex.clone(),
            pub_seed_hex: self.pub_seed_hex.clone(),
            has_secret_key: self.sk_seed_hex.is_some(),
            backup_confirmed: self.backup_confirmed,
            guard_backup_verified: self.guard_backup_verified,
            local_backup_exported_at: self.local_backup_exported_at,
            unbacked_risk_acknowledged: self.unbacked_risk_acknowledged,
            address_unlocked: self.burn_record.is_some()
                || self.backup_confirmed
                || self.guard_backup_verified
                || self.local_backup_exported_at.is_some()
                || self.unbacked_risk_acknowledged,
            burn_record: self.burn_record.clone(),
            locked_intent: self.locked_intent.clone(),
            chain_unverified: self.chain_unverified,
            restored_from_backup: self.restored_from_backup,
            chain_verified_script_ids: self.chain_verified_script_ids.clone(),
            chain_confirmed_script_ids: self.chain_confirmed_script_ids.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeystorePlaintext {
    pub entries_c: Vec<VaultEntry>,
    pub entries_plus: Vec<VaultEntry>,
    #[serde(default)]
    pub guard_enabled: bool,
    #[serde(default)]
    pub guard_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_device_id: Option<String>,
    #[serde(default)]
    pub requires_explicit_backup_gate: bool,
}

impl Drop for KeystorePlaintext {
    fn drop(&mut self) {
        for entry in &mut self.entries_c {
            entry.wipe_secret();
        }
        for entry in &mut self.entries_plus {
            entry.wipe_secret();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeystoreStatus {
    pub initialized: bool,
    pub unlocked: bool,
    pub keystore_path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportBackupResult {
    pub initialized: bool,
    pub unlocked: bool,
    pub keystore_path: String,
    /// "restored" (no prior local keystore existed) or "merged" (union by lock_args).
    pub mode: String,
    pub added_count: usize,
    pub already_present_count: usize,
    pub local_only_unburned_preserved: usize,
    pub burn_applied_count: usize,
    pub quarantined_count: usize,
    pub pre_import_backup_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MergeSummary {
    pub added_count: usize,
    pub already_present_count: usize,
    pub local_only_unburned_preserved: usize,
    pub burn_applied_count: usize,
    pub changed: bool,
}



pub struct UnlockedKeystore {
    plaintext: KeystorePlaintext,
    enc_key: Zeroizing<[u8; 32]>,
    kdf: KdfParams,
    /// Set when a write renamed the keystore on disk but directory fsync was NOT confirmed.
    /// Blocks load_wallet/export until lock+unlock performs a fresh durable reload.
    io_uncertain: bool,
}

fn decode_hex_16(hex_str: &str) -> Result<[u8; 16], String> {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    let bytes = hex::decode(clean).map_err(|e| format!("invalid hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 16 bytes, got {}", v.len()))
}

fn decode_hex_32_zeroizing(hex_str: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    let mut bytes = Zeroizing::new(hex::decode(clean).map_err(|e| format!("invalid hex: {e}"))?);
    if bytes.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", bytes.len()));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(out)
}

fn decode_hex_16_zeroizing(hex_str: &str) -> Result<Zeroizing<[u8; 16]>, String> {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    let mut bytes = Zeroizing::new(hex::decode(clean).map_err(|e| format!("invalid hex: {e}"))?);
    if bytes.len() != 16 {
        return Err(format!("expected 16 bytes, got {}", bytes.len()));
    }
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(out)
}

fn create_vault_entry(
    variant: VaultVariant,
    index: u32,
    now_unix: u64,
    backup_confirmed: bool,
) -> VaultEntry {
    match variant {
        VaultVariant::WotsC => {
            let mut sk = Zeroizing::new([0u8; wots_c::N]);
            OsRng.fill_bytes(&mut *sk);
            let mut pk = [0u8; wots_c::N];
            OsRng.fill_bytes(&mut pk);
            let mut r = [0u8; wots_c::R_LEN];
            OsRng.fill_bytes(&mut r);

            let (pk_root, lock_args) = wots_c::keygen(&sk, &pk);
            VaultEntry {
                index,
                variant,
                lock_args_hex: encode_0x(&lock_args),
                pk_root_hex: encode_0x(&pk_root),
                pub_seed_hex: encode_0x(&pk),
                randomizer_hex: Some(encode_0x(&r)),
                sk_seed_hex: Some(encode_0x(&*sk)),
                burn_record: None,
                locked_intent: None,
                created_at_unix: now_unix,
                backup_confirmed,
                guard_backup_verified: false,
                local_backup_exported_at: None,
                unbacked_risk_acknowledged: false,
                pending_backup_patch: None,
                chain_unverified: false,
                restored_from_backup: false,
                chain_verified_script_ids: Vec::new(),
                chain_confirmed_script_ids: Vec::new(),

            }
        }
        VaultVariant::WotsPlus => {
            let mut sk = Zeroizing::new([0u8; N]);
            OsRng.fill_bytes(&mut *sk);
            let mut pub_seed = [0u8; N];
            OsRng.fill_bytes(&mut pub_seed);

            let (pk_root, lock_args) = keygen(&sk, &pub_seed);
            VaultEntry {
                index,
                variant,
                lock_args_hex: encode_0x(&lock_args),
                pk_root_hex: encode_0x(&pk_root),
                pub_seed_hex: encode_0x(&pub_seed),
                randomizer_hex: None,
                sk_seed_hex: Some(encode_0x(&*sk)),
                burn_record: None,
                locked_intent: None,
                created_at_unix: now_unix,
                backup_confirmed,
                guard_backup_verified: false,
                local_backup_exported_at: None,
                unbacked_risk_acknowledged: false,
                pending_backup_patch: None,
                chain_unverified: false,
                restored_from_backup: false,
                chain_verified_script_ids: Vec::new(),
                chain_confirmed_script_ids: Vec::new(),

            }
        }
    }
}

/// Cross-process exclusive advisory lock on `<path>.lock` (non-secret, never renamed/deleted).
/// Serializes atomic keystore writes across processes and makes merge CAS checks atomic with rename.
struct WriteLockGuard {
    #[cfg(unix)]
    file: fs::File,
}

#[cfg(unix)]
impl Drop for WriteLockGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `file` owns a valid open file descriptor for the duration of Drop.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN); }
    }
}

fn acquire_write_lock(path: &Path) -> Result<WriteLockGuard, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating lock dir: {e}"))?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("woov");
    let lock_path = path.with_file_name(format!("{file_name}.lock"));
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| format!("failed opening keystore lock file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: valid fd; blocking exclusive flock released on Drop/close.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!(
                "failed acquiring keystore write lock: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(WriteLockGuard {
        #[cfg(unix)]
        file,
    })
}

#[cfg(test)]
thread_local! {
    static TEST_FAIL_AFTER_RENAME_FOR: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
    static TEST_PERSISTENT_DIR_FSYNC_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Hard fallible parent-directory fsync gate before (re)publishing an unlocked session.
#[cfg(unix)]
fn fsync_parent_dir_hard(path: &Path) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    #[cfg(test)]
    if TEST_PERSISTENT_DIR_FSYNC_FAIL.with(|c| c.get()) {
        return Err("injected persistent directory fsync failure on unlock".into());
    }
    let dir = fs::File::open(parent)
        .map_err(|e| format!("failed opening keystore dir for fsync on unlock: {e}"))?;
    dir.sync_all()
        .map_err(|e| format!("failed fsyncing keystore dir on unlock: {e}"))
}

#[cfg(not(unix))]
fn fsync_parent_dir_hard(_path: &Path) -> Result<(), String> { Ok(()) }

struct AtomicWriteError {
    replaced_target: bool,
    message: String,
}

impl From<String> for AtomicWriteError {
    fn from(message: String) -> Self {
        Self::before(message)
    }
}

impl AtomicWriteError {
    fn before(msg: String) -> Self {
        Self { replaced_target: false, message: msg }
    }
    fn after_replace(msg: String) -> Self {
        Self { replaced_target: true, message: msg }
    }
}

/// Atomic durable write: on Err, callers (including sign_once_and_burn) never receive Ok unless
/// file fsync, rename AND directory fsync all succeeded. Never claim durability from a mere read-back.
pub(crate) fn write_atomic_secure(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let _lock = acquire_write_lock(path)?;
    write_atomic_secure_locked(path, bytes).map_err(|e| e.message)
}

fn write_atomic_secure_locked(path: &Path, bytes: &[u8]) -> Result<(), AtomicWriteError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| AtomicWriteError::before(format!("failed creating keystore dir: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("woov");
    let tmp_path = path.with_file_name(format!("{file_name}.tmp"));
    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| AtomicWriteError::before(format!("failed opening temp keystore: {e}")))?;
        file.write_all(bytes)
            .map_err(|e| AtomicWriteError::before(format!("failed writing temp keystore: {e}")))?;
        file.sync_all()
            .map_err(|e| AtomicWriteError::before(format!("failed syncing temp keystore: {e}")))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    fs::rename(&tmp_path, path)
        .map_err(|e| AtomicWriteError::before(format!("failed committing keystore: {e}")))?;

    // Directory fsync is Unix-only (opening a directory handle portably on Windows requires
    // FILE_FLAG_BACKUP_SEMANTICS and prior best-effort behavior is retained elsewhere).
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        #[cfg(test)]
        if TEST_PERSISTENT_DIR_FSYNC_FAIL.with(|c| c.get()) {
            return Err(AtomicWriteError::after_replace(
                "injected persistent dir fsync failure on write".into(),
            ));
        }
        #[cfg(test)]
        {
            let should_fail = TEST_FAIL_AFTER_RENAME_FOR.with(|c| {
                let mut guard = c.borrow_mut();
                if guard.as_deref() == Some(path) {
                    *guard = None;
                    true
                } else {
                    false
                }
            });
            if should_fail {
                return Err(AtomicWriteError::after_replace(
                    "injected post-rename failure before dir fsync".into(),
                ));
            }
        }
        let dir = fs::File::open(parent)
            .map_err(|e| AtomicWriteError::after_replace(format!("failed opening keystore dir for fsync: {e}")))?;
        dir.sync_all()
            .map_err(|e| AtomicWriteError::after_replace(format!("failed fsyncing keystore dir after rename: {e}")))?;
    }
    Ok(())
}

impl UnlockedKeystore {
    pub fn create_new(path: &Path, passphrase: &str, now_unix: u64) -> Result<Self, String> {
        validate_new_passphrase(passphrase)?;
        if path.exists() {
            return Err("keystore already exists; unlock or import a backup instead".into());
        }

        let kdf = KdfParams::new_random();
        let enc_key = kdf.derive_key(passphrase)?;
        let plaintext = KeystorePlaintext {
            entries_c: vec![create_vault_entry(VaultVariant::WotsC, 0, now_unix, true)],
            entries_plus: vec![create_vault_entry(VaultVariant::WotsPlus, 0, now_unix, true)],
            guard_enabled: false,
            guard_revision: 0,
            bound_device_id: None,
            requires_explicit_backup_gate: false,
        };
        let store = Self {
            plaintext,
            enc_key,
            kdf,
                io_uncertain: false
            };
        store.save_durable(path)?;
        Ok(store)
    }

    /// Production keystore initialization: creates ONLY `WotsC #0` (no legacy v1 vault)
    /// and enables the explicit split backup gate (`address_unlocked == false` until Guard
    /// backup verification, verified local `.woov` export, or explicit `DISK ONLY` acknowledgement).
    pub fn create_new_production(
        path: &Path,
        passphrase: &str,
        now_unix: u64,
    ) -> Result<Self, String> {
        validate_new_passphrase(passphrase)?;
        if path.exists() {
            return Err("keystore already exists; unlock or import a backup instead".into());
        }

        let kdf = KdfParams::new_random();
        let enc_key = kdf.derive_key(passphrase)?;
        let plaintext = KeystorePlaintext {
            entries_c: vec![create_vault_entry(VaultVariant::WotsC, 0, now_unix, false)],
            entries_plus: Vec::new(),
            guard_enabled: false,
            guard_revision: 0,
            bound_device_id: None,
            requires_explicit_backup_gate: true,
        };
        let store = Self {
            plaintext,
            enc_key,
            kdf,
            io_uncertain: false,
        };
        store.save_durable(path)?;
        Ok(store)
    }

    pub fn entry_is_address_unlocked(&self, entry: &VaultEntry) -> bool {
        if entry.burn_record.is_some() {
            return true;
        }
        if !self.plaintext.requires_explicit_backup_gate {
            return entry.backup_confirmed
                || entry.guard_backup_verified
                || entry.local_backup_exported_at.is_some()
                || entry.unbacked_risk_acknowledged;
        }
        entry.guard_backup_verified
            || entry.local_backup_exported_at.is_some()
            || entry.unbacked_risk_acknowledged
    }

    pub fn unlock(path: &Path, passphrase: &str) -> Result<Self, String> {
        let (store, _meta) = Self::unlock_with_meta(path, passphrase)?;
        Ok(store)
    }

    pub fn unlock_with_meta(
        path: &Path,
        passphrase: &str,
    ) -> Result<(Self, Option<EnvelopeMetadata>), String> {
        fsync_parent_dir_hard(path)?;
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading keystore {}: {e}", path.display()))?;
        let env: EncryptedEnvelope =
            serde_json::from_str(&raw).map_err(|e| format!("invalid keystore envelope: {e}"))?;
        let meta = env.meta.clone();
        let (mut plaintext, enc_key) = env.open(passphrase)?;
        if plaintext.guard_enabled && !plaintext.requires_explicit_backup_gate {
            for entry in plaintext
                .entries_c
                .iter_mut()
                .chain(plaintext.entries_plus.iter_mut())
            {
                if entry.backup_confirmed && !entry.guard_backup_verified {
                    entry.guard_backup_verified = true;
                }
            }
        }
        Ok((
            Self {
                plaintext,
                enc_key,
                kdf: env.kdf,
                io_uncertain: false
            },
            meta,
        ))
    }

    pub fn guard_enabled(&self) -> bool {
        self.plaintext.guard_enabled
    }

    pub fn guard_revision(&self) -> u64 {
        self.plaintext.guard_revision
    }

    pub fn bound_device_id(&self) -> Option<&str> {
        self.plaintext.bound_device_id.as_deref()
    }

    pub fn set_guard_binding(
        &mut self,
        enabled: bool,
        revision: u64,
        bound_device_id: Option<String>,
    ) {
        self.plaintext.guard_enabled = enabled;
        self.plaintext.guard_revision = revision;
        self.plaintext.bound_device_id = bound_device_id;
    }

    pub fn seal_entry_burn_tombstone(
        &self,
        variant: VaultVariant,
        index: u32,
    ) -> Result<(String, String), String> {
        let entry = self
            .entry_by_index(variant, index)
            .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?;
        let record = entry
            .burn_record
            .as_ref()
            .ok_or_else(|| format!("vault #{index} has no burn record"))?;
        seal_burn_tombstone(entry, record, &self.enc_key, &self.kdf.salt_b64)
    }

    pub fn save_durable(&self, path: &Path) -> Result<(), String> {
        self.save_durable_with_meta(path, None)
    }

    pub fn save_durable_with_meta(
        &self,
        path: &Path,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<(), String> {
        self.save_durable_with_meta_phase(path, meta)
            .map_err(|e| e.message)
    }

    fn save_durable_with_meta_phase(
        &self,
        path: &Path,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<(), AtomicWriteError> {
        let env = EncryptedEnvelope::seal(&self.plaintext, &self.enc_key, &self.kdf, meta)?;
        let json = serde_json::to_vec_pretty(&env)
            .map_err(|e| AtomicWriteError::before(format!("failed serializing encrypted envelope: {e}")))?;
        let _lock = acquire_write_lock(path)?;
        write_atomic_secure_locked(path, &json)
    }

    pub fn ensure_io_durable(&self) -> Result<(), String> {
        if self.io_uncertain {
            Err("keystore write durability unconfirmed; lock and unlock keystore to reload verified state".into())
        } else {
            Ok(())
        }
    }

    /// Compare-and-swap durable write: under the same cross-process write lock used by all
    /// `write_atomic_secure` callers, verifies the current on-disk bytes equal `expected_disk`
    /// (`None` means file must not exist yet) and only then commits via atomic rename.
    fn save_durable_cas(
        &self,
        path: &Path,
        meta: Option<EnvelopeMetadata>,
        expected_disk: Option<&[u8]>,
    ) -> Result<(), AtomicWriteError> {
        let env = EncryptedEnvelope::seal(&self.plaintext, &self.enc_key, &self.kdf, meta)?;
        let json = serde_json::to_vec_pretty(&env)
            .map_err(|e| AtomicWriteError::before(format!("failed serializing encrypted envelope: {e}")))?;
        let _lock = acquire_write_lock(path)?;
        let current: Option<Vec<u8>> = match fs::read(path) {
            Ok(b) => Some(b),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(AtomicWriteError::before(format!("failed reading keystore for CAS check: {e}"))),
        };
        if current.as_deref() != expected_disk {
            return Err(AtomicWriteError::before(
                "keystore changed on disk concurrently; import aborted before overwrite".into(),
            ));
        }
        write_atomic_secure_locked(path, &json)
    }

    pub fn read_or_seal_envelope(
        &self,
        path: &Path,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<EncryptedEnvelope, String> {
        if !path.exists() {
            self.save_durable_with_meta(path, meta.clone())?;
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading keystore envelope: {e}"))?;
        let mut env: EncryptedEnvelope = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid keystore envelope: {e}"))?;
        // Backfill / refresh non-secret outer metadata header without re-encrypting ciphertext.
        if meta.is_some() && env.meta != meta {
            env.meta = meta;
            let json = serde_json::to_vec_pretty(&env)
                .map_err(|e| format!("failed serializing envelope meta: {e}"))?;
            write_atomic_secure(path, &json)?;
        }
        Ok(env)
    }

    pub fn kdf_salt_b64(&self) -> &str {
        &self.kdf.salt_b64
    }

    pub fn verify_passphrase(&self, passphrase: &str) -> Result<(), String> {
        let check_key = self.kdf.derive_key(passphrase)?;
        let mut diff = 0u8;
        for (a, b) in check_key.iter().zip(self.enc_key.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err("current passphrase is incorrect".into());
        }
        Ok(())
    }

    pub fn total_vault_count(&self) -> usize {
        self.plaintext.entries_c.len() + self.plaintext.entries_plus.len()
    }

    pub fn pending_backup_count(&self) -> usize {
        self.plaintext
            .entries_c
            .iter()
            .chain(self.plaintext.entries_plus.iter())
            .filter(|e| !e.backup_confirmed && e.burn_record.is_none())
            .count()
    }

    pub fn unsynced_burn_count(&self) -> usize {
        self.plaintext
            .entries_c
            .iter()
            .chain(self.plaintext.entries_plus.iter())
            .filter(|e| {
                e.burn_record
                    .as_ref()
                    .is_some_and(|r| !r.burn_synced_to_guard)
            })
            .count()
    }

    pub fn latest_vault_created_at_unix(&self) -> u64 {
        self.plaintext
            .entries_c
            .iter()
            .chain(self.plaintext.entries_plus.iter())
            .map(|e| e.created_at_unix)
            .max()
            .unwrap_or(0)
    }

    pub fn mark_all_backups_confirmed(
        &mut self,
        path: &Path,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<(), String> {
        for entry in self
            .plaintext
            .entries_c
            .iter_mut()
            .chain(self.plaintext.entries_plus.iter_mut())
        {
            entry.backup_confirmed = true;
            entry.guard_backup_verified = true;
            entry.pending_backup_patch = None;
        }
        self.save_durable_with_meta(path, meta)
    }

    pub fn get_entry_summary(&self, variant: VaultVariant, index: u32) -> Result<&VaultEntry, String> {
        self.entry_by_index(variant, index)
            .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))
    }

    pub fn get_or_create_backup_patch(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        index: u32,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<EncryptedVaultPatch, String> {
        let kdf_salt = self.kdf.salt_b64.clone();
        let enc_key = *self.enc_key;
        let existing = {
            let entry = self
                .entry_by_index(variant, index)
                .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?;
            if entry.burn_record.is_some() || entry.sk_seed_hex.is_none() {
                return Err(format!("vault #{index} is already burned"));
            }
            entry.pending_backup_patch.clone()
        };
        if let Some(patch) = existing {
            // Preserve pending patch identity (nonce/cipher/content hash): phone may already
            // have stored this exact patch before app upgrade — resealing would conflict.
            return Ok(patch);
        }
        let patch = {
            let entry = self
                .entry_by_index_mut(variant, index)
                .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?;
            let p = seal_vault_patch(entry, &enc_key, &kdf_salt)?;
            entry.pending_backup_patch = Some(p.clone());
            p
        };
        self.save_durable_with_meta(path, meta)?;
        Ok(patch)
    }

    pub fn confirm_vault_backup_entry(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        index: u32,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<WalletSnapshot, String> {
        let entry = self
            .entry_by_index_mut(variant, index)
            .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?;
        entry.backup_confirmed = true;
        entry.guard_backup_verified = true;
        entry.pending_backup_patch = None;
        self.save_durable_with_meta(path, meta)?;
        Ok(self.snapshot(variant))
    }

    pub fn mark_burn_synced_to_guard(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        index: u32,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<BurnRecord, String> {
        let previous = self
            .entry_by_index(variant, index)
            .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?
            .burn_record
            .clone()
            .ok_or_else(|| format!("vault #{index} ({variant:?}) has no burn record"))?;
        if previous.lifecycle != BurnLifecycle::ConfirmedOnChain {
            return Err(format!(
                "vault #{index} transaction is not confirmed_on_chain; refusing BURN archive and recovery material cleanup"
            ));
        }

        {
            let entry = self.entry_by_index_mut(variant, index).unwrap();
            let record = entry.burn_record.as_mut().unwrap();
            record.burn_synced_to_guard = true;
            record.lifecycle = BurnLifecycle::GuardBurnArchived;
            record.broadcast_completed = true;
            record.prepared_tx_json = None;
            record.signed_tx_bytes_hex = None;
        }

        if let Err(err) = self.save_durable_with_meta(path, meta) {
            if let Some(entry) = self.entry_by_index_mut(variant, index) {
                entry.burn_record = Some(previous);
            }
            return Err(err);
        }
        Ok(self
            .entry_by_index(variant, index)
            .and_then(|e| e.burn_record.clone())
            .expect("burn record preserved after save"))
    }

    fn entries_for(&self, variant: VaultVariant) -> &Vec<VaultEntry> {
        match variant {
            VaultVariant::WotsC => &self.plaintext.entries_c,
            VaultVariant::WotsPlus => &self.plaintext.entries_plus,
        }
    }

    fn entries_for_mut(&mut self, variant: VaultVariant) -> &mut Vec<VaultEntry> {
        match variant {
            VaultVariant::WotsC => &mut self.plaintext.entries_c,
            VaultVariant::WotsPlus => &mut self.plaintext.entries_plus,
        }
    }

    fn entry_by_index(&self, variant: VaultVariant, index: u32) -> Option<&VaultEntry> {
        self.entries_for(variant).iter().find(|e| e.index == index)
    }

    fn entry_by_index_mut(&mut self, variant: VaultVariant, index: u32) -> Option<&mut VaultEntry> {
        self.entries_for_mut(variant)
            .iter_mut()
            .find(|e| e.index == index)
    }

    pub fn snapshot(&self, variant: VaultVariant) -> WalletSnapshot {
        let entries = self.entries_for(variant);
        let vaults: Vec<VaultInfo> = entries
            .iter()
            .map(|entry| {
                let mut info = entry.to_info();
                info.address_unlocked = self.entry_is_address_unlocked(entry);
                info
            })
            .collect();
        let active_secret_count = vaults.iter().filter(|v| v.has_secret_key).count();
        let burned_key_count = vaults.len().saturating_sub(active_secret_count);
        WalletSnapshot {
            vaults,
            active_secret_count,
            burned_key_count,
        }
    }

    pub fn create_next_vault_production(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        now_unix: u64,
        guard_paired: bool,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<WalletSnapshot, String> {
        self.plaintext.requires_explicit_backup_gate = true;
        let next_idx = self
            .entries_for(variant)
            .iter()
            .map(|e| e.index.saturating_add(1))
            .max()
            .unwrap_or(0);
        let mut entry = create_vault_entry(variant, next_idx, now_unix, false);
        if guard_paired {
            let patch = seal_vault_patch(&entry, &self.enc_key, &self.kdf.salt_b64)?;
            entry.pending_backup_patch = Some(patch);
        }
        self.entries_for_mut(variant).push(entry);
        self.save_durable_with_meta(path, meta)?;
        Ok(self.snapshot(variant))
    }

    pub fn confirm_local_backup_verified(
        &mut self,
        path: &Path,
        backup_json: &str,
        passphrase: &str,
        guard_paired: bool,
        now_unix: u64,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<WalletSnapshot, String> {
        let env: EncryptedEnvelope = serde_json::from_str(backup_json)
            .map_err(|e| format!("invalid .woov backup JSON: {e}"))?;
        if env.kdf.salt_b64.trim() != self.kdf.salt_b64.trim() {
            return Err("backup file belongs to a different keystore (KDF salt mismatch)".into());
        }
        // NOTE: Do NOT call `validate_new_passphrase` here — existing 8–11 char backups must verify cleanly.
        let (backup_pt, _key) = env.open(passphrase)?;
        let covered_active: std::collections::BTreeSet<String> = backup_pt
            .entries_c
            .iter()
            .chain(backup_pt.entries_plus.iter())
            .filter(|e| e.sk_seed_hex.is_some())
            .map(|e| e.lock_args_hex.trim().to_lowercase())
            .collect();

        for entry in self
            .plaintext
            .entries_c
            .iter()
            .chain(self.plaintext.entries_plus.iter())
        {
            if entry.burn_record.is_none() && entry.sk_seed_hex.is_some() {
                let la = entry.lock_args_hex.trim().to_lowercase();
                if !covered_active.contains(&la) {
                    return Err(format!(
                        "backup file does not cover active vault #{} ({la}) — export a fresh backup first",
                        entry.index
                    ));
                }
            }
        }

        for entry in self
            .plaintext
            .entries_c
            .iter_mut()
            .chain(self.plaintext.entries_plus.iter_mut())
        {
            entry.local_backup_exported_at = Some(now_unix);
            if !guard_paired {
                entry.backup_confirmed = true;
            }
        }
        self.save_durable_with_meta(path, meta)?;
        Ok(self.snapshot(VaultVariant::WotsC))
    }

    pub fn acknowledge_unbacked_vault_risk(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        index: u32,
        confirmation_phrase: &str,
        now_unix: u64,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<WalletSnapshot, String> {
        let _ = now_unix;
        if !confirmation_phrase.trim().eq_ignore_ascii_case("DISK ONLY") {
            return Err("confirmation phrase must be exactly \"DISK ONLY\"".into());
        }
        let entry = self
            .entry_by_index_mut(variant, index)
            .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?;
        entry.unbacked_risk_acknowledged = true;
        self.save_durable_with_meta(path, meta)?;
        Ok(self.snapshot(variant))
    }

    pub fn create_next_vault(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        now_unix: u64,
    ) -> Result<WalletSnapshot, String> {
        self.create_next_vault_with_options(path, variant, now_unix, true, None)
    }

    pub fn create_next_vault_with_options(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        now_unix: u64,
        backup_confirmed: bool,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<WalletSnapshot, String> {
        let next_idx = self
            .entries_for(variant)
            .iter()
            .map(|e| e.index.saturating_add(1))
            .max()
            .unwrap_or(0);
        let mut entry = create_vault_entry(variant, next_idx, now_unix, backup_confirmed);
        if !backup_confirmed {
            let patch = seal_vault_patch(&entry, &self.enc_key, &self.kdf.salt_b64)?;
            entry.pending_backup_patch = Some(patch);
        }
        self.entries_for_mut(variant).push(entry);
        self.save_durable_with_meta(path, meta)?;
        Ok(self.snapshot(variant))
    }

    pub fn inspect_entry_dual(
        &self,
        variant: VaultVariant,
        index: u32,
        msg: &[u8; 32],
        partial: bool,
    ) -> Result<DualChainInspection, String> {
        let v1 = inspect_message_with_mode(msg, partial);
        if variant == VaultVariant::WotsC
            && let Some(entry_c) = self.entry_by_index(VaultVariant::WotsC, index)
        {
            let pk_seed = decode_hex_16(&entry_c.pub_seed_hex)?;
            let pk_root = decode_hex_16(&entry_c.pk_root_hex)?;
            let r_hex = entry_c
                .randomizer_hex
                .as_deref()
                .ok_or_else(|| "missing WOTS+C randomizer".to_string())?;
            let r = decode_hex_32(r_hex)?;
            let v2 = inspect_wots_c_message(&pk_seed, &pk_root, &r, msg, partial)?;
            return Ok(DualChainInspection { v1, v2 });
        }

        // For v1 vaults switching to the "v1 vs v2" comparison tab (or after a key burn),
        // derive deterministic public-only parameters from public metadata without needing any secret.
        let entry = self
            .entry_by_index(variant, index)
            .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?;
        let mut h_pk = Sha256::new();
        h_pk.update(b"woov-preview-v2-pk");
        h_pk.update(entry.pub_seed_hex.as_bytes());
        let pk_hash: [u8; 32] = h_pk.finalize().into();
        let pk_seed: [u8; 16] = pk_hash[..16].try_into().expect("16 bytes");
        let pk_root: [u8; 16] = pk_hash[16..].try_into().expect("16 bytes");

        let mut h_r = Sha256::new();
        h_r.update(b"woov-preview-v2-r");
        h_r.update(entry.lock_args_hex.as_bytes());
        let r: [u8; 32] = h_r.finalize().into();

        let v2 = inspect_wots_c_message(&pk_seed, &pk_root, &r, msg, partial)?;
        Ok(DualChainInspection { v1, v2 })
    }

    /// Signs a 32-byte digest AT MOST ONCE on this active keystore, then removes the vault's
    /// secret seed from the active entry (RAM `zeroize` + set to `None`) and atomically `fsync`s
    /// the encrypted keystore BEFORE returning. Old `.woov` exports, disk snapshots, or unsynced
    /// phone shadow patches may still hold ciphertext decryptable with the same passphrase.
    pub fn sign_once_and_burn(
        &mut self,
        path: &Path,
        req: SignRequest,
        now_unix: u64,
    ) -> Result<SignVaultResult, String> {
        self.sign_once_and_burn_with_meta(path, req, now_unix, None)
    }

    pub fn lock_vault_sweep_intent_with_meta(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        index: u32,
        intent: LockedSweepIntent,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<LockedSweepIntent, String> {
        let pre_lock_plaintext = self.plaintext.clone();
        let pre_unlocked = {
            let entry = self
                .entry_by_index(variant, index)
                .ok_or_else(|| format!("vault #{index} does not exist"))?;
            self.entry_is_address_unlocked(entry)
        };

        let result_intent = {
            let entry = self
                .entry_by_index_mut(variant, index)
                .ok_or_else(|| format!("vault #{index} does not exist"))?;

            if !pre_unlocked {
                return Err(format!(
                    "Vault #{index} shadow backup is not yet confirmed — verify backup or acknowledge disk-only risk before locking a sweep intent."
                ));
            }
            if entry.burn_record.is_some() || entry.sk_seed_hex.is_none() {
                return Err(format!(
                    "Vault #{index} ({variant:?}) has no usable signing key in this active keystore (key already wiped or absent)."
                ));
            }
            if entry.chain_unverified {
                return Err(format!(
                    "Vault #{index} secret key is quarantined pending online chain-spend verification after restore."
                ));
            }

            if let Some(ref existing) = entry.locked_intent {
                if normalize_hex_0x(&existing.message_digest_hex)
                    == normalize_hex_0x(&intent.message_digest_hex)
                    && existing.sighash_mode == intent.sighash_mode
                    && existing.destination.trim() == intent.destination.trim()
                {
                    return Ok(existing.clone());
                }
                return Err(format!(
                    "Vault #{index} already has a locked sweep intent (digest {}); monotonic state machine forbids overwriting it with a different transaction.",
                    existing.message_digest_hex
                ));
            }

            entry.locked_intent = Some(intent.clone());
            intent
        };

        if let Err(e) = self.save_durable_with_meta(path, meta) {
            self.plaintext = pre_lock_plaintext;
            return Err(e);
        }
        Ok(result_intent)
    }

    pub fn sign_once_and_burn_with_meta(
        &mut self,
        path: &Path,
        req: SignRequest,
        now_unix: u64,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<SignVaultResult, String> {
        let msg = decode_hex_32(&req.msg_hex)?;
        let partial = req.sighash_mode.is_partial();
        let dual_inspection =
            self.inspect_entry_dual(req.variant, req.index, &msg, partial)?;
        // Keep a pre-mutation plaintext so a failed write never leaves uncommitted burn records
        // in RAM for load_wallet to expose while returning Err (nor diverges on post-rename Err).
        let pre_sign_plaintext = self.plaintext.clone();

        let pre_unlocked = {
            let entry = self
                .entry_by_index(req.variant, req.index)
                .ok_or_else(|| format!("vault #{} does not exist", req.index))?;
            self.entry_is_address_unlocked(entry)
        };

        let (mut witness_lock_bytes, ctr_opt, mut burn_record) = {
            let entry = self
                .entry_by_index_mut(req.variant, req.index)
                .ok_or_else(|| format!("vault #{} does not exist", req.index))?;

            if !pre_unlocked {
                return Err(format!(
                    "Vault #{} shadow backup is not yet confirmed — verify backup or acknowledge disk-only risk before signing.",
                    req.index
                ));
            }

            if entry.burn_record.is_some() || entry.sk_seed_hex.is_none() {
                return Err(format!(
                    "Vault #{} ({:?}) has no usable signing key in this active keystore (key already wiped or absent).",
                    req.index, req.variant
                ));
            }

            if entry.chain_unverified {
                return Err(format!(
                    "Vault #{} secret key is quarantined pending online chain-spend verification after restore — connect to a CKB RPC node and complete chain sync before signing (prevents WOTS double-sign from a resurrected key).",
                    req.index
                ));
            }

            if let Some(ref existing) = entry.locked_intent
                && normalize_hex_0x(&existing.message_digest_hex) != encode_0x(&msg)
            {
                return Err(format!(
                    "Vault #{} has a locked sweep intent (digest {}); refusing to sign different digest {}.",
                    req.index,
                    existing.message_digest_hex,
                    encode_0x(&msg)
                ));
            }

            let sk_hex = entry
                .sk_seed_hex
                .as_deref()
                .ok_or_else(|| "vault secret key missing".to_string())?;

            let (witness_bytes, ctr_val) = match req.variant {
                VaultVariant::WotsC => {
                    let sk_c = decode_hex_16_zeroizing(sk_hex)?;
                    let pk_c = decode_hex_16(&entry.pub_seed_hex)?;
                    let lock_args: [u8; wots_c::LOCK_ARGS_BYTES] =
                        decode_hex_32(&entry.lock_args_hex)?;
                    let r_hex = entry
                        .randomizer_hex
                        .as_deref()
                        .ok_or_else(|| "missing WOTS+C randomizer".to_string())?;
                    let r = decode_hex_32(r_hex)?;

                    let (sig, ctr) = wots_c::sign_with_randomizer(&sk_c, &pk_c, &r, &msg)
                        .ok_or_else(|| "WOTS+C grinding failed".to_string())?;
                    if !wots_c::verify(&lock_args, &sig, &msg) {
                        return Err("internal WOTS+C self-verification failed".to_string());
                    }
                    let mut payload = Vec::with_capacity(sig.len() + usize::from(partial));
                    if partial {
                        payload.push(0x01);
                    }
                    payload.extend_from_slice(&sig);
                    (payload, Some(ctr))
                }
                VaultVariant::WotsPlus => {
                    let sk_seed = decode_hex_32_zeroizing(sk_hex)?;
                    let pub_seed = decode_hex_32(&entry.pub_seed_hex)?;
                    let lock_args = decode_hex_32(&entry.lock_args_hex)?;

                    let sig = sign(&sk_seed, &pub_seed, &msg);
                    if !verify(&lock_args, &pub_seed, &sig, &msg) {
                        return Err("internal WOTS+ self-verification failed".to_string());
                    }
                    let raw = encode_witness_lock(&pub_seed, &sig);
                    let mut payload = Vec::with_capacity(raw.len() + usize::from(partial));
                    if partial {
                        payload.push(0x01);
                    }
                    payload.extend_from_slice(&raw);
                    (payload, None)
                }
            };

            // Persist frozen recovery bytes BEFORE removing `sk_seed`.
            if req.sighash_mode == SighashModeArg::All {
                let unsigned_hex = req
                    .prepared_tx_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok())
                    .and_then(|v| v.get("unsignedTxBytesHex").and_then(|x| x.as_str()).map(str::to_string))
                    .filter(|v| !v.trim().trim_start_matches("0x").is_empty())
                    .ok_or_else(|| {
                        "All sweep requires unsignedTxBytesHex in prepared_tx_json before key removal so frozen recovery material is durable".to_string()
                    })?;
                let clean = unsigned_hex.trim().trim_start_matches("0x");
                hex::decode(clean)
                    .ok()
                    .filter(|b| !b.is_empty())
                    .ok_or_else(|| "unsignedTxBytesHex must be non-empty valid hex".to_string())?;
            }
            if req.prepared_tx_json.as_deref().is_none_or(|v| v.trim().is_empty()) {
                return Err("prepared_tx_json recovery payload is required before key removal".into());
            }

            let witness_lock_hex = encode_0x(&witness_bytes);
            let record = BurnRecord {
                index: req.index,
                message_digest_hex: encode_0x(&msg),
                tx_hash: req.tx_hash,
                destination: req.destination,
                cycles: req.cycles,
                witness_bytes: witness_bytes.len(),
                signed_at_unix: now_unix,
                variant: req.variant,
                sighash_mode: req.sighash_mode,
                witness_lock_hex: Some(witness_lock_hex),
                ctr: ctr_val,
                bump_count: 0,
                last_fee_shannons: req.fee_shannons,
                partial_inputs: req.partial_inputs,
                partial_output_shannons: req.partial_output_shannons,
                burn_synced_to_guard: false,
                prepared_tx_json: req.prepared_tx_json,
                signed_tx_bytes_hex: req.signed_tx_bytes_hex,
                lifecycle: BurnLifecycle::SignedFrozen,
                last_observed_status: None,
                confirmations: None,
                confirmed_at_unix: None,
                broadcast_completed: false,
            };

            // Local active-key burn: zeroize secret seed in RAM and atomically commit wiped entry + frozen tx/burn record before returning.
            entry.wipe_secret();
            entry.pending_backup_patch = None;
            entry.locked_intent = None;
            entry.burn_record = Some(record.clone());
            (witness_bytes, ctr_val, record)
        };

        let _ = ctr_opt;
        if let Err(e) = self.save_durable_with_meta_phase(path, meta) {
            if !e.replaced_target {
                // Pre-rename failure: disk untouched -> reload exact on-disk plaintext (lib.rs caller
                // may have already adjusted RAM guard binding/revision before calling sign).
                let reloaded = fs::read_to_string(path)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<EncryptedEnvelope>(&raw).ok())
                    .and_then(|env| env.open_with_key(&self.enc_key).ok());
                self.plaintext = reloaded.unwrap_or(pre_sign_plaintext);
            } else {
                // Post-rename failure: durability unconfirmed. Freeze IO for load/export and wipe
                // ALL RAM secret seeds so nothing can sign or expose witness until lock+unlock.
                self.io_uncertain = true;
                for entry in self
                    .plaintext
                    .entries_c
                    .iter_mut()
                    .chain(self.plaintext.entries_plus.iter_mut())
                {
                    entry.wipe_secret();
                    entry.pending_backup_patch = None;
                }
            }
            witness_lock_bytes.zeroize();
            if let Some(ref mut w) = burn_record.witness_lock_hex {
                w.zeroize();
            }
            return Err(e.message);
        }
        drop(pre_sign_plaintext);

        let signed_tx_bytes_hex = burn_record.signed_tx_bytes_hex.clone();
        let cycles = burn_record.cycles;
        Ok(SignVaultResult {
            witness_lock_hex: encode_0x(&witness_lock_bytes),
            inspection: dual_inspection.v1.clone(),
            dual_inspection,
            burn_record,
            signed_tx_bytes_hex,
            cycles,
        })
    }

    pub fn update_burn_receipt(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        index: u32,
        update: BurnReceiptUpdate,
    ) -> Result<BurnRecord, String> {
        self.update_burn_receipt_with_meta(path, variant, index, update, None)
    }

    pub fn update_burn_receipt_with_meta(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        index: u32,
        update: BurnReceiptUpdate,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<BurnRecord, String> {
        let now_unix = meta
            .as_ref()
            .map(|m| m.updated_at_unix)
            .unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            });
        let entry = self
            .entry_by_index_mut(variant, index)
            .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?;
        let record = entry
            .burn_record
            .as_mut()
            .ok_or_else(|| format!("vault #{index} ({variant:?}) has no burn record"))?;
        let archived = record.lifecycle == BurnLifecycle::GuardBurnArchived;

        if let Some(signed_hex) = update
            .signed_tx_bytes_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if archived {
                return Err("cannot replace signed transaction after guard_burn_archived".into());
            }
            if let Some(existing) = record.signed_tx_bytes_hex.as_deref()
                && existing != signed_hex
                && !update.increment_bump
            {
                return Err("frozen signed transaction bytes are immutable for All/Retry".into());
            }
            record.signed_tx_bytes_hex = Some(signed_hex.to_string());
        }

        if record.sighash_mode == SighashModeArg::All
            && !update.tx_hash.trim().is_empty()
            && update.tx_hash != record.tx_hash
        {
            return Err(
                "All mode tx_hash is bound to frozen unsigned transaction bytes and cannot be changed"
                    .into(),
            );
        }
        if record.lifecycle.is_confirmed_or_archived() {
            if !update.tx_hash.trim().is_empty() && update.tx_hash != record.tx_hash {
                return Err("cannot change tx_hash after confirmed_on_chain".into());
            }
        } else if !update.tx_hash.trim().is_empty() {
            record.tx_hash = update.tx_hash;
        }
        if update.cycles.is_some() {
            record.cycles = update.cycles;
        }
        if update.fee_shannons.is_some() {
            record.last_fee_shannons = update.fee_shannons;
        }
        if update.increment_bump && !archived {
            record.bump_count = record.bump_count.saturating_add(1);
        }
        if let Some(outcome) = update.broadcast_outcome.as_deref() {
            apply_broadcast_outcome(record, outcome, now_unix)?;
        } else if update.mark_broadcast_completed == Some(true) {
            apply_broadcast_outcome(record, "rpc_accepted", now_unix)?;
        } else if update.mark_broadcast_completed == Some(false) {
            record.broadcast_completed = record.lifecycle.is_confirmed_or_archived();
        }
        let updated = record.clone();
        self.save_durable_with_meta(path, meta)?;
        Ok(updated)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_tx_observation(
        &mut self,
        path: &Path,
        variant: VaultVariant,
        index: u32,
        observation: &str,
        confirmations: Option<u64>,
        now_unix: u64,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<BurnRecord, String> {
        let entry = self
            .entry_by_index_mut(variant, index)
            .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?;
        let record = entry
            .burn_record
            .as_mut()
            .ok_or_else(|| format!("vault #{index} ({variant:?}) has no burn record"))?;
        let before = record.clone();
        apply_tx_observation(record, observation, confirmations, now_unix);
        let updated = record.clone();
        if updated != before {
            self.save_durable_with_meta(path, meta)?;
        }
        Ok(updated)
    }

    pub fn change_passphrase(
        &mut self,
        path: &Path,
        current_passphrase: &str,
        new_passphrase: &str,
    ) -> Result<(), String> {
        self.change_passphrase_with_meta(path, current_passphrase, new_passphrase, None)
    }

    pub fn change_passphrase_with_meta(
        &mut self,
        path: &Path,
        current_passphrase: &str,
        new_passphrase: &str,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<(), String> {
        validate_new_passphrase(new_passphrase)?;
        self.verify_passphrase(current_passphrase)?;

        let new_kdf = KdfParams::new_random();
        let new_key = new_kdf.derive_key(new_passphrase)?;
        self.kdf = new_kdf;
        self.enc_key = new_key;
        for entry in self
            .plaintext
            .entries_c
            .iter_mut()
            .chain(self.plaintext.entries_plus.iter_mut())
        {
            entry.pending_backup_patch = None;
        }
        self.save_durable_with_meta(path, meta)
    }

    pub fn export_encrypted_backup(&self, path: &Path) -> Result<String, String> {
        if !path.exists() {
            self.save_durable(path)?;
        }
        fs::read_to_string(path).map_err(|e| format!("failed reading encrypted backup: {e}"))
    }

    /// Decrypts and authenticates a `.woov` backup envelope entirely in memory without
    /// touching the filesystem. Does NOT quarantine or save; callers decide fresh restore vs merge.
    pub fn decrypt_backup_in_memory(
        backup_json: &str,
        passphrase: &str,
    ) -> Result<(Self, Option<EnvelopeMetadata>), String> {
        let env: EncryptedEnvelope = serde_json::from_str(backup_json)
            .map_err(|e| format!("invalid .woov backup JSON: {e}"))?;
        let imported_meta = env.meta.clone();
        let kdf = env.kdf.clone();
        let (plaintext, enc_key) = env.open(passphrase)?;
        Ok((Self { plaintext, enc_key, kdf ,
                io_uncertain: false
            }, imported_meta))
    }

    /// Pure in-memory union of `imported` into `self` keyed by normalized `lock_args`.
    ///
    /// Conflict rules (fail-closed; never mutate `self` or touch disk):
    /// - Local burn_record / keyless entries NEVER receive an imported secret (no resurrection).
    /// - Local unburned secret keys always win over imported copies for the same lock_args.
    /// - If the backup holds an authenticated burn_record for a locally unburned vault, apply
    ///   that spend proof (wipe local secret, record burn) rather than keeping a stale key.
    /// - Same lock_args with mismatched variant / pk_root / pub_seed / two different sk_seeds
    ///   aborts the entire merge with Err before any disk write.
    /// - Newly merged lock_args are assigned fresh per-variant indices `max(index)+1` (never
    ///   colliding with local indices), drop cross-key `pending_backup_patch` (re-sealed lazily
    ///   under local key if needed), and ALL newly added secrets are forced into
    ///   `restored_from_backup = true` + `chain_unverified = true` quarantine.
    /// - Matching local entries keep their index, quarantine and chain-confirmation state so
    ///   repeated imports are idempotent and never reset completed confirmations.
    pub fn merge_from_backup(
        &self,
        imported: &UnlockedKeystore,
        new_entry_backup_confirmed: bool,
    ) -> Result<(Self, MergeSummary), String> {
        use std::collections::{BTreeMap, HashMap, HashSet};

        // Local ambiguity must fail closed: entry_by_index and lock_args lookups assume uniqueness.
        validate_plaintext_uniqueness(&self.plaintext)
            .map_err(|e| format!("local keystore has ambiguous entries: {e}"))?;

        let mut merged_plaintext = self.plaintext.clone();

        // Deterministic, order-independent grouping + fold of imported entries per lock_args.
        // Temporary groups hold secrets inside a Drop-zeroizing wrapper.
        struct WipeGroup(Vec<VaultEntry>);
        impl Drop for WipeGroup {
            fn drop(&mut self) {
                for e in &mut self.0 {
                    e.wipe_secret();
                }
            }
        }
        let mut groups: BTreeMap<String, WipeGroup> = BTreeMap::new();
        for entry in imported
            .plaintext
            .entries_c
            .iter()
            .chain(imported.plaintext.entries_plus.iter())
        {
            let key = normalized_lock_args_key(entry)?;
            let mut candidate = entry.clone();
            candidate.lock_args_hex = key.clone();
            groups.entry(key).or_insert_with(|| WipeGroup(Vec::new())).0.push(candidate);
        }

        // Folded entries live in a KeystorePlaintext (whose Drop wipes all secret seeds).
        let mut folded_plaintext = KeystorePlaintext {
            entries_c: Vec::new(),
            entries_plus: Vec::new(),
            guard_enabled: false,
            guard_revision: 0,
            bound_device_id: None,
            requires_explicit_backup_gate: false,
        };
        let mut imported_map: BTreeMap<String, (VaultVariant, usize)> = BTreeMap::new();
        for (key, group) in &groups {
            let folded = fold_imported_group(key, &group.0)?;
            let variant = folded.variant;
            match variant {
                VaultVariant::WotsC => {
                    let pos = folded_plaintext.entries_c.len();
                    folded_plaintext.entries_c.push(folded);
                    imported_map.insert(key.clone(), (variant, pos));
                }
                VaultVariant::WotsPlus => {
                    let pos = folded_plaintext.entries_plus.len();
                    folded_plaintext.entries_plus.push(folded);
                    imported_map.insert(key.clone(), (variant, pos));
                }
            }
        }

        let mut local_lookup: HashMap<String, (VaultVariant, usize)> = HashMap::new();
        for (idx, e) in merged_plaintext.entries_c.iter().enumerate() {
            local_lookup.insert(normalized_lock_args_key(e)?, (VaultVariant::WotsC, idx));
        }
        for (idx, e) in merged_plaintext.entries_plus.iter().enumerate() {
            local_lookup.insert(normalized_lock_args_key(e)?, (VaultVariant::WotsPlus, idx));
        }

        let mut used_c: HashSet<u32> = merged_plaintext.entries_c.iter().map(|e| e.index).collect();
        let mut used_plus: HashSet<u32> = merged_plaintext.entries_plus.iter().map(|e| e.index).collect();
        let mut next_c = next_unused_index(&used_c)?;
        let mut next_plus = next_unused_index(&used_plus)?;

        let mut added_count = 0usize;
        let mut already_present_count = 0usize;
        let mut burn_applied_count = 0usize;
        let mut changed = false;

        for (key, &(variant, fpos)) in &imported_map {
            let imp_entry = match variant {
                VaultVariant::WotsC => &folded_plaintext.entries_c[fpos],
                VaultVariant::WotsPlus => &folded_plaintext.entries_plus[fpos],
            };

            if let Some(&(local_variant, pos)) = local_lookup.get(key) {
                if local_variant != imp_entry.variant {
                    return Err(format!("lock_args {key} appears under conflicting vault variants"));
                }
                already_present_count += 1;
                let list = match local_variant {
                    VaultVariant::WotsC => &mut merged_plaintext.entries_c,
                    VaultVariant::WotsPlus => &mut merged_plaintext.entries_plus,
                };
                let local_entry = &mut list[pos];

                // Local already burned/keyless: NEVER modify local entry or burn_record and never
                // fail on imported metadata since local receives nothing at all.
                if local_entry.burn_record.is_some() || local_entry.sk_seed_hex.is_none() {
                    continue;
                }

                // Below: local entry is unburned with a live secret.
                if let Some(ref imp_rec) = imp_entry.burn_record {
                    let local_ph = is_placeholder_pubkey(local_entry);
                    let imp_ph = is_placeholder_pubkey(imp_entry);
                    if !local_ph && !imp_ph {
                        check_burn_pubkey_consistency(local_entry, imp_entry)?;
                    } else if local_ph && !imp_ph {
                        // Upgrade local placeholder public fields to real public fields (non-secret).
                        local_entry.pk_root_hex = imp_entry.pk_root_hex.clone();
                        local_entry.pub_seed_hex = imp_entry.pub_seed_hex.clone();
                        local_entry.randomizer_hex = imp_entry.randomizer_hex.clone();
                    }
                    apply_burn_to_entry(local_entry, imp_rec.clone());
                    burn_applied_count += 1;
                    changed = true;
                    continue;
                }

                if imp_entry.sk_seed_hex.is_none() {
                    continue; // public-only non-burn entry carries nothing to merge
                }
                check_entry_public_consistency(local_entry, imp_entry)?;
                if let (Some(imp_sk), Some(local_sk)) =
                    (imp_entry.sk_seed_hex.as_ref(), local_entry.sk_seed_hex.as_ref())
                    && imp_sk != local_sk
                {
                    return Err(format!(
                        "conflicting secret keys for existing vault lock_args {key}"
                    ));
                }
                match (&local_entry.locked_intent, &imp_entry.locked_intent) {
                    (Some(a), Some(b))
                        if normalize_hex_0x(&a.message_digest_hex)
                            != normalize_hex_0x(&b.message_digest_hex) =>
                    {
                        return Err(format!(
                            "conflicting locked sweep intents for vault lock_args {key}"
                        ));
                    }
                    (None, Some(b)) => {
                        local_entry.locked_intent = Some(b.clone());
                        changed = true;
                    }
                    _ => {}
                }
                // Local unburned secret wins; index/quarantine/confirmation/backup_confirmed untouched.
            } else {
                let mut new_entry = imp_entry.clone();
                new_entry.lock_args_hex = key.clone();
                match imp_entry.variant {
                    VaultVariant::WotsC => {
                        let new_index = allocate_index(&mut used_c, &mut next_c)?;
                        prepare_new_merged_entry(&mut new_entry, new_index, new_entry_backup_confirmed);
                        local_lookup.insert(key.clone(), (VaultVariant::WotsC, merged_plaintext.entries_c.len()));
                        merged_plaintext.entries_c.push(new_entry);
                    }
                    VaultVariant::WotsPlus => {
                        let new_index = allocate_index(&mut used_plus, &mut next_plus)?;
                        prepare_new_merged_entry(&mut new_entry, new_index, new_entry_backup_confirmed);
                        local_lookup.insert(key.clone(), (VaultVariant::WotsPlus, merged_plaintext.entries_plus.len()));
                        merged_plaintext.entries_plus.push(new_entry);
                    }
                }
                added_count += 1;
                changed = true;
            }
        }

        let local_only_unburned_preserved = self
            .plaintext
            .entries_c
            .iter()
            .chain(self.plaintext.entries_plus.iter())
            .filter(|e| e.sk_seed_hex.is_some() && e.burn_record.is_none())
            .filter(|e| {
                normalized_lock_args_key(e)
                    .map(|k| !imported_map.contains_key(&k))
                    .unwrap_or(false)
            })
            .count();

        // Inherits local `enc_key`, `kdf`, `guard_enabled`, `bound_device_id` and local passphrase.
        let merged_store = Self {
            plaintext: merged_plaintext,
            enc_key: self.enc_key.clone(),
            kdf: self.kdf.clone(),
                io_uncertain: false
            };
        Ok((
            merged_store,
            MergeSummary {
                added_count,
                already_present_count,
                local_only_unburned_preserved,
                burn_applied_count,
                changed,
            },
        ))
    }

    pub fn import_encrypted_backup(
        path: &Path,
        backup_json: &str,
        passphrase: &str,
    ) -> Result<Self, String> {
        let (store, _meta) = Self::import_encrypted_backup_with_meta(path, backup_json, passphrase)?;
        Ok(store)
    }

    /// Fresh-target restore helper: refuses to overwrite an existing keystore file.
    pub fn import_encrypted_backup_with_meta(
        path: &Path,
        backup_json: &str,
        passphrase: &str,
    ) -> Result<(Self, Option<EnvelopeMetadata>), String> {
        if path.exists() {
            return Err(
                "target keystore already exists; refusing to overwrite (use lock_args merge import)"
                    .into(),
            );
        }
        let (mut store, imported_meta) = Self::decrypt_backup_in_memory(backup_json, passphrase)?;
        validate_plaintext_uniqueness(&store.plaintext)?;
        // Fail-closed BEFORE the first durable write: a crash, process kill, or subsequent
        // Guard-state write failure must never leave an unquarantined restored keystore on disk.
        store.quarantine_restored_secrets_for_chain_check();
        let disk_meta = imported_meta.clone().unwrap_or_else(|| EnvelopeMetadata {
            revision: store.plaintext.guard_revision.max(1),
            updated_at_unix: store
                .plaintext
                .entries_c
                .iter()
                .chain(store.plaintext.entries_plus.iter())
                .map(|e| e.created_at_unix)
                .max()
                .unwrap_or(0),
            last_device_id: store.plaintext.bound_device_id.clone().unwrap_or_default(),
            last_device_name: String::new(),
            vault_count: store.total_vault_count(),
            guard_enabled: store.plaintext.guard_enabled,
        });
        store.save_durable_cas(path, Some(disk_meta), None).map_err(|e| e.message)?;
        Ok((store, imported_meta))
    }

    /// Marks every unburned secret-bearing entry as quarantined until verified against the chain.
    /// Returns the number of quarantined vaults.
    pub fn quarantine_restored_secrets_for_chain_check(&mut self) -> usize {
        let mut count = 0usize;
        for entry in self
            .plaintext
            .entries_c
            .iter_mut()
            .chain(self.plaintext.entries_plus.iter_mut())
        {
            if entry.sk_seed_hex.is_some() && entry.burn_record.is_none() {
                entry.restored_from_backup = true;
                entry.chain_unverified = true;
                entry.chain_verified_script_ids.clear();
                entry.chain_confirmed_script_ids.clear();
                count += 1;
            }
        }
        count
    }

    pub fn quarantined_secret_count(&self) -> usize {
        self.plaintext
            .entries_c
            .iter()
            .chain(self.plaintext.entries_plus.iter())
            .filter(|e| e.chain_unverified && e.sk_seed_hex.is_some() && e.burn_record.is_none())
            .count()
    }

    /// Applies chain observations produced by the RPC layer (`ckb.ts`) to restored secrets:
    /// - positive on-chain spend proof (`spend_tx_count > 0` with valid 32-byte spend tx hash):
    ///   wipes `sk_seed` and records a `burn_record` carrying that real spend tx hash;
    /// - online-verified unspent on a specific `script_id`: records that script in
    ///   `chain_verified_script_ids` but **keeps `chain_unverified` unchanged** — chain absence of
    ///   spend never auto-releases a restored key (unbroadcast prior signatures cannot be ruled
    ///   out by chain queries alone). Explicit confirmation via
    ///   `confirm_restored_vaults_chain_status` is required to clear `chain_unverified`;
    /// - offline / ambiguous / unbound: leaves quarantine and verified-script records untouched.
    pub fn apply_chain_safety_observations(
        &mut self,
        path: &Path,
        observations: &[VaultChainObservation],
        meta: Option<EnvelopeMetadata>,
    ) -> Result<ChainSafetyReport, String> {
        // Group per (lock_args, script_id) so each script is judged only by its own chain evidence.
        let mut by_lock_script: std::collections::HashMap<(String, String), Vec<&VaultChainObservation>> =
            std::collections::HashMap::new();
        for obs in observations {
            if obs.script_id.trim().is_empty() {
                continue; // unbound observations are ignored completely
            }
            by_lock_script
                .entry((
                    obs.lock_args_hex.trim().to_lowercase(),
                    obs.script_id.trim().to_string(),
                ))
                .or_default()
                .push(obs);
        }

        let mut wiped_on_chain_lock_args = Vec::new();
        let mut verified_active_count = 0usize;

        for entry in self
            .plaintext
            .entries_c
            .iter_mut()
            .chain(self.plaintext.entries_plus.iter_mut())
        {
            if !entry.restored_from_backup {
                continue; // never modify native local vaults
            }
            if entry.sk_seed_hex.is_none() || entry.burn_record.is_some() {
                entry.chain_unverified = false;
                continue;
            }
            let la_key = entry.lock_args_hex.trim().to_lowercase();

            let matching_groups: Vec<_> = by_lock_script
                .iter()
                .filter(|((la, _), _)| la == &la_key)
                .collect();
            if matching_groups.is_empty() {
                continue;
            }

            let mut any_wipe = false;
            let mut all_clean_for_at_least_one_script = false;
            for ((_, script_id), group) in &matching_groups {
                let verdicts: Vec<ChainSafetyVerdict> = group
                    .iter()
                    .map(|obs| evaluate_vault_chain_safety(entry, Some(obs)))
                    .collect();
                if verdicts.contains(&ChainSafetyVerdict::WipeSpentOnChain) {
                    any_wipe = true;
                    break;
                }
                if !verdicts.is_empty() && verdicts.iter().all(|v| *v == ChainSafetyVerdict::KeepActive) {
                    let sid = script_id.clone();
                    if !entry.chain_verified_script_ids.contains(&sid) {
                        entry.chain_verified_script_ids.push(sid);
                    }
                    all_clean_for_at_least_one_script = true;
                }
            }

            if any_wipe {
                // Find real spend tx hash from the wiping observation.
                let tx_hash = matching_groups
                    .iter()
                    .flat_map(|(_, group)| group.iter())
                    .filter(|obs| evaluate_vault_chain_safety(entry, Some(obs)) == ChainSafetyVerdict::WipeSpentOnChain)
                    .find_map(|obs| {
                        obs.first_spend_tx_hash
                            .as_deref()
                            .and_then(|h| decode_hex_32(h).ok())
                            .map(|b| encode_0x(&b))
                    });
                let Some(tx_hash) = tx_hash else {
                    continue; // defensive: WipeSpentOnChain requires a valid hash
                };
                entry.wipe_secret();
                entry.pending_backup_patch = None;
                entry.chain_unverified = false;
                entry.chain_verified_script_ids.clear();
                entry.chain_confirmed_script_ids.clear();
                entry.burn_record = Some(BurnRecord {
                    index: entry.index,
                    message_digest_hex: tx_hash.clone(),
                    tx_hash,
                    destination: String::new(),
                    cycles: None,
                    witness_bytes: match entry.variant {
                        VaultVariant::WotsC => 292,
                        VaultVariant::WotsPlus => 2176,
                    },
                    signed_at_unix: entry.created_at_unix,
                    variant: entry.variant,
                    sighash_mode: SighashModeArg::All,
                    witness_lock_hex: None,
                    ctr: None,
                    bump_count: 0,
                    last_fee_shannons: None,
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    burn_synced_to_guard: false,
                    prepared_tx_json: None,
                    signed_tx_bytes_hex: None,
                    lifecycle: BurnLifecycle::RpcAcceptedPending,
                    last_observed_status: Some("committed".into()),
                    confirmations: None,
                    confirmed_at_unix: None,
                    broadcast_completed: true,
                });
                wiped_on_chain_lock_args.push(entry.lock_args_hex.to_lowercase());
            } else if all_clean_for_at_least_one_script {
                verified_active_count += 1;
            }
        }

        let quarantined_count = self.quarantined_secret_count();
        self.save_durable_with_meta(path, meta)?;
        Ok(ChainSafetyReport {
            wiped_on_chain_lock_args,
            verified_active_count,
            quarantined_count,
        })
    }

    /// Explicitly confirms `(vault, script_id)` for restored vaults that ALREADY passed online
    /// unspent verification on that exact `script_id` (present in `chain_verified_script_ids`).
    /// Adds `script_id` to `chain_confirmed_script_ids` and persists. Confirming script A never
    /// adds script B; later online verification of B never auto-adds B to confirmed list.
    pub fn confirm_restored_vaults_chain_status(
        &mut self,
        path: &Path,
        lock_args_hexes: &[String],
        script_id: &str,
        meta: Option<EnvelopeMetadata>,
    ) -> Result<usize, String> {
        if script_id.trim().is_empty() {
            return Err("script_id must be non-empty to confirm restored chain status".into());
        }
        let target: std::collections::HashSet<String> = lock_args_hexes
            .iter()
            .map(|s| s.trim().to_lowercase())
            .collect();
        let sid = script_id.trim().to_string();
        let mut confirmed = 0usize;
        for entry in self
            .plaintext
            .entries_c
            .iter_mut()
            .chain(self.plaintext.entries_plus.iter_mut())
        {
            if !entry.restored_from_backup
                || entry.burn_record.is_some()
                || entry.sk_seed_hex.is_none()
            {
                continue;
            }
            if target.contains(&entry.lock_args_hex.trim().to_lowercase())
                && entry.chain_verified_script_ids.contains(&sid)
                && !entry.chain_confirmed_script_ids.contains(&sid)
            {
                entry.chain_confirmed_script_ids.push(sid.clone());
                confirmed += 1;
            }
            entry.chain_unverified = entry.chain_confirmed_script_ids.is_empty();
        }
        if confirmed > 0 {
            self.save_durable_with_meta(path, meta)?;
        }
        Ok(confirmed)
    }
}

fn alloc_noncolliding_index(list: &[VaultEntry], desired: u32) -> Result<u32, String> {
    if !list.iter().any(|e| e.index == desired) {
        return Ok(desired);
    }
    let mut next = list.iter().map(|e| e.index).max().unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| "vault index overflow while applying envelope components".to_string())?;
    while list.iter().any(|e| e.index == next) {
        next = next.checked_add(1).ok_or_else(|| "vault index overflow".to_string())?;
    }
    Ok(next)
}

/// Pure compatibility gate for duplicate burn records of the same transaction:
/// `tx_hash` and `sighash_mode` must match and non-empty destinations must not conflict.
fn check_burn_tx_compatible(a: &BurnRecord, b: &BurnRecord) -> Result<(), String> {
    let dest_conflict = !a.destination.trim().is_empty()
        && !b.destination.trim().is_empty()
        && a.destination != b.destination;
    if normalize_hex_0x(&a.tx_hash) != normalize_hex_0x(&b.tx_hash)
        || a.sighash_mode != b.sighash_mode
        || dest_conflict
    {
        return Err("conflicting burn transaction metadata for same lock_args".to_string());
    }
    Ok(())
}

/// Completeness-first representative key over ORIGINAL fields (mutable progress flags excluded).
fn burn_rep_key(r: &BurnRecord) -> (bool, bool, bool, u64, String) {
    (
        r.witness_lock_hex.is_none(),
        r.prepared_tx_json.is_none(),
        r.last_fee_shannons.is_none(),
        r.signed_at_unix,
        serde_json::to_string(r).unwrap_or_default(),
    )
}

/// Same-tx merge of an already-present BASE burn_record with an independently validated EXTERNAL
/// receipt: BASE desktop record is authoritative and keeps ALL its fields; external receipt only
/// fills missing fields (witness/prepared/destination) and ORs factual progress flags (broadcast, sync).
fn merge_base_with_external_burn(
    mut base: BurnRecord,
    ext: BurnRecord,
) -> Result<BurnRecord, String> {
    check_burn_tx_compatible(&base, &ext)?;
    base.broadcast_completed |= ext.broadcast_completed;
    base.burn_synced_to_guard |= ext.burn_synced_to_guard;
    if base.destination.trim().is_empty() && !ext.destination.trim().is_empty() {
        base.destination = ext.destination;
    }
    if base.witness_lock_hex.is_none() && ext.witness_lock_hex.is_some() {
        base.witness_lock_hex = ext.witness_lock_hex;
    }
    if base.prepared_tx_json.is_none() && ext.prepared_tx_json.is_some() {
        base.prepared_tx_json = ext.prepared_tx_json;
    }
    Ok(base)
}

fn fold_external_burn_records(records: &[BurnRecord]) -> Result<BurnRecord, String> {
    let first = records.first().ok_or_else(|| "empty burn record set".to_string())?;
    // Independent accumulator for the single known non-empty destination (never depends on best_rec).
    let mut known_dest: Option<String> = None;
    let mut best_rec: Option<&BurnRecord> = None;
    let mut any_broadcast = false;
    for r in records {
        check_burn_tx_compatible(first, r)?;
        if !r.destination.trim().is_empty() {
            if let Some(ref d) = known_dest {
                if d != &r.destination {
                    return Err("conflicting burn transaction metadata for same lock_args destination".into());
                }
            } else {
                known_dest = Some(r.destination.clone());
            }
        }
        any_broadcast |= r.broadcast_completed;
        if best_rec.is_none_or(|b| burn_rep_key(r) < burn_rep_key(b)) {
            best_rec = Some(r);
        }
    }
    let mut best_rec = best_rec.unwrap().clone();
    best_rec.broadcast_completed = any_broadcast;
    best_rec.destination = known_dest.unwrap_or_default();
    Ok(best_rec)
}

fn normalize_hex_0x(s: &str) -> String {
    let trimmed = s.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    format!("0x{}", clean.to_ascii_lowercase())
}

fn normalized_lock_args_key(entry: &VaultEntry) -> Result<String, String> {
    let key = normalize_hex_0x(&entry.lock_args_hex);
    let clean = &key[2..];
    if clean.is_empty() || hex::decode(clean).is_err() {
        return Err(format!("invalid lock_args hex on vault #{}", entry.index));
    }
    Ok(key)
}

fn check_entry_public_consistency(a: &VaultEntry, b: &VaultEntry) -> Result<(), String> {
    let r_a = a.randomizer_hex.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let r_b = b.randomizer_hex.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let r_match = if a.variant == VaultVariant::WotsC { r_a == r_b } else { true };
    if a.variant != b.variant
        || !r_match
        || normalize_hex_0x(&a.pk_root_hex) != normalize_hex_0x(&b.pk_root_hex)
        || normalize_hex_0x(&a.pub_seed_hex) != normalize_hex_0x(&b.pub_seed_hex)
    {
        return Err(format!(
            "inconsistent vault metadata for duplicate lock_args {} (vault #{})",
            a.lock_args_hex, a.index
        ));
    }
    Ok(())
}

fn is_placeholder_pubkey(entry: &VaultEntry) -> bool {
    let la = normalize_hex_0x(&entry.lock_args_hex);
    let byte_len = match entry.variant {
        VaultVariant::WotsC => 16,
        VaultVariant::WotsPlus => 32,
    };
    let pk_ph = normalize_hex_0x(&deterministic_public_placeholder(b"woov-burn-v2-pkroot", &la, byte_len));
    let ps_ph = normalize_hex_0x(&deterministic_public_placeholder(b"woov-burn-v2-pubseed", &la, byte_len));
    normalize_hex_0x(&entry.pk_root_hex) == pk_ph || normalize_hex_0x(&entry.pub_seed_hex) == ps_ph
}

fn check_burn_pubkey_consistency(a: &VaultEntry, b: &VaultEntry) -> Result<(), String> {
    let r_a = a.randomizer_hex.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let r_b = b.randomizer_hex.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let r_match = if a.variant == VaultVariant::WotsC { r_a == r_b } else { true };
    if a.variant != b.variant
        || !r_match
        || normalize_hex_0x(&a.pk_root_hex) != normalize_hex_0x(&b.pk_root_hex)
        || normalize_hex_0x(&a.pub_seed_hex) != normalize_hex_0x(&b.pub_seed_hex)
    {
        return Err(format!("conflicting burn public parameters for lock_args {}", a.lock_args_hex));
    }
    Ok(())
}

fn apply_burn_to_entry(entry: &mut VaultEntry, mut rec: BurnRecord) {
    let idx = entry.index;
    entry.wipe_secret();
    entry.pending_backup_patch = None;
    entry.locked_intent = None;
    rec.index = idx;
    // Never inherit another machine's "synced to Mobile Guard" acknowledgement: THIS device's
    // paired phone has not archived this burn proof yet.
    rec.burn_synced_to_guard = false;
    entry.burn_record = Some(rec);
    entry.chain_unverified = false;
    entry.chain_verified_script_ids.clear();
    entry.chain_confirmed_script_ids.clear();
}

fn validate_plaintext_uniqueness(pt: &KeystorePlaintext) -> Result<(), String> {
    use std::collections::HashSet;
    // lock_args identity is global across the whole keystore; index uniqueness is per variant list
    // (matching entry_by_index and create_next_vault conventions).
    let mut seen_lock = HashSet::new();
    for (list, expected_variant) in [
        (&pt.entries_c, VaultVariant::WotsC),
        (&pt.entries_plus, VaultVariant::WotsPlus),
    ] {
        let mut seen_idx = HashSet::new();
        for e in list {
            if e.variant != expected_variant {
                return Err(format!("vault #{} variant mismatch in keystore list", e.index));
            }
            if !seen_idx.insert(e.index) {
                return Err(format!("duplicate vault index {} in variant list", e.index));
            }
            let key = normalized_lock_args_key(e)?;
            if !seen_lock.insert(key) {
                return Err(format!("duplicate lock_args entry on vault #{}", e.index));
            }
        }
    }
    Ok(())
}

/// Order-independent deterministic fold of duplicate `lock_args` entries inside one backup.
/// - All secret-bearing copies must agree on `sk_seed` and public parameters (checked BEFORE any
///   burn discards a seed — a burned copy never masks two conflicting live seeds).
/// - If ANY copy carries an authenticated burn_record, folded entry is burned (secret wiped),
///   prefers real public params from a secret-bearing copy over tombstone placeholders, and
///   deterministically picks the burn record (lowest tx_hash / signed_at).
fn fold_imported_group(key: &str, group: &[VaultEntry]) -> Result<VaultEntry, String> {
    let variant = group[0].variant;
    for e in group {
        if e.variant != variant {
            return Err(format!("lock_args {key} appears under conflicting vault variants"));
        }
        if let Some(rec) = e.burn_record.as_ref()
            && (rec.variant != e.variant || rec.index != e.index)
        {
            return Err(format!("burn_record metadata/index mismatch on vault lock_args {key}"));
        }
    }

    // Non-placeholder burn/public copies must also agree on real public params.
    let non_placeholder: Vec<&VaultEntry> = group.iter().filter(|e| !is_placeholder_pubkey(e)).collect();
    for e in non_placeholder.iter().skip(1) {
        check_burn_pubkey_consistency(non_placeholder[0], e)?;
    }
    let secret_entries: Vec<&VaultEntry> = group.iter().filter(|e| e.sk_seed_hex.is_some()).collect();
    if let Some(first) = secret_entries.first() {
        for e in secret_entries.iter().skip(1) {
            if e.sk_seed_hex != first.sk_seed_hex {
                return Err(format!(
                    "conflicting secret keys inside imported backup for lock_args {key}"
                ));
            }
            check_entry_public_consistency(first, e)?;
        }
    }

    let burn_records: Vec<BurnRecord> = group
        .iter()
        .filter_map(|e| e.burn_record.clone())
        .collect();
    if !burn_records.is_empty() {
        let mut chosen = fold_external_burn_records(&burn_records)
            .map_err(|e| format!("{e} (lock_args {key})"))?;
        chosen.burn_synced_to_guard = false;
        // Prefer public fields from a real secret-bearing or non-placeholder entry.
        let mut base = secret_entries
            .first()
            .or_else(|| non_placeholder.first())
            .map(|e| (*e).clone())
            .unwrap_or_else(|| group[0].clone());
        base.lock_args_hex = key.to_string();
        apply_burn_to_entry(&mut base, chosen);
        base.backup_confirmed = true;
        return Ok(base);
    }

    // Non-burn fold: all copies in group carry real public params — must all agree.
    for e in group.iter().skip(1) {
        check_entry_public_consistency(&group[0], e)?;
    }
    let mut base = secret_entries
        .first()
        .map(|e| (*e).clone())
        .unwrap_or_else(|| group[0].clone());
    let mut chosen_intent: Option<LockedSweepIntent> = None;
    for e in group {
        if let Some(ref intent) = e.locked_intent {
            if let Some(ref prev) = chosen_intent {
                if normalize_hex_0x(&prev.message_digest_hex)
                    != normalize_hex_0x(&intent.message_digest_hex)
                {
                    return Err(format!(
                        "conflicting locked sweep intents for vault lock_args {key}"
                    ));
                }
            } else {
                chosen_intent = Some(intent.clone());
            }
        }
    }
    base.locked_intent = chosen_intent;
    base.lock_args_hex = key.to_string();
    base.backup_confirmed = group.iter().all(|e| e.backup_confirmed);
    Ok(base)
}

fn prepare_new_merged_entry(new_entry: &mut VaultEntry, new_index: u32, new_secret_backup_confirmed: bool) {
    new_entry.index = new_index;
    // Imported pending patch was sealed under backup's enc_key and old index — drop it; local
    // `get_or_create_backup_patch` lazily seals a fresh patch under local key and new index.
    new_entry.pending_backup_patch = None;
    if new_entry.burn_record.is_some() {
        if let Some(rec) = new_entry.burn_record.take() {
            apply_burn_to_entry(new_entry, rec);
        }
        new_entry.restored_from_backup = false;
        new_entry.backup_confirmed = true;
    } else if new_entry.sk_seed_hex.is_some() {
        // Every newly merged secret MUST pass chain verification before signing — even if it was
        // already confirmed or unquarantined in the source backup.
        new_entry.restored_from_backup = true;
        new_entry.chain_unverified = true;
        new_entry.chain_verified_script_ids.clear();
        new_entry.chain_confirmed_script_ids.clear();
        // Shadow-backup confirmation follows LOCAL Guard policy (unpaired: true, paired: false),
        // never the source machine's acknowledgement.
        new_entry.backup_confirmed = new_secret_backup_confirmed;
    } else {
        new_entry.chain_unverified = false;
        new_entry.restored_from_backup = false;
        new_entry.chain_verified_script_ids.clear();
        new_entry.chain_confirmed_script_ids.clear();
    }
}

fn next_unused_index(used: &std::collections::HashSet<u32>) -> Result<u32, String> {
    let mut candidate = match used.iter().copied().max() {
        Some(m) => m
            .checked_add(1)
            .ok_or_else(|| "vault index overflow during merge".to_string())?,
        None => 0,
    };
    while used.contains(&candidate) {
        candidate = candidate
            .checked_add(1)
            .ok_or_else(|| "vault index overflow during merge".to_string())?;
    }
    Ok(candidate)
}

fn allocate_index(
    used: &mut std::collections::HashSet<u32>,
    next: &mut u32,
) -> Result<u32, String> {
    while used.contains(next) {
        *next = next
            .checked_add(1)
            .ok_or_else(|| "vault index overflow during merge".to_string())?;
    }
    let out = *next;
    used.insert(out);
    *next = next
        .checked_add(1)
        .ok_or_else(|| "vault index overflow during merge".to_string())?;
    Ok(out)
}

fn write_and_verify_pre_import_snapshot(
    raw_disk_bytes: &[u8],
    local: &UnlockedKeystore,
    keystore_path: &Path,
    now_unix: u64,
) -> Result<std::path::PathBuf, String> {
    let parent = keystore_path.parent().unwrap_or_else(|| Path::new("."));
    let backups_dir = parent.join("backups");
    let backups_existed = backups_dir.exists();
    fs::create_dir_all(&backups_dir)
        .map_err(|e| format!("failed creating backups dir: {e}"))?;
    #[cfg(unix)]
    if !backups_existed {
        // Persist newly created `backups/` directory entry in its parent BEFORE relying on it.
        let parent_dir = fs::File::open(parent)
            .map_err(|e| format!("failed opening parent dir for snapshot dir fsync: {e}"))?;
        parent_dir.sync_all()
            .map_err(|e| format!("failed fsyncing parent dir after creating backups/: {e}"))?;
    }
    let mut rand_bytes = [0u8; 4];
    OsRng.fill_bytes(&mut rand_bytes);
    let snap_path = backups_dir.join(format!(
        "keystore-pre-import-{now_unix}-{}.enc",
        hex::encode(rand_bytes)
    ));

    // Persist the EXACT pre-import keystore.enc bytes (durable via .tmp + file fsync + rename + dir fsync).
    write_atomic_secure(&snap_path, raw_disk_bytes)
        .map_err(|e| format!("pre-import snapshot write/durability failed (keystore untouched): {e}"))?;

    // Verify byte-identical read-back AND that every local secret key decrypts under local enc_key.
    let read_back = fs::read(&snap_path)
        .map_err(|e| format!("failed reading back pre-import snapshot: {e}"))?;
    if read_back != raw_disk_bytes {
        return Err("pre-import snapshot byte verification failed after write".into());
    }
    let snap_env: EncryptedEnvelope = serde_json::from_slice(&read_back)
        .map_err(|e| format!("pre-import snapshot envelope parse failed: {e}"))?;
    let snap_pt = snap_env
        .open_with_key(&local.enc_key)
        .map_err(|e| format!("pre-import snapshot decrypt verification failed: {e}"))?;
    for entry in local
        .plaintext
        .entries_c
        .iter()
        .chain(local.plaintext.entries_plus.iter())
    {
        if let Some(ref local_sk) = entry.sk_seed_hex {
            let key = normalize_hex_0x(&entry.lock_args_hex);
            let found = snap_pt
                .entries_c
                .iter()
                .chain(snap_pt.entries_plus.iter())
                .find(|e| normalize_hex_0x(&e.lock_args_hex) == key)
                .and_then(|e| e.sk_seed_hex.as_deref());
            if found != Some(local_sk.as_str()) {
                return Err(format!(
                    "pre-import snapshot missing local secret for vault #{}",
                    entry.index
                ));
            }
        }
    }
    Ok(snap_path)
}

/// Complete transactional import used by the Tauri `import_encrypted_backup` command (so tests
/// exercise the exact production code path, not a parallel implementation).
///
/// Modes:
/// - Fresh restore ONLY when `keystore_path` does NOT exist AND `ks_slot` is `None` (an unlocked
///   session whose file vanished is NEVER treated as a fresh restore). CAS-creates keystore.
/// - Merge by `lock_args` whenever `keystore_path` exists — never overwrites local-only secrets.
///
/// Ordering & recovery contract:
/// 1. Decrypt backup in memory first -> wrong backup passphrase fails with zero side effects.
/// 2. Read exact local disk bytes once and decrypt local keystore from THOSE bytes (using RAM key
///    if already unlocked — also requiring RAM plaintext == disk plaintext so stale RAM sessions
///    never overwrite newer disk state — or local_passphrase if locked).
/// 3. Run normal `reconcile_with_unlocked_keystore` before publishing session or writing keystore
///    (fail-closed into `needs_handover` when device.json/binding is missing or mismatched).
/// 4. Merge purely in memory; validate uniqueness/consistency.
/// 5. For changed merges: write + verify exact pre-import snapshot -> persist device.json with
///    invalidated pending PAIR/handover sessions BEFORE replacing keystore -> CAS-commit keystore
///    (fails if disk bytes changed concurrently). Any pre-keystore failure leaves original keystore
///    untouched; post-rename write errors converge inside the atomic write helper. No-op merges also
///    persist cleared pending sessions and never rewrite keystore bytes.
pub fn import_backup_transactional(
    keystore_path: &Path,
    device_state_path: &Path,
    ks_slot: &mut Option<UnlockedKeystore>,
    guard_st: &mut DeviceGuardState,
    backup_json: &str,
    passphrase: &str,
    local_passphrase: Option<&str>,
) -> Result<ImportBackupResult, String> {
    let now_unix = now_unix_secs();
    let keystore_path_str = keystore_path.display().to_string();

    if !keystore_path.exists() {
        if ks_slot.is_some() {
            return Err(
                "an unlocked session exists in memory but keystore file is missing on disk; refusing fresh restore overwrite"
                    .into(),
            );
        }
        let (mut store, imported_meta) = UnlockedKeystore::decrypt_backup_in_memory(backup_json, passphrase)?;
        validate_plaintext_uniqueness(&store.plaintext)?;
        store.quarantine_restored_secrets_for_chain_check();
        let mut next_guard = guard_st.clone();
        next_guard.apply_imported_backup_state(&store, imported_meta.as_ref(), now_unix);
        let meta = next_guard.build_envelope_meta(store.total_vault_count(), now_unix);
        if meta.guard_enabled {
            store.set_guard_binding(
                true,
                meta.revision,
                store.bound_device_id().map(ToString::to_string),
            );
        }
        let added_count = store.total_vault_count();
        let quarantined_count = store.quarantined_secret_count();
        // Atomic CAS create: fails if another process created keystore.enc meanwhile.
        store.save_durable_cas(keystore_path, Some(meta), None).map_err(|e| e.message)?;
        let device_save = next_guard.save(device_state_path);
        *guard_st = next_guard;
        *ks_slot = Some(store);
        if let Err(e) = device_save {
            return Err(format!(
                "keystore restored durably and session unlocked in memory, but writing device guard state failed; retry import to finish syncing device state: {e}"
            ));
        }
        return Ok(ImportBackupResult {
            initialized: true,
            unlocked: true,
            keystore_path: keystore_path_str,
            mode: "restored".to_string(),
            added_count,
            already_present_count: 0,
            local_only_unburned_preserved: 0,
            burn_applied_count: 0,
            quarantined_count,
            pre_import_backup_path: None,
        });
    }

    // Merge path: verify backup password BEFORE local unlock/reconcile side effects.
    let (imported_store, _imported_meta) =
        UnlockedKeystore::decrypt_backup_in_memory(backup_json, passphrase)?;
    let expected_disk_bytes = fs::read(keystore_path)
        .map_err(|e| format!("failed reading local keystore for merge: {e}"))?;

    // Decrypt local keystore from the exact `expected_disk_bytes` read above.
    let local_env: EncryptedEnvelope = serde_json::from_slice(&expected_disk_bytes)
        .map_err(|e| format!("invalid local keystore envelope on disk: {e}"))?;
    let local_env_meta = local_env.meta.clone();
    let local_from_disk = if let Some(ram) = ks_slot.as_ref() {
        if local_env.kdf.salt_b64.trim() != ram.kdf.salt_b64.trim() {
            return Err(
                "local keystore KDF salt on disk differs from unlocked session; lock and unlock before importing"
                    .into(),
            );
        }
        let disk_pt = local_env.open_with_key(&ram.enc_key)?;
        let disk_ser = Zeroizing::new(serde_json::to_vec(&disk_pt)
            .map_err(|e| format!("failed serializing disk keystore plaintext: {e}"))?);
        let ram_ser = Zeroizing::new(serde_json::to_vec(&ram.plaintext)
            .map_err(|e| format!("failed serializing RAM keystore plaintext: {e}"))?);
        if *disk_ser != *ram_ser {
            return Err(
                "local keystore on disk differs from unlocked session in memory (possibly modified by another process); lock and unlock before importing"
                    .into(),
            );
        }
        UnlockedKeystore {
            plaintext: disk_pt,
            enc_key: ram.enc_key.clone(),
            kdf: local_env.kdf.clone(),
                io_uncertain: false
            }
    } else {
        let pass = local_passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
            "current local keystore passphrase is required to merge into a locked local keystore"
                .to_string()
        })?;
        let (disk_pt, key) = local_env.open(pass)?;
        UnlockedKeystore {
            plaintext: disk_pt,
            enc_key: key,
            kdf: local_env.kdf.clone(),
                io_uncertain: false
            }
    };

    // Same Guard binding verification as normal unlock_keystore (fail-closed needs_handover).
    guard_st.reconcile_with_unlocked_keystore(
        device_state_path,
        &local_from_disk,
        local_env_meta.as_ref(),
        now_unix,
    )?;

    let local_guard_bound = local_from_disk.guard_enabled()
        || guard_st.paired
        || guard_st.needs_handover
        || guard_st.needs_resync
        || guard_st.recovery_pending;
    let local_backup_confirmed = !local_guard_bound;
    let (mut merged_store, summary) =
        local_from_disk.merge_from_backup(&imported_store, local_backup_confirmed)?;
    validate_plaintext_uniqueness(&merged_store.plaintext)?;

    // Always cancel pending PAIR/handover QR sessions on merge and persist device.json BEFORE any
    // keystore replacement: a crash or kill at any later point can never pair with a pre-merge digest.
    let mut next_guard = guard_st.clone();
    next_guard.clear_pending_sessions();
    next_guard.updated_at_unix = now_unix;

    if summary.changed {
        let next_rev = guard_st.revision.max(local_from_disk.guard_revision()).saturating_add(1);
        next_guard.revision = next_rev;
        merged_store.plaintext.guard_revision = next_rev;
        let mut meta = guard_st.build_envelope_meta(merged_store.total_vault_count(), now_unix);
        meta.revision = next_rev;
        meta.guard_enabled = meta.guard_enabled || merged_store.guard_enabled();
        meta.vault_count = merged_store.total_vault_count();

        // 1. Non-destructive verified pre-import snapshot (exact pre-merge keystore.enc bytes).
        let snap_path = write_and_verify_pre_import_snapshot(
            &expected_disk_bytes,
            &local_from_disk,
            keystore_path,
            now_unix,
        )?;

        // 2. Persist invalidated PAIR sessions + next revision to device.json BEFORE replacing keystore.
        if let Err(e) = next_guard.save(device_state_path) {
            return Err(format!(
                "aborted before touching local keystore: failed persisting invalidated pairing state: {e}"
            ));
        }

        // 3. Atomic CAS commit of keystore (aborts if another process changed disk bytes meanwhile).
        //    device.json (with cleared pending sessions) is already durable before this point.
        if let Err(e) = merged_store.save_durable_cas(keystore_path, Some(meta), Some(&expected_disk_bytes)) {
            *guard_st = next_guard;
            if e.replaced_target {
                // Target was renamed but durability (dir fsync) is unconfirmed: NEVER keep stale RAM
                // session or claim success. Lock session (Drop wipes plaintext + Zeroizing key) so
                // user re-unlocks against actual on-disk state.
                *ks_slot = None;
                return Err(format!(
                    "merged keystore replaced on disk but directory sync failed; session locked for safe reload — unlock with local passphrase to load verified disk state: {}",
                    e.message
                ));
            }
            return Err(e.message);
        }

        if let Err(e) = fsync_parent_dir_hard(keystore_path) {
            *guard_st = next_guard;
            *ks_slot = None;
            return Err(format!("keystore merged but final directory sync gate failed; session locked: {e}"));
        }
        let quarantined_count = merged_store.quarantined_secret_count();
        *guard_st = next_guard;
        *ks_slot = Some(merged_store);
        return Ok(ImportBackupResult {
            initialized: true,
            unlocked: true,
            keystore_path: keystore_path_str,
            mode: "merged".to_string(),
            added_count: summary.added_count,
            already_present_count: summary.already_present_count,
            local_only_unburned_preserved: summary.local_only_unburned_preserved,
            burn_applied_count: summary.burn_applied_count,
            quarantined_count,
            pre_import_backup_path: Some(snap_path.display().to_string()),
        });
    }

    // No vault/burn changes: keystore file is left byte-identical, but still persist next_guard so
    // pending sessions are cleared and device.json catches up to keystore revision on retry.
    next_guard.revision = next_guard.revision.max(merged_store.guard_revision());
    let device_save = next_guard.save(device_state_path);
    fsync_parent_dir_hard(keystore_path)?;
    let quarantined_count = merged_store.quarantined_secret_count();
    *guard_st = next_guard;
    *ks_slot = Some(merged_store);
    if let Err(e) = device_save {
        return Err(format!(
            "keystore unchanged and session unlocked in memory, but updating device guard state failed; retry import: {e}"
        ));
    }

    Ok(ImportBackupResult {
        initialized: true,
        unlocked: true,
        keystore_path: keystore_path_str,
        mode: "merged".to_string(),
        added_count: 0,
        already_present_count: summary.already_present_count,
        local_only_unburned_preserved: summary.local_only_unburned_preserved,
        burn_applied_count: 0,
        quarantined_count,
        pre_import_backup_path: None,
    })
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainSafetyVerdict {
    KeepActive,
    WipeSpentOnChain,
    KeepQuarantinedOffline,
}

/// Pure decision function for anti-resurrection chain verification of a vault entry.
pub fn evaluate_vault_chain_safety(
    entry: &VaultEntry,
    obs: Option<&VaultChainObservation>,
) -> ChainSafetyVerdict {
    if entry.sk_seed_hex.is_none() || entry.burn_record.is_some() {
        return ChainSafetyVerdict::KeepActive;
    }
    let Some(obs) = obs else {
        return ChainSafetyVerdict::KeepQuarantinedOffline;
    };
    if !obs.chain_checked || obs.script_id.trim().is_empty() {
        return ChainSafetyVerdict::KeepQuarantinedOffline;
    }
    if obs.spend_tx_count > 0 {
        return match obs.first_spend_tx_hash.as_deref().and_then(|h| decode_hex_32(h).ok()) {
            Some(_) => ChainSafetyVerdict::WipeSpentOnChain,
            None => ChainSafetyVerdict::KeepQuarantinedOffline,
        };
    }
    if obs.live_cell_count == 0 && obs.history_tx_count > 0 {
        return ChainSafetyVerdict::KeepQuarantinedOffline;
    }
    ChainSafetyVerdict::KeepActive
}

#[cfg(test)]
mod tests {
    fn confirm_for_test(ks: &mut UnlockedKeystore, path: &std::path::Path, variant: VaultVariant, index: u32) {
        ks.record_tx_observation(path, variant, index, "committed", Some(6), 1_800_000_000, None).unwrap();
    }
    use super::*;
    use crate::vault::SighashModeArg;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_keystore_path(name: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("woov_keystore_test_{name}_{nonce}.enc"))
    }

    #[test]
    fn test_create_unlock_wrong_passphrase_rejected() {
        let path = temp_keystore_path("unlock");
        let _ks = UnlockedKeystore::create_new(&path, "correct-horse-99", 1_700_000_000)
            .expect("create keystore");

        assert!(UnlockedKeystore::unlock(&path, "wrong-passphrase").is_err());

        let unlocked = UnlockedKeystore::unlock(&path, "correct-horse-99").expect("valid unlock");
        let snap = unlocked.snapshot(VaultVariant::WotsC);
        assert_eq!(snap.vaults.len(), 1);
        assert!(snap.vaults[0].has_secret_key);
        assert_eq!(snap.active_secret_count, 1);
        assert_eq!(snap.burned_key_count, 0);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_true_cryptographic_burn_erases_sk_seed_on_disk_and_blocks_double_sign() {
        let path = temp_keystore_path("true_burn");
        let mut ks = UnlockedKeystore::create_new(&path, "quantum-pass-123", 1_700_000_000)
            .expect("create keystore");

        let msg1 = encode_0x(&[0xaa; 32]);
        let msg2 = encode_0x(&[0xbb; 32]);

        let res = ks
            .sign_once_and_burn(
                &path,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::Partial,
                    index: 0,
                    msg_hex: msg1,
                    tx_hash: "0xdeadbeef".into(),
                    destination: "ckt1dest".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: Some("10000000000".into()),
                    fee_shannons: Some(2000),
                    prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                1_700_000_010,
            )
            .expect("first sign succeeds");
        assert_eq!(res.burn_record.witness_bytes, 293);

        // Secret key MUST be erased in memory immediately after burn.
        let snap_mem = ks.snapshot(VaultVariant::WotsC);
        assert!(!snap_mem.vaults[0].has_secret_key);
        assert_eq!(snap_mem.active_secret_count, 0);
        assert_eq!(snap_mem.burned_key_count, 1);

        // Reloading from disk must ALSO prove sk_seed is absent from encrypted storage!
        let reloaded = UnlockedKeystore::unlock(&path, "quantum-pass-123").expect("re-unlock");
        assert!(reloaded.entries_for(VaultVariant::WotsC)[0].sk_seed_hex.is_none());
        assert!(!reloaded.snapshot(VaultVariant::WotsC).vaults[0].has_secret_key);

        // Public chain inspection still works cleanly even with erased secret key.
        let dual = reloaded
            .inspect_entry_dual(VaultVariant::WotsC, 0, &[0xcc; 32], true)
            .expect("public inspect works after burn");
        assert_eq!(dual.v2.constant_sum, 2040);

        // Double signing MUST fail.
        assert!(
            ks.sign_once_and_burn(
                &path,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::All,
                    index: 0,
                    msg_hex: msg2,
                    tx_hash: "0xcafe".into(),
                    destination: "ckt1dest".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: None,
                    prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                1_700_000_020,
            )
            .is_err()
        );

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_encrypted_backup_export_import_and_passphrase_change() {
        let path_a = temp_keystore_path("backup_a");
        let path_b = temp_keystore_path("backup_b");

        let mut ks_a = UnlockedKeystore::create_new(&path_a, "old-passphrase-1", 1_700_000_000)
            .expect("create a");
        ks_a.create_next_vault(&path_a, VaultVariant::WotsC, 1_700_000_005)
            .expect("create vault 1");
        let lock_args_1 = ks_a.snapshot(VaultVariant::WotsC).vaults[1]
            .lock_args_hex
            .clone();

        ks_a.change_passphrase(&path_a, "old-passphrase-1", "new-passphrase-2")
            .expect("change passphrase");
        assert!(UnlockedKeystore::unlock(&path_a, "old-passphrase-1").is_err());

        let backup_json = ks_a.export_encrypted_backup(&path_a).expect("export backup");
        assert!(!backup_json.contains("skSeedHex"));

        assert!(UnlockedKeystore::import_encrypted_backup(&path_b, &backup_json, "old-passphrase-1").is_err());
        let ks_b = UnlockedKeystore::import_encrypted_backup(&path_b, &backup_json, "new-passphrase-2")
            .expect("import backup");
        assert_eq!(ks_b.snapshot(VaultVariant::WotsC).vaults.len(), 2);
        assert_eq!(
            ks_b.snapshot(VaultVariant::WotsC).vaults[1].lock_args_hex,
            lock_args_1
        );

        let _ = fs::remove_file(&path_a);
        let _ = fs::remove_file(&path_b);
    }

    #[test]
    fn test_mobile_guard_full_lifecycle_pair_backup_approve_burn_handover_and_recovery() {
        use crate::guard::{
            DeviceGuardState, GuardBackupPayload, GuardHandoverPayload, GuardPairPayload,
            compute_guard_code6, decode_guard_uri,
        };

        let path_a = temp_keystore_path("guard_a");
        let dev_a_path = path_a.with_file_name(format!("{}_device.json", path_a.file_name().unwrap().to_str().unwrap()));
        let path_b = temp_keystore_path("guard_b");
        let dev_b_path = path_b.with_file_name(format!("{}_device.json", path_b.file_name().unwrap().to_str().unwrap()));

        // 1. Create fresh keystore on PC-A & init device state.
        let mut ks_a = UnlockedKeystore::create_new(&path_a, "guard-pass-2026", 1_700_000_000)
            .expect("create ks_a");
        let mut guard_a =
            DeviceGuardState::load_or_init(&dev_a_path, 1_700_000_000).expect("init guard_a");

        // 2. PAIR flow: PAIR QR is lightweight and phone attaches exported .woov base envelope.
        let base_env_a = ks_a
            .read_or_seal_envelope(&path_a, Some(guard_a.build_envelope_meta(ks_a.total_vault_count(), 1_700_000_001)))
            .expect("read env");
        assert!(base_env_a.meta.is_some());
        let pair_session = guard_a
            .begin_pairing(&dev_a_path, &base_env_a, 1_700_000_001)
            .expect("begin pairing");
        assert!(!pair_session.inline_envelope_included);
        assert!(pair_session.uri.len() < 1000);
        let pair_payload: GuardPairPayload =
            decode_guard_uri(&pair_session.uri, "pair").expect("decode pair uri");
        assert!(pair_payload.inline_envelope.is_none());

        // Wrong code must fail without activating guard.
        assert!(
            guard_a
                .confirm_pairing(&dev_a_path, "999999", ks_a.kdf_salt_b64(), 1_700_000_002)
                .is_err()
        );
        assert!(!guard_a.paired);

        // Phone computes valid PAIR code.
        let pair_code = compute_guard_code6(
            &pair_payload.pairing_secret_hex,
            "PAIR",
            &pair_payload.device_id,
            "pair",
            &pair_payload.keystore_digest_hex,
        )
        .expect("pair code");
        guard_a
            .confirm_pairing(&dev_a_path, &pair_code, ks_a.kdf_salt_b64(), 1_700_000_003)
            .expect("confirm pairing");
        assert!(guard_a.paired);
        ks_a.mark_all_backups_confirmed(
            &path_a,
            Some(guard_a.build_envelope_meta(ks_a.total_vault_count(), 1_700_000_003)),
        )
        .expect("mark confirmed");

        // 3. BACKUP gate: create Vault #1 while paired -> backup_confirmed == false.
        guard_a.revision += 1;
        let meta_after_create =
            guard_a.build_envelope_meta(ks_a.total_vault_count() + 1, 1_700_000_010);
        let snap1 = ks_a
            .create_next_vault_with_options(
                &path_a,
                VaultVariant::WotsC,
                1_700_000_010,
                false,
                Some(meta_after_create.clone()),
            )
            .expect("create vault 1");
        assert_eq!(snap1.vaults.len(), 2);
        assert!(!snap1.vaults[1].backup_confirmed);
        assert_eq!(ks_a.pending_backup_count(), 1);

        // Signing unconfirmed Vault #1 MUST be rejected without wiping secret key.
        let msg_v1 = encode_0x(&[0xab; 32]);
        assert!(
            ks_a.sign_once_and_burn(
                &path_a,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::All,
                    index: 1,
                    msg_hex: msg_v1.clone(),
                    tx_hash: "0x1111".into(),
                    destination: "ckt1dest".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: Some(1200),
                    prepared_tx_json: Some("{\"txBytesHex\":\"0xdeadbeef\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                1_700_000_011,
            )
            .is_err()
        );
        assert!(ks_a.snapshot(VaultVariant::WotsC).vaults[1].has_secret_key);

        // Fetch BACKUP QR, confirm with Phone code -> flips backup_confirmed == true.
        let patch_v1 = ks_a
            .get_or_create_backup_patch(&path_a, VaultVariant::WotsC, 1, Some(meta_after_create))
            .expect("get patch");
        let backup_session = guard_a
            .build_backup_qr_session(ks_a.kdf_salt_b64(), &patch_v1)
            .expect("backup qr");
        let backup_payload: GuardBackupPayload =
            decode_guard_uri(&backup_session.uri, "backup").expect("decode backup");
        let backup_code = compute_guard_code6(
            &pair_payload.pairing_secret_hex,
            "BACKUP",
            &backup_payload.device_id,
            &backup_payload.lock_args_hex,
            &backup_payload.content_hash_hex,
        )
        .expect("backup code");
        guard_a
            .verify_backup_code(
                &backup_payload.lock_args_hex,
                &backup_payload.content_hash_hex,
                &backup_code,
            )
            .expect("verify backup code");
        let snap_confirmed = ks_a
            .confirm_vault_backup_entry(
                &path_a,
                VaultVariant::WotsC,
                1,
                Some(guard_a.build_envelope_meta(ks_a.total_vault_count(), 1_700_000_012)),
            )
            .expect("confirm backup");
        assert!(snap_confirmed.vaults[1].backup_confirmed);
        assert_eq!(ks_a.pending_backup_count(), 0);

        // 4. APPROVE gate + Crash-Safe Sign/Burn on Vault #0:
        let vault0_lock_args = ks_a.snapshot(VaultVariant::WotsC).vaults[0]
            .lock_args_hex
            .clone();
        let msg_v0 = encode_0x(&[0xcd; 32]);
        // Wrong approval code rejected without wiping sk_seed
        assert!(
            guard_a
                .verify_approve_code(&vault0_lock_args, &msg_v0, "111111")
                .is_err()
        );
        assert!(ks_a.snapshot(VaultVariant::WotsC).vaults[0].has_secret_key);

        // Valid approval code succeeds and persists prepared_tx_json + broadcast_completed == false
        let approve_code = compute_guard_code6(
            &pair_payload.pairing_secret_hex,
            "APPROVE",
            &guard_a.device_id,
            &vault0_lock_args,
            &msg_v0,
        )
        .expect("approve code");
        guard_a
            .verify_approve_code(&vault0_lock_args, &msg_v0, &approve_code)
            .expect("valid approve code");
        let signed_v0 = ks_a
            .sign_once_and_burn_with_meta(
                &path_a,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::All,
                    index: 0,
                    msg_hex: msg_v0,
                    tx_hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .into(),
                    destination: "ckt1dest".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: Some(1164),
                    prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x0102\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                1_700_000_020,
                Some(guard_a.build_envelope_meta(ks_a.total_vault_count(), 1_700_000_020)),
            )
            .expect("sign v0");
        assert!(!signed_v0.burn_record.broadcast_completed);
        assert!(signed_v0.burn_record.prepared_tx_json.is_some());

        // RPC accepted -> legacy mark true only reaches rpc_accepted_pending, then confirm on chain.
        let _rpc_burn0 = ks_a
            .update_burn_receipt(
                &path_a,
                VaultVariant::WotsC,
                0,
                BurnReceiptUpdate {
                    tx_hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .into(),
                    cycles: Some(9_793_226),
                    fee_shannons: Some(1164),
                    increment_bump: false,
                    mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None},
            )
            .expect("update receipt");
        assert_eq!(_rpc_burn0.lifecycle, BurnLifecycle::RpcAcceptedPending);
        assert!(!_rpc_burn0.broadcast_completed);

        // 5. Simulate Phone assembling a shadow backup `.woov` from original base_env_a
        //    + incremental patch for Vault #1 + public burn receipt for Vault #0!
        let mut phone_assembled = base_env_a.clone();
        phone_assembled.meta = Some(EnvelopeMetadata {
            revision: 5,
            updated_at_unix: 1_700_000_030,
            last_device_id: guard_a.device_id.clone(),
            last_device_name: guard_a.device_name.clone(),
            vault_count: 3,
            guard_enabled: true,
        });
        phone_assembled.incremental_patches.push(patch_v1.clone());
        confirm_for_test(&mut ks_a, &path_a, VaultVariant::WotsC, 0);
        let vault0_entry = ks_a.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let updated_burn = vault0_entry.burn_record.clone().unwrap();
        let (v0_tomb_nonce, v0_tomb_cipher) = ks_a
            .seal_entry_burn_tombstone(VaultVariant::WotsC, 0)
            .expect("seal v0 burn tombstone");
        phone_assembled.public_burn_receipts.push(PublicBurnReceipt {
            variant: VaultVariant::WotsC,
            index: 0,
            lock_args_hex: vault0_lock_args.clone(),
            pk_root_hex: vault0_entry.pk_root_hex,
            pub_seed_hex: vault0_entry.pub_seed_hex,
            randomizer_hex: vault0_entry.randomizer_hex,
            created_at_unix: vault0_entry.created_at_unix,
            tombstone_nonce_b64: v0_tomb_nonce,
            tombstone_cipher_b64: v0_tomb_cipher,
            burn_record: updated_burn.clone(),
        });
        let phone_woov_json = serde_json::to_string_pretty(&phone_assembled).expect("phone woov");

        // 6. Import Phone's `.woov` on fresh PC-B!
        let mut guard_b =
            DeviceGuardState::load_or_init(&dev_b_path, 1_700_000_040).expect("init guard_b");
        assert_ne!(guard_a.device_id, guard_b.device_id);
        let original_b_device_id = guard_b.device_id.clone();

        let (ks_b, imported_meta) =
            UnlockedKeystore::import_encrypted_backup_with_meta(&path_b, &phone_woov_json, "guard-pass-2026")
                .expect("import phone backup on PC-B");
        guard_b.apply_imported_backup_state(&ks_b, imported_meta.as_ref(), 1_700_000_041);
        guard_b.save(&dev_b_path).expect("save guard_b");

        // Verify anti-clone & patch/burn merge on PC-B:
        assert_eq!(guard_b.device_id, original_b_device_id);
        assert!(guard_b.needs_handover);
        assert!(!guard_b.paired);
        assert_eq!(guard_b.revision, 5);
        assert!(guard_b.ensure_operational().is_err());

        let snap_b = ks_b.snapshot(VaultVariant::WotsC);
        assert_eq!(snap_b.vaults.len(), 2);
        // Vault #0 was wiped by public_burn_receipt!
        assert!(!snap_b.vaults[0].has_secret_key);
        assert!(snap_b.vaults[0].burn_record.as_ref().unwrap().burn_synced_to_guard);
        // Vault #1 was restored from incremental_patches with secret key intact!
        assert!(snap_b.vaults[1].has_secret_key);
        assert!(snap_b.vaults[1].backup_confirmed);
        assert_eq!(snap_b.vaults[1].lock_args_hex, patch_v1.lock_args_hex);

        // 7. HANDOVER flow on PC-B clears needs_handover and activates PC-B!
        let env_b = ks_b
            .read_or_seal_envelope(&path_b, Some(guard_b.build_envelope_meta(ks_b.total_vault_count(), 1_700_000_045)))
            .expect("env_b");
        let handover_session = guard_b
            .begin_handover(&dev_b_path, &env_b, 1_700_000_045)
            .expect("begin handover");
        let handover_payload: GuardHandoverPayload =
            decode_guard_uri(&handover_session.uri, "handover").expect("decode handover");
        let handover_code = compute_guard_code6(
            &handover_payload.new_pairing_secret_hex,
            "HANDOVER",
            &handover_payload.new_device_id,
            "handover",
            &handover_payload.keystore_digest_hex,
        )
        .expect("handover code");
        guard_b
            .confirm_handover(&dev_b_path, &handover_code, ks_b.kdf_salt_b64(), 1_700_000_046)
            .expect("confirm handover");
        assert!(guard_b.paired);
        assert!(!guard_b.needs_handover);
        assert!(guard_b.ensure_operational().is_ok());

        // 8. Lost Phone Recovery verifies passphrase & resets pairing cleanly.
        assert!(ks_b.verify_passphrase("wrong-pass").is_err());
        assert!(ks_b.verify_passphrase("guard-pass-2026").is_ok());
        let reset_session = guard_b
            .reset_for_lost_phone(&dev_b_path, &env_b, 1_700_000_050)
            .expect("reset lost phone");
        assert_eq!(reset_session.action, "pair");
        assert!(!guard_b.paired);
        assert!(guard_b.pending_pairing_secret_hex.is_some());

        let _ = fs::remove_file(&path_a);
        let _ = fs::remove_file(&dev_a_path);
        let _ = fs::remove_file(&path_b);
        let _ = fs::remove_file(&dev_b_path);
    }

    #[test]
    fn test_phone_shadow_restore_with_burned_middle_incremental_vault_preserves_later_vault_signing()
    {
        use crate::guard::{DeviceGuardState, GuardBurnPayload, GuardPairPayload, decode_guard_uri};

        let path_a = temp_keystore_path("gap_a");
        let dev_a_path = path_a.with_file_name("gap_a_device.json");
        let path_b = temp_keystore_path("gap_b");

        // 1. PC-A starts with Vault #0 in baseEnvelope and pairs Mobile Guard.
        let mut ks_a = UnlockedKeystore::create_new(&path_a, "gap-restore-pass", 1_700_000_000)
            .expect("create ks_a");
        let mut guard_a =
            DeviceGuardState::load_or_init(&dev_a_path, 1_700_000_000).expect("init guard_a");
        let base_env_a = ks_a
            .read_or_seal_envelope(&path_a, None)
            .expect("base_env_a");
        let pair_session = guard_a
            .begin_pairing(&dev_a_path, &base_env_a, 1_700_000_001)
            .expect("pair session");
        let pair_payload: GuardPairPayload =
            decode_guard_uri(&pair_session.uri, "pair").expect("pair payload");
        let pair_code = crate::guard::compute_guard_code6(
            &pair_payload.pairing_secret_hex,
            "PAIR",
            &pair_payload.device_id,
            "pair",
            &pair_payload.keystore_digest_hex,
        )
        .unwrap();
        guard_a
            .confirm_pairing(&dev_a_path, &pair_code, ks_a.kdf_salt_b64(), 1_700_000_002)
            .expect("confirm pair");

        // 2. Create incremental Vault #1 and Vault #2, obtaining their encrypted patches.
        ks_a.create_next_vault_with_options(&path_a, VaultVariant::WotsC, 1_700_000_010, false, None)
            .expect("create vault 1");
        let _patch_v1 = ks_a
            .get_or_create_backup_patch(&path_a, VaultVariant::WotsC, 1, None)
            .expect("patch v1");
        ks_a.confirm_vault_backup_entry(&path_a, VaultVariant::WotsC, 1, None)
            .expect("confirm v1");

        ks_a.create_next_vault_with_options(&path_a, VaultVariant::WotsC, 1_700_000_020, false, None)
            .expect("create vault 2");
        let patch_v2 = ks_a
            .get_or_create_backup_patch(&path_a, VaultVariant::WotsC, 2, None)
            .expect("patch v2");
        ks_a.confirm_vault_backup_entry(&path_a, VaultVariant::WotsC, 2, None)
            .expect("confirm v2");

        // 3. Burn Vault #1 on PC-A, mark broadcast_completed = true, and build its authenticated BURN QR.
        let _sign_v1 = ks_a
            .sign_once_and_burn(
                &path_a,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::All,
                    index: 1,
                    msg_hex: encode_0x(&[0x41; 32]),
                    tx_hash: encode_0x(&[0x42; 32]),
                    destination: "ckt1dest_v1".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: Some(1164),
                    prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                1_700_000_030,
            )
            .expect("burn v1");
        let _rpc_v1_burn = ks_a
            .update_burn_receipt(
                &path_a,
                VaultVariant::WotsC,
                1,
                BurnReceiptUpdate {
                    tx_hash: encode_0x(&[0x42; 32]),
                    cycles: Some(9_800_000),
                    fee_shannons: Some(1164),
                    increment_bump: false,
                    mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None},
            )
            .expect("mark v1 broadcast completed");
        confirm_for_test(&mut ks_a, &path_a, VaultVariant::WotsC, 1);
        let v1_entry = ks_a.get_entry_summary(VaultVariant::WotsC, 1).unwrap().clone();
        let confirmed_v1_burn = v1_entry.burn_record.clone().unwrap();
        let (v1_tomb_nonce, v1_tomb_cipher) = ks_a
            .seal_entry_burn_tombstone(VaultVariant::WotsC, 1)
            .expect("seal v1 burn tombstone");
        let burn_qr = guard_a
            .build_burn_qr_session(&v1_entry, &confirmed_v1_burn, v1_tomb_nonce, v1_tomb_cipher)
            .expect("burn qr");
        let burn_payload: GuardBurnPayload =
            decode_guard_uri(&burn_qr.uri, "burn").expect("decode burn qr");

        // 4. Phone drops Vault #1's patch from incremental_patches and stores only its authenticated
        //    PublicBurnReceipt, keeping Vault #2's encrypted patch.
        let mut phone_env = base_env_a.clone();
        phone_env.incremental_patches.push(patch_v2.clone());
        phone_env.public_burn_receipts.push(PublicBurnReceipt {
            variant: burn_payload.variant,
            index: burn_payload.index,
            lock_args_hex: burn_payload.lock_args_hex,
            pk_root_hex: burn_payload.pk_root_hex,
            pub_seed_hex: burn_payload.pub_seed_hex,
            randomizer_hex: burn_payload.randomizer_hex,
            created_at_unix: burn_payload.created_at_unix,
            tombstone_nonce_b64: burn_payload.tombstone_nonce_b64,
            tombstone_cipher_b64: burn_payload.tombstone_cipher_b64,
            burn_record: burn_payload.burn_record,
        });
        let phone_woov = serde_json::to_string_pretty(&phone_env).unwrap();

        // 5. Import on PC-B: Vault #0, reconstructed burned Vault #1, and intact Vault #2 must all exist!
        let (mut ks_b, _) =
            UnlockedKeystore::import_encrypted_backup_with_meta(&path_b, &phone_woov, "gap-restore-pass")
                .expect("import on PC-B");
        let snap_b = ks_b.snapshot(VaultVariant::WotsC);
        assert_eq!(snap_b.vaults.len(), 3);
        assert_eq!(snap_b.vaults[0].index, 0);
        assert!(snap_b.vaults[0].has_secret_key);
        assert_eq!(snap_b.vaults[1].index, 1);
        assert!(!snap_b.vaults[1].has_secret_key);
        assert!(snap_b.vaults[1].burn_record.is_some());
        assert_eq!(snap_b.vaults[2].index, 2);
        assert!(snap_b.vaults[2].has_secret_key);
        assert_eq!(snap_b.vaults[2].lock_args_hex, patch_v2.lock_args_hex);

        // Public chain inspection works on reconstructed burned Vault #1!
        let dual_v1 = ks_b
            .inspect_entry_dual(VaultVariant::WotsC, 1, &[0x41; 32], false)
            .expect("public inspect on reconstructed burned vault #1");
        assert_eq!(dual_v1.v2.constant_sum, 2040);

        // Signing Vault #2 (index: 2) requires online chain clearance first (import quarantined it),
        // then succeeds cleanly!
        assert!(ks_b.get_entry_summary(VaultVariant::WotsC, 2).unwrap().chain_unverified);
        ks_b.apply_chain_safety_observations(
            &path_b,
            &[obs_for(&patch_v2.lock_args_hex, SID, true, 1, 1, 0, None)],
            None,
        )
        .unwrap();
        // Online check alone never auto-releases quarantine:
        assert!(ks_b.get_entry_summary(VaultVariant::WotsC, 2).unwrap().chain_unverified);
        // Confirmation for wrong script cannot release it:
        assert_eq!(
            ks_b.confirm_restored_vaults_chain_status(
                &path_b, std::slice::from_ref(&patch_v2.lock_args_hex), "other-script", None,
            ).unwrap(),
            0
        );
        // Explicit confirmation for the verified script releases Vault #2:
        assert_eq!(
            ks_b.confirm_restored_vaults_chain_status(
                &path_b, std::slice::from_ref(&patch_v2.lock_args_hex), SID, None,
            ).unwrap(),
            1
        );
        assert!(!ks_b.get_entry_summary(VaultVariant::WotsC, 2).unwrap().chain_unverified);
        let sign_v2 = ks_b
            .sign_once_and_burn(
                &path_b,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::All,
                    index: 2,
                    msg_hex: encode_0x(&[0x55; 32]),
                    tx_hash: encode_0x(&[0x56; 32]),
                    destination: "ckt1dest_v2".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: Some(1164),
                    prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                1_700_000_040,
            )
            .expect("sign vault #2 after restore");
        assert_eq!(sign_v2.burn_record.witness_bytes, 292);

        // Next vault created on PC-B MUST get index == 3 (no duplicate index 2)!
        let snap_after_next = ks_b
            .create_next_vault(&path_b, VaultVariant::WotsC, 1_700_000_050)
            .expect("create vault #3");
        assert_eq!(snap_after_next.vaults.last().unwrap().index, 3);

        let _ = fs::remove_file(&path_a);
        let _ = fs::remove_file(&dev_a_path);
        let _ = fs::remove_file(&path_b);
    }

    #[test]
    fn test_tampered_or_unauthenticated_burn_receipt_rejected_without_wiping_secret() {
        let path_a = temp_keystore_path("tamper_burn_a");
        let path_b = temp_keystore_path("tamper_burn_b");

        let ks_a = UnlockedKeystore::create_new(&path_a, "tamper-test-pass", 1_700_000_000)
            .expect("create ks_a");
        let v0 = ks_a.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let mut env = ks_a.read_or_seal_envelope(&path_a, None).expect("read env");

        // Inject a forged PublicBurnReceipt without a valid AEAD tombstone (no enc_key!)
        env.public_burn_receipts.push(PublicBurnReceipt {
            variant: VaultVariant::WotsC,
            index: 0,
            lock_args_hex: v0.lock_args_hex.clone(),
            pk_root_hex: v0.pk_root_hex.clone(),
            pub_seed_hex: v0.pub_seed_hex.clone(),
            randomizer_hex: v0.randomizer_hex.clone(),
            created_at_unix: v0.created_at_unix,
            tombstone_nonce_b64: String::new(),
            tombstone_cipher_b64: String::new(),
            burn_record: BurnRecord {
                index: 0,
                message_digest_hex: encode_0x(&[0x11; 32]),
                tx_hash: encode_0x(&[0x22; 32]),
                destination: "ckt1attacker".into(),
                cycles: None,
                witness_bytes: 292,
                signed_at_unix: 1_700_000_001,
                variant: VaultVariant::WotsC,
                sighash_mode: SighashModeArg::All,
                witness_lock_hex: None,
                ctr: None,
                bump_count: 0,
                last_fee_shannons: Some(1000),
                partial_inputs: vec![],
                partial_output_shannons: None,
                burn_synced_to_guard: true,
                prepared_tx_json: None,
                broadcast_completed: true,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::ConfirmedOnChain, last_observed_status: None, confirmations: None, confirmed_at_unix: None},
        });
        let forged_missing_json = serde_json::to_string_pretty(&env).unwrap();
        assert!(
            UnlockedKeystore::import_encrypted_backup_with_meta(
                &path_b,
                &forged_missing_json,
                "tamper-test-pass"
            )
            .is_err()
        );
        assert!(!path_b.exists());

        // Also test a tampered ciphertext with valid-length random nonce & garbage ciphertext.
        env.public_burn_receipts[0].tombstone_nonce_b64 = B64.encode([0x55u8; 12]);
        env.public_burn_receipts[0].tombstone_cipher_b64 = B64.encode([0x66u8; 64]);
        let forged_bad_ct_json = serde_json::to_string_pretty(&env).unwrap();
        assert!(
            UnlockedKeystore::import_encrypted_backup_with_meta(
                &path_b,
                &forged_bad_ct_json,
                "tamper-test-pass"
            )
            .is_err()
        );
        assert!(!path_b.exists());

        // Original keystore on disk remains completely intact with secret key preserved.
        let reloaded = UnlockedKeystore::unlock(&path_a, "tamper-test-pass").unwrap();
        assert!(reloaded.snapshot(VaultVariant::WotsC).vaults[0].has_secret_key);

        let _ = fs::remove_file(&path_a);
        let _ = fs::remove_file(&path_b);
    }

    #[test]
    fn test_missing_device_json_fails_closed_on_unlock_reconcile() {
        use crate::guard::{DeviceGuardState, GuardPairPayload, compute_guard_code6, decode_guard_uri};

        let path = temp_keystore_path("reconcile_ks");
        let dev_path = path.with_file_name("reconcile_device.json");

        let mut ks = UnlockedKeystore::create_new(&path, "reconcile-pass-9", 1_700_000_000)
            .expect("create ks");
        let mut guard = DeviceGuardState::load_or_init(&dev_path, 1_700_000_000).expect("init");
        let env = ks.read_or_seal_envelope(&path, None).expect("env");
        let pair = guard.begin_pairing(&dev_path, &env, 1_700_000_001).expect("pair");
        let pair_p: GuardPairPayload = decode_guard_uri(&pair.uri, "pair").unwrap();
        let code = compute_guard_code6(
            &pair_p.pairing_secret_hex,
            "PAIR",
            &pair_p.device_id,
            "pair",
            &pair_p.keystore_digest_hex,
        )
        .unwrap();
        guard
            .confirm_pairing(&dev_path, &code, ks.kdf_salt_b64(), 1_700_000_002)
            .expect("confirm");
        // Persist AEAD-authenticated Guard binding inside KeystorePlaintext.
        ks.set_guard_binding(true, guard.revision, Some(guard.device_id.clone()));
        let meta = guard.build_envelope_meta(ks.total_vault_count(), 1_700_000_002);
        ks.save_durable_with_meta(&path, Some(meta)).expect("save");

        // Simulate attacker/user deleting device.json (or copying keystore.enc to another PC).
        fs::remove_file(&dev_path).expect("delete device.json");
        let mut fresh_guard =
            DeviceGuardState::load_or_init(&dev_path, 1_700_000_010).expect("re-init device.json");
        assert!(!fresh_guard.paired);
        assert!(!fresh_guard.needs_handover);

        // Unlock & reconcile MUST fail closed into needs_handover = true!
        let (reloaded_ks, reloaded_meta) =
            UnlockedKeystore::unlock_with_meta(&path, "reconcile-pass-9").expect("unlock");
        assert!(reloaded_ks.guard_enabled());
        fresh_guard
            .reconcile_with_unlocked_keystore(
                &dev_path,
                &reloaded_ks,
                reloaded_meta.as_ref(),
                1_700_000_011,
            )
            .expect("reconcile");
        assert!(fresh_guard.needs_handover);
        assert!(!fresh_guard.paired);
        assert!(fresh_guard.ensure_operational().is_err());

        // Even if outer `meta` is stripped from `.woov` before import, AEAD plaintext `guard_enabled`
        // still forces `needs_handover = true`!
        let mut stripped_env = reloaded_ks.read_or_seal_envelope(&path, None).unwrap();
        stripped_env.meta = None;
        let stripped_json = serde_json::to_string(&stripped_env).unwrap();
        let path_import = temp_keystore_path("reconcile_stripped");
        let (imported_ks, imported_meta) = UnlockedKeystore::import_encrypted_backup_with_meta(
            &path_import,
            &stripped_json,
            "reconcile-pass-9",
        )
        .unwrap();
        assert!(imported_meta.is_none());
        let mut third_guard = DeviceGuardState::load_or_init(
            &path_import.with_file_name("reconcile_third.json"),
            1_700_000_020,
        )
        .unwrap();
        third_guard.apply_imported_backup_state(&imported_ks, imported_meta.as_ref(), 1_700_000_021);
        assert!(third_guard.needs_handover);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&dev_path);
        let _ = fs::remove_file(&path_import);
        let _ = fs::remove_file(path_import.with_file_name("reconcile_third.json"));
    }

    #[test]
    fn test_burn_receipt_sync_blocked_before_broadcast_completed() {
        use crate::guard::{DeviceGuardState, GuardPairPayload, compute_guard_code6, decode_guard_uri};

        let path = temp_keystore_path("burn_gate");
        let dev_path = path.with_file_name("burn_gate_device.json");

        let mut ks = UnlockedKeystore::create_new(&path, "burn-gate-pass", 1_700_000_000)
            .expect("create ks");
        let mut guard = DeviceGuardState::load_or_init(&dev_path, 1_700_000_000).expect("init");
        let env = ks.read_or_seal_envelope(&path, None).unwrap();
        let pair = guard.begin_pairing(&dev_path, &env, 1_700_000_001).unwrap();
        let pair_p: GuardPairPayload = decode_guard_uri(&pair.uri, "pair").unwrap();
        let code = compute_guard_code6(
            &pair_p.pairing_secret_hex,
            "PAIR",
            &pair_p.device_id,
            "pair",
            &pair_p.keystore_digest_hex,
        )
        .unwrap();
        guard
            .confirm_pairing(&dev_path, &code, ks.kdf_salt_b64(), 1_700_000_002)
            .unwrap();

        let signed = ks
            .sign_once_and_burn(
                &path,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::All,
                    index: 0,
                    msg_hex: encode_0x(&[0x77; 32]),
                    tx_hash: encode_0x(&[0x88; 32]),
                    destination: "ckt1dest".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: Some(1164),
                    prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x01\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                1_700_000_010,
            )
            .expect("sign");
        assert!(!signed.burn_record.broadcast_completed);

        // Before broadcast completes, both tombstone sealing and burn QR generation MUST fail!
        assert!(ks.seal_entry_burn_tombstone(VaultVariant::WotsC, 0).is_err());
        let entry = ks.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        assert!(
            guard
                .build_burn_qr_session(&entry, &signed.burn_record, "bm9uY2U=".into(), "Y2lwaGVy".into())
                .is_err()
        );

        // After broadcast succeeds, both tombstone sealing and burn QR generation succeed!
        let confirmed = ks
            .update_burn_receipt(
                &path,
                VaultVariant::WotsC,
                0,
                BurnReceiptUpdate {
                    tx_hash: encode_0x(&[0x88; 32]),
                    cycles: Some(9_800_000),
                    fee_shannons: Some(1164),
                    increment_bump: false,
                    mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None},
            )
            .unwrap();
        assert_eq!(confirmed.lifecycle, BurnLifecycle::RpcAcceptedPending);
        assert!(ks.mark_burn_synced_to_guard(&path, VaultVariant::WotsC, 0, None).is_err());
        confirm_for_test(&mut ks, &path, VaultVariant::WotsC, 0);
        let confirmed = ks.get_entry_summary(VaultVariant::WotsC, 0).unwrap().burn_record.clone().unwrap();
        let (nonce, cipher) = ks
            .seal_entry_burn_tombstone(VaultVariant::WotsC, 0)
            .expect("seal succeeds after chain confirmation");
        let entry_after = ks.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let qr = guard
            .build_burn_qr_session(&entry_after, &confirmed, nonce, cipher)
            .expect("burn qr succeeds after broadcast");
        assert_eq!(qr.action, "burn");

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&dev_path);
    }

    #[test]
    fn test_lost_phone_recovery_pending_fails_closed_until_new_phone_confirmed() {
        use crate::guard::{DeviceGuardState, GuardPairPayload, compute_guard_code6, decode_guard_uri};

        let path = temp_keystore_path("recovery_pending");
        let dev_path = path.with_file_name("recovery_pending_device.json");

        let mut ks = UnlockedKeystore::create_new(&path, "recovery-pass-99", 1_700_000_000)
            .expect("create ks");
        let mut guard = DeviceGuardState::load_or_init(&dev_path, 1_700_000_000).expect("init");
        let env = ks.read_or_seal_envelope(&path, None).unwrap();
        let pair = guard.begin_pairing(&dev_path, &env, 1_700_000_001).unwrap();
        let pair_p: GuardPairPayload = decode_guard_uri(&pair.uri, "pair").unwrap();
        let code = compute_guard_code6(
            &pair_p.pairing_secret_hex,
            "PAIR",
            &pair_p.device_id,
            "pair",
            &pair_p.keystore_digest_hex,
        )
        .unwrap();
        guard
            .confirm_pairing(&dev_path, &code, ks.kdf_salt_b64(), 1_700_000_002)
            .unwrap();
        ks.set_guard_binding(true, guard.revision, Some(guard.device_id.clone()));
        let meta = guard.build_envelope_meta(ks.total_vault_count(), 1_700_000_002);
        ks.save_durable_with_meta(&path, Some(meta)).unwrap();

        // Initiate lost-phone reset, keeping guard_enabled = true in keystore plaintext & meta.
        let next_rev = guard.revision + 1;
        ks.set_guard_binding(true, next_rev, Some(guard.device_id.clone()));
        let mut reset_meta = guard.build_envelope_meta(ks.total_vault_count(), 1_700_000_010);
        reset_meta.revision = next_rev;
        reset_meta.guard_enabled = true;
        ks.save_durable_with_meta(&path, Some(reset_meta)).unwrap();
        let env_reset = ks.read_or_seal_envelope(&path, None).unwrap();
        let reset_session = guard
            .reset_for_lost_phone(&dev_path, &env_reset, 1_700_000_010)
            .expect("reset session");

        // Reload DeviceGuardState & keystore from disk without confirming the new phone!
        let mut reloaded_guard = DeviceGuardState::load_or_init(&dev_path, 1_700_000_020).unwrap();
        let (reloaded_ks, reloaded_meta) =
            UnlockedKeystore::unlock_with_meta(&path, "recovery-pass-99").unwrap();
        reloaded_guard
            .reconcile_with_unlocked_keystore(
                &dev_path,
                &reloaded_ks,
                reloaded_meta.as_ref(),
                1_700_000_020,
            )
            .unwrap();
        assert!(reloaded_guard.recovery_pending);
        assert!(!reloaded_guard.paired);
        assert!(reloaded_ks.guard_enabled());
        assert!(reloaded_guard.ensure_operational().is_err());

        // Only after confirming the new phone's PAIR code does ensure_operational() pass!
        let new_pair_p: GuardPairPayload = decode_guard_uri(&reset_session.uri, "pair").unwrap();
        let new_code = compute_guard_code6(
            &new_pair_p.pairing_secret_hex,
            "PAIR",
            &new_pair_p.device_id,
            "pair",
            &new_pair_p.keystore_digest_hex,
        )
        .unwrap();
        reloaded_guard
            .confirm_pairing(&dev_path, &new_code, reloaded_ks.kdf_salt_b64(), 1_700_000_030)
            .expect("confirm new phone");
        assert!(!reloaded_guard.recovery_pending);
        assert!(reloaded_guard.paired);
        assert!(reloaded_guard.ensure_operational().is_ok());

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&dev_path);
    }

    fn phone_receipt_from_v2_burn(p: &crate::guard::GuardBurnPayload) -> PublicBurnReceipt {
        // Mirrors `MobileGuardApp.handleConfirmBurn` v2 branch.
        PublicBurnReceipt {
            variant: p.variant,
            index: p.index,
            lock_args_hex: p.lock_args_hex.to_lowercase(),
            pk_root_hex: String::new(),
            pub_seed_hex: String::new(),
            randomizer_hex: None,
            created_at_unix: p.created_at_unix,
            tombstone_nonce_b64: p.tombstone_nonce_b64.clone(),
            tombstone_cipher_b64: p.tombstone_cipher_b64.clone(),
            burn_record: BurnRecord {
                index: p.index,
                message_digest_hex: p.burn_record.tx_hash.clone(),
                tx_hash: p.burn_record.tx_hash.to_lowercase(),
                destination: String::new(),
                cycles: None,
                witness_bytes: p.burn_record.witness_bytes,
                signed_at_unix: p.burn_record.signed_at_unix,
                variant: p.variant,
                sighash_mode: p.burn_record.sighash_mode,
                witness_lock_hex: None,
                ctr: None,
                bump_count: 0,
                last_fee_shannons: None,
                partial_inputs: vec![],
                partial_output_shannons: None,
                burn_synced_to_guard: true,
                prepared_tx_json: None,
                broadcast_completed: true,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::ConfirmedOnChain, last_observed_status: None, confirmations: None, confirmed_at_unix: None},
        }
    }

    #[test]
    fn test_recovery_anti_resurrection_abc_and_offline_quarantine() {
        use crate::guard::{DeviceGuardState, GuardBurnPayload, GuardPairPayload, decode_guard_uri};

        let dir = std::env::temp_dir().join(format!(
            "woov_abc_restore_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path_a = dir.join("pc_a.enc");
        let dev_a = dir.join("dev_a.json");
        let path_b = dir.join("pc_b_restored.enc");
        let pass = "abc-restore-pass-123";
        let now = 1_700_000_000u64;

        // 1. PC-A: create keystore with meta header, pair phone.
        let mut ks = UnlockedKeystore::create_new(&path_a, pass, now).unwrap();
        let mut guard = DeviceGuardState::load_or_init(&dev_a, now).unwrap();
        guard.revision = 1;
        ks.save_durable_with_meta(&path_a, Some(guard.build_envelope_meta(2, now))).unwrap();
        let base_env = ks.read_or_seal_envelope(&path_a, Some(guard.build_envelope_meta(2, now))).unwrap();
        let pair_sess = guard.begin_pairing(&dev_a, &base_env, now).unwrap();
        let pair_p: GuardPairPayload = decode_guard_uri(&pair_sess.uri, "pair").unwrap();
        let pair_code = crate::guard::compute_guard_code6(
            &pair_p.pairing_secret_hex, "PAIR", &pair_p.device_id, "pair", &pair_p.keystore_digest_hex,
        ).unwrap();
        guard.confirm_pairing(&dev_a, &pair_code, ks.kdf_salt_b64(), now).unwrap();

        // 2. Create A (unspent), B (burned + BURN synced to phone), C (burned on PC, BURN NOT synced),
        //    plus D (burned on chain then someone re-funded the same address — spend_tx_count > 0 with live cells).
        let mut patches = std::collections::HashMap::new();
        for (label, offset) in [("A", 100u64), ("B", 200), ("C", 300), ("D", 400)] {
            guard.revision += 1;
            let meta = guard.build_envelope_meta(ks.total_vault_count() + 1, now + offset);
            ks.create_next_vault_with_options(&path_a, VaultVariant::WotsC, now + offset, false, Some(meta.clone())).unwrap();
            let snap = ks.snapshot(VaultVariant::WotsC);
            let idx = snap.vaults.last().unwrap().index;
            let patch = ks.get_or_create_backup_patch(&path_a, VaultVariant::WotsC, idx, Some(meta.clone())).unwrap();
            assert_eq!(B64.decode(&patch.patch_cipher_b64).unwrap().len(), COMPACT_PATCH_CT_LEN);
            let b_sess = guard.build_backup_qr_session(ks.kdf_salt_b64(), &patch).unwrap();
            let bp: crate::guard::GuardBackupPayload = decode_guard_uri(&b_sess.uri, "backup").unwrap();
            assert_eq!(bp.content_hash_hex, patch.content_hash_hex);
            let code = crate::guard::compute_guard_code6(
                guard.active_pairing_secret_hex.as_deref().unwrap(),
                "BACKUP", &bp.device_id, &bp.lock_args_hex, &bp.content_hash_hex,
            ).unwrap();
            guard.verify_backup_code(&bp.lock_args_hex, &bp.content_hash_hex, &code).unwrap();
            ks.confirm_vault_backup_entry(&path_a, VaultVariant::WotsC, idx, Some(meta)).unwrap();
            patches.insert(label, patch);
        }

        let la_a = patches["A"].lock_args_hex.clone();
        let la_b = patches["B"].lock_args_hex.clone();
        let la_c = patches["C"].lock_args_hex.clone();
        let la_d = patches["D"].lock_args_hex.clone();

        let burn_on_pc = |ks: &mut UnlockedKeystore, la: &str, tag: u64| -> (String, String) {
            let entry = ks
                .plaintext
                .entries_c
                .iter()
                .find(|e| e.lock_args_hex.eq_ignore_ascii_case(la))
                .unwrap()
                .clone();
            let tx_hash = encode_0x(&Sha256::digest(format!("tx-{tag}")));
            ks.sign_once_and_burn(
                &path_a,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::All,
                    index: entry.index,
                    msg_hex: encode_0x(&[tag as u8; 32]),
                    tx_hash: tx_hash.clone(),
                    destination: "ckt1dest_abc".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: Some(1200),
                    prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                now + 1000 + tag,
            ).unwrap();
            let _rpc_update = ks.update_burn_receipt(
                &path_a, VaultVariant::WotsC, entry.index,
                BurnReceiptUpdate {
                    tx_hash: tx_hash.clone(), cycles: Some(9_800_000), fee_shannons: Some(1200),
                    increment_bump: false, mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None},
            ).unwrap();
            confirm_for_test(ks, &path_a, VaultVariant::WotsC, entry.index);
            let updated = ks.get_entry_summary(VaultVariant::WotsC, entry.index).unwrap().burn_record.clone().unwrap();
            let (tn, tc) = ks.seal_entry_burn_tombstone(VaultVariant::WotsC, entry.index).unwrap();
            let entry_after = ks.get_entry_summary(VaultVariant::WotsC, entry.index).unwrap().clone();
            let sess = guard.build_burn_qr_session(&entry_after, &updated, tn, tc).unwrap();
            assert!(sess.uri.len() < 300, "burn uri len = {}", sess.uri.len());
            let bp: GuardBurnPayload = decode_guard_uri(&sess.uri, "burn").unwrap();
            assert!(bp.burn_record.broadcast_completed);
            assert_eq!(bp.burn_record.tx_hash, tx_hash);
            // Verify BURN 6-digit code round-trip from phone fields.
            let burn_code = crate::guard::compute_guard_code6(
                guard.active_pairing_secret_hex.as_deref().unwrap(),
                "BURN", &bp.device_id, &bp.lock_args_hex, &bp.burn_record.tx_hash,
            ).unwrap();
            guard.verify_burn_code(&bp.lock_args_hex, &bp.burn_record.tx_hash, &burn_code).unwrap();
            (tx_hash, serde_json::to_string(&phone_receipt_from_v2_burn(&bp)).unwrap())
        };

        let orig_sk_c = ks.get_entry_summary(VaultVariant::WotsC, patches["C"].index).unwrap().sk_seed_hex.clone().unwrap();
        let (_tx_b, receipt_b_json) = burn_on_pc(&mut ks, &la_b, 11);
        let (tx_c, _receipt_c_not_on_phone) = burn_on_pc(&mut ks, &la_c, 22);
        let (_tx_d, _receipt_d_not_on_phone) = burn_on_pc(&mut ks, &la_d, 33);
        confirm_for_test(&mut ks, &path_a, VaultVariant::WotsC, patches["B"].index);
        ks.mark_burn_synced_to_guard(&path_a, VaultVariant::WotsC, patches["B"].index, None).unwrap();

        // Phone assembles shadow .woov: base_envelope + patches for A, C, D + B's compact public burn receipt.
        let mut phone_env = base_env.clone();
        phone_env.incremental_patches = vec![patches["A"].clone(), patches["C"].clone(), patches["D"].clone()];
        phone_env.public_burn_receipts = vec![serde_json::from_str::<PublicBurnReceipt>(&receipt_b_json).unwrap()];
        let phone_json = serde_json::to_string_pretty(&phone_env).unwrap();

        // 3. Import on fresh PC-B: B wiped by tombstone; C & D secrets resurrected from stale phone patches (the bug!).
        let (mut store, _meta) = UnlockedKeystore::import_encrypted_backup_with_meta(&path_b, &phone_json, pass).unwrap();
        let find_idx = |store: &UnlockedKeystore, la: &str| -> u32 {
            store.plaintext.entries_c.iter().find(|e| e.lock_args_hex.eq_ignore_ascii_case(la)).unwrap().index
        };
        let idx_a = find_idx(&store, &la_a);
        let idx_b = find_idx(&store, &la_b);
        let idx_c = find_idx(&store, &la_c);
        let idx_d = find_idx(&store, &la_d);

        assert!(store.get_entry_summary(VaultVariant::WotsC, idx_a).unwrap().sk_seed_hex.is_some());
        let b_entry = store.get_entry_summary(VaultVariant::WotsC, idx_b).unwrap();
        assert!(b_entry.sk_seed_hex.is_none(), "B secret must be wiped by BURN tombstone");
        assert!(b_entry.burn_record.as_ref().unwrap().burn_synced_to_guard);
        let c_before = store.get_entry_summary(VaultVariant::WotsC, idx_c).unwrap();
        assert_eq!(c_before.sk_seed_hex.as_deref(), Some(orig_sk_c.as_str()), "C key would resurrect without chain safety net");

        // 4. Import already quarantined before first durable write: reloading from disk right now
        //    (simulating crash before lib.rs Guard save) MUST already be unquarantined-free.
        {
            let disk_store = UnlockedKeystore::unlock(&path_b, pass).unwrap();
            assert_eq!(disk_store.quarantined_secret_count(), 5);
        }
        assert_eq!(store.quarantine_restored_secrets_for_chain_check(), 5);
        store.save_durable_with_meta(&path_b, Some(EnvelopeMetadata {
            revision: 5, updated_at_unix: now + 2000, last_device_id: "guard".into(),
            last_device_name: "Guard".into(), vault_count: store.total_vault_count(), guard_enabled: true,
        })).unwrap();
        for idx in [idx_a, idx_c, idx_d] {
            let err = store.sign_once_and_burn(
                &path_b,
                SignRequest {
                    variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All, index: idx,
                    msg_hex: encode_0x(&[0x99; 32]), tx_hash: encode_0x(&[0x98; 32]),
                    destination: "ckt1x".into(), partial_inputs: vec![], partial_output_shannons: None,
                    fee_shannons: Some(1200), prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                now + 3000,
            ).unwrap_err();
            assert!(err.contains("quarantined"), "offline signing must be blocked: {err}");
        }
        // Quarantine survives lock/re-unlock from disk.
        let mut store = UnlockedKeystore::unlock(&path_b, pass).unwrap();
        assert_eq!(store.quarantined_secret_count(), 5);

        // 5. Offline observations (chain_checked=false): keys stay quarantined, A still cannot sign.
        let offline_obs = vec![obs_for(&la_a, SID, false, 0, 0, 0, None)];
        let rep_offline = store.apply_chain_safety_observations(&path_b, &offline_obs, None).unwrap();
        assert_eq!(rep_offline.quarantined_count, 5);
        assert_eq!(rep_offline.wiped_on_chain_lock_args.len(), 0);

        // 6. Online mock RPC observations: A unspent (live cell, no spend); C spent (0 live, 1 history, 1 spend);
        //    D already spent previously + 2 live cells re-funded (spend_tx_count = 1 > 0 -> must still wipe!).
        //    First pass with partial coverage leaves the 2 unqueried base vaults quarantined.
        let online_obs_partial = vec![
            obs_for(&la_a, SID, true, 1, 1, 0, None),
            obs_for(&la_c, SID, true, 0, 1, 1, Some(tx_c.clone())),
            obs_for(&la_d, SID, true, 2, 3, 1, Some(encode_0x(&[0xd4; 32]))),
        ];
        let partial_report = store.apply_chain_safety_observations(&path_b, &online_obs_partial, None).unwrap();
        assert_eq!(partial_report.wiped_on_chain_lock_args.len(), 2);
        // A passed online check (script recorded) but remains quarantined until explicit confirmation;
        // the 2 unqueried base vaults also remain quarantined -> 3 total quarantined.
        assert_eq!(partial_report.quarantined_count, 3);
        assert_eq!(
            store.confirm_restored_vaults_chain_status(&path_b, std::slice::from_ref(&la_a), SID, None).unwrap(),
            1
        );

        // Full online coverage for the remaining base vaults (never used on chain -> safe to keep secret).
        let base_la_c = store.plaintext.entries_c.iter().find(|e| e.index == 0).unwrap().lock_args_hex.clone();
        let base_la_plus = store.plaintext.entries_plus[0].lock_args_hex.clone();
        let base_obs = vec![
            obs_for(&base_la_c, SID, true, 0, 0, 0, None),
            obs_for(&base_la_plus, SID, true, 0, 0, 0, None),
        ];
        let report = store.apply_chain_safety_observations(&path_b, &base_obs, None).unwrap();
        assert_eq!(report.wiped_on_chain_lock_args.len(), 0);
        assert_eq!(report.quarantined_count, 2); // 2 base vaults verified online but not yet confirmed
        assert_eq!(report.verified_active_count, 2);
        assert_eq!(
            store.confirm_restored_vaults_chain_status(&path_b, &[base_la_c, base_la_plus], SID, None).unwrap(),
            2
        );
        assert_eq!(store.quarantined_secret_count(), 0);

        // A: private key preserved, verified for SID, and explicitly confirmed -> signing works.
        let a_after = store.get_entry_summary(VaultVariant::WotsC, idx_a).unwrap();
        assert!(a_after.sk_seed_hex.is_some() && !a_after.chain_unverified && a_after.burn_record.is_none());
        assert!(a_after.chain_verified_script_ids.iter().any(|s| s == SID));
        let sign_a = store.sign_once_and_burn(
            &path_b,
            SignRequest {
                variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All, index: idx_a,
                msg_hex: encode_0x(&[0x77; 32]), tx_hash: encode_0x(&[0x76; 32]),
                destination: "ckt1a".into(), partial_inputs: vec![], partial_output_shannons: None,
                fee_shannons: Some(1200), prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
             signed_tx_bytes_hex: None, cycles: None, },
            now + 4000,
        );
        assert!(sign_a.is_ok(), "A must be able to sign after verification: {:?}", sign_a.err());

        // C & D: private key erased on disk and in RAM, burn_record written, signing rejected.
        let reloaded = UnlockedKeystore::unlock(&path_b, pass).unwrap();
        for (la, idx) in [(&la_c, idx_c), (&la_d, idx_d)] {
            let e = reloaded.get_entry_summary(VaultVariant::WotsC, idx).unwrap();
            assert!(e.sk_seed_hex.is_none() && e.burn_record.is_some() && !e.chain_unverified);
            assert_eq!(e.lock_args_hex, la.to_lowercase());
        }
        assert_eq!(store.get_entry_summary(VaultVariant::WotsC, idx_c).unwrap().burn_record.as_ref().unwrap().tx_hash, tx_c);
        assert!(store.sign_once_and_burn(
            &path_b,
            SignRequest {
                variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All, index: idx_c,
                msg_hex: encode_0x(&[0x99; 32]), tx_hash: encode_0x(&[0x98; 32]),
                destination: "ckt1x".into(), partial_inputs: vec![], partial_output_shannons: None,
                fee_shannons: Some(1200), prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
             signed_tx_bytes_hex: None, cycles: None, },
            now + 5000,
        ).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compact_tombstone_aad_tamper_rejected_and_legacy_formats_still_open() {
        let dir = std::env::temp_dir().join(format!(
            "woov_tomb_compat_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ks.enc");
        let pass = "compat-passphrase-1";
        let mut ks = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();

        // --- Legacy v1 JSON patch still decrypts, and `get_or_create_backup_patch` upgrades it ---
        let entry0 = ks.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let mut clean_entry = entry0.clone();
        clean_entry.pending_backup_patch = None;
        let json_pt = serde_json::to_vec(&clean_entry).unwrap();
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let aad_v1 = patch_aad_bytes(ks.kdf_salt_b64(), entry0.variant, entry0.index, &entry0.lock_args_hex);
        let cipher = Aes256Gcm::new_from_slice(&ks.enc_key[..]).unwrap();
        let ct_v1 = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: &json_pt, aad: &aad_v1 }).unwrap();
        let nonce_b64 = B64.encode(nonce);
        let ct_b64 = B64.encode(&ct_v1);
        let legacy_patch = EncryptedVaultPatch {
            variant: entry0.variant,
            index: entry0.index,
            lock_args_hex: entry0.lock_args_hex.to_lowercase(),
            created_at_unix: entry0.created_at_unix,
            nonce_b64,
            patch_cipher_b64: ct_b64,
            content_hash_hex: compute_patch_content_hash_hex(entry0.variant, entry0.index, &entry0.lock_args_hex, &B64.encode(nonce), &B64.encode(&ct_v1)),
        };
        let restored_legacy = open_vault_patch(&legacy_patch, &ks.enc_key, ks.kdf_salt_b64()).unwrap();
        assert_eq!(restored_legacy.sk_seed_hex, entry0.sk_seed_hex);

        // Inject legacy pending patch into unburned vault #1 and confirm identity is PRESERVED
        // (phone may already have stored this exact patch before desktop app upgrade).
        ks.create_next_vault_with_options(&path, VaultVariant::WotsC, 1_700_000_100, false, None).unwrap();
        let entry1 = ks.get_entry_summary(VaultVariant::WotsC, 1).unwrap().clone();
        let legacy_v1_for_v1 = seal_legacy_patch_for_entry(&entry1, &ks.enc_key, ks.kdf_salt_b64());
        ks.plaintext.entries_c.iter_mut().find(|e| e.index == 1).unwrap().pending_backup_patch = Some(legacy_v1_for_v1.clone());
        let kept = ks.get_or_create_backup_patch(&path, VaultVariant::WotsC, 1, None).unwrap();
        assert_eq!(kept.content_hash_hex, legacy_v1_for_v1.content_hash_hex, "pending patch identity must not be resealed on upgrade");
        assert_eq!(kept.patch_cipher_b64, legacy_v1_for_v1.patch_cipher_b64);
        let opened_v1 = open_vault_patch(&kept, &ks.enc_key, ks.kdf_salt_b64()).unwrap();
        assert_eq!(opened_v1.sk_seed_hex, entry1.sk_seed_hex);

        // Legacy patch placed in envelope `incremental_patches` also imports with secret intact.
        let mut env_legacy = ks.read_or_seal_envelope(&path, None).unwrap();
        env_legacy.meta = None;
        env_legacy.incremental_patches = vec![legacy_patch];
        let import_legacy_path = dir.join("import_legacy.enc");
        let (imported_legacy, ret_meta) = UnlockedKeystore::import_encrypted_backup_with_meta(
            &import_legacy_path,
            &serde_json::to_string(&env_legacy).unwrap(),
            pass,
        ).unwrap();
        assert!(ret_meta.is_none(), "returned meta keeps legacy semantics");
        let disk_env: EncryptedEnvelope = serde_json::from_str(&fs::read_to_string(&import_legacy_path).unwrap()).unwrap();
        assert!(disk_env.meta.is_some(), "import must backfill outer meta header on disk");
        assert!(imported_legacy.get_entry_summary(VaultVariant::WotsC, 0).unwrap().sk_seed_hex.is_some());

        // --- Burn vault #1 (Partial) and verify compact tombstone AAD rejects tampering ---
        ks.confirm_vault_backup_entry(&path, VaultVariant::WotsC, 1, None).unwrap();
        let _ = ks.sign_once_and_burn(
            &path,
            SignRequest {
                variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::Partial, index: 1,
                msg_hex: encode_0x(&[0x12; 32]), tx_hash: encode_0x(&[0x34; 32]),
                destination: "ckt1dest".into(), partial_inputs: vec![], partial_output_shannons: Some("1000".into()),
                fee_shannons: Some(1000), prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
             signed_tx_bytes_hex: None, cycles: None, },
            1_700_000_200,
        ).unwrap();
        ks.update_burn_receipt(&path, VaultVariant::WotsC, 1, BurnReceiptUpdate {
            tx_hash: encode_0x(&[0x34; 32]), cycles: None, fee_shannons: Some(1000),
            increment_bump: false, mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None}).unwrap();
        confirm_for_test(&mut ks, &path, VaultVariant::WotsC, 1);
        let (tn, tc) = ks.seal_entry_burn_tombstone(VaultVariant::WotsC, 1).unwrap();
        assert_eq!(B64.decode(&tc).unwrap().len(), COMPACT_TOMBSTONE_CT_LEN);
        let v1_entry = ks.get_entry_summary(VaultVariant::WotsC, 1).unwrap().clone();
        let good_receipt = PublicBurnReceipt {
            variant: v1_entry.variant, index: 1, lock_args_hex: v1_entry.lock_args_hex.clone(),
            pk_root_hex: String::new(), pub_seed_hex: String::new(), randomizer_hex: None,
            created_at_unix: v1_entry.created_at_unix, tombstone_nonce_b64: tn, tombstone_cipher_b64: tc,
            burn_record: ks.get_entry_summary(VaultVariant::WotsC, 1).unwrap().burn_record.clone().unwrap(),
        };
        assert!(open_burn_tombstone(&good_receipt, &ks.enc_key, ks.kdf_salt_b64()).is_ok());

        // Tamper with each AAD-bound outer field -> AEAD verification must fail.
        let mut t1 = good_receipt.clone();
        t1.burn_record.tx_hash = encode_0x(&[0x99; 32]);
        assert!(open_burn_tombstone(&t1, &ks.enc_key, ks.kdf_salt_b64()).is_err());

        let mut t2 = good_receipt.clone();
        t2.created_at_unix += 1;
        assert!(open_burn_tombstone(&t2, &ks.enc_key, ks.kdf_salt_b64()).is_err());

        let mut t3 = good_receipt.clone();
        t3.burn_record.sighash_mode = SighashModeArg::All;
        assert!(open_burn_tombstone(&t3, &ks.enc_key, ks.kdf_salt_b64()).is_err());

        let mut t4 = good_receipt.clone();
        t4.burn_record.broadcast_completed = false;
        assert!(open_burn_tombstone(&t4, &ks.enc_key, ks.kdf_salt_b64()).is_err());

        // Unauthenticated forged receipt cannot wipe a fresh vault's secret via envelope import.
        let mut forged_env = ks.read_or_seal_envelope(&path, None).unwrap();
        forged_env.public_burn_receipts = vec![PublicBurnReceipt {
            lock_args_hex: ks.get_entry_summary(VaultVariant::WotsC, 0).unwrap().lock_args_hex.clone(),
            ..t1
        }];
        let target_path = dir.join("forged_target.enc");
        assert!(UnlockedKeystore::import_encrypted_backup_with_meta(
            &target_path, &serde_json::to_string(&forged_env).unwrap(), pass,
        ).is_err());
        assert!(!target_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    const SID: &str = "testnet|0xabcdef|type";

    fn obs_for(
        la: &str,
        script_id: &str,
        checked: bool,
        live: u64,
        hist: u64,
        spend: u64,
        tx: Option<String>,
    ) -> VaultChainObservation {
        VaultChainObservation {
            lock_args_hex: la.to_string(),
            script_id: script_id.to_string(),
            chain_checked: checked,
            live_cell_count: live,
            history_tx_count: hist,
            spend_tx_count: spend,
            first_spend_tx_hash: tx,
        }
    }

    fn seal_legacy_patch_for_entry(
        entry: &VaultEntry,
        key: &[u8; 32],
        salt: &str,
    ) -> EncryptedVaultPatch {
        let mut clean = entry.clone();
        clean.pending_backup_patch = None;
        let mut json_pt = serde_json::to_vec(&clean).unwrap();
        clean.wipe_secret();
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let aad = patch_aad_bytes(salt, entry.variant, entry.index, &entry.lock_args_hex);
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &json_pt, aad: &aad })
            .unwrap();
        json_pt.zeroize();
        let nonce_b64 = B64.encode(nonce);
        let patch_cipher_b64 = B64.encode(ct);
        let content_hash_hex = compute_patch_content_hash_hex(
            entry.variant,
            entry.index,
            &entry.lock_args_hex,
            &nonce_b64,
            &patch_cipher_b64,
        );
        EncryptedVaultPatch {
            variant: entry.variant,
            index: entry.index,
            lock_args_hex: entry.lock_args_hex.to_lowercase(),
            created_at_unix: entry.created_at_unix,
            nonce_b64,
            patch_cipher_b64,
            content_hash_hex,
        }
    }

    #[test]
    fn test_chain_safety_no_false_positive_wipe_on_ambiguous_or_unbound_obs() {
        let dir = std::env::temp_dir().join(format!(
            "woov_no_false_wipe_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path_a = dir.join("a.enc");
        let path_b = dir.join("b.enc");
        let pass = "false-wipe-test-pass";
        let mut ks = UnlockedKeystore::create_new(&path_a, pass, 1_700_000_000).unwrap();
        ks.create_next_vault(&path_a, VaultVariant::WotsC, 1_700_000_100).unwrap();
        let backup_json = ks.export_encrypted_backup(&path_a).unwrap();

        // Import quarantines on first write.
        let (mut store, _) = UnlockedKeystore::import_encrypted_backup_with_meta(&path_b, &backup_json, pass).unwrap();
        let la1 = store.plaintext.entries_c.iter().find(|e| e.index == 1).unwrap().lock_args_hex.clone();
        assert!(store.get_entry_summary(VaultVariant::WotsC, 1).unwrap().chain_unverified);

        // 1. Funding race: 0 live cells + output-only history, 0 spend inputs -> stay quarantined, NEVER wipe!
        let r1 = store.apply_chain_safety_observations(&path_b, &[obs_for(&la1, SID, true, 0, 5, 0, None)], None).unwrap();
        assert!(r1.wiped_on_chain_lock_args.is_empty());
        let e1 = store.get_entry_summary(VaultVariant::WotsC, 1).unwrap().clone();
        assert!(e1.sk_seed_hex.is_some() && e1.chain_unverified && e1.burn_record.is_none());

        // 2. Spend claimed but missing/invalid tx hash -> stay quarantined, never fabricate 0x00 hash.
        let r2 = store.apply_chain_safety_observations(
            &path_b,
            &[
                obs_for(&la1, SID, true, 0, 5, 2, None),
                obs_for(&la1, SID, true, 0, 5, 1, Some("0x1234".into())),
            ],
            None,
        ).unwrap();
        assert!(r2.wiped_on_chain_lock_args.is_empty());
        assert!(store.get_entry_summary(VaultVariant::WotsC, 1).unwrap().sk_seed_hex.is_some());

        // 3. Unbound observation (empty script_id) is ignored.
        let r3 = store.apply_chain_safety_observations(&path_b, &[obs_for(&la1, "", true, 0, 0, 0, None)], None).unwrap();
        assert!(r3.wiped_on_chain_lock_args.is_empty());
        assert!(store.get_entry_summary(VaultVariant::WotsC, 1).unwrap().chain_unverified);

        // 4. Offline observation never clears.
        assert_eq!(
            evaluate_vault_chain_safety(&e1, Some(&obs_for(&la1, SID, false, 1, 1, 0, None))),
            ChainSafetyVerdict::KeepQuarantinedOffline
        );

        // 5. Script-bound unspent verification records ONLY that script and does NOT auto-unquarantine;
        //    explicit confirmation releases it (and cannot release on another script).
        store.apply_chain_safety_observations(&path_b, &[obs_for(&la1, "testnet|0xabc|type", true, 1, 1, 0, None)], None).unwrap();
        let e1b = store.get_entry_summary(VaultVariant::WotsC, 1).unwrap();
        assert!(e1b.chain_unverified);
        assert_eq!(e1b.chain_verified_script_ids, vec!["testnet|0xabc|type".to_string()]);
        assert_eq!(
            store.confirm_restored_vaults_chain_status(&path_b, std::slice::from_ref(&la1), "wrong-script", None).unwrap(),
            0
        );
        assert_eq!(
            store.confirm_restored_vaults_chain_status(&path_b, std::slice::from_ref(&la1), "testnet|0xabc|type", None).unwrap(),
            1
        );
        let e2 = store.get_entry_summary(VaultVariant::WotsC, 1).unwrap();
        assert!(!e2.chain_unverified);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_confirm_only_adds_specific_script_to_confirmed_list() {
        let dir = std::env::temp_dir().join(format!(
            "woov_multi_script_confirm_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path_a = dir.join("a.enc");
        let path_b = dir.join("b.enc");
        let pass = "multi-script-confirm-pass";
        let mut ks = UnlockedKeystore::create_new(&path_a, pass, 1_700_000_000).unwrap();
        ks.create_next_vault(&path_a, VaultVariant::WotsC, 1_700_000_100).unwrap();
        let backup_json = ks.export_encrypted_backup(&path_a).unwrap();
        let (mut store, _) = UnlockedKeystore::import_encrypted_backup_with_meta(&path_b, &backup_json, pass).unwrap();
        let la1 = store.plaintext.entries_c.iter().find(|e| e.index == 1).unwrap().lock_args_hex.clone();
        let sid_a = "testnet|0xaaaa|type";
        let sid_b = "testnet|0xbbbb|type";

        // Verify BOTH scripts A and B online in one batch:
        store.apply_chain_safety_observations(
            &path_b,
            &[
                obs_for(&la1, sid_a, true, 1, 1, 0, None),
                obs_for(&la1, sid_b, true, 0, 0, 0, None),
            ],
            None,
        ).unwrap();
        let e = store.get_entry_summary(VaultVariant::WotsC, 1).unwrap();
        assert_eq!(e.chain_verified_script_ids.len(), 2);
        assert!(e.chain_confirmed_script_ids.is_empty());
        assert!(e.chain_unverified);

        // Confirm ONLY script A:
        assert_eq!(
            store.confirm_restored_vaults_chain_status(&path_b, std::slice::from_ref(&la1), sid_a, None).unwrap(),
            1
        );
        let e2 = store.get_entry_summary(VaultVariant::WotsC, 1).unwrap();
        assert_eq!(e2.chain_confirmed_script_ids, vec![sid_a.to_string()]);
        assert!(!e2.chain_unverified);
        assert!(e2.chain_verified_script_ids.contains(&sid_b.to_string()), "B still verified but NOT confirmed");

        // Later online verification for B must NOT auto-confirm B:
        store.apply_chain_safety_observations(
            &path_b,
            &[obs_for(&la1, sid_b, true, 1, 1, 0, None)],
            None,
        ).unwrap();
        let e3 = store.get_entry_summary(VaultVariant::WotsC, 1).unwrap();
        assert_eq!(e3.chain_confirmed_script_ids, vec![sid_a.to_string()]);

        // Reload from disk: confirmed list persists only script A.
        let reloaded = UnlockedKeystore::unlock(&path_b, pass).unwrap();
        assert_eq!(reloaded.get_entry_summary(VaultVariant::WotsC, 1).unwrap().chain_confirmed_script_ids, vec![sid_a.to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    fn unique_merge_dir(tag: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("woov_merge_dir_{tag}_{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sk_of_entry(ks: &UnlockedKeystore, variant: VaultVariant, lock_args: &str) -> Option<String> {
        ks.entries_for(variant)
            .iter()
            .find(|e| e.lock_args_hex.eq_ignore_ascii_case(lock_args))
            .and_then(|e| e.sk_seed_hex.clone())
    }

    fn find_entry_by_lock(ks: &UnlockedKeystore, variant: VaultVariant, lock_args: &str) -> VaultEntry {
        ks.entries_for(variant)
            .iter()
            .find(|e| e.lock_args_hex.eq_ignore_ascii_case(lock_args))
            .expect("vault with lock_args exists")
            .clone()
    }

    fn assert_unique_indices(ks: &UnlockedKeystore, variant: VaultVariant) {
        let mut seen = std::collections::HashSet::new();
        for e in ks.entries_for(variant) {
            assert!(seen.insert(e.index), "duplicate index {} after merge", e.index);
        }
    }

    fn burn_req(index: u32, tag: u8) -> SignRequest {
        SignRequest {
            variant: VaultVariant::WotsC,
            sighash_mode: SighashModeArg::All,
            index,
            msg_hex: encode_0x(&[tag; 32]),
            tx_hash: encode_0x(&[tag.wrapping_add(1); 32]),
            destination: "ckt1q_destination".to_string(),
            partial_inputs: vec![],
            partial_output_shannons: None,
            fee_shannons: None,
            prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
            signed_tx_bytes_hex: None,
            cycles: None,
        }
    }

    fn init_unpaired_guard(dir: &Path, name: &str) -> (std::path::PathBuf, DeviceGuardState) {
        let dev_path = dir.join(format!("{name}_device.json"));
        let g = DeviceGuardState::load_or_init(&dev_path, 1_700_000_000).unwrap();
        (dev_path, g)
    }

    /// Pairs a real DeviceGuardState with `ks` and persists binding into the keystore.
    fn pair_guard_with_local(
        ks: &mut UnlockedKeystore,
        path: &Path,
        dir: &Path,
        name: &str,
    ) -> (std::path::PathBuf, DeviceGuardState) {
        let (dev_path, mut guard) = init_unpaired_guard(dir, name);
        let env = ks.read_or_seal_envelope(path, None).unwrap();
        let pair = guard.begin_pairing(&dev_path, &env, 1_700_000_001).unwrap();
        let pair_p: crate::guard::GuardPairPayload =
            crate::guard::decode_guard_uri(&pair.uri, "pair").unwrap();
        let code = crate::guard::compute_guard_code6(
            &pair_p.pairing_secret_hex,
            "PAIR",
            &pair_p.device_id,
            "pair",
            &pair_p.keystore_digest_hex,
        )
        .unwrap();
        guard
            .confirm_pairing(&dev_path, &code, ks.kdf_salt_b64(), 1_700_000_002)
            .unwrap();
        ks.set_guard_binding(true, guard.revision, Some(guard.device_id.clone()));
        let meta = guard.build_envelope_meta(ks.total_vault_count(), 1_700_000_002);
        ks.save_durable_with_meta(path, Some(meta)).unwrap();
        (dev_path, guard)
    }

    #[test]
    fn test_merge_preserves_local_only_unburned_and_reassigns_conflicting_indices() {
        let dir = unique_merge_dir("idx");
        let local_pass = "local-merge-pass-1";
        let backup_pass = "backup-other-pass-2";
        let path_l = dir.join("keystore.enc");
        let path_b = dir.join("other_source.enc");

        let mut local = UnlockedKeystore::create_new(&path_l, local_pass, 1_700_000_000).unwrap();
        for t in 0..3u64 {
            local.create_next_vault(&path_l, VaultVariant::WotsC, 1_700_000_010 + t).unwrap();
        }
        let local_wc_count = local.plaintext.entries_c.len();

        let mut backup = UnlockedKeystore::create_new(&path_b, backup_pass, 1_700_000_100).unwrap();
        backup.create_next_vault(&path_b, VaultVariant::WotsC, 1_700_000_105).unwrap();
        // Backup WotsC also uses indices 0,1 — colliding with local indices 0,1 but different lock_args.
        let backup_json = backup.export_encrypted_backup(&path_b).unwrap();

        let local_only_c: Vec<(String, String)> = local.plaintext.entries_c.iter()
            .map(|e| (e.lock_args_hex.clone(), e.sk_seed_hex.clone().unwrap()))
            .collect();
        let local_plus_la = local.get_entry_summary(VaultVariant::WotsPlus, 0).unwrap().lock_args_hex.clone();
        let local_plus_sk = local.get_entry_summary(VaultVariant::WotsPlus, 0).unwrap().sk_seed_hex.clone();
        let orig_disk_bytes = fs::read(&path_l).unwrap();

        let mut slot = Some(local);
        let (dev_path, mut guard) = init_unpaired_guard(&dir, "idx_local");
        let res = import_backup_transactional(
            &path_l, &dev_path, &mut slot, &mut guard, &backup_json, backup_pass, None,
        ).expect("merge succeeds");

        assert_eq!(res.mode, "merged");
        assert_eq!(res.added_count, backup.total_vault_count());
        assert_eq!(res.already_present_count, 0);
        assert_eq!(res.local_only_unburned_preserved, 5);
        assert!(res.pre_import_backup_path.is_some());

        assert!(UnlockedKeystore::unlock(&path_l, backup_pass).is_err());
        let reloaded = UnlockedKeystore::unlock(&path_l, local_pass).expect("unlock with local pass");
        assert_eq!(reloaded.kdf_salt_b64(), slot.as_ref().unwrap().kdf_salt_b64(), "keeps local KDF salt");
        assert_unique_indices(&reloaded, VaultVariant::WotsC);
        assert_unique_indices(&reloaded, VaultVariant::WotsPlus);

        for (la, sk) in &local_only_c {
            let entry = find_entry_by_lock(&reloaded, VaultVariant::WotsC, la);
            assert_eq!(entry.sk_seed_hex.as_deref(), Some(sk.as_str()));
            assert!(entry.burn_record.is_none());
            assert!(!entry.restored_from_backup, "local native key must not be marked restored");
            assert!(!entry.chain_unverified, "local native key must not be quarantined");
        }
        let plus_e = find_entry_by_lock(&reloaded, VaultVariant::WotsPlus, &local_plus_la);
        assert_eq!(plus_e.sk_seed_hex, local_plus_sk);

        for b_entry in &backup.plaintext.entries_c {
            let merged_entry = find_entry_by_lock(&reloaded, VaultVariant::WotsC, &b_entry.lock_args_hex);
            assert!(merged_entry.index >= local_wc_count as u32, "new index must be >= local max+1");
            assert_eq!(merged_entry.sk_seed_hex, b_entry.sk_seed_hex, "correct secret mapping for imported lock_args");
        }

        // Pre-import snapshot is the EXACT byte copy of pre-import keystore.enc and decrypts cleanly.
        let snap_path = std::path::PathBuf::from(res.pre_import_backup_path.unwrap());
        assert_eq!(fs::read(&snap_path).unwrap(), orig_disk_bytes, "snapshot is exact pre-import disk bytes");
        let snap_ks = UnlockedKeystore::unlock(&snap_path, local_pass).expect("snapshot decryptable");
        for (la, sk) in &local_only_c {
            assert_eq!(sk_of_entry(&snap_ks, VaultVariant::WotsC, la).as_deref(), Some(sk.as_str()));
        }
        assert_eq!(sk_of_entry(&snap_ks, VaultVariant::WotsPlus, &local_plus_la).as_deref(), local_plus_sk.as_deref(),
            "snapshot also contains local WotsPlus private key");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_never_resurrects_local_burn_and_applies_authenticated_burn() {
        let dir = unique_merge_dir("burn");
        let pass = "merge-burn-pass-99";

        // Case 1: local burned; old backup has live sk_seed -> never resurrect, never alter local burn_record.
        let path_l1 = dir.join("local1.enc");
        let mut l1 = UnlockedKeystore::create_new(&path_l1, pass, 1_700_000_000).unwrap();
        l1.create_next_vault(&path_l1, VaultVariant::WotsC, 1_700_000_005).unwrap();
        let old_backup_json = l1.export_encrypted_backup(&path_l1).unwrap();
        l1.sign_once_and_burn(&path_l1, burn_req(0, 11), 1_700_000_020).unwrap();
        confirm_for_test(&mut l1, &path_l1, VaultVariant::WotsC, 0);
        l1.mark_burn_synced_to_guard(&path_l1, VaultVariant::WotsC, 0, None).unwrap();
        let local_burn_rec_before = l1.get_entry_summary(VaultVariant::WotsC, 0).unwrap().burn_record.clone();
        let bytes_before = fs::read(&path_l1).unwrap();

        let mut slot1 = Some(l1);
        let (dev1, mut g1) = init_unpaired_guard(&dir, "burn1");
        let res1 = import_backup_transactional(
            &path_l1, &dev1, &mut slot1, &mut g1, &old_backup_json, pass, None,
        ).unwrap();
        assert_eq!(res1.mode, "merged");
        assert_eq!(res1.added_count, 0);
        assert!(res1.pre_import_backup_path.is_none(), "no changes -> no keystore rewrite/snapshot");
        assert_eq!(fs::read(&path_l1).unwrap(), bytes_before, "disk bytes identical on pure repeat/no-op");

        let r1 = UnlockedKeystore::unlock(&path_l1, pass).unwrap();
        let burned0 = r1.get_entry_summary(VaultVariant::WotsC, 0).unwrap();
        assert!(burned0.sk_seed_hex.is_none());
        assert_eq!(burned0.burn_record.as_ref(), local_burn_rec_before.as_ref(), "local burn record untouched");

        // Case 2: backup has authenticated burn_record for vault still unburned locally -> burn locally,
        // without inheriting source's burn_synced_to_guard=true.
        let path_l2 = dir.join("local2.enc");
        let path_clone = dir.join("clone.enc");
        let l2 = UnlockedKeystore::create_new(&path_l2, pass, 1_700_000_000).unwrap();
        fs::copy(&path_l2, &path_clone).unwrap();
        let mut cloned = UnlockedKeystore::unlock(&path_clone, pass).unwrap();
        cloned.sign_once_and_burn(&path_clone, burn_req(0, 33), 1_700_000_030).unwrap();
        confirm_for_test(&mut cloned, &path_clone, VaultVariant::WotsC, 0);
        cloned.mark_burn_synced_to_guard(&path_clone, VaultVariant::WotsC, 0, None).unwrap();
        let burned_backup_json = cloned.export_encrypted_backup(&path_clone).unwrap();
        assert!(cloned.get_entry_summary(VaultVariant::WotsC, 0).unwrap().burn_record.as_ref().unwrap().burn_synced_to_guard);

        let target_la = l2.get_entry_summary(VaultVariant::WotsC, 0).unwrap().lock_args_hex.clone();
        let mut slot2 = Some(l2);
        let (dev2, mut g2) = init_unpaired_guard(&dir, "burn2");
        let res2 = import_backup_transactional(
            &path_l2, &dev2, &mut slot2, &mut g2, &burned_backup_json, pass, None,
        ).unwrap();
        assert_eq!(res2.burn_applied_count, 1);
        let r2 = UnlockedKeystore::unlock(&path_l2, pass).unwrap();
        let entry2 = find_entry_by_lock(&r2, VaultVariant::WotsC, &target_la);
        assert!(entry2.sk_seed_hex.is_none(), "stale local secret wiped by authenticated burn_record");
        let rec2 = entry2.burn_record.expect("burn record applied");
        assert_eq!(rec2.index, entry2.index, "burn_record.index aligned with entry.index");
        assert!(!rec2.burn_synced_to_guard, "must NOT inherit source's burn_synced_to_guard ack");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_phone_v2_burn_tombstone_without_public_params_applies_burn() {
        let dir = unique_merge_dir("phoneburn");
        let pass = "phone-burn-pass-123";
        let path_l = dir.join("local.enc");
        let path_phone_src = dir.join("phone_base.enc");
        let phone_envelope_path = dir.join("phone_export.env");

        let mut l = UnlockedKeystore::create_new(&path_l, pass, 1_700_000_000).unwrap();
        l.create_next_vault(&path_l, VaultVariant::WotsC, 1_700_000_010).unwrap();
        let local_pk_root_before = l.get_entry_summary(VaultVariant::WotsC, 1).unwrap().pk_root_hex.clone();
        let target_la = l.get_entry_summary(VaultVariant::WotsC, 1).unwrap().lock_args_hex.clone();

        // Phone had base envelope + incremental patch for vault #1, burned it, DELETED the patch,
        // and its vault #1 was NOT in phone's base envelope -> phone exports a public_burn_receipt
        // with NO pkRootHex / pubSeedHex / randomizerHex and an empty base envelope for this vault.
        fs::copy(&path_l, &path_phone_src).unwrap();
        let mut phone_base_ks = UnlockedKeystore::unlock(&path_phone_src, pass).unwrap();
        phone_base_ks.sign_once_and_burn(&path_phone_src, burn_req(1, 77), 1_700_000_050).unwrap();
        phone_base_ks.update_burn_receipt(
            &path_phone_src, VaultVariant::WotsC, 1,
            BurnReceiptUpdate {
                tx_hash: phone_base_ks.get_entry_summary(VaultVariant::WotsC, 1).unwrap().burn_record.as_ref().unwrap().tx_hash.clone(),
                cycles: None,
                fee_shannons: None,
                increment_bump: false,
                mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None},
        ).unwrap();
        confirm_for_test(&mut phone_base_ks, &path_phone_src, VaultVariant::WotsC, 1);
        let entry1 = phone_base_ks.get_entry_summary(VaultVariant::WotsC, 1).unwrap().clone();
        let rec1 = entry1.burn_record.clone().unwrap();
        let (nonce_b64, cipher_b64) = phone_base_ks
            .seal_entry_burn_tombstone(VaultVariant::WotsC, 1)
            .unwrap();
        let phone_receipt = PublicBurnReceipt {
            variant: VaultVariant::WotsC,
            index: 1,
            lock_args_hex: entry1.lock_args_hex.clone(),
            pk_root_hex: String::new(), // omitted on phone v2 BURN
            pub_seed_hex: String::new(), // omitted on phone v2 BURN
            randomizer_hex: None,
            created_at_unix: entry1.created_at_unix,
            tombstone_nonce_b64: nonce_b64,
            tombstone_cipher_b64: cipher_b64,
            burn_record: BurnRecord {
                index: 1,
                message_digest_hex: rec1.tx_hash.to_lowercase(),
                tx_hash: rec1.tx_hash.to_lowercase(),
                destination: rec1.destination.clone(),
                cycles: None,
                witness_bytes: rec1.witness_bytes,
                signed_at_unix: rec1.signed_at_unix,
                variant: VaultVariant::WotsC,
                sighash_mode: rec1.sighash_mode,
                witness_lock_hex: None,
                ctr: None,
                bump_count: 0,
                last_fee_shannons: None,
                partial_inputs: vec![],
                partial_output_shannons: None,
                burn_synced_to_guard: true,
                prepared_tx_json: None,
                broadcast_completed: true,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::ConfirmedOnChain, last_observed_status: None, confirmations: None, confirmed_at_unix: None},
        };
        let empty_base_pt = KeystorePlaintext {
            entries_c: vec![], // vault not in phone base (was incremental patch, now deleted)
            entries_plus: vec![],
            guard_enabled: false,
            guard_revision: 0,
            bound_device_id: None,
         requires_explicit_backup_gate: false, };
        let mut phone_env = EncryptedEnvelope::seal(
            &empty_base_pt,
            &phone_base_ks.enc_key,
            &phone_base_ks.kdf,
            None,
        ).unwrap();
        phone_env.public_burn_receipts = vec![phone_receipt];
        fs::write(&phone_envelope_path, serde_json::to_vec_pretty(&phone_env).unwrap()).unwrap();
        let phone_backup_json = fs::read_to_string(&phone_envelope_path).unwrap();

        // Sanity: env.open alone reconstructs a placeholder public-params burn entry.
        let (imported_preview, _) = UnlockedKeystore::decrypt_backup_in_memory(&phone_backup_json, pass).unwrap();
        let placeholder_entry = imported_preview.plaintext.entries_c.iter()
            .find(|e| e.lock_args_hex.eq_ignore_ascii_case(&target_la))
            .expect("reconstructed burn-only entry");
        assert_ne!(placeholder_entry.pk_root_hex, local_pk_root_before, "fixture must carry placeholder pk_root");

        let mut slot = Some(l);
        let (dev, mut g) = init_unpaired_guard(&dir, "phoneburn");
        let res = import_backup_transactional(
            &path_l, &dev, &mut slot, &mut g, &phone_backup_json, pass, None,
        ).expect("phone placeholder burn must merge and burn local key");

        assert_eq!(res.burn_applied_count, 1);
        let r = UnlockedKeystore::unlock(&path_l, pass).unwrap();
        let after = find_entry_by_lock(&r, VaultVariant::WotsC, &target_la);
        assert!(after.sk_seed_hex.is_none(), "local live key wiped by phone burn tombstone");
        assert!(after.burn_record.is_some());
        assert_eq!(after.pk_root_hex, local_pk_root_before, "kept real local public params, not placeholders");
        assert_eq!(r.plaintext.entries_c.iter().filter(|e| e.lock_args_hex.eq_ignore_ascii_case(&target_la)).count(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_new_secrets_quarantined_and_backup_confirmed_follows_local_guard() {
        let dir = unique_merge_dir("quar");
        let local_pass = "local-quar-pass-1";
        let src_pass = "src-quar-pass-22";
        let path_l = dir.join("local.enc");
        let path_s = dir.join("src.enc");

        let mut local = UnlockedKeystore::create_new(&path_l, local_pass, 1_700_000_000).unwrap();
        let (dev_l, mut guard_l) = pair_guard_with_local(&mut local, &path_l, &dir, "quar_paired");
        let mut src = UnlockedKeystore::create_new(&path_s, src_pass, 1_700_000_100).unwrap();
        // Source is unpaired so its native entries have backup_confirmed=true and non-quarantined flags.
        for e in src.plaintext.entries_c.iter_mut().chain(src.plaintext.entries_plus.iter_mut()) {
            assert!(e.backup_confirmed);
            e.restored_from_backup = true;
            e.chain_unverified = false;
            e.chain_verified_script_ids = vec!["testnet|0xabc|type".into()];
            e.chain_confirmed_script_ids = vec!["testnet|0xabc|type".into()];
        }
        src.save_durable(&path_s).unwrap();
        let backup_json = src.export_encrypted_backup(&path_s).unwrap();

        let mut slot = Some(local);
        let merge_res = import_backup_transactional(
            &path_l, &dev_l, &mut slot, &mut guard_l, &backup_json, src_pass, None,
        ).unwrap();
        assert!(merge_res.added_count > 0);
        assert!(guard_l.paired, "local pairing must remain paired on normal merge");

        let store = slot.as_ref().unwrap();
        let mut merged_count = 0;
        for e in store.plaintext.entries_c.iter().chain(store.plaintext.entries_plus.iter()) {
            let from_src = src.plaintext.entries_c.iter().chain(src.plaintext.entries_plus.iter())
                .any(|s| s.lock_args_hex == e.lock_args_hex);
            if from_src {
                merged_count += 1;
                assert!(e.restored_from_backup && e.chain_unverified);
                assert!(e.chain_verified_script_ids.is_empty() && e.chain_confirmed_script_ids.is_empty());
                assert!(!e.backup_confirmed, "paired local must require local Mobile Guard shadow backup first");
                assert!(e.pending_backup_patch.is_none(), "cross-key pending patch dropped");
            } else {
                assert!(!e.restored_from_backup && !e.chain_unverified);
            }
        }
        assert_eq!(merged_count, src.total_vault_count());

        // After user completes chain check + confirm, lazily resealed backup patch uses LOCAL key/index
        // and decrypts cleanly (no cross-KDF leftover patch).
        let merged_e = store.plaintext.entries_c.iter().find(|e| e.restored_from_backup).unwrap().clone();
        let mut merged_clone = UnlockedKeystore {
            plaintext: KeystorePlaintext {
                entries_c: store.plaintext.entries_c.clone(),
                entries_plus: store.plaintext.entries_plus.clone(),
                guard_enabled: store.guard_enabled(),
                guard_revision: store.guard_revision(),
                bound_device_id: store.bound_device_id().map(ToString::to_string),
             requires_explicit_backup_gate: false, },
            enc_key: store.enc_key.clone(),
            kdf: store.kdf.clone(),
                io_uncertain: false
            };
        let patch = merged_clone.get_or_create_backup_patch(&path_l, VaultVariant::WotsC, merged_e.index, None)
            .expect("seal new local patch");
        assert_eq!(patch.index, merged_e.index);
        let pt_opened = open_vault_patch(&patch, &store.enc_key, store.kdf_salt_b64()).unwrap();
        assert_eq!(pt_opened.lock_args_hex, merged_e.lock_args_hex);

        // Merged new secret cannot sign even directly (quarantined AND unconfirmed shadow backup).
        let mut slot_sign = UnlockedKeystore::unlock(&path_l, local_pass).unwrap();
        let err = slot_sign.sign_once_and_burn(&path_l, burn_req(merged_e.index, 44), 1_700_000_300).unwrap_err();
        assert!(err.contains("not yet confirmed") || err.contains("quarantined"), "blocked from signing: {err}");
        assert!(!slot_sign.get_entry_summary(VaultVariant::WotsC, merged_e.index).unwrap().burn_record.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_repeat_import_is_idempotent_and_preserves_confirmations() {
        let dir = unique_merge_dir("idem");
        let pass = "idem-pass-123456";
        let path_l = dir.join("local.enc");
        let path_b = dir.join("src.enc");

        let local = UnlockedKeystore::create_new(&path_l, pass, 1_700_000_000).unwrap();
        fs::copy(&path_l, &path_b).unwrap();
        let mut b = UnlockedKeystore::unlock(&path_b, pass).unwrap();
        b.create_next_vault(&path_b, VaultVariant::WotsC, 1_700_000_050).unwrap();
        b.create_next_vault(&path_b, VaultVariant::WotsC, 1_700_000_060).unwrap();
        let backup_json = b.export_encrypted_backup(&path_b).unwrap();

        let (dev, mut g) = init_unpaired_guard(&dir, "idem");
        let mut slot = Some(local);
        let r1 = import_backup_transactional(
            &path_l, &dev, &mut slot, &mut g, &backup_json, pass, None,
        ).unwrap();
        assert_eq!(r1.added_count, 2);
        assert!(r1.pre_import_backup_path.is_some());
        let rev_after_first = slot.as_ref().unwrap().guard_revision();

        // Verify online & confirm one merged vault.
        let added: Vec<String> = slot.as_ref().unwrap().plaintext.entries_c.iter()
            .filter(|e| e.restored_from_backup)
            .map(|e| e.lock_args_hex.clone())
            .collect();
        let target_la = &added[0];
        let sid = "testnet|0xlock|type";
        slot.as_mut().unwrap().apply_chain_safety_observations(
            &path_l, &[obs_for(target_la, sid, true, 1, 1, 0, None)], None,
        ).unwrap();
        assert_eq!(
            slot.as_mut().unwrap().confirm_restored_vaults_chain_status(&path_l, std::slice::from_ref(target_la), sid, None).unwrap(),
            1
        );
        let bytes_after_confirm = fs::read(&path_l).unwrap();
        let snap_files_before = fs::read_dir(dir.join("backups")).unwrap().count();

        // Repeat identical import from LOCKED session with local pass -> pure no-op on keystore.
        slot = None;
        let r2 = import_backup_transactional(
            &path_l, &dev, &mut slot, &mut g, &backup_json, pass, Some(pass),
        ).unwrap();
        assert!(slot.is_some(), "correct local pass on locked repeat import unlocks session");
        assert_eq!(r2.added_count, 0);
        assert!(r2.pre_import_backup_path.is_none(), "no extra snapshot written on no-op");
        assert_eq!(fs::read(&path_l).unwrap(), bytes_after_confirm, "original keystore bytes unchanged");
        assert_eq!(fs::read_dir(dir.join("backups")).unwrap().count(), snap_files_before);
        assert_eq!(slot.as_ref().unwrap().guard_revision(), rev_after_first);

        let e = find_entry_by_lock(slot.as_ref().unwrap(), VaultVariant::WotsC, target_la);
        assert!(!e.chain_unverified, "repeat import must not reset chain_unverified after confirmation");
        assert!(e.chain_confirmed_script_ids.contains(&sid.to_string()));
        assert_eq!(slot.as_ref().unwrap().plaintext.entries_c.len(), 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_wrong_passwords_and_write_failures_preserve_original() {
        let dir = unique_merge_dir("fail");
        let local_pass = "local-safe-pass-77";
        let backup_pass = "backup-safe-pass-88";
        let path_l = dir.join("keystore.enc");
        let path_b = dir.join("backup_src.enc");

        UnlockedKeystore::create_new(&path_l, local_pass, 1_700_000_000).unwrap();
        let mut b = UnlockedKeystore::create_new(&path_b, backup_pass, 1_700_000_100).unwrap();
        b.create_next_vault(&path_b, VaultVariant::WotsC, 1_700_000_105).unwrap();
        let backup_json = b.export_encrypted_backup(&path_b).unwrap();
        let orig_bytes = fs::read(&path_l).unwrap();
        let (dev_path, guard) = init_unpaired_guard(&dir, "fail_guard");

        let run_locked = |lp: Option<&str>, bp: &str| -> Result<ImportBackupResult, String> {
            let mut slot = None;
            let mut g = DeviceGuardState::load_or_init(&dev_path, 1_700_000_000).unwrap();
            import_backup_transactional(&path_l, &dev_path, &mut slot, &mut g, &backup_json, bp, lp)
        };

        assert!(run_locked(Some(local_pass), "wrong-backup-pass").is_err());
        assert!(run_locked(None, backup_pass).is_err());
        assert!(run_locked(Some("wrong-local-pass"), backup_pass).is_err());
        assert!(run_locked(None, "wrong-backup-pass").is_err());
        assert_eq!(fs::read(&path_l).unwrap(), orig_bytes);
        assert!(!dir.join("backups").exists(), "no snapshot dir created on password failure");

        // Also with an ALREADY UNLOCKED in-memory session slot: wrong backup pass leaves slot & guard untouched.
        {
            let unlocked_local = UnlockedKeystore::unlock(&path_l, local_pass).unwrap();
            let mut slot = Some(unlocked_local);
            let before_count = slot.as_ref().unwrap().total_vault_count();
            let mut g_snap = guard.clone();
            let g_rev_before = g_snap.revision;
            assert!(import_backup_transactional(
                &path_l, &dev_path, &mut slot, &mut g_snap, &backup_json, "wrong-backup-pass-unlocked", None,
            ).is_err());
            assert_eq!(slot.as_ref().unwrap().total_vault_count(), before_count, "unlocked slot still intact after wrong backup pass");
            assert_eq!(g_snap.revision, g_rev_before, "guard revision untouched on early wrong-password failure");
            assert_eq!(fs::read(&path_l).unwrap(), orig_bytes);
        }

        // Pre-import snapshot write failure (backups path is a regular file) -> original untouched.
        let backups_blocker = dir.join("backups");
        fs::write(&backups_blocker, b"not a directory").unwrap();
        assert!(run_locked(Some(local_pass), backup_pass).is_err());
        assert_eq!(fs::read(&path_l).unwrap(), orig_bytes);
        fs::remove_file(&backups_blocker).unwrap();

        // Keystore atomic commit failure (.tmp path blocked by directory) -> original untouched.
        let tmp_dir = dir.join("keystore.enc.tmp");
        fs::create_dir_all(&tmp_dir).unwrap();
        assert!(run_locked(Some(local_pass), backup_pass).is_err());
        assert_eq!(fs::read(&path_l).unwrap(), orig_bytes);
        fs::remove_dir_all(&tmp_dir).unwrap();

        // Fresh-target helper refuses overwrite too.
        assert!(UnlockedKeystore::import_encrypted_backup_with_meta(&path_l, &backup_json, backup_pass).is_err());
        assert_eq!(fs::read(&path_l).unwrap(), orig_bytes);

        // Positive locked merge with correct local pass succeeds and keeps local key.
        assert!(run_locked(Some(local_pass), backup_pass).is_ok());
        let after = UnlockedKeystore::unlock(&path_l, local_pass).unwrap();
        for e in &b.plaintext.entries_c {
            let me = find_entry_by_lock(&after, VaultVariant::WotsC, &e.lock_args_hex);
            assert_eq!(me.sk_seed_hex, e.sk_seed_hex);
            assert!(me.restored_from_backup && me.chain_unverified);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_import_locked_guard_reconcile_missing_device_json_and_pending_pair_invalidation() {
        let dir = unique_merge_dir("guardrec");
        let local_pass = "guard-rec-pass-11";
        let path_l = dir.join("local.enc");
        let path_src = dir.join("src.enc");

        let mut local = UnlockedKeystore::create_new(&path_l, local_pass, 1_700_000_000).unwrap();
        local.create_next_vault(&path_l, VaultVariant::WotsC, 1_700_000_010).unwrap();
        let (dev_l, _paired_g) = pair_guard_with_local(&mut local, &path_l, &dir, "gr_pair");
        // Export an OLD backup from before local created extra vault, and a backup that only has subset -> no-op possible.
        // Use a backup containing ONLY vault #0 lock_args? Build by exporting local BEFORE adding vault #1 would need snapshot before create; instead export current for no-op and a modified src for changed.

        // Simulate app restart with device.json DELETED: DeviceGuardState loads unpaired default.
        fs::remove_file(&dev_l).unwrap();
        let mut fresh_guard = DeviceGuardState::load_or_init(&dev_l, 1_700_000_100).unwrap();
        assert!(!fresh_guard.paired);

        // 1. Wrong backup pass -> fails BEFORE reconcile: guard_st unchanged and device.json not recreated.
        let mut slot = None;
        let self_backup = local.export_encrypted_backup(&path_l).unwrap();
        assert!(import_backup_transactional(
            &path_l, &dev_l, &mut slot, &mut fresh_guard, &self_backup, "wrong-bak-pass", Some(local_pass),
        ).is_err());
        assert!(!fresh_guard.needs_handover && slot.is_none());

        // 2. Locked no-op merge -> MUST reconcile into needs_handover because device.json was lost.
        import_backup_transactional(
            &path_l, &dev_l, &mut slot, &mut fresh_guard, &self_backup, local_pass, Some(local_pass),
        ).expect("no-op merge unlocks with verified local pass");
        assert!(fresh_guard.needs_handover && !fresh_guard.paired, "missing device.json must fail closed into needs_handover");
        assert!(slot.is_some());

        // 3. Changed merge also reconciles when guard binding broken, and keeps local KDF/binding.
        let src = UnlockedKeystore::create_new(&path_src, "src-pass-9876", 1_700_000_200).unwrap();
        let src_json = src.export_encrypted_backup(&path_src).unwrap();
        let mut slot2 = None;
        let mut g2 = DeviceGuardState::load_or_init(&dev_l, 1_700_000_300).unwrap();
        // Clear needs_handover manually in this fixture to test reconcile on changed merge directly:
        g2.needs_handover = false;
        g2.save(&dev_l).unwrap();
        import_backup_transactional(
            &path_l, &dev_l, &mut slot2, &mut g2, &src_json, "src-pass-9876", Some(local_pass),
        ).expect("changed merge still merges vaults safely");
        assert!(g2.needs_handover, "changed merge must also keep fail-closed needs_handover");

        // 4. Pending PAIR session must be invalidated when merge changes vault set so old PAIR code
        //    cannot mark merged vaults backup_confirmed via mark_all_backups_confirmed.
        let path_l4 = dir.join("local4.enc");
        let l4 = UnlockedKeystore::create_new(&path_l4, local_pass, 1_700_000_000).unwrap();
        let (dev4, mut g4) = init_unpaired_guard(&dir, "pair_pending");
        let env4 = l4.read_or_seal_envelope(&path_l4, None).unwrap();
        let pair = g4.begin_pairing(&dev4, &env4, 1_700_000_001).unwrap();
        let pair_p: crate::guard::GuardPairPayload = crate::guard::decode_guard_uri(&pair.uri, "pair").unwrap();
        let code = crate::guard::compute_guard_code6(
            &pair_p.pairing_secret_hex, "PAIR", &pair_p.device_id, "pair", &pair_p.keystore_digest_hex,
        ).unwrap();
        assert!(g4.pending_pairing_secret_hex.is_some());

        let src4 = UnlockedKeystore::create_new(&dir.join("src4.enc"), "src4-pass-12345", 1_700_000_400).unwrap();
        let src4_json = src4.export_encrypted_backup(&dir.join("src4.enc")).unwrap();
        let mut slot4 = Some(l4);
        import_backup_transactional(
            &path_l4, &dev4, &mut slot4, &mut g4, &src4_json, "src4-pass-12345", None,
        ).unwrap();
        assert!(g4.pending_pairing_secret_hex.is_none() && g4.pending_pairing_digest_hex.is_none(),
            "merge with vault changes must clear pending PAIR session");
        assert!(g4.confirm_pairing(&dev4, &code, slot4.as_ref().unwrap().kdf_salt_b64(), 1_700_000_500).is_err(),
            "old PAIR code must NOT confirm after merge changed keystore");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_rejects_stale_ram_vs_disk_and_vanished_file_and_cas_protects() {
        let dir = unique_merge_dir("cas");
        let pass = "cas-pass-123456";
        let path_l = dir.join("keystore.enc");
        let path_b = dir.join("other.enc");

        let local = UnlockedKeystore::create_new(&path_l, pass, 1_700_000_000).unwrap();
        let b = UnlockedKeystore::create_new(&path_b, "other-cas-pass-99", 1_700_000_100).unwrap();
        let backup_json = b.export_encrypted_backup(&path_b).unwrap();
        let (dev, mut g) = init_unpaired_guard(&dir, "cas");

        // Simulate process B modifying keystore on disk (adding vault #1) AFTER process A unlocked (slot holds RAM state).
        let mut process_b = UnlockedKeystore::unlock(&path_l, pass).unwrap();
        process_b.create_next_vault(&path_l, VaultVariant::WotsC, 1_700_000_050).unwrap();
        let disk_before_import = fs::read(&path_l).unwrap();
        let b_new_la = process_b.get_entry_summary(VaultVariant::WotsC, 1).unwrap().lock_args_hex.clone();

        let mut stale_slot = Some(local);
        let err = import_backup_transactional(
            &path_l, &dev, &mut stale_slot, &mut g, &backup_json, "other-cas-pass-99", None,
        ).unwrap_err();
        assert!(err.contains("differs from unlocked session"), "stale RAM must be rejected: {err}");
        assert_eq!(fs::read(&path_l).unwrap(), disk_before_import, "disk from process B untouched");
        let check_disk = UnlockedKeystore::unlock(&path_l, pass).unwrap();
        assert!(sk_of_entry(&check_disk, VaultVariant::WotsC, &b_new_la).is_some(), "process B new vault key preserved");

        // Also CAS helper itself refuses mismatched expected bytes.
        assert!(process_b.save_durable_cas(&path_l, None, Some(b"stale bytes")).is_err());
        assert_eq!(fs::read(&path_l).unwrap(), disk_before_import);

        // Unlocked session in RAM, but keystore file deleted externally -> NEVER do fresh restore overwrite.
        fs::remove_file(&path_l).unwrap();
        let err2 = import_backup_transactional(
            &path_l, &dev, &mut stale_slot, &mut g, &backup_json, "other-cas-pass-99", None,
        ).unwrap_err();
        assert!(err2.contains("unlocked session"), "vanished disk under RAM session refused: {err2}");
        assert!(stale_slot.is_some(), "in-memory session keys preserved");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_ambiguous_local_or_imported_fails_closed_and_fold_is_order_independent() {
        let dir = unique_merge_dir("amb");
        let pass = "amb-pass-1234567";
        let path_l = dir.join("local.enc");
        let path_b = dir.join("src.enc");

        let local = UnlockedKeystore::create_new(&path_l, pass, 1_700_000_000).unwrap();
        let b = UnlockedKeystore::create_new(&path_b, pass, 1_700_000_100).unwrap();
        let backup_json = b.export_encrypted_backup(&path_b).unwrap();
        let (dev, mut g) = init_unpaired_guard(&dir, "amb");

        // 1. Local keystore containing two DIFFERENT entries with the SAME index -> fail closed.
        let mut amb_local_pt = local.plaintext.clone();
        let mut dup_idx = amb_local_pt.entries_c[0].clone();
        dup_idx.lock_args_hex = b.get_entry_summary(VaultVariant::WotsC, 0).unwrap().lock_args_hex.clone();
        dup_idx.pk_root_hex = b.get_entry_summary(VaultVariant::WotsC, 0).unwrap().pk_root_hex.clone();
        dup_idx.pub_seed_hex = b.get_entry_summary(VaultVariant::WotsC, 0).unwrap().pub_seed_hex.clone();
        dup_idx.sk_seed_hex = b.get_entry_summary(VaultVariant::WotsC, 0).unwrap().sk_seed_hex.clone();
        amb_local_pt.entries_c.push(dup_idx.clone());
        let amb_local_env = EncryptedEnvelope::seal(&amb_local_pt, &local.enc_key, &local.kdf, None).unwrap();
        fs::write(&path_l, serde_json::to_vec_pretty(&amb_local_env).unwrap()).unwrap();
        let bytes_before = fs::read(&path_l).unwrap();
        let mut slot = None;
        assert!(import_backup_transactional(
            &path_l, &dev, &mut slot, &mut g, &backup_json, pass, Some(pass),
        ).is_err());
        assert_eq!(fs::read(&path_l).unwrap(), bytes_before, "ambiguous local keystore left untouched");

        // 2. Import fold: [burn copy, live A, live B] with A.sk != B.sk must fail REGARDLESS of order.
        let base_e = b.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let mut live_b = base_e.clone();
        live_b.sk_seed_hex = Some(encode_0x(&[0xEE; 32]));
        let mut burn_copy = base_e.clone();
        burn_copy.wipe_secret();
        burn_copy.burn_record = Some(local.get_entry_summary(VaultVariant::WotsC, 0).unwrap()
            .sk_seed_hex.as_ref().map(|_| BurnRecord {
                index: base_e.index,
                message_digest_hex: encode_0x(&[1; 32]),
                tx_hash: encode_0x(&[2; 32]),
                destination: "d".into(),
                cycles: None,
                witness_bytes: 292,
                signed_at_unix: 1,
                variant: VaultVariant::WotsC,
                sighash_mode: SighashModeArg::All,
                witness_lock_hex: None,
                ctr: None,
                bump_count: 0,
                last_fee_shannons: None,
                partial_inputs: vec![],
                partial_output_shannons: None,
                burn_synced_to_guard: true,
                prepared_tx_json: None,
                broadcast_completed: true,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::ConfirmedOnChain, last_observed_status: None, confirmations: None, confirmed_at_unix: None}).unwrap());

        for perm in [
            vec![burn_copy.clone(), base_e.clone(), live_b.clone()],
            vec![live_b.clone(), burn_copy.clone(), base_e.clone()],
            vec![base_e.clone(), live_b.clone(), burn_copy.clone()],
        ] {
            let pt = KeystorePlaintext {
                entries_c: perm,
                entries_plus: vec![],
                guard_enabled: false,
                guard_revision: 0,
                bound_device_id: None,
             requires_explicit_backup_gate: false, };
            let imp_ks = UnlockedKeystore { plaintext: pt, enc_key: b.enc_key.clone(), kdf: b.kdf.clone() ,
                io_uncertain: false
            };
            let clean_local = UnlockedKeystore::unlock(
                // fresh untouched local path for pure merge check
                &{
                    let p2 = dir.join("clean_local.enc");
                    if !p2.exists() { UnlockedKeystore::create_new(&p2, pass, 1_700_000_000).unwrap(); }
                    p2
                },
                pass,
            ).unwrap();
            assert!(clean_local.merge_from_backup(&imp_ks, true).is_err(), "order-independent conflict detected");
        }

        // 3. Fresh restore into nonexistent path rejects duplicate indices in backup plaintext.
        let fresh_dup_pt = KeystorePlaintext {
            entries_c: vec![base_e.clone(), dup_idx], // both index 0? dup_idx had index 0 -> yes
            entries_plus: vec![],
            guard_enabled: false,
            guard_revision: 0,
            bound_device_id: None,
         requires_explicit_backup_gate: false, };
        assert_eq!(fresh_dup_pt.entries_c[0].index, fresh_dup_pt.entries_c[1].index);
        let env_fresh = EncryptedEnvelope::seal(&fresh_dup_pt, &b.enc_key, &b.kdf, None).unwrap();
        let fresh_target = dir.join("fresh_target.enc");
        assert!(UnlockedKeystore::import_encrypted_backup_with_meta(
            &fresh_target, &serde_json::to_string(&env_fresh).unwrap(), pass,
        ).is_err());
        assert!(!fresh_target.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_import_partial_failure_ordering_and_post_rename_convergence() {
        let dir = unique_merge_dir("partial");
        let local_pass = "partial-local-pass-1";
        let backup_pass = "partial-backup-pass-2";
        let path_l = dir.join("keystore.enc");
        let path_b = dir.join("src.enc");

        let local = UnlockedKeystore::create_new(&path_l, local_pass, 1_700_000_000).unwrap();
        // Start a pending PAIR session before merge.
        let (dev_path, mut guard) = init_unpaired_guard(&dir, "partial_guard");
        let env = local.read_or_seal_envelope(&path_l, None).unwrap();
        let pair = guard.begin_pairing(&dev_path, &env, 1_700_000_001).unwrap();
        let pair_p: crate::guard::GuardPairPayload =
            crate::guard::decode_guard_uri(&pair.uri, "pair").unwrap();
        let code = crate::guard::compute_guard_code6(
            &pair_p.pairing_secret_hex, "PAIR", &pair_p.device_id, "pair", &pair_p.keystore_digest_hex,
        ).unwrap();

        let b = UnlockedKeystore::create_new(&path_b, backup_pass, 1_700_000_100).unwrap();
        let backup_json = b.export_encrypted_backup(&path_b).unwrap();
        let orig_keystore_bytes = fs::read(&path_l).unwrap();

        // 1. Block keystore `.tmp` -> device.json (with pending cleared) already saved BEFORE keystore,
        //    keystore CAS fails -> original keystore untouched, pending PAIR invalid on disk after reload.
        let ks_tmp_blocker = dir.join("keystore.enc.tmp");
        fs::create_dir_all(&ks_tmp_blocker).unwrap();
        let mut slot = Some(local);
        let mut g_before = guard.clone();
        assert!(import_backup_transactional(
            &path_l, &dev_path, &mut slot, &mut g_before, &backup_json, backup_pass, None,
        ).is_err());
        assert_eq!(fs::read(&path_l).unwrap(), orig_keystore_bytes, "keystore untouched when commit fails");
        let mut disk_g = DeviceGuardState::load_or_init(&dev_path, 1_700_000_500).unwrap();
        assert!(disk_g.pending_pairing_secret_hex.is_none() && disk_g.pending_pairing_digest_hex.is_none(),
            "pending PAIR invalidation persisted BEFORE keystore replacement");
        assert!(disk_g.confirm_pairing(&dev_path, &code, slot.as_ref().unwrap().kdf_salt_b64(), 1_700_000_600).is_err());
        fs::remove_dir_all(&ks_tmp_blocker).unwrap();

        // 2. Inject post-rename dir-fsync failure: write MUST return Err (never fake durability) and
        //    import MUST lock session in memory so no stale session diverges from possibly-rolled-back disk.
        TEST_FAIL_AFTER_RENAME_FOR.with(|c| *c.borrow_mut() = Some(path_l.clone()));
        let res = import_backup_transactional(
            &path_l, &dev_path, &mut slot, &mut g_before, &backup_json, backup_pass, None,
        );
        let err = res.expect_err("post-rename dir fsync failure must NOT report Ok");
        assert!(err.contains("session locked for safe reload"), "explicit post-rename error: {err}");
        assert!(slot.is_none(), "unlocked RAM session locked on post-rename durability uncertainty");
        // Atomic JSON on disk (pre- or post-rename) remains well-formed and decryptable with local pass.
        let disk_valid = UnlockedKeystore::unlock(&path_l, local_pass).unwrap();
        assert!(disk_valid.total_vault_count() >= 2);

        // Direct write_atomic_secure with post-rename injection ALSO returns Err (critical for sign_once_and_burn).
        let direct_path = dir.join("direct.enc");
        fs::write(&direct_path, b"old-bytes").unwrap();
        TEST_FAIL_AFTER_RENAME_FOR.with(|c| *c.borrow_mut() = Some(direct_path.clone()));
        let wres = write_atomic_secure(&direct_path, b"new-bytes");
        assert!(wres.is_err(), "post-rename fsync failure returns Err so callers never assume durability");
    }

    #[test]
    fn test_merge_unbroadcasted_burn_preserves_false_broadcast_flag() {
        let dir = unique_merge_dir("bcast");
        let pass = "bcast-pass-123456";
        let path_l = dir.join("local.enc");
        let path_clone = dir.join("clone.enc");
        UnlockedKeystore::create_new(&path_l, pass, 1_700_000_000).unwrap();
        fs::copy(&path_l, &path_clone).unwrap();
        let mut cloned = UnlockedKeystore::unlock(&path_clone, pass).unwrap();
        let signed = cloned.sign_once_and_burn(&path_clone, burn_req(0, 91), 1_700_000_030).unwrap();
        assert!(!signed.burn_record.broadcast_completed, "freshly signed key has broadcast_completed=false");
        let unbcast_backup = cloned.export_encrypted_backup(&path_clone).unwrap();

        let local_l = UnlockedKeystore::unlock(&path_l, pass).unwrap();
        let mut slot = Some(local_l);
        let (dev, mut g) = init_unpaired_guard(&dir, "bcast");
        let res = import_backup_transactional(
            &path_l, &dev, &mut slot, &mut g, &unbcast_backup, pass, None,
        ).unwrap();
        assert_eq!(res.burn_applied_count, 1);
        let local_burn = slot.as_ref().unwrap().get_entry_summary(VaultVariant::WotsC, 0).unwrap();
        assert!(local_burn.sk_seed_hex.is_none(), "secret wiped by signed burn record");
        assert!(!local_burn.burn_record.as_ref().unwrap().broadcast_completed,
            "must preserve broadcast_completed=false for unbroadcasted backup burn");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_qa_handover_backup_gate_randomizer_burn_conflict_and_burned_index_collision() {
        let dir = unique_merge_dir("qaedge");
        let local_pass = "qa-edge-local-pass-1";
        let src_pass = "qa-edge-src-pass-22";
        let path_l = dir.join("local.enc");
        let path_s = dir.join("src.enc");

        // (A) Lost device.json -> needs_handover local: merged new secret backup_confirmed=false before & after handover.
        let mut local_a = UnlockedKeystore::create_new(&path_l, local_pass, 1_700_000_000).unwrap();
        let (dev_a, _g_a) = pair_guard_with_local(&mut local_a, &path_l, &dir, "qa_ho");
        fs::remove_file(&dev_a).unwrap();
        let mut fresh_g = DeviceGuardState::load_or_init(&dev_a, 1_700_000_100).unwrap();
        let src = UnlockedKeystore::create_new(&path_s, src_pass, 1_700_000_200).unwrap();
        assert!(src.plaintext.entries_c.iter().all(|e| e.backup_confirmed));
        let src_json = src.export_encrypted_backup(&path_s).unwrap();

        let mut slot_a = None;
        import_backup_transactional(
            &path_l, &dev_a, &mut slot_a, &mut fresh_g, &src_json, src_pass, Some(local_pass),
        ).expect("merge succeeds under needs_handover");
        assert!(fresh_g.needs_handover && !fresh_g.paired);
        let disk_a = slot_a.as_ref().unwrap();
        for e in &src.plaintext.entries_c {
            let me = find_entry_by_lock(disk_a, VaultVariant::WotsC, &e.lock_args_hex);
            assert!(!me.backup_confirmed, "needs_handover merged key must NOT inherit backup_confirmed=true");
            assert!(me.chain_unverified && me.restored_from_backup);
        }

        // Complete a REAL handover flow (same calls as confirm_guard_handover command).
        let merged_la_for_handover = src.plaintext.entries_c[0].lock_args_hex.clone();
        let meta_ho = fresh_g.build_envelope_meta(disk_a.total_vault_count(), 1_700_000_400);
        let env_ho = disk_a.read_or_seal_envelope(&path_l, Some(meta_ho)).unwrap();
        let ho_session = fresh_g.begin_handover(&dev_a, &env_ho, 1_700_000_401).unwrap();
        let ho_p: crate::guard::GuardHandoverPayload =
            crate::guard::decode_guard_uri(&ho_session.uri, "handover").unwrap();
        let ho_code = crate::guard::compute_guard_code6(
            &ho_p.new_pairing_secret_hex, "HANDOVER", &ho_p.new_device_id, "handover", &ho_p.keystore_digest_hex,
        ).unwrap();
        fresh_g.confirm_handover(&dev_a, &ho_code, disk_a.kdf_salt_b64(), 1_700_000_402).unwrap();
        assert!(fresh_g.paired && !fresh_g.needs_handover, "handover now operational");
        {
            let ks_mut = slot_a.as_mut().unwrap();
            ks_mut.set_guard_binding(true, fresh_g.revision, Some(fresh_g.device_id.clone()));
            let m2 = fresh_g.build_envelope_meta(ks_mut.total_vault_count(), 1_700_000_403);
            ks_mut.save_durable_with_meta(&path_l, Some(m2)).unwrap();
        }
        let ks_after_ho = UnlockedKeystore::unlock(&path_l, local_pass).unwrap();
        let me_ho = find_entry_by_lock(&ks_after_ho, VaultVariant::WotsC, &merged_la_for_handover);
        assert!(!me_ho.backup_confirmed, "after handover new merged key STILL not marked backup_confirmed");

        // Even if chain quarantine is cleared, unconfirmed shadow backup blocks signing.
        let mut test_store = UnlockedKeystore {
            plaintext: KeystorePlaintext {
                entries_c: ks_after_ho.plaintext.entries_c.clone(),
                entries_plus: ks_after_ho.plaintext.entries_plus.clone(),
                guard_enabled: ks_after_ho.guard_enabled(),
                guard_revision: ks_after_ho.guard_revision(),
                bound_device_id: ks_after_ho.bound_device_id().map(ToString::to_string),
             requires_explicit_backup_gate: false, },
            enc_key: ks_after_ho.enc_key.clone(),
            kdf: ks_after_ho.kdf.clone(),
                io_uncertain: false
            };
        for e in &mut test_store.plaintext.entries_c {
            if e.lock_args_hex == merged_la_for_handover { e.chain_unverified = false; }
        }
        let merged_idx = test_store.entries_for(VaultVariant::WotsC).iter()
            .find(|e| e.lock_args_hex == merged_la_for_handover).unwrap().index;
        let err = test_store.sign_once_and_burn(&dir.join("unused_sign.enc"), burn_req(merged_idx, 51), 1_700_000_500).unwrap_err();
        assert!(err.contains("not yet confirmed"), "shadow backup gate blocks post-handover signing: {err}");

        // Verifiable full-base re-archive path (begin_guard_pairing + confirm_guard_pairing):
        // fresh PAIR QR with updated base envelope -> phone digest verified -> confirm_pairing ->
        // mark_all_backups_confirmed -> merged keys verifiably backed up without patch slot conflict.
        {
            let ks_ref = slot_a.as_ref().unwrap();
            let meta_pair = fresh_g.build_envelope_meta(ks_ref.total_vault_count(), 1_700_000_510);
            let base_env_for_pair = ks_ref.read_or_seal_envelope(&path_l, Some(meta_pair)).unwrap();
            let pair_s = fresh_g.begin_pairing(&dev_a, &base_env_for_pair, 1_700_000_511).unwrap();
            let pair_pp: crate::guard::GuardPairPayload = crate::guard::decode_guard_uri(&pair_s.uri, "pair").unwrap();
            let pair_c = crate::guard::compute_guard_code6(
                &pair_pp.pairing_secret_hex, "PAIR", &pair_pp.device_id, "pair", &pair_pp.keystore_digest_hex,
            ).unwrap();
            fresh_g.confirm_pairing(&dev_a, &pair_c, ks_ref.kdf_salt_b64(), 1_700_000_512).unwrap();
            slot_a.as_mut().unwrap().mark_all_backups_confirmed(&path_l, None).unwrap();
            assert!(slot_a.as_ref().unwrap().get_entry_summary(VaultVariant::WotsC, merged_idx).unwrap().backup_confirmed,
                "verifiable re-pair archives full updated base envelope and confirms backup");
        }

        // (B) WotsC same lock_args & sk_seed but different randomizer_hex -> fail closed, no write.
        let mut rand_pt = local_a.plaintext.clone();
        rand_pt.entries_c[0].randomizer_hex = Some(encode_0x(&[0x33; 32]));
        assert_ne!(rand_pt.entries_c[0].randomizer_hex.as_deref().unwrap(), local_a.plaintext.entries_c[0].randomizer_hex.as_deref().unwrap());
        let imp_rand = UnlockedKeystore { plaintext: rand_pt, enc_key: local_a.enc_key.clone(), kdf: local_a.kdf.clone() ,
                io_uncertain: false
            };
        assert!(local_a.merge_from_backup(&imp_rand, true).is_err(), "randomizer mismatch rejected");

        // (C) Two conflicting burn tx_hash records for same lock_args inside backup -> fold fails closed.
        let mut b1 = local_a.plaintext.entries_c[0].clone();
        b1.wipe_secret();
        let mk_rec = |tx_tag: u8| BurnRecord {
            index: b1.index, message_digest_hex: encode_0x(&[tx_tag; 32]), tx_hash: encode_0x(&[tx_tag; 32]),
            destination: "d".into(), cycles: None, witness_bytes: 292, signed_at_unix: 10,
            variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All, witness_lock_hex: None,
            ctr: None, bump_count: 0, last_fee_shannons: None, partial_inputs: vec![],
            partial_output_shannons: None, burn_synced_to_guard: true, prepared_tx_json: None, broadcast_completed: true,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::ConfirmedOnChain, last_observed_status: None, confirmations: None, confirmed_at_unix: None};
        b1.burn_record = Some(mk_rec(0x11));
        let mut b2 = b1.clone();
        b2.burn_record = Some(mk_rec(0x22));
        let imp_burns = UnlockedKeystore {
            plaintext: KeystorePlaintext {
                entries_c: vec![b1, b2], entries_plus: vec![],
                guard_enabled: false, guard_revision: 0, bound_device_id: None,
             requires_explicit_backup_gate: false, },
            enc_key: local_a.enc_key.clone(), kdf: local_a.kdf.clone(),
                io_uncertain: false
            };
        let err_b = local_a.merge_from_backup(&imp_burns, true).err().expect("conflicting burn tx_hash must fail");
        assert!(err_b.contains("conflicting burn transaction metadata"), "{err_b}");

        // (D) New burned entry whose source index collides with a DIFFERENT local vault index.
        let path_d = dir.join("d_local.enc");
        let mut local_d = UnlockedKeystore::create_new(&path_d, local_pass, 1_700_000_000).unwrap();
        local_d.create_next_vault(&path_d, VaultVariant::WotsC, 1_700_000_005).unwrap();
        let local_idx1_la = local_d.get_entry_summary(VaultVariant::WotsC, 1).unwrap().lock_args_hex.clone();
        let local_idx1_sk = local_d.get_entry_summary(VaultVariant::WotsC, 1).unwrap().sk_seed_hex.clone();

        let src_d_path = dir.join("d_src2.enc");
        let mut fresh_src = UnlockedKeystore::create_new(&src_d_path, src_pass, 1_700_000_300).unwrap();
        fresh_src.create_next_vault(&src_d_path, VaultVariant::WotsC, 1_700_000_305).unwrap();
        fresh_src.sign_once_and_burn(&src_d_path, burn_req(1, 61), 1_700_000_310).unwrap();
        let burned_src_entry = fresh_src.get_entry_summary(VaultVariant::WotsC, 1).unwrap().clone();
        assert_eq!(burned_src_entry.index, 1);
        assert_ne!(burned_src_entry.lock_args_hex, local_idx1_la);
        let burned_backup = fresh_src.export_encrypted_backup(&src_d_path).unwrap();

        let mut slot_d = Some(local_d);
        let (dev_d, mut gd) = init_unpaired_guard(&dir, "qa_d");
        let res_d = import_backup_transactional(
            &path_d, &dev_d, &mut slot_d, &mut gd, &burned_backup, src_pass, None,
        ).unwrap();
        assert!(res_d.added_count >= 1);
        let after_d = slot_d.as_ref().unwrap();
        let merged_burned = find_entry_by_lock(after_d, VaultVariant::WotsC, &burned_src_entry.lock_args_hex);
        assert!(merged_burned.index >= 2, "fresh non-colliding index assigned, got {}", merged_burned.index);
        assert_eq!(merged_burned.burn_record.as_ref().unwrap().index, merged_burned.index, "new burned entry burn_record.index aligned");
        assert!(merged_burned.sk_seed_hex.is_none());
        let kept_local1 = find_entry_by_lock(after_d, VaultVariant::WotsC, &local_idx1_la);
        assert_eq!(kept_local1.index, 1);
        assert_eq!(kept_local1.sk_seed_hex, local_idx1_sk);
        assert!(kept_local1.burn_record.is_none());
        assert_unique_indices(after_d, VaultVariant::WotsC);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_placeholder_burn_roundtrip_save_reload_export_both_directions() {
        let dir = unique_merge_dir("rt");
        let pass = "roundtrip-pass-123";
        let path_a = dir.join("a.enc");
        let mut a = UnlockedKeystore::create_new(&path_a, pass, 1_700_000_000).unwrap();
        a.create_next_vault(&path_a, VaultVariant::WotsC, 1_700_000_010).unwrap();
        let vault1 = a.get_entry_summary(VaultVariant::WotsC, 1).unwrap().clone();

        let src_path = dir.join("src_copy.enc");
        fs::copy(&path_a, &src_path).unwrap();
        let mut src_ks = UnlockedKeystore::unlock(&src_path, pass).unwrap();
        src_ks.sign_once_and_burn(&src_path, burn_req(1, 88), 1_700_000_020).unwrap();
        src_ks.update_burn_receipt(&src_path, VaultVariant::WotsC, 1, BurnReceiptUpdate {
            tx_hash: src_ks.get_entry_summary(VaultVariant::WotsC, 1).unwrap().burn_record.as_ref().unwrap().tx_hash.clone(),
            cycles: None, fee_shannons: None, increment_bump: false, mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None}).unwrap();
        confirm_for_test(&mut src_ks, &src_path, VaultVariant::WotsC, 1);
        let actual_rec = src_ks.get_entry_summary(VaultVariant::WotsC, 1).unwrap().burn_record.clone().unwrap();
        let (nonce_b64, cipher_b64) = src_ks.seal_entry_burn_tombstone(VaultVariant::WotsC, 1).unwrap();
        let receipt = PublicBurnReceipt {
            variant: VaultVariant::WotsC, index: 1, lock_args_hex: vault1.lock_args_hex.clone(),
            pk_root_hex: String::new(), pub_seed_hex: String::new(), randomizer_hex: None,
            created_at_unix: vault1.created_at_unix, tombstone_nonce_b64: nonce_b64, tombstone_cipher_b64: cipher_b64,
            burn_record: BurnRecord {
                tx_hash: actual_rec.tx_hash.clone(), message_digest_hex: actual_rec.tx_hash.clone(),
                ..actual_rec.clone()},
        };
        let mut phone_env = EncryptedEnvelope::seal(
            &KeystorePlaintext { entries_c: vec![], entries_plus: vec![], guard_enabled: false, guard_revision: 0, bound_device_id: None , requires_explicit_backup_gate: false },
            &src_ks.enc_key, &src_ks.kdf, None,
        ).unwrap();
        phone_env.public_burn_receipts = vec![receipt];
        let phone_json = serde_json::to_string_pretty(&phone_env).unwrap();

        let path_b = dir.join("b.enc");
        UnlockedKeystore::import_encrypted_backup(&path_b, &phone_json, pass).unwrap();
        let b_reloaded = UnlockedKeystore::unlock(&path_b, pass).unwrap();
        assert_ne!(b_reloaded.get_entry_summary(VaultVariant::WotsC, 1).unwrap().pk_root_hex, vault1.pk_root_hex);
        let b_export_json = b_reloaded.export_encrypted_backup(&path_b).unwrap();

        // Direction 1: B (placeholder tombstone store) imports A's live backup -> succeeds, B stays burned.
        let a_json = a.export_encrypted_backup(&path_a).unwrap();
        let mut b_slot = Some(b_reloaded);
        let (dev_b, mut gb) = init_unpaired_guard(&dir, "rt_b");
        import_backup_transactional(&path_b, &dev_b, &mut b_slot, &mut gb, &a_json, pass, None)
            .expect("B placeholder tombstone store accepts A real-param backup");
        let b_v1 = find_entry_by_lock(b_slot.as_ref().unwrap(), VaultVariant::WotsC, &vault1.lock_args_hex);
        assert!(b_v1.sk_seed_hex.is_none() && b_v1.burn_record.is_some(), "B never resurrected by A's live backup");

        // Direction 2: A (real pub params, unburned) merges B's re-exported placeholder tombstone -> A burns vault #1 cleanly.
        let mut a_slot = Some(a);
        let (dev_a, mut ga) = init_unpaired_guard(&dir, "rt_a");
        let ra = import_backup_transactional(&path_a, &dev_a, &mut a_slot, &mut ga, &b_export_json, pass, None)
            .expect("A merges placeholder tombstone export from B");
        assert_eq!(ra.burn_applied_count, 1);
        let a_v1 = find_entry_by_lock(a_slot.as_ref().unwrap(), VaultVariant::WotsC, &vault1.lock_args_hex);
        assert!(a_v1.sk_seed_hex.is_none() && a_v1.burn_record.is_some());
        assert_eq!(a_v1.pk_root_hex, vault1.pk_root_hex);

        // A third machine merges B's store after B itself re-merged A's live params (mixed store) -> clean.
        let b_export2 = b_slot.as_ref().unwrap().export_encrypted_backup(&path_b).unwrap();
        let path_c = dir.join("c.enc");
        let c_ks = UnlockedKeystore::create_new(&path_c, pass, 1_700_000_000).unwrap();
        let mut c_slot = Some(c_ks);
        let (dev_c, mut gc) = init_unpaired_guard(&dir, "rt_c");
        import_backup_transactional(&path_c, &dev_c, &mut c_slot, &mut gc, &b_export2, pass, None).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sign_write_failure_pre_and_post_rename_never_exposes_uncommitted_burn_via_snapshot() {
        let dir = unique_merge_dir("signfail");
        let pass = "signfail-pass-123";
        let path = dir.join("keystore.enc");
        let mut ks = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        ks.create_next_vault(&path, VaultVariant::WotsC, 1_700_000_005).unwrap();

        // Pre-rename failure (.tmp blocked): disk & RAM both remain unburned with sk_seed present.
        let tmp_blocker = dir.join("keystore.enc.tmp");
        fs::create_dir_all(&tmp_blocker).unwrap();
        assert!(ks.sign_once_and_burn(&path, burn_req(0, 15), 1_700_000_100).is_err());
        let snap_ram = ks.snapshot(VaultVariant::WotsC);
        let disk_ks = UnlockedKeystore::unlock(&path, pass).unwrap();
        let snap_disk = disk_ks.snapshot(VaultVariant::WotsC);
        assert!(snap_ram.vaults[0].burn_record.is_none() && snap_ram.vaults[0].has_secret_key);
        assert_eq!(snap_ram.vaults[0].burn_record, snap_disk.vaults[0].burn_record);
        fs::remove_dir_all(&tmp_blocker).unwrap();

        // Build ALL fixtures BEFORE enabling persistent dir fsync fault.
        let dummy_path = dir.join("dummy_b.enc");
        let dummy_backup = UnlockedKeystore::create_new(&dummy_path, pass, 1_700_000_000).unwrap()
            .export_encrypted_backup(&dummy_path).unwrap();
        let (dev_x, mut gx) = init_unpaired_guard(&dir, "persist_gate");

        // Enable ONE persistent directory fsync fault covering BOTH sign post-rename and re-unlock/import:
        TEST_PERSISTENT_DIR_FSYNC_FAIL.with(|c| c.set(true));
        let sres = ks.sign_once_and_burn(&path, burn_req(1, 16), 1_700_000_200);
        assert!(sres.is_err(), "sign fails when dir fsync fails even after rename");
        assert!(ks.ensure_io_durable().is_err(), "load_wallet/export gate blocks uncertain session");
        assert!(ks.plaintext.entries_c.iter().chain(ks.plaintext.entries_plus.iter()).all(|e| e.sk_seed_hex.is_none()),
            "all RAM secret seeds wiped in frozen session");

        assert!(UnlockedKeystore::unlock(&path, pass).is_err(), "unlock blocked while dir fsync keeps failing");
        // self_noop_backup reads the ACTUAL current disk content after sign rename.
        let self_noop_backup = fs::read_to_string(&path).unwrap();
        {
            let mut imp_slot = None;
            assert!(import_backup_transactional(&path, &dev_x, &mut imp_slot, &mut gx, &dummy_backup, pass, Some(pass)).is_err());
            assert!(imp_slot.is_none(), "changed import session not published under persistent fsync failure");
            assert!(import_backup_transactional(&path, &dev_x, &mut imp_slot, &mut gx, &self_noop_backup, pass, Some(pass)).is_err());
            assert!(imp_slot.is_none(), "no-op import session not published under persistent fsync failure");
        }
        TEST_PERSISTENT_DIR_FSYNC_FAIL.with(|c| c.set(false));
        let fresh_unlocked = UnlockedKeystore::unlock(&path, pass).unwrap();
        assert!(fresh_unlocked.ensure_io_durable().is_ok(), "fresh unlock succeeds only after dir fsync confirmed");
        assert!(fresh_unlocked.snapshot(VaultVariant::WotsC).vaults[1].burn_record.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_rejects_cross_variant_duplicate_lock_args_and_variant_mismatch() {
        let dir = unique_merge_dir("xvar");
        let pass = "xvar-pass-123456";
        let path_l = dir.join("local.enc");
        let local = UnlockedKeystore::create_new(&path_l, pass, 1_700_000_000).unwrap();
        // Same lock_args present in entries_c and entries_plus -> local uniqueness fails closed.
        let mut bad_pt = local.plaintext.clone();
        let mut cross = bad_pt.entries_c[0].clone();
        cross.variant = VaultVariant::WotsPlus;
        bad_pt.entries_plus.push(cross);
        assert!(validate_plaintext_uniqueness(&bad_pt).is_err(), "cross-variant duplicate lock_args rejected");

        // Same lock_args across variants in local-vs-imported -> merge rejects rather than silently picking one.
        let mut imp_pt = local.plaintext.clone();
        imp_pt.entries_c.clear();
        let mut imp_in_plus = imp_pt.entries_plus[0].clone();
        // Put local WotsC vault #0 lock_args into imported WotsPlus entry:
        imp_in_plus.lock_args_hex = local.get_entry_summary(VaultVariant::WotsC, 0).unwrap().lock_args_hex.clone();
        imp_pt.entries_plus = vec![imp_in_plus];
        let imp_ks = UnlockedKeystore { plaintext: imp_pt, enc_key: local.enc_key.clone(), kdf: local.kdf.clone() ,
                io_uncertain: false
            };
        assert!(local.merge_from_backup(&imp_ks, true).is_err(), "cross-variant lock_args collision rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_burn_fold_rejects_conflicting_core_fields_rec_index_and_real_pubkey() {
        let dir = unique_merge_dir("bfold");
        let pass = "bfold-pass-123456";
        let path = dir.join("src.enc");
        let b = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        let base_e = b.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let base_rec = BurnRecord {
            index: base_e.index, message_digest_hex: encode_0x(&[5; 32]), tx_hash: encode_0x(&[5; 32]),
            destination: "destA".into(), cycles: None, witness_bytes: 292, signed_at_unix: 10,
            variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All, witness_lock_hex: None,
            ctr: None, bump_count: 0, last_fee_shannons: None, partial_inputs: vec![],
            partial_output_shannons: None, burn_synced_to_guard: true, prepared_tx_json: None, broadcast_completed: true,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::ConfirmedOnChain, last_observed_status: None, confirmations: None, confirmed_at_unix: None};
        let local = UnlockedKeystore::unlock(&path, pass).unwrap();

        // 1. Malformed rec.index != entry.index -> reject.
        let mut e_bad_idx = base_e.clone();
        e_bad_idx.wipe_secret();
        let mut r_bad_idx = base_rec.clone();
        r_bad_idx.index = 99;
        e_bad_idx.burn_record = Some(r_bad_idx);
        let imp1 = UnlockedKeystore { plaintext: KeystorePlaintext { entries_c: vec![e_bad_idx], entries_plus: vec![], guard_enabled: false, guard_revision: 0, bound_device_id: None , requires_explicit_backup_gate: false }, enc_key: b.enc_key.clone(), kdf: b.kdf.clone() ,
                io_uncertain: false
            };
        assert!(local.merge_from_backup(&imp1, true).is_err(), "rec.index mismatch rejected");

        // 2. Same tx_hash but differing destination / sighash metadata -> reject.
        let mut e1 = base_e.clone(); e1.wipe_secret(); e1.burn_record = Some(base_rec.clone());
        let mut e2 = e1.clone(); let mut r2 = base_rec.clone(); r2.destination = "destB".into(); e2.burn_record = Some(r2);
        let imp2 = UnlockedKeystore { plaintext: KeystorePlaintext { entries_c: vec![e1, e2], entries_plus: vec![], guard_enabled: false, guard_revision: 0, bound_device_id: None , requires_explicit_backup_gate: false }, enc_key: b.enc_key.clone(), kdf: b.kdf.clone() ,
                io_uncertain: false
            };
        assert!(local.merge_from_backup(&imp2, true).is_err(), "conflicting destination on same tx rejected");

        // 3. Two non-placeholder burn-only copies with conflicting real pk_root -> reject in fold.
        let mut e3 = base_e.clone(); e3.wipe_secret(); e3.burn_record = Some(base_rec.clone());
        let mut e4 = e3.clone(); e4.pk_root_hex = encode_0x(&[0x44; 16]);
        let imp3 = UnlockedKeystore { plaintext: KeystorePlaintext { entries_c: vec![e3, e4], entries_plus: vec![], guard_enabled: false, guard_revision: 0, bound_device_id: None , requires_explicit_backup_gate: false }, enc_key: b.enc_key.clone(), kdf: b.kdf.clone() ,
                io_uncertain: false
            };
        assert!(local.merge_from_backup(&imp3, true).is_err(), "conflicting real burn pk_root rejected in fold");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_envelope_conflicting_receipts_fail_closed_and_receipt_index_rebound() {
        let dir = unique_merge_dir("envconf");
        let pass = "envconf-pass-12345";
        let path_src = dir.join("src.enc");
        let mut src = UnlockedKeystore::create_new(&path_src, pass, 1_700_000_000).unwrap();
        src.create_next_vault(&path_src, VaultVariant::WotsC, 1_700_000_005).unwrap();
        src.sign_once_and_burn(&path_src, burn_req(1, 21), 1_700_000_020).unwrap();
        src.update_burn_receipt(&path_src, VaultVariant::WotsC, 1, BurnReceiptUpdate {
            tx_hash: src.get_entry_summary(VaultVariant::WotsC, 1).unwrap().burn_record.as_ref().unwrap().tx_hash.clone(),
            cycles: None, fee_shannons: None, increment_bump: false, mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None}).unwrap();
        confirm_for_test(&mut src, &path_src, VaultVariant::WotsC, 1);
        let e1 = src.get_entry_summary(VaultVariant::WotsC, 1).unwrap().clone();
        let (nonce1, ct1) = src.seal_entry_burn_tombstone(VaultVariant::WotsC, 1).unwrap();

        // Two receipts for same lock_args with DIFFERENT tx_hash inside one .woov -> env.open fails closed.
        let mut rec_b = e1.burn_record.clone().unwrap();
        rec_b.tx_hash = encode_0x(&[0xEE; 32]);
        rec_b.message_digest_hex = rec_b.tx_hash.clone();
        // Must re-seal tombstone AAD for rec_b to be AEAD-valid:
        let e1_alt = VaultEntry { burn_record: Some(rec_b.clone()), ..e1.clone() };
        let (nonce_b, ct_b) = seal_burn_tombstone(&e1_alt, &rec_b, &src.enc_key, src.kdf_salt_b64()).unwrap();
        let r1 = PublicBurnReceipt {
            variant: VaultVariant::WotsC, index: e1.index, lock_args_hex: e1.lock_args_hex.clone(),
            pk_root_hex: String::new(), pub_seed_hex: String::new(), randomizer_hex: None,
            created_at_unix: e1.created_at_unix, tombstone_nonce_b64: nonce1, tombstone_cipher_b64: ct1,
            burn_record: e1.burn_record.clone().unwrap(),
        };
        let mut r2 = r1.clone();
        r2.tombstone_nonce_b64 = nonce_b; r2.tombstone_cipher_b64 = ct_b; r2.burn_record = rec_b;
        let empty_base_for_receipts = KeystorePlaintext { entries_c: vec![], entries_plus: vec![], guard_enabled: false, guard_revision: 0, bound_device_id: None , requires_explicit_backup_gate: false };
        let mut env_bad = EncryptedEnvelope::seal(&empty_base_for_receipts, &src.enc_key, &src.kdf, None).unwrap();
        env_bad.public_burn_receipts = vec![r1.clone(), r2];
        let bad_json = serde_json::to_string(&env_bad).unwrap();
        assert!(UnlockedKeystore::decrypt_backup_in_memory(&bad_json, pass).is_err(),
            "two conflicting receipts in envelope must fail closed in env.open");
        assert!(UnlockedKeystore::import_encrypted_backup_with_meta(&dir.join("never_created.enc"), &bad_json, pass).is_err());
        assert!(!dir.join("never_created.enc").exists());

        // And non-conflicting receipt with mismatched receipt.index vs entry.index gets rebound:
        // Use a live local keystore with same lock_args as e1 but UNBURNED: clone src BEFORE burn? Construct:
        let path_live = dir.join("live_src.enc");
        let mut live_src = UnlockedKeystore::create_new(&path_live, pass, 1_700_000_000).unwrap();
        live_src.create_next_vault(&path_live, VaultVariant::WotsC, 1_700_000_005).unwrap();
        // We cannot make identical keypair by random create; instead unburn base in plaintext test:
        // env_idx built from e1 (index 1) with a receipt carrying index 77:
        let mut r_diff_idx = r1.clone();
        r_diff_idx.index = 77; // outer header index participates in AAD -> reseal AAD with index 77:
        // Build receipt using open_burn_tombstone-compatible AAD by sealing via custom entry index:
        let e_tomb_idx = VaultEntry { index: 77, ..e1.clone() };
        let (n77, c77) = seal_burn_tombstone(&e_tomb_idx, &e1.burn_record.clone().unwrap(), &src.enc_key, src.kdf_salt_b64()).unwrap();
        r_diff_idx.tombstone_nonce_b64 = n77;
        r_diff_idx.tombstone_cipher_b64 = c77;
        r_diff_idx.burn_record.index = 77;
        r_diff_idx.burn_record.message_digest_hex = r_diff_idx.burn_record.tx_hash.clone();
        // env_idx base has e1 at index 1 (burned in base) -> local burns stays entry.index=1 and rec.index rebound to 1:
        let mut env_reb = EncryptedEnvelope::seal(&KeystorePlaintext {
            entries_c: vec![e1.clone()], entries_plus: vec![], guard_enabled: false, guard_revision: 0, bound_device_id: None,
         requires_explicit_backup_gate: false, }, &src.enc_key, &src.kdf, None).unwrap();
        env_reb.public_burn_receipts = vec![r_diff_idx];
        let reb_json = serde_json::to_string(&env_reb).unwrap();
        let (opened_reb, _) = UnlockedKeystore::decrypt_backup_in_memory(&reb_json, pass).expect("non-conflicting base+receipt opens");
        let rebound_entry = opened_reb.plaintext.entries_c.iter().find(|e| e.lock_args_hex.eq_ignore_ascii_case(&e1.lock_args_hex)).unwrap();
        assert_eq!(rebound_entry.burn_record.as_ref().unwrap().index, rebound_entry.index,
            "receipt burn_record.index rebound to matched entry.index");
        assert!(rebound_entry.index == 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_same_tx_burn_representative_policy_no_splicing() {
        let dir = unique_merge_dir("samepol");
        let pass = "samepol-pass-123";
        let path = dir.join("src.enc");
        let b = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        let local = UnlockedKeystore::create_new(&dir.join("loc.enc"), pass, 1_700_000_000).unwrap();
        let base_e = b.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let base_rec = BurnRecord {
            index: base_e.index, message_digest_hex: encode_0x(&[6; 32]), tx_hash: encode_0x(&[6; 32]),
            destination: "destA".into(), cycles: None, witness_bytes: 292, signed_at_unix: 10,
            variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All, witness_lock_hex: Some("0x11".into()),
            ctr: Some(3), bump_count: 0, last_fee_shannons: Some(1000), partial_inputs: vec![],
            partial_output_shannons: None, burn_synced_to_guard: true, prepared_tx_json: Some("txA".into()), broadcast_completed: false,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::SignedFrozen, last_observed_status: None, confirmations: None, confirmed_at_unix: None};
        let mut e1 = base_e.clone(); e1.wipe_secret(); e1.burn_record = Some(base_rec.clone());
        let mut r2 = base_rec.clone();
        r2.signed_at_unix = 20; r2.broadcast_completed = true;
        r2.witness_lock_hex = Some("0xdead".into()); r2.last_fee_shannons = Some(9999); r2.prepared_tx_json = Some("txB".into());
        let mut e2 = e1.clone(); e2.burn_record = Some(r2);
        // e3: exact same canonical fields key? give same signed_at & fee & witness? To test exact tie on tuple except serialization:
        let mut e3 = e1.clone();
        e3.burn_record.as_mut().unwrap().witness_lock_hex = Some("0x22".into());
        let all = [e1.clone(), e2.clone(), e3];
        let mut perms = vec![];
        for i in 0..3 { for j in 0..3 { for k in 0..3 { if i!=j && j!=k && i!=k { perms.push(vec![all[i].clone(), all[j].clone(), all[k].clone()]); } } } }
        let mut baseline_burn: Option<BurnRecord> = None;
        for entries in perms {
            let imp = UnlockedKeystore {
                plaintext: KeystorePlaintext { entries_c: entries, entries_plus: vec![], guard_enabled: false, guard_revision: 0, bound_device_id: None , requires_explicit_backup_gate: false },
                enc_key: b.enc_key.clone(), kdf: b.kdf.clone(),
                io_uncertain: false };
            let (merged, summary) = local.merge_from_backup(&imp, true).expect("same-tx copies fold");
            assert_eq!(summary.added_count, 1);
            let added = merged.plaintext.entries_c.iter().find(|e| e.burn_record.is_some()).unwrap();
            assert!(added.burn_record.as_ref().unwrap().broadcast_completed);
            assert!(!added.burn_record.as_ref().unwrap().burn_synced_to_guard);
            if let Some(ref first_choice) = baseline_burn { assert_eq!(Some(added.burn_record.as_ref().unwrap()), Some(first_choice)); }
            else { baseline_burn = Some(added.burn_record.as_ref().unwrap().clone()); }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_paired_local_merge_preserves_guard_binding_and_exact_revision_meta() {
        let dir = unique_merge_dir("gbmeta");
        let local_pass = "gbmeta-local-pass-1";
        let path_l = dir.join("keystore.enc");
        let path_s = dir.join("src.enc");

        let mut local = UnlockedKeystore::create_new(&path_l, local_pass, 1_700_000_000).unwrap();
        let (dev_path, mut guard) = pair_guard_with_local(&mut local, &path_l, &dir, "gb_p");
        let local_salt = local.kdf_salt_b64().to_string();
        let local_dev_id = guard.device_id.clone();
        let local_bound_id = local.bound_device_id().unwrap().to_string();
        let active_secret_before = guard.active_pairing_secret_hex.clone();

        let src = UnlockedKeystore::create_new(&path_s, "gbmeta-src-pass-99", 1_700_000_100).unwrap();
        let mut src_env: EncryptedEnvelope = serde_json::from_str(&src.export_encrypted_backup(&path_s).unwrap()).unwrap();
        src_env.meta = Some(EnvelopeMetadata {
            revision: 99_999, updated_at_unix: 1, last_device_id: "foreign-device-evil".into(),
            last_device_name: "evil".into(), vault_count: 999, guard_enabled: false,
        });
        let src_json = serde_json::to_string(&src_env).unwrap();

        let expected_next_rev = guard.revision.max(local.guard_revision()) + 1;
        let mut slot = Some(local);
        import_backup_transactional(
            &path_l, &dev_path, &mut slot, &mut guard, &src_json, "gbmeta-src-pass-99", None,
        ).expect("paired merge succeeds");

        assert!(guard.paired && !guard.needs_handover);
        assert_eq!(guard.active_pairing_secret_hex, active_secret_before, "local pairing secret untouched");
        assert_eq!(guard.revision, expected_next_rev, "guard revision advances exactly once from local");

        let (reloaded, disk_meta) = UnlockedKeystore::unlock_with_meta(&path_l, local_pass).unwrap();
        assert_eq!(reloaded.kdf_salt_b64(), local_salt);
        assert_eq!(reloaded.bound_device_id(), Some(local_bound_id.as_str()));
        assert!(reloaded.guard_enabled());
        assert_eq!(reloaded.guard_revision(), expected_next_rev);
        let m = disk_meta.expect("meta header present");
        assert_eq!(m.revision, expected_next_rev);
        assert_eq!(m.last_device_id, local_dev_id);
        assert_eq!(m.vault_count, reloaded.total_vault_count());
        assert!(m.guard_enabled);

        guard.reconcile_with_unlocked_keystore(&dev_path, &reloaded, Some(&m), 1_700_000_999).unwrap();
        assert!(guard.paired && !guard.needs_handover);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_phone_v2_omitted_destination_and_bump_fee_base_vs_stale_receipt_open_cleanly() {
        let dir = unique_merge_dir("phonev2real");
        let pass = "phonev2-pass-1234";
        let path = dir.join("base_src.enc");
        let mut src = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        src.create_next_vault(&path, VaultVariant::WotsC, 1_700_000_005).unwrap();
        let live_e = src.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();

        // Case A: base has burn_record from bumped tx_hash; phone archived OLDER receipt (different tx_hash)
        // with destination="" (phone v2 wire format omits destination). Must open cleanly and KEEP base's tx_hash.
        let mut base_burned_pt = src.plaintext.clone();
        let bumped_tx = encode_0x(&[0xAA; 32]);
        let phone_old_tx = encode_0x(&[0xBB; 32]);
        let b_rec = BurnRecord {
            index: 0, message_digest_hex: encode_0x(&[9; 32]), tx_hash: bumped_tx.clone(),
            destination: "ckt1_real_desktop_destination".into(), cycles: None, witness_bytes: 293,
            signed_at_unix: 1_700_000_030, variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All,
            witness_lock_hex: Some("0x1234".into()), ctr: Some(1), bump_count: 1, last_fee_shannons: Some(5000),
            partial_inputs: vec![], partial_output_shannons: None, burn_synced_to_guard: true,
            prepared_tx_json: None, broadcast_completed: true,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::ConfirmedOnChain, last_observed_status: None, confirmations: None, confirmed_at_unix: None};
        let mut burned_e = live_e.clone();
        burned_e.wipe_secret();
        burned_e.burn_record = Some(b_rec.clone());
        base_burned_pt.entries_c = vec![burned_e.clone()];

        // Seal phone v2 tombstone with OLD tx_hash (needs valid AAD for phone_old_tx and broadcast_completed=true):
        let phone_rec_for_seal = BurnRecord {
            index: 0, message_digest_hex: phone_old_tx.clone(), tx_hash: phone_old_tx.clone(),
            destination: String::new(), cycles: None, witness_bytes: 293,
            signed_at_unix: 1_700_000_020, variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All,
            witness_lock_hex: None, ctr: None, bump_count: 0, last_fee_shannons: None, partial_inputs: vec![],
            partial_output_shannons: None, burn_synced_to_guard: true, prepared_tx_json: None, broadcast_completed: true,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::ConfirmedOnChain, last_observed_status: None, confirmations: None, confirmed_at_unix: None};
        let dummy_entry_for_tomb = VaultEntry { burn_record: Some(phone_rec_for_seal.clone()), ..burned_e.clone() };
        // seal_burn_tombstone requires record.broadcast_completed == true (ok):
        let (tn, tc) = seal_burn_tombstone(&dummy_entry_for_tomb, &phone_rec_for_seal, &src.enc_key, src.kdf_salt_b64()).unwrap();
        let receipt = PublicBurnReceipt {
            variant: VaultVariant::WotsC, index: 0, lock_args_hex: live_e.lock_args_hex.clone(),
            pk_root_hex: String::new(), pub_seed_hex: String::new(), randomizer_hex: None,
            created_at_unix: live_e.created_at_unix, tombstone_nonce_b64: tn, tombstone_cipher_b64: tc,
            burn_record: phone_rec_for_seal.clone(),
        };
        let mut env_a = EncryptedEnvelope::seal(&base_burned_pt, &src.enc_key, &src.kdf, None).unwrap();
        env_a.public_burn_receipts = vec![receipt.clone()];
        let (opened_a, _) = UnlockedKeystore::decrypt_backup_in_memory(&serde_json::to_string(&env_a).unwrap(), pass)
            .expect("phone older receipt + desktop bumped base opens cleanly");
        let e_a = &opened_a.plaintext.entries_c[0];
        assert_eq!(e_a.burn_record.as_ref().unwrap().tx_hash, bumped_tx, "base authoritative tx_hash kept");
        assert_eq!(e_a.burn_record.as_ref().unwrap().destination, "ckt1_real_desktop_destination");
        assert!(e_a.sk_seed_hex.is_none());

        // Case B: base entry UNBURNED (live secret), phone v2 receipt has destination="" -> combine fills destination
        // from fuller non-empty side if present (none here -> ""), burns secret, no conflict error; and merge into
        // local real unburned applies burn cleanly.
        let mut env_b = EncryptedEnvelope::seal(&src.plaintext, &src.enc_key, &src.kdf, None).unwrap();
        env_b.public_burn_receipts = vec![receipt.clone()];
        let (opened_b, _) = UnlockedKeystore::decrypt_backup_in_memory(&serde_json::to_string(&env_b).unwrap(), pass)
            .expect("phone v2 omitted-destination receipt on live base opens cleanly");
        assert!(opened_b.plaintext.entries_c[0].sk_seed_hex.is_none());
        assert!(opened_b.plaintext.entries_c[0].burn_record.is_some());

        let mut e_dest_test1 = live_e.clone(); e_dest_test1.wipe_secret();
        let mut r_d1 = b_rec.clone(); r_d1.tx_hash = bumped_tx.clone(); r_d1.destination = String::new();
        e_dest_test1.burn_record = Some(r_d1);
        let imp_dest = UnlockedKeystore { plaintext: KeystorePlaintext { entries_c: vec![e_dest_test1], entries_plus: vec![], guard_enabled: false, guard_revision: 0, bound_device_id: None , requires_explicit_backup_gate: false }, enc_key: src.enc_key.clone(), kdf: src.kdf.clone(), io_uncertain: false };
        // Local has unburned real entry at same lock_args? local here is `src` live store:
        let local_live = UnlockedKeystore::unlock(&path, pass).unwrap();
        let (mdest, _) = local_live.merge_from_backup(&imp_dest, true).expect("empty destination tombstone merges");
        assert_eq!(mdest.get_entry_summary(VaultVariant::WotsC, 0).unwrap().burn_record.as_ref().unwrap().tx_hash, bumped_tx);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_env_receipts_both_directions_and_independent_receipt_validation() {
        let dir = unique_merge_dir("bothdir");
        let pass = "bothdir-pass-123";
        let path = dir.join("src.enc");
        let mut src = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        src.create_next_vault(&path, VaultVariant::WotsC, 1_700_000_005).unwrap();
        src.sign_once_and_burn(&path, burn_req(0, 30), 1_700_000_020).unwrap();
        src.update_burn_receipt(&path, VaultVariant::WotsC, 0, BurnReceiptUpdate {
            tx_hash: src.get_entry_summary(VaultVariant::WotsC, 0).unwrap().burn_record.as_ref().unwrap().tx_hash.clone(),
            cycles: None, fee_shannons: None, increment_bump: false, mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None}).unwrap();
        confirm_for_test(&mut src, &path, VaultVariant::WotsC, 0);
        let e_burned = src.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let mut base_unbcast_rec = e_burned.burn_record.clone().unwrap();
        base_unbcast_rec.broadcast_completed = false;
        base_unbcast_rec.lifecycle = BurnLifecycle::RpcAcceptedPending;
        base_unbcast_rec.burn_synced_to_guard = false;
        let (tn, tc) = seal_burn_tombstone(&e_burned, &e_burned.burn_record.clone().unwrap(), &src.enc_key, src.kdf_salt_b64()).unwrap();
        let r_true = PublicBurnReceipt {
            variant: VaultVariant::WotsC, index: e_burned.index, lock_args_hex: e_burned.lock_args_hex.clone(),
            pk_root_hex: e_burned.pk_root_hex.clone(), pub_seed_hex: e_burned.pub_seed_hex.clone(),
            randomizer_hex: e_burned.randomizer_hex.clone(), created_at_unix: e_burned.created_at_unix,
            tombstone_nonce_b64: tn, tombstone_cipher_b64: tc, burn_record: e_burned.burn_record.clone().unwrap(),
        };

        // Direction A: base signed unbroadcasted (same tx) + phone receipt broadcast_completed=true ->
        // opened burn_record broadcast_completed=true and phone sync fact preserved.
        let mut pt_a = src.plaintext.clone();
        pt_a.entries_c = vec![VaultEntry { burn_record: Some(base_unbcast_rec), ..e_burned.clone() }];
        let mut env_a = EncryptedEnvelope::seal(&pt_a, &src.enc_key, &src.kdf, None).unwrap();
        env_a.public_burn_receipts = vec![r_true.clone()];
        let (opened_a, _) = UnlockedKeystore::decrypt_backup_in_memory(&serde_json::to_string(&env_a).unwrap(), pass).unwrap();
        let rec_a = opened_a.plaintext.entries_c[0].burn_record.as_ref().unwrap();
        assert!(rec_a.broadcast_completed, "same-tx phone receipt advances unbroadcasted base to true");
        assert!(rec_a.burn_synced_to_guard);

        // Direction B: base already burned AND external receipts contain two CONFLICTING tx_hashes ->
        // external receipt set still validated independently and fails closed.
        let mut r_bad = r_true.clone();
        r_bad.burn_record.tx_hash = encode_0x(&[0xFD; 32]);
        let mut bad_rec_for_seal = r_bad.burn_record.clone();
        bad_rec_for_seal.message_digest_hex = bad_rec_for_seal.tx_hash.clone();
        let e_bad_rec = VaultEntry { burn_record: Some(bad_rec_for_seal.clone()), ..e_burned.clone() };
        let (tn_b, tc_b) = seal_burn_tombstone(&e_bad_rec, &bad_rec_for_seal, &src.enc_key, src.kdf_salt_b64()).unwrap();
        r_bad.tombstone_nonce_b64 = tn_b; r_bad.tombstone_cipher_b64 = tc_b; r_bad.burn_record = bad_rec_for_seal;
        let mut env_b = EncryptedEnvelope::seal(&pt_a, &src.enc_key, &src.kdf, None).unwrap();
        env_b.public_burn_receipts = vec![r_true, r_bad];
        assert!(UnlockedKeystore::decrypt_backup_in_memory(&serde_json::to_string(&env_b).unwrap(), pass).is_err(),
            "conflicting external receipts rejected even when base already has burn_record");
        let _ = &mut src;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_receipt_missing_dest_never_masks_two_known_dests_and_burn_randomizer_checked() {
        let dir = unique_merge_dir("destperm");
        let pass = "destperm-pass-123";
        let path = dir.join("src.enc");
        let b = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        let local_path = dir.join("local.enc");
        let mut local = UnlockedKeystore::create_new(&local_path, pass, 1_700_000_000).unwrap();
        // Put same vault lock_args into local as b's vault #0? Use b itself as local store (unburned) and import crafted entries!
        let base_e = b.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let mk = |dest: &str| {
            let mut e = base_e.clone();
            e.wipe_secret();
            e.burn_record = Some(BurnRecord {
                index: e.index, message_digest_hex: encode_0x(&[7; 32]), tx_hash: encode_0x(&[7; 32]),
                destination: dest.to_string(), cycles: None, witness_bytes: 292, signed_at_unix: 10,
                variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All, witness_lock_hex: None,
                ctr: None, bump_count: 0, last_fee_shannons: None, partial_inputs: vec![],
                partial_output_shannons: None, burn_synced_to_guard: false, prepared_tx_json: None, broadcast_completed: true,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::ConfirmedOnChain, last_observed_status: None, confirmations: None, confirmed_at_unix: None});
            e
        };
        let arr = [mk(""), mk("destA"), mk("destB")];
        for i in 0..3 { for j in 0..3 { for k in 0..3 {
            if i == j || j == k || i == k { continue; }
            let imp = UnlockedKeystore {
                plaintext: KeystorePlaintext { entries_c: vec![arr[i].clone(), arr[j].clone(), arr[k].clone()], entries_plus: vec![], guard_enabled: false, guard_revision: 0, bound_device_id: None , requires_explicit_backup_gate: false },
                enc_key: b.enc_key.clone(), kdf: b.kdf.clone(), io_uncertain: false,
            };
            // Also test via full env envelope receipts to cover env.open path? merge_from_backup fold covers fold_external_burn_records:
            assert!(b.merge_from_backup(&imp, true).is_err(), "perm [{i},{j},{k}] must reject conflicting known destinations");
        }}}

        // Non-placeholder burn apply with different randomizer_hex on local live entry -> Err and disk unchanged.
        let mut imp_e = base_e.clone();
        imp_e.wipe_secret();
        imp_e.burn_record = Some(arr[1].burn_record.clone().unwrap());
        imp_e.burn_record.as_mut().unwrap().destination = "destA".into();
        imp_e.randomizer_hex = Some(encode_0x(&[0x44; 32])); // different from local's randomizer
        let imp2 = UnlockedKeystore {
            plaintext: KeystorePlaintext { entries_c: vec![imp_e], entries_plus: vec![], guard_enabled: false, guard_revision: 0, bound_device_id: None , requires_explicit_backup_gate: false },
            enc_key: b.enc_key.clone(), kdf: b.kdf.clone(), io_uncertain: false,
        };
        assert!(b.merge_from_backup(&imp2, true).is_err(), "different randomizer on non-placeholder burn rejected");
        let orig_bytes = fs::read(&local_path).unwrap();
        let b_local_path = dir.join("b_local.enc");
        b.save_durable(&b_local_path).unwrap();
        let orig_b_bytes = fs::read(&b_local_path).unwrap();
        let env = EncryptedEnvelope::seal(&imp2.plaintext, &b.enc_key, &b.kdf, None).unwrap();
        let (dev, mut g) = init_unpaired_guard(&dir, "rand_burn");
        let mut slot = None;
        let err_txt = import_backup_transactional(&b_local_path, &dev, &mut slot, &mut g, &serde_json::to_string(&env).unwrap(), pass, Some(pass)).unwrap_err();
        assert!(err_txt.contains("conflicting burn public parameters"), "must fail at burn public consistency layer, got: {err_txt}");
        assert_eq!(fs::read(&b_local_path).unwrap(), orig_b_bytes, "disk unchanged on burn randomizer mismatch");
        let _ = &mut local;
        let _ = orig_bytes;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compact_v2_outer_destination_and_fee_not_trusted_and_base_record_kept() {
        let dir = unique_merge_dir("outerunauth");
        let pass = "outerunauth-pass-1";
        let path = dir.join("src.enc");
        let mut src = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        src.create_next_vault(&path, VaultVariant::WotsC, 1_700_000_005).unwrap();
        src.sign_once_and_burn(&path, burn_req(0, 41), 1_700_000_020).unwrap();
        src.update_burn_receipt(&path, VaultVariant::WotsC, 0, BurnReceiptUpdate {
            tx_hash: src.get_entry_summary(VaultVariant::WotsC, 0).unwrap().burn_record.as_ref().unwrap().tx_hash.clone(),
            cycles: Some(12345), fee_shannons: Some(777), increment_bump: false, mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None}).unwrap();
        // Craft base burn record with later signed_at (50) and fuller desktop fields, unbroadcasted:
        {
            let r = src.plaintext.entries_c[0].burn_record.as_mut().unwrap();
            r.prepared_tx_json = Some("{\"frozen\":\"desktop-tx\"}".to_string());
            r.destination = "ckt1_authoritative_base_dest".to_string();
            r.signed_at_unix = 1_700_000_050;
            r.broadcast_completed = false;
            r.lifecycle = BurnLifecycle::RpcAcceptedPending;
        }
        src.save_durable(&path).unwrap();
        let base_e = src.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let base_rec = base_e.burn_record.clone().unwrap();

        // Compact v2 receipt with EARLIER signed_at (10) and broadcast_completed=true:
        let mut earlier_rec = base_rec.clone();
        earlier_rec.signed_at_unix = 1_700_000_010;
        earlier_rec.broadcast_completed = true;
        earlier_rec.lifecycle = BurnLifecycle::ConfirmedOnChain;
        let earlier_e = VaultEntry {
            burn_record: Some(earlier_rec.clone()),
            created_at_unix: 1_700_000_010,
            ..base_e.clone()
        };
        let (tn, tc) = seal_burn_tombstone(&earlier_e, earlier_e.burn_record.as_ref().unwrap(), &src.enc_key, src.kdf_salt_b64()).unwrap();
        // NOTE: receipt.created_at_unix must equal entry.created_at_unix used in seal AAD (1_700_000_010):
        let receipt = PublicBurnReceipt {
            variant: VaultVariant::WotsC, index: 0, lock_args_hex: base_e.lock_args_hex.clone(),
            pk_root_hex: String::new(), pub_seed_hex: String::new(), randomizer_hex: None,
            created_at_unix: 1_700_000_010, tombstone_nonce_b64: tn, tombstone_cipher_b64: tc,
            burn_record: BurnRecord {
                destination: "ckt1_tampered_outer_destination".to_string(),
                last_fee_shannons: Some(999_999_999),
                ..earlier_rec},
        };
        let mut env = EncryptedEnvelope::seal(&src.plaintext, &src.enc_key, &src.kdf, None).unwrap();
        env.public_burn_receipts = vec![receipt];
        let (opened, _) = UnlockedKeystore::decrypt_backup_in_memory(&serde_json::to_string(&env).unwrap(), pass)
            .expect("unauthenticated outer destination/fee cannot block or pollute base burn");
        let out = opened.plaintext.entries_c[0].burn_record.as_ref().unwrap();
        assert_eq!(out.destination, base_rec.destination, "tampered outer destination ignored; base kept");
        assert_eq!(out.prepared_tx_json, base_rec.prepared_tx_json, "base prepared_tx_json never replaced by earlier compact");
        assert_eq!(out.witness_lock_hex, base_rec.witness_lock_hex, "base witness_lock kept");
        assert_eq!(out.last_fee_shannons, base_rec.last_fee_shannons, "base fee kept, not outer unauthenticated fee");
        assert!(out.broadcast_completed, "same-tx authenticated phone broadcast advances base false -> true");
        assert!(out.broadcast_completed && opened.plaintext.entries_c[0].sk_seed_hex.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_v1_tombstone_inner_burn_variant_mismatch_rejected() {
        let pass = "legacy-variant-pass-1";
        let kdf = KdfParams::new_random();
        let key = kdf.derive_key(pass).unwrap();
        let la = encode_0x(&[9u8; 32]);
        let mut rec = BurnRecord {
            index: 0, message_digest_hex: encode_0x(&[3; 32]), tx_hash: encode_0x(&[3; 32]),
            destination: "d".into(), cycles: None, witness_bytes: 292, signed_at_unix: 10,
            variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All, witness_lock_hex: None,
            ctr: None, bump_count: 0, last_fee_shannons: None, partial_inputs: vec![],
            partial_output_shannons: None, burn_synced_to_guard: true, prepared_tx_json: None, broadcast_completed: true,signed_tx_bytes_hex: None, lifecycle: BurnLifecycle::ConfirmedOnChain, last_observed_status: None, confirmations: None, confirmed_at_unix: None};
        // Valid legacy baseline:
        let valid_payload = BurnTombstonePayload {
            variant: VaultVariant::WotsC, index: 0, lock_args_hex: la.clone(),
            pk_root_hex: encode_0x(&[1; 16]), pub_seed_hex: encode_0x(&[2; 16]),
            randomizer_hex: Some(encode_0x(&[3; 32])), created_at_unix: 1, burn_record: rec.clone(),
        };
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let aad = burn_tombstone_aad_bytes(&kdf.salt_b64, VaultVariant::WotsC, 0, &la);
        let cipher = Aes256Gcm::new_from_slice(&*key).unwrap();
        let ct = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: &serde_json::to_vec(&valid_payload).unwrap(), aad: &aad }).unwrap();
        let base_receipt = PublicBurnReceipt {
            variant: VaultVariant::WotsC, index: 0, lock_args_hex: la.clone(),
            pk_root_hex: encode_0x(&[1; 16]), pub_seed_hex: encode_0x(&[2; 16]), randomizer_hex: None,
            created_at_unix: 1, tombstone_nonce_b64: B64.encode(nonce), tombstone_cipher_b64: B64.encode(ct),
            burn_record: rec.clone(),
        };
        assert!(open_burn_tombstone(&base_receipt, &key, &kdf.salt_b64).is_ok());

        // Mismatched inner burn_record.variant inside AEAD-encrypted legacy payload:
        rec.variant = VaultVariant::WotsPlus;
        let bad_payload = BurnTombstonePayload { burn_record: rec, ..valid_payload };
        let mut nonce2 = [0u8; 12];
        OsRng.fill_bytes(&mut nonce2);
        let ct2 = cipher.encrypt(Nonce::from_slice(&nonce2), Payload { msg: &serde_json::to_vec(&bad_payload).unwrap(), aad: &aad }).unwrap();
        let mut bad_receipt = base_receipt;
        bad_receipt.tombstone_nonce_b64 = B64.encode(nonce2);
        bad_receipt.tombstone_cipher_b64 = B64.encode(ct2);
        let err = open_burn_tombstone(&bad_receipt, &key, &kdf.salt_b64).expect_err("inner variant mismatch must fail");
        assert!(err.contains("inner burn variant mismatch"), "{err}");
    }


    #[test]
    fn test_burn_lifecycle_fault_injection_restart_and_archive_cleanup() {
        let path = temp_keystore_path("lifecycle_fault");
        let pass = "lifecycle-pass-123";
        let mut ks = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        let signed = ks
            .sign_once_and_burn(
                &path,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::All,
                    index: 0,
                    msg_hex: encode_0x(&[0x21; 32]),
                    tx_hash: encode_0x(&[0x22; 32]),
                    destination: "ckt1dest".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: Some(1200),
                    prepared_tx_json: Some(
                        "{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x010203\"}".into(),
                    ),
                 signed_tx_bytes_hex: None, cycles: None, },
                1_700_000_010,
            )
            .unwrap();
        assert_eq!(signed.burn_record.lifecycle, BurnLifecycle::SignedFrozen);

        // Persist full signed bytes BEFORE any RPC broadcast and reload from disk (crash/restart).
        let persisted = ks
            .update_burn_receipt(
                &path,
                VaultVariant::WotsC,
                0,
                BurnReceiptUpdate {
                    tx_hash: encode_0x(&[0x22; 32]),
                    cycles: Some(123),
                    fee_shannons: Some(1200),
                    increment_bump: false,
                    mark_broadcast_completed: None,
                    signed_tx_bytes_hex: Some("0x010203abcd".into()),
                    broadcast_outcome: None,
                },
            )
            .unwrap();
        assert_eq!(
            persisted.signed_tx_bytes_hex.as_deref(),
            Some("0x010203abcd")
        );
        let reloaded = UnlockedKeystore::unlock(&path, pass).unwrap();
        let r = reloaded
            .get_entry_summary(VaultVariant::WotsC, 0)
            .unwrap()
            .burn_record
            .as_ref()
            .unwrap();
        assert_eq!(r.lifecycle, BurnLifecycle::SignedFrozen);
        assert_eq!(
            r.prepared_tx_json.as_deref(),
            Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x010203\"}")
        );
        assert_eq!(r.signed_tx_bytes_hex.as_deref(), Some("0x010203abcd"));
        assert!(r.witness_lock_hex.is_some());

        // Frozen tx bytes cannot be mutated by a normal Retry.
        let mut ks = UnlockedKeystore::unlock(&path, pass).unwrap();
        assert!(
            ks.update_burn_receipt(
                &path,
                VaultVariant::WotsC,
                0,
                BurnReceiptUpdate {
                    tx_hash: encode_0x(&[0x22; 32]),
                    cycles: None,
                    fee_shannons: None,
                    increment_bump: false,
                    mark_broadcast_completed: None,
                    signed_tx_bytes_hex: Some("0xdeadbeef".into()),
                    broadcast_outcome: None,
                }
            )
            .is_err()
        );

        // pending timeout, dropped, unknown, rejected, RPC error ALL fail closed and preserve recovery bytes.
        for outcome in [
            "pending_timeout",
            "dropped",
            "unknown",
            "rejected",
            "rpc_error",
        ] {
            let after = ks
                .update_burn_receipt(
                    &path,
                    VaultVariant::WotsC,
                    0,
                    BurnReceiptUpdate {
                        tx_hash: encode_0x(&[0x22; 32]),
                        cycles: None,
                        fee_shannons: None,
                        increment_bump: false,
                        mark_broadcast_completed: None,
                        signed_tx_bytes_hex: None,
                        broadcast_outcome: Some(outcome.into()),
                    },
                )
                .unwrap();
            assert!(
                !after.lifecycle.is_confirmed_or_archived(),
                "outcome {outcome}"
            );
            assert!(after.prepared_tx_json.is_some() && after.signed_tx_bytes_hex.is_some());
            assert!(
                ks.mark_burn_synced_to_guard(&path, VaultVariant::WotsC, 0, None)
                    .is_err()
            );
            assert!(
                ks.seal_entry_burn_tombstone(VaultVariant::WotsC, 0)
                    .is_err()
            );
            assert_eq!(after.lifecycle, BurnLifecycle::SignedFrozen);
            // Drop in-memory state and reload from disk to prove failure state is durable too.
            ks = UnlockedKeystore::unlock(&path, pass).unwrap();
        }

        // RPC accepted -> rpc_accepted_pending, still cannot archive.
        let accepted = ks
            .update_burn_receipt(
                &path,
                VaultVariant::WotsC,
                0,
                BurnReceiptUpdate {
                    tx_hash: encode_0x(&[0x22; 32]),
                    cycles: None,
                    fee_shannons: None,
                    increment_bump: false,
                    mark_broadcast_completed: None,
                    signed_tx_bytes_hex: None,
                    broadcast_outcome: Some("rpc_accepted".into()),
                },
            )
            .unwrap();
        assert_eq!(accepted.lifecycle, BurnLifecycle::RpcAcceptedPending);
        assert!(!accepted.broadcast_completed);
        assert!(
            ks.mark_burn_synced_to_guard(&path, VaultVariant::WotsC, 0, None)
                .is_err()
        );

        // Committed but only 5 confirmations -> still pending lifecycle and materials retained.
        let c5 = ks
            .record_tx_observation(
                &path,
                VaultVariant::WotsC,
                0,
                "committed",
                Some(5),
                1_700_000_100,
                None,
            )
            .unwrap();
        assert_eq!(c5.lifecycle, BurnLifecycle::RpcAcceptedPending);
        assert!(
            ks.mark_burn_synced_to_guard(&path, VaultVariant::WotsC, 0, None)
                .is_err()
        );

        // Committed with 6 confirmations -> confirmed_on_chain; materials retained until BURN sync.
        let c6 = ks
            .record_tx_observation(
                &path,
                VaultVariant::WotsC,
                0,
                "committed",
                Some(6),
                1_700_000_110,
                None,
            )
            .unwrap();
        assert_eq!(c6.lifecycle, BurnLifecycle::ConfirmedOnChain);
        assert!(c6.prepared_tx_json.is_some() && c6.signed_tx_bytes_hex.is_some());

        // Regression (k3.1-pro Reviewer Blocker): a prior confirmed_on_chain must NOT stick
        // across a later fresh non-committed / dropped / reorg observation.
        let after_unknown = ks
            .record_tx_observation(
                &path, VaultVariant::WotsC, 0, "unknown", None, 1_700_000_115, None,
            )
            .unwrap();
        assert_eq!(after_unknown.lifecycle, BurnLifecycle::RpcAcceptedPending);
        assert!(!after_unknown.broadcast_completed);
        assert!(after_unknown.prepared_tx_json.is_some() && after_unknown.signed_tx_bytes_hex.is_some());
        assert!(ks.mark_burn_synced_to_guard(&path, VaultVariant::WotsC, 0, None).is_err());
        assert!(ks.seal_entry_burn_tombstone(VaultVariant::WotsC, 0).is_err());
        // Re-confirm >=6 restores confirmed_on_chain for this test's archive step.
        ks.record_tx_observation(&path, VaultVariant::WotsC, 0, "committed", Some(6), 1_700_000_118, None).unwrap();

        assert!(
            ks.mark_burn_synced_to_guard(&path, VaultVariant::WotsC, 0, None)
                .is_ok()
        );
        let archived = ks
            .get_entry_summary(VaultVariant::WotsC, 0)
            .unwrap()
            .burn_record
            .clone()
            .unwrap();
        assert_eq!(archived.lifecycle, BurnLifecycle::GuardBurnArchived);
        assert!(archived.burn_synced_to_guard);
        assert!(archived.prepared_tx_json.is_none() && archived.signed_tx_bytes_hex.is_none());
        let disk = UnlockedKeystore::unlock(&path, pass).unwrap();
        assert_eq!(
            disk.get_entry_summary(VaultVariant::WotsC, 0)
                .unwrap()
                .burn_record
                .as_ref()
                .unwrap()
                .lifecycle,
            BurnLifecycle::GuardBurnArchived
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_legacy_encrypted_burn_record_migration_preserves_fields_and_stays_fail_closed() {
        let path = temp_keystore_path("legacy_migrate");
        let pass = "legacy-pass-12345";
        let mut ks = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        ks.sign_once_and_burn(
            &path,
            SignRequest {
                variant: VaultVariant::WotsC,
                sighash_mode: SighashModeArg::All,
                index: 0,
                msg_hex: encode_0x(&[0x31; 32]),
                tx_hash: encode_0x(&[0x32; 32]),
                destination: "ckt1legacy".into(),
                partial_inputs: vec![],
                partial_output_shannons: None,
                fee_shannons: Some(1500),
                prepared_tx_json: Some(
                    "{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0xbeef\"}".into(),
                ),
             signed_tx_bytes_hex: None, cycles: None, },
            1_700_000_010,
        )
        .unwrap();

        // Build an actual legacy ciphertext payload with NO `lifecycle` field and
        // legacy `broadcastCompleted: true` (the old pending-timeout ambiguity).
        let mut pt = serde_json::to_value(&ks.plaintext).unwrap();
        let rec_json = &mut pt["entriesC"][0]["burnRecord"];
        rec_json.as_object_mut().unwrap().remove("lifecycle");
        rec_json.as_object_mut().unwrap().remove("signedTxBytesHex");
        rec_json["broadcastCompleted"] = serde_json::json!(true);
        rec_json["bumpCount"] = serde_json::json!(4);
        let mut json_bytes = serde_json::to_vec(&pt).unwrap();

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let mut env = EncryptedEnvelope {
            format: ENVELOPE_FORMAT.into(),
            version: ENVELOPE_VERSION,
            kdf: ks.kdf.clone(),
            cipher: CIPHER_NAME.into(),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: String::new(),
            meta: None,
            incremental_patches: Vec::new(),
            public_burn_receipts: Vec::new(),
        };
        let aad = env.aad_bytes();
        let cipher = Aes256Gcm::new_from_slice(&ks.enc_key[..]).unwrap();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &json_bytes,
                    aad: &aad,
                },
            )
            .unwrap();
        json_bytes.zeroize();
        env.ciphertext_b64 = B64.encode(ct);
        write_atomic_secure(&path, &serde_json::to_vec_pretty(&env).unwrap()).unwrap();

        let mut migrated = UnlockedKeystore::unlock(&path, pass).unwrap();
        let r = migrated
            .get_entry_summary(VaultVariant::WotsC, 0)
            .unwrap()
            .burn_record
            .clone()
            .unwrap();
        assert_eq!(r.lifecycle, BurnLifecycle::RpcAcceptedPending);
        assert!(
            r.broadcast_completed,
            "legacy field preserved verbatim on load"
        );
        assert_eq!(r.bump_count, 4);
        assert_eq!(r.last_fee_shannons, Some(1500));
        assert_eq!(r.destination, "ckt1legacy");
        assert_eq!(
            r.prepared_tx_json.as_deref(),
            Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0xbeef\"}")
        );
        assert!(
            migrated
                .mark_burn_synced_to_guard(&path, VaultVariant::WotsC, 0, None)
                .is_err()
        );
        assert!(
            migrated
                .seal_entry_burn_tombstone(VaultVariant::WotsC, 0)
                .is_err()
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_all_sign_rejects_missing_frozen_unsigned_bytes_before_wiping_key() {
        let path = temp_keystore_path("missing_unsigned");
        let pass = "missing-unsigned-pass";
        let mut ks = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        let err = ks
            .sign_once_and_burn(
                &path,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::All,
                    index: 0,
                    msg_hex: encode_0x(&[0x41; 32]),
                    tx_hash: encode_0x(&[0x42; 32]),
                    destination: "ckt1dest".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: Some(1200),
                    prepared_tx_json: Some("{\"mode\":\"all\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                1_700_000_010,
            )
            .unwrap_err();
        assert!(err.contains("unsignedTxBytesHex"));
        assert!(
            ks.get_entry_summary(VaultVariant::WotsC, 0)
                .unwrap()
                .sk_seed_hex
                .is_some()
        );
        assert!(
            UnlockedKeystore::unlock(&path, pass)
                .unwrap()
                .get_entry_summary(VaultVariant::WotsC, 0)
                .unwrap()
                .sk_seed_hex
                .is_some()
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_all_tx_hash_immutable_and_failed_archive_save_rolls_back() {
        let dir = std::env::temp_dir().join(format!(
            "woov_archive_rollback_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ks.enc");
        let pass = "archive-rollback-pass";
        let mut ks = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        let original_hash = encode_0x(&[0x51; 32]);
        ks.sign_once_and_burn(&path, SignRequest {
            variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All, index: 0,
            msg_hex: encode_0x(&[0x52; 32]), tx_hash: original_hash.clone(),
            destination: "ckt1dest".into(), partial_inputs: vec![], partial_output_shannons: None,
            fee_shannons: Some(1200),
            prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x0102\"}".into()),
         signed_tx_bytes_hex: None, cycles: None, }, 1_700_000_010).unwrap();

        // A different tx hash (even one that is committed on chain) cannot be injected via update_burn_receipt.
        let swap_err = ks.update_burn_receipt(&path, VaultVariant::WotsC, 0, BurnReceiptUpdate {
            tx_hash: encode_0x(&[0x99; 32]), cycles: None, fee_shannons: None, increment_bump: false,
            mark_broadcast_completed: None, signed_tx_bytes_hex: None, broadcast_outcome: None,
        });
        assert!(swap_err.is_err());
        assert_eq!(ks.get_entry_summary(VaultVariant::WotsC, 0).unwrap().burn_record.as_ref().unwrap().tx_hash, original_hash);

        ks.update_burn_receipt(&path, VaultVariant::WotsC, 0, BurnReceiptUpdate {
            tx_hash: original_hash.clone(), cycles: None, fee_shannons: None, increment_bump: false,
            mark_broadcast_completed: None, signed_tx_bytes_hex: Some("0x0102abcd".into()), broadcast_outcome: None,
        }).unwrap();
        ks.record_tx_observation(&path, VaultVariant::WotsC, 0, "committed", Some(6), 1_700_000_020, None).unwrap();
        // Fault-inject durable write failure: pass a directory path where the keystore file is expected.
        // write_atomic_secure creates `<dir>.tmp` then `rename` onto an existing non-empty directory fails.
        let bad_target = dir.join("existing_dir_target");
        fs::create_dir_all(&bad_target).unwrap();
        fs::write(bad_target.join("keep"), b"non-empty").unwrap();
        let err = ks.mark_burn_synced_to_guard(&bad_target, VaultVariant::WotsC, 0, None);
        assert!(err.is_err(), "archive to unwritable target must fail");
        let mem_rec = ks.get_entry_summary(VaultVariant::WotsC, 0).unwrap().burn_record.clone().unwrap();
        assert_eq!(mem_rec.lifecycle, BurnLifecycle::ConfirmedOnChain, "RAM lifecycle must roll back on failed save");
        assert!(mem_rec.prepared_tx_json.is_some(), "RAM prepared_tx_json must not be lost on failed save");
        assert!(mem_rec.signed_tx_bytes_hex.is_some());
        assert!(!mem_rec.burn_synced_to_guard);
        let disk_rec = UnlockedKeystore::unlock(&path, pass).unwrap()
            .get_entry_summary(VaultVariant::WotsC, 0).unwrap().burn_record.clone().unwrap();
        assert_eq!(disk_rec.lifecycle, BurnLifecycle::ConfirmedOnChain);
        assert!(disk_rec.prepared_tx_json.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_tag02_tombstone_imports_without_wiping_secret() {
        let path = temp_keystore_path("legacy_t02_a");
        let import_path = temp_keystore_path("legacy_t02_b");
        let pass = "legacy-t02-pass-123";
        let ks = UnlockedKeystore::create_new(&path, pass, 1_700_000_000).unwrap();
        let entry = ks.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
        let orig_sk = entry.sk_seed_hex.clone().unwrap();

        // Seal a valid legacy tag-0x02 compact tombstone (broadcast-only AAD).
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce_b64 = B64.encode(nonce_bytes);
        let tx_hash = encode_0x(&[0x71; 32]);
        let aad = burn_tombstone_aad_v2_bytes(
            ks.kdf_salt_b64(), entry.variant, entry.index, entry.created_at_unix,
            &entry.lock_args_hex, &tx_hash, SighashModeArg::All, true,
        );
        let mut pt = [0u8; 5];
        pt[0] = LEGACY_COMPACT_TOMBSTONE_PT_TAG;
        pt[1..5].copy_from_slice(&(1_700_000_010u32).to_le_bytes());
        let cipher = Aes256Gcm::new_from_slice(&ks.enc_key[..]).unwrap();
        let ct = cipher.encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &pt, aad: &aad }).unwrap();

        let burn_rec = BurnRecord {
            index: entry.index, message_digest_hex: tx_hash.clone(), tx_hash,
            destination: "ckt1legacy".into(), cycles: None, witness_bytes: 292,
            signed_at_unix: 1_700_000_010, variant: entry.variant, sighash_mode: SighashModeArg::All,
            witness_lock_hex: None, ctr: None, bump_count: 0, last_fee_shannons: None,
            partial_inputs: vec![], partial_output_shannons: None, burn_synced_to_guard: true,
            prepared_tx_json: None, signed_tx_bytes_hex: None,
            lifecycle: BurnLifecycle::RpcAcceptedPending, last_observed_status: Some("pending".into()),
            confirmations: None, confirmed_at_unix: None, broadcast_completed: true,
        };
        let mut env = ks.read_or_seal_envelope(&path, None).unwrap();
        env.public_burn_receipts.push(PublicBurnReceipt {
            variant: entry.variant, index: entry.index, lock_args_hex: entry.lock_args_hex.clone(),
            pk_root_hex: entry.pk_root_hex.clone(), pub_seed_hex: entry.pub_seed_hex.clone(),
            randomizer_hex: entry.randomizer_hex.clone(), created_at_unix: entry.created_at_unix,
            tombstone_nonce_b64: nonce_b64, tombstone_cipher_b64: B64.encode(ct), burn_record: burn_rec,
        });
        let imported = UnlockedKeystore::import_encrypted_backup_with_meta(
            &import_path, &serde_json::to_string(&env).unwrap(), pass,
        );
        assert!(imported.is_ok(), "legacy receipt must not brick backup import: {:?}", imported.err());
        let (imported_ks, _) = imported.unwrap();
        let restored = imported_ks.get_entry_summary(VaultVariant::WotsC, 0).unwrap();
        assert_eq!(restored.sk_seed_hex.as_deref(), Some(orig_sk.as_str()), "secret must NOT be wiped by tag 0x02");
        assert!(restored.chain_unverified, "unverified legacy tombstone keeps secret quarantined");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&import_path);
    }

    #[test]
    fn test_validate_new_passphrase_rejects_short_and_weak_but_accepts_strong() {
        assert!(validate_new_passphrase("short11char").is_err());
        assert!(validate_new_passphrase("aaaaaaaaaaaa").is_err());
        assert!(validate_new_passphrase("123456789012").is_err());
        assert!(validate_new_passphrase("0123456789ab").is_err());
        assert!(validate_new_passphrase("abcdefghijkl").is_err());
        assert!(validate_new_passphrase("zyxwvutsrqpo").is_err());
        assert!(validate_new_passphrase("abababababab").is_err());
        assert!(validate_new_passphrase("123123123123").is_err());
        assert!(validate_new_passphrase("password1234").is_err());
        assert!(validate_new_passphrase("Qwerty!99999").is_err());
        assert!(validate_new_passphrase("woovvault-99").is_err());

        assert!(validate_new_passphrase("CorrectHorse!").is_ok());
        assert!(validate_new_passphrase("x9$K2p!mQ7vR").is_ok());
        assert!(validate_new_passphrase("my-strong-passphrase-2026").is_ok());
    }

    #[test]
    fn test_legacy_8_char_keystore_still_unlocks_and_imports() {
        let legacy_path = temp_keystore_path("legacy8_src");
        let import_path = temp_keystore_path("legacy8_imp");
        let legacy_pass = "old8pass";
        assert_eq!(legacy_pass.chars().count(), 8);

        let kdf = KdfParams::new_random();
        let key = kdf.derive_key(legacy_pass).unwrap();
        let pt = KeystorePlaintext {
            entries_c: vec![create_vault_entry(VaultVariant::WotsC, 0, 1_700_000_000, true)],
            entries_plus: vec![],
            guard_enabled: false,
            guard_revision: 0,
            bound_device_id: None,
            requires_explicit_backup_gate: false,
        };
        let env = EncryptedEnvelope::seal(&pt, &key, &kdf, None).unwrap();
        let json = serde_json::to_string_pretty(&env).unwrap();
        fs::write(&legacy_path, &json).unwrap();

        let unlocked = UnlockedKeystore::unlock(&legacy_path, legacy_pass)
            .expect("legacy 8-char keystore must remain unlockable");
        assert!(unlocked.snapshot(VaultVariant::WotsC).vaults[0].address_unlocked);

        let imported = UnlockedKeystore::import_encrypted_backup(&import_path, &json, legacy_pass)
            .expect("legacy 8-char backup must remain importable");
        assert_eq!(imported.snapshot(VaultVariant::WotsC).vaults.len(), 1);

        let _ = fs::remove_file(&legacy_path);
        let _ = fs::remove_file(&import_path);
    }

    #[test]
    fn test_production_init_split_backup_verification_and_disk_only_ack() {
        let path = temp_keystore_path("prod_split_backup");
        let other_path = temp_keystore_path("prod_other_salt");
        let pass = "StrongProd!99";
        let now = 1_700_000_000u64;

        let mut ks = UnlockedKeystore::create_new_production(&path, pass, now).unwrap();
        assert_eq!(ks.snapshot(VaultVariant::WotsPlus).vaults.len(), 0, "no pre-created v1 vault");
        let snap0 = ks.snapshot(VaultVariant::WotsC);
        assert_eq!(snap0.vaults.len(), 1);
        assert!(!snap0.vaults[0].address_unlocked);
        assert!(!snap0.vaults[0].guard_backup_verified);
        assert!(snap0.vaults[0].local_backup_exported_at.is_none());
        assert!(!snap0.vaults[0].unbacked_risk_acknowledged);

        // Wrong confirmation phrase fails.
        assert!(
            ks.acknowledge_unbacked_vault_risk(&path, VaultVariant::WotsC, 0, "yes please", now + 1, None)
                .is_err()
        );
        // Exact "DISK ONLY" unlocks address without falsely claiming backup verified.
        let snap_ack = ks
            .acknowledge_unbacked_vault_risk(&path, VaultVariant::WotsC, 0, "DISK ONLY", now + 2, None)
            .unwrap();
        assert!(snap_ack.vaults[0].address_unlocked);
        assert!(snap_ack.vaults[0].unbacked_risk_acknowledged);
        assert!(!snap_ack.vaults[0].guard_backup_verified);
        assert!(snap_ack.vaults[0].local_backup_exported_at.is_none());

        // Create second vault -> starts locked; stale backup exported before vault #1 fails coverage check!
        let stale_backup = ks.export_encrypted_backup(&path).unwrap();
        let snap_new = ks
            .create_next_vault_production(&path, VaultVariant::WotsC, now + 3, false, None)
            .unwrap();
        assert_eq!(snap_new.vaults.len(), 2);
        assert!(!snap_new.vaults[1].address_unlocked);
        assert!(
            ks.confirm_local_backup_verified(&path, &stale_backup, pass, false, now + 4, None)
                .is_err()
        );

        // Backup from different keystore salt fails.
        let other_ks = UnlockedKeystore::create_new_production(&other_path, pass, now).unwrap();
        let other_backup = other_ks.export_encrypted_backup(&other_path).unwrap();
        assert!(
            ks.confirm_local_backup_verified(&path, &other_backup, pass, false, now + 5, None)
                .is_err()
        );

        // Fresh backup covering all active vaults verifies cleanly.
        let fresh_backup = ks.export_encrypted_backup(&path).unwrap();
        let snap_ok = ks
            .confirm_local_backup_verified(&path, &fresh_backup, pass, false, now + 6, None)
            .unwrap();
        assert!(snap_ok.vaults[0].address_unlocked);
        assert!(snap_ok.vaults[1].address_unlocked);
        assert_eq!(snap_ok.vaults[1].local_backup_exported_at, Some(now + 6));
        assert!(!snap_ok.vaults[1].guard_backup_verified);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&other_path);
    }
}
