use crate::guard::{
    compute_patch_content_hash_hex, sighash_mode_wire_str, variant_wire_str,
};
use crate::vault::{
    BurnReceiptUpdate, BurnRecord, ChainSafetyReport, DualChainInspection, SighashModeArg, SignRequest,
    SignVaultResult, VaultChainObservation, VaultInfo, VaultVariant, WalletSnapshot, decode_hex_32,
    default_true, encode_0x, inspect_message_with_mode, inspect_wots_c_message,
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
pub const MIN_PASSPHRASE_LEN: usize = 8;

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
    compact.burn_synced_to_guard = true;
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
const COMPACT_TOMBSTONE_PT_TAG: u8 = 0x02;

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
    if !record.broadcast_completed {
        return Err(
            "cannot seal burn tombstone before transaction broadcast completes".into(),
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
        if pt.len() != 5 || pt[0] != COMPACT_TOMBSTONE_PT_TAG {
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
        let pk_root_hex = if !receipt.pk_root_hex.trim().is_empty() {
            receipt.pk_root_hex.trim().to_string()
        } else {
            deterministic_public_placeholder(
                b"woov-burn-v2-pkroot",
                &la_lower,
                match receipt.variant {
                    VaultVariant::WotsC => 16,
                    VaultVariant::WotsPlus => 32,
                },
            )
        };
        let pub_seed_hex = if !receipt.pub_seed_hex.trim().is_empty() {
            receipt.pub_seed_hex.trim().to_string()
        } else {
            deterministic_public_placeholder(
                b"woov-burn-v2-pubseed",
                &la_lower,
                match receipt.variant {
                    VaultVariant::WotsC => 16,
                    VaultVariant::WotsPlus => 32,
                },
            )
        };
        let randomizer_hex = if receipt.variant == VaultVariant::WotsC {
            Some(match receipt.randomizer_hex.as_deref().map(str::trim) {
                Some(s) if !s.is_empty() => s.to_string(),
                _ => deterministic_public_placeholder(b"woov-burn-v2-r", &la_lower, 32),
            })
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
                destination: receipt.burn_record.destination.clone(),
                cycles: receipt.burn_record.cycles,
                witness_bytes: witness_base,
                signed_at_unix,
                variant: receipt.variant,
                sighash_mode: receipt.burn_record.sighash_mode,
                witness_lock_hex: None,
                ctr: None,
                bump_count: 0,
                last_fee_shannons: receipt.burn_record.last_fee_shannons,
                partial_inputs: vec![],
                partial_output_shannons: None,
                burn_synced_to_guard: true,
                prepared_tx_json: None,
                broadcast_completed: true,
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
        created_at_unix: patch.created_at_unix,
        backup_confirmed: true,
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
            Aes256Gcm::new_from_slice(&*key).map_err(|e| format!("cipher init failed: {e}"))?;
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

        // Merge any Mobile Guard incremental encrypted vault patches.
        for patch in &self.incremental_patches {
            let entry = open_vault_patch(patch, &key, &self.kdf.salt_b64)?;
            let list = match entry.variant {
                VaultVariant::WotsC => &mut plaintext.entries_c,
                VaultVariant::WotsPlus => &mut plaintext.entries_plus,
            };
            if let Some(existing) = list
                .iter_mut()
                .find(|e| e.lock_args_hex.eq_ignore_ascii_case(&entry.lock_args_hex))
            {
                // Never resurrect a secret key that was already burned in the base envelope.
                if existing.burn_record.is_none() && existing.sk_seed_hex.is_some() {
                    existing.backup_confirmed = true;
                    existing.pending_backup_patch = None;
                }
            } else {
                list.push(entry);
                list.sort_by_key(|e| e.index);
            }
        }

        // Apply any Mobile Guard public burn receipts ONLY after AEAD-authenticating their
        // encrypted burn tombstone under `enc_key` + `kdf.salt_b64`.
        // Never wipe a vault secret or reconstruct a burned entry from an unauthenticated receipt!
        for receipt in &self.public_burn_receipts {
            let tombstone = open_burn_tombstone(receipt, &key, &self.kdf.salt_b64)?;
            let list = match tombstone.variant {
                VaultVariant::WotsC => &mut plaintext.entries_c,
                VaultVariant::WotsPlus => &mut plaintext.entries_plus,
            };
            let target_idx = list
                .iter()
                .position(|e| e.lock_args_hex.eq_ignore_ascii_case(&tombstone.lock_args_hex));
            if let Some(pos) = target_idx {
                let entry = &mut list[pos];
                entry.wipe_secret();
                entry.backup_confirmed = true;
                entry.pending_backup_patch = None;
                entry.chain_unverified = false;
                let mut rec = tombstone.burn_record;
                rec.burn_synced_to_guard = true;
                rec.broadcast_completed = true;
                if let Some(existing) = entry.burn_record.as_ref()
                    && rec.witness_lock_hex.is_none()
                    && existing.witness_lock_hex.is_some()
                {
                    rec.witness_lock_hex = existing.witness_lock_hex.clone();
                }
                entry.burn_record = Some(rec);
            } else if !tombstone.pk_root_hex.trim().is_empty()
                && !tombstone.pub_seed_hex.trim().is_empty()
            {
                let mut rec = tombstone.burn_record;
                rec.burn_synced_to_guard = true;
                rec.broadcast_completed = true;
                list.push(VaultEntry {
                    index: tombstone.index,
                    variant: tombstone.variant,
                    lock_args_hex: tombstone.lock_args_hex.trim().to_lowercase(),
                    pk_root_hex: tombstone.pk_root_hex,
                    pub_seed_hex: tombstone.pub_seed_hex,
                    randomizer_hex: tombstone.randomizer_hex,
                    sk_seed_hex: None,
                    burn_record: Some(rec),
                    created_at_unix: tombstone.created_at_unix,
                    backup_confirmed: true,
                    pending_backup_patch: None,
                    chain_unverified: false,
                    restored_from_backup: false,
                    chain_verified_script_ids: Vec::new(),
                    chain_confirmed_script_ids: Vec::new(),
                });
                list.sort_by_key(|e| e.index);
            }
        }

        Ok((plaintext, key))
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
    #[serde(default)]
    pub created_at_unix: u64,
    #[serde(default = "default_true")]
    pub backup_confirmed: bool,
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
            burn_record: self.burn_record.clone(),
            chain_unverified: self.chain_unverified,
            restored_from_backup: self.restored_from_backup,
            chain_verified_script_ids: self.chain_verified_script_ids.clone(),
            chain_confirmed_script_ids: self.chain_confirmed_script_ids.clone(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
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

pub struct UnlockedKeystore {
    plaintext: KeystorePlaintext,
    enc_key: Zeroizing<[u8; 32]>,
    kdf: KdfParams,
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
                created_at_unix: now_unix,
                backup_confirmed,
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
                created_at_unix: now_unix,
                backup_confirmed,
                pending_backup_patch: None,
                chain_unverified: false,
                restored_from_backup: false,
                chain_verified_script_ids: Vec::new(),
                chain_confirmed_script_ids: Vec::new(),
            }
        }
    }
}

pub(crate) fn write_atomic_secure(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating keystore dir: {e}"))?;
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
            .map_err(|e| format!("failed opening temp keystore: {e}"))?;
        file.write_all(bytes)
            .map_err(|e| format!("failed writing temp keystore: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed syncing temp keystore: {e}"))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    fs::rename(&tmp_path, path).map_err(|e| format!("failed committing keystore: {e}"))?;

    if let Some(parent) = path.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

impl UnlockedKeystore {
    pub fn create_new(path: &Path, passphrase: &str, now_unix: u64) -> Result<Self, String> {
        if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
            return Err(format!(
                "passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
            ));
        }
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
        };
        let store = Self {
            plaintext,
            enc_key,
            kdf,
        };
        store.save_durable(path)?;
        Ok(store)
    }

    pub fn unlock(path: &Path, passphrase: &str) -> Result<Self, String> {
        let (store, _meta) = Self::unlock_with_meta(path, passphrase)?;
        Ok(store)
    }

    pub fn unlock_with_meta(
        path: &Path,
        passphrase: &str,
    ) -> Result<(Self, Option<EnvelopeMetadata>), String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading keystore {}: {e}", path.display()))?;
        let env: EncryptedEnvelope =
            serde_json::from_str(&raw).map_err(|e| format!("invalid keystore envelope: {e}"))?;
        let meta = env.meta.clone();
        let (plaintext, enc_key) = env.open(passphrase)?;
        Ok((
            Self {
                plaintext,
                enc_key,
                kdf: env.kdf,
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
        let env = EncryptedEnvelope::seal(&self.plaintext, &self.enc_key, &self.kdf, meta)?;
        let json = serde_json::to_vec_pretty(&env)
            .map_err(|e| format!("failed serializing encrypted envelope: {e}"))?;
        write_atomic_secure(path, &json)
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
        let entry = self
            .entry_by_index_mut(variant, index)
            .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?;
        let record = entry
            .burn_record
            .as_mut()
            .ok_or_else(|| format!("vault #{index} ({variant:?}) has no burn record"))?;
        record.burn_synced_to_guard = true;
        // Once broadcast has completed and the phone has archived the burn receipt, the frozen
        // unsigned tx JSON is no longer needed for rebroadcast — drop it to curb .woov growth.
        if record.broadcast_completed {
            record.prepared_tx_json = None;
        }
        let updated = record.clone();
        self.save_durable_with_meta(path, meta)?;
        Ok(updated)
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
        let vaults: Vec<VaultInfo> = entries.iter().map(VaultEntry::to_info).collect();
        let active_secret_count = vaults.iter().filter(|v| v.has_secret_key).count();
        let burned_key_count = vaults.len().saturating_sub(active_secret_count);
        WalletSnapshot {
            vaults,
            active_secret_count,
            burned_key_count,
        }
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

    /// Signs a 32-byte digest AT MOST ONCE, then cryptographically erases the vault's
    /// secret seed in RAM and from the encrypted keystore on disk via `fsync` BEFORE returning.
    pub fn sign_once_and_burn(
        &mut self,
        path: &Path,
        req: SignRequest,
        now_unix: u64,
    ) -> Result<SignVaultResult, String> {
        self.sign_once_and_burn_with_meta(path, req, now_unix, None)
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

        let (witness_lock_bytes, ctr_opt, burn_record) = {
            let entry = self
                .entry_by_index_mut(req.variant, req.index)
                .ok_or_else(|| format!("vault #{} does not exist", req.index))?;

            if !entry.backup_confirmed {
                return Err(format!(
                    "Vault #{} shadow backup is not yet confirmed by Mobile Guard — scan its Backup QR first.",
                    req.index
                ));
            }

            if entry.burn_record.is_some() || entry.sk_seed_hex.is_none() {
                return Err(format!(
                    "Vault #{} ({:?}) is permanently burned — its secret key has been cryptographically erased!",
                    req.index, req.variant
                ));
            }

            if entry.chain_unverified {
                return Err(format!(
                    "Vault #{} secret key is quarantined pending online chain-spend verification after restore — connect to a CKB RPC node and complete chain sync before signing (prevents WOTS double-sign from a resurrected key).",
                    req.index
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

            let witness_lock_hex = encode_0x(&witness_bytes);
            let record = BurnRecord {
                index: req.index,
                message_digest_hex: encode_0x(&msg),
                tx_hash: req.tx_hash,
                destination: req.destination,
                cycles: None,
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
                broadcast_completed: false,
            };

            // True cryptographic burn: erase secret seed in RAM and commit frozen tx + burn record before returning.
            entry.wipe_secret();
            entry.pending_backup_patch = None;
            entry.burn_record = Some(record.clone());
            (witness_bytes, ctr_val, record)
        };

        let _ = ctr_opt;
        self.save_durable_with_meta(path, meta)?;

        Ok(SignVaultResult {
            witness_lock_hex: encode_0x(&witness_lock_bytes),
            inspection: dual_inspection.v1.clone(),
            dual_inspection,
            burn_record,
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
        let entry = self
            .entry_by_index_mut(variant, index)
            .ok_or_else(|| format!("vault #{index} ({variant:?}) does not exist"))?;
        let record = entry
            .burn_record
            .as_mut()
            .ok_or_else(|| format!("vault #{index} ({variant:?}) has no burn record"))?;
        record.tx_hash = update.tx_hash;
        if update.cycles.is_some() {
            record.cycles = update.cycles;
        }
        if update.fee_shannons.is_some() {
            record.last_fee_shannons = update.fee_shannons;
        }
        if update.increment_bump {
            record.bump_count = record.bump_count.saturating_add(1);
        }
        if let Some(done) = update.mark_broadcast_completed {
            record.broadcast_completed = done;
        } else {
            record.broadcast_completed = true;
        }
        let updated = record.clone();
        self.save_durable_with_meta(path, meta)?;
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
        if new_passphrase.chars().count() < MIN_PASSPHRASE_LEN {
            return Err(format!(
                "new passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
            ));
        }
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

    pub fn import_encrypted_backup(
        path: &Path,
        backup_json: &str,
        passphrase: &str,
    ) -> Result<Self, String> {
        let (store, _meta) = Self::import_encrypted_backup_with_meta(path, backup_json, passphrase)?;
        Ok(store)
    }

    pub fn import_encrypted_backup_with_meta(
        path: &Path,
        backup_json: &str,
        passphrase: &str,
    ) -> Result<(Self, Option<EnvelopeMetadata>), String> {
        let env: EncryptedEnvelope = serde_json::from_str(backup_json)
            .map_err(|e| format!("invalid .woov backup JSON: {e}"))?;
        let imported_meta = env.meta.clone();
        let (plaintext, enc_key) = env.open(passphrase)?;
        let mut store = Self {
            plaintext,
            enc_key,
            kdf: env.kdf,
        };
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
        store.save_durable_with_meta(path, Some(disk_meta))?;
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
                    prepared_tx_json: None,
                },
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
                    prepared_tx_json: None,
                },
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
        let dev_a_path = path_a.with_file_name("guard_a_device.json");
        let path_b = temp_keystore_path("guard_b");
        let dev_b_path = path_b.with_file_name("guard_b_device.json");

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
                },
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
                },
                1_700_000_020,
                Some(guard_a.build_envelope_meta(ks_a.total_vault_count(), 1_700_000_020)),
            )
            .expect("sign v0");
        assert!(!signed_v0.burn_record.broadcast_completed);
        assert!(signed_v0.burn_record.prepared_tx_json.is_some());

        // Broadcast completes -> update_burn_receipt flips broadcast_completed = true
        let updated_burn = ks_a
            .update_burn_receipt(
                &path_a,
                VaultVariant::WotsC,
                0,
                BurnReceiptUpdate {
                    tx_hash: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                        .into(),
                    cycles: Some(9_793_226),
                    fee_shannons: Some(1164),
                    increment_bump: false,
                    mark_broadcast_completed: Some(true),
                },
            )
            .expect("update receipt");
        assert!(updated_burn.broadcast_completed);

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
        let vault0_entry = ks_a.get_entry_summary(VaultVariant::WotsC, 0).unwrap().clone();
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
                    prepared_tx_json: None,
                },
                1_700_000_030,
            )
            .expect("burn v1");
        let confirmed_v1_burn = ks_a
            .update_burn_receipt(
                &path_a,
                VaultVariant::WotsC,
                1,
                BurnReceiptUpdate {
                    tx_hash: encode_0x(&[0x42; 32]),
                    cycles: Some(9_800_000),
                    fee_shannons: Some(1164),
                    increment_bump: false,
                    mark_broadcast_completed: Some(true),
                },
            )
            .expect("mark v1 broadcast completed");
        let v1_entry = ks_a.get_entry_summary(VaultVariant::WotsC, 1).unwrap().clone();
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
                    prepared_tx_json: None,
                },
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
                broadcast_completed: true,
            },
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
                },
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
                    mark_broadcast_completed: Some(true),
                },
            )
            .unwrap();
        let (nonce, cipher) = ks
            .seal_entry_burn_tombstone(VaultVariant::WotsC, 0)
            .expect("seal succeeds after broadcast");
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
                broadcast_completed: true,
            },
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
                    prepared_tx_json: Some("{\"mode\":\"all\"}".into()),
                },
                now + 1000 + tag,
            ).unwrap();
            let updated = ks.update_burn_receipt(
                &path_a, VaultVariant::WotsC, entry.index,
                BurnReceiptUpdate {
                    tx_hash: tx_hash.clone(), cycles: Some(9_800_000), fee_shannons: Some(1200),
                    increment_bump: false, mark_broadcast_completed: Some(true),
                },
            ).unwrap();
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
                    fee_shannons: Some(1200), prepared_tx_json: None,
                },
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
                fee_shannons: Some(1200), prepared_tx_json: None,
            },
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
                fee_shannons: Some(1200), prepared_tx_json: None,
            },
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
                fee_shannons: Some(1000), prepared_tx_json: None,
            },
            1_700_000_200,
        ).unwrap();
        ks.update_burn_receipt(&path, VaultVariant::WotsC, 1, BurnReceiptUpdate {
            tx_hash: encode_0x(&[0x34; 32]), cycles: None, fee_shannons: Some(1000),
            increment_bump: false, mark_broadcast_completed: Some(true),
        }).unwrap();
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
}
