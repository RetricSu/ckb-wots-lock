use crate::guard::{compute_patch_content_hash_hex, variant_wire_str};
use crate::vault::{
    BurnReceiptUpdate, BurnRecord, DualChainInspection, SighashModeArg, SignRequest,
    SignVaultResult, VaultInfo, VaultVariant, WalletSnapshot, decode_hex_32, default_true,
    encode_0x, inspect_message_with_mode, inspect_wots_c_message,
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
    let compact = compact_burn_record_for_sync(record);
    let payload = BurnTombstonePayload {
        variant: entry.variant,
        index: entry.index,
        lock_args_hex: entry.lock_args_hex.trim().to_lowercase(),
        pk_root_hex: entry.pk_root_hex.clone(),
        pub_seed_hex: entry.pub_seed_hex.clone(),
        randomizer_hex: entry.randomizer_hex.clone(),
        created_at_unix: entry.created_at_unix,
        burn_record: compact,
    };
    let json_bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed serializing burn tombstone: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce_b64 = B64.encode(nonce_bytes);
    let aad = burn_tombstone_aad_bytes(kdf_salt_b64, entry.variant, entry.index, &entry.lock_args_hex);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("burn tombstone cipher init failed: {e}"))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &json_bytes,
                aad: &aad,
            },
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
    let aad = burn_tombstone_aad_bytes(
        kdf_salt_b64,
        receipt.variant,
        receipt.index,
        &receipt.lock_args_hex,
    );
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("burn tombstone cipher init failed: {e}"))?;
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

pub fn seal_vault_patch(
    entry: &VaultEntry,
    key: &[u8; 32],
    kdf_salt_b64: &str,
) -> Result<EncryptedVaultPatch, String> {
    let mut clean_entry = entry.clone();
    clean_entry.pending_backup_patch = None;
    let mut json_bytes = serde_json::to_vec(&clean_entry)
        .map_err(|e| format!("failed serializing vault patch: {e}"))?;
    clean_entry.wipe_secret();

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce_b64 = B64.encode(nonce_bytes);
    let lock_args_lower = entry.lock_args_hex.trim().to_lowercase();
    let aad = patch_aad_bytes(kdf_salt_b64, entry.variant, entry.index, &lock_args_lower);

    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| format!("patch cipher init failed: {e}"))?;
    let ct_res = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &json_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| "failed encrypting vault patch".to_string());
    json_bytes.zeroize();
    let patch_cipher_b64 = B64.encode(ct_res?);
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
    let aad = patch_aad_bytes(kdf_salt_b64, patch.variant, patch.index, &patch.lock_args_hex);

    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| format!("patch cipher init failed: {e}"))?;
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
            self.save_durable_with_meta(path, meta)?;
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading keystore envelope: {e}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("invalid keystore envelope: {e}"))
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
        let store = Self {
            plaintext,
            enc_key,
            kdf: env.kdf,
        };
        store.save_durable_with_meta(path, imported_meta.clone())?;
        Ok((store, imported_meta))
    }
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

        // 2. PAIR flow: fresh 2-vault envelope fits inline (<= 1600 bytes).
        let base_env_a = ks_a
            .read_or_seal_envelope(&path_a, Some(guard_a.build_envelope_meta(ks_a.total_vault_count(), 1_700_000_001)))
            .expect("read env");
        let pair_session = guard_a
            .begin_pairing(&dev_a_path, &base_env_a, 1_700_000_001)
            .expect("begin pairing");
        assert!(pair_session.inline_envelope_included);
        let pair_payload: GuardPairPayload =
            decode_guard_uri(&pair_session.uri, "pair").expect("decode pair uri");
        assert!(pair_payload.inline_envelope.is_some());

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
        let mut phone_assembled = pair_payload.inline_envelope.expect("inline base env");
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
        let mut phone_env = pair_payload.inline_envelope.expect("inline base");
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

        // Signing Vault #2 (index: 2) succeeds cleanly!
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
}
