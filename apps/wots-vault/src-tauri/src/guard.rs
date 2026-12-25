use crate::keystore::{
    EncryptedEnvelope, EncryptedVaultPatch, EnvelopeMetadata, UnlockedKeystore, VaultEntry,
    compact_burn_record_for_sync, write_atomic_secure,
};
use crate::vault::{BurnRecord, SighashModeArg, VaultVariant, decode_hex_32, encode_0x};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub const GUARD_URI_PREFIX: &str = "woov://guard/";
pub const GUARD_PROTOCOL_VERSION: u32 = 1;
pub const MAX_INLINE_ENVELOPE_BYTES: usize = 1600;

/// RFC 2104 HMAC-SHA256 implemented directly over `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k0 = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        k0[..32].copy_from_slice(&hashed);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k0[i];
        opad[i] ^= k0[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(msg);
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Computes the 6-digit WOOV Mobile Guard HMAC confirmation code.
///
/// Formula (identical in Rust `guard.rs` and TypeScript `mobileGuardProtocol.ts`):
/// ```text
/// msg_utf8 = "{domain}|{device_id}|{subject}|{payload_digest_hex}"
/// tag      = HMAC_SHA256(pairing_secret_32_bytes, msg_utf8.as_bytes())
/// code_6   = format!("{:06}", u32::from_be_bytes([tag[0], tag[1], tag[2], tag[3]]) % 1_000_000)
/// ```
pub fn compute_guard_code6(
    pairing_secret_hex: &str,
    domain: &str,
    device_id: &str,
    subject: &str,
    payload_digest_hex: &str,
) -> Result<String, String> {
    let secret = Zeroizing::new(decode_hex_32(pairing_secret_hex)?);
    let normalized_subject = if subject.starts_with("0x") || subject.starts_with("0X") {
        subject.trim().to_lowercase()
    } else {
        subject.trim().to_string()
    };
    let normalized_digest = payload_digest_hex.trim().to_lowercase();
    let msg = format!("{domain}|{device_id}|{normalized_subject}|{normalized_digest}");
    let tag = hmac_sha256(&*secret, msg.as_bytes());
    let num = u32::from_be_bytes([tag[0], tag[1], tag[2], tag[3]]) % 1_000_000;
    Ok(format!("{num:06}"))
}

/// Normalizes user-entered 6-digit code (allows spaces or dashes like `123 456`)
/// and performs constant-time comparison against the expected code.
pub fn verify_guard_code6(
    pairing_secret_hex: &str,
    domain: &str,
    device_id: &str,
    subject: &str,
    payload_digest_hex: &str,
    provided_code: &str,
) -> Result<bool, String> {
    let clean: String = provided_code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let expected = compute_guard_code6(
        pairing_secret_hex,
        domain,
        device_id,
        subject,
        payload_digest_hex,
    )?;
    let mut diff = 0u8;
    for (a, b) in clean.as_bytes().iter().zip(expected.as_bytes().iter()) {
        diff |= a ^ b;
    }
    Ok(diff == 0)
}

/// Canonical digest identifying a base `.woov` encrypted envelope.
///
/// Formula (shared verbatim with TypeScript `computeKeystoreDigestHex`):
/// `"0x" + hex(SHA256("{kdf.salt_b64}|{nonce_b64}|{ciphertext_b64}"))`
pub fn compute_keystore_digest_hex(env: &EncryptedEnvelope) -> String {
    let canonical = format!(
        "{}|{}|{}",
        env.kdf.salt_b64.trim(),
        env.nonce_b64.trim(),
        env.ciphertext_b64.trim()
    );
    let digest: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
    encode_0x(&digest)
}

pub fn variant_wire_str(variant: VaultVariant) -> &'static str {
    match variant {
        VaultVariant::WotsC => "wots-c",
        VaultVariant::WotsPlus => "wots-plus",
    }
}

pub fn sighash_mode_wire_str(mode: SighashModeArg) -> &'static str {
    match mode {
        SighashModeArg::All => "all",
        SighashModeArg::Partial => "partial",
    }
}

/// Computes a full 256-bit HMAC-SHA256 origin authentication tag (`0x` + 64 lowercase hex chars)
/// for PC -> Phone QR payloads (`BACKUP`, `APPROVE`, `BURN`).
pub fn compute_qr_auth_tag_hex(
    pairing_secret_hex: &str,
    canonical_msg: &str,
) -> Result<String, String> {
    let secret = Zeroizing::new(decode_hex_32(pairing_secret_hex)?);
    let tag = hmac_sha256(&*secret, canonical_msg.as_bytes());
    Ok(encode_0x(&tag))
}

/// Constant-time verification of a 256-bit HMAC-SHA256 QR origin authentication tag.
pub fn verify_qr_auth_tag_hex(
    pairing_secret_hex: &str,
    canonical_msg: &str,
    provided_tag_hex: &str,
) -> Result<bool, String> {
    let Ok(provided) = decode_hex_32(provided_tag_hex) else {
        return Ok(false);
    };
    let secret = Zeroizing::new(decode_hex_32(pairing_secret_hex)?);
    let expected = hmac_sha256(&*secret, canonical_msg.as_bytes());
    let mut diff = 0u8;
    for (a, b) in provided.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    Ok(diff == 0)
}

#[allow(clippy::too_many_arguments)]
pub fn build_backup_qr_auth_msg(
    v: u32,
    device_id: &str,
    rev: u64,
    kdf_salt_b64: &str,
    variant: VaultVariant,
    index: u32,
    lock_args_hex: &str,
    created_at_unix: u64,
    nonce_b64: &str,
    patch_cipher_b64: &str,
    content_hash_hex: &str,
) -> String {
    format!(
        "QR_BACKUP|{v}|{device_id}|{rev}|{}|{}|{index}|{}|{created_at_unix}|{}|{}|{}",
        kdf_salt_b64.trim(),
        variant_wire_str(variant),
        lock_args_hex.trim().to_lowercase(),
        nonce_b64.trim(),
        patch_cipher_b64.trim(),
        content_hash_hex.trim().to_lowercase()
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_approve_qr_auth_msg(
    v: u32,
    device_id: &str,
    rev: u64,
    variant: VaultVariant,
    index: u32,
    lock_args_hex: &str,
    sighash_digest_hex: &str,
    sighash_mode: SighashModeArg,
    destination: &str,
    amount_shannons: &str,
    fee_shannons: &str,
) -> String {
    format!(
        "QR_APPROVE|{v}|{device_id}|{rev}|{}|{index}|{}|{}|{}|{destination}|{amount_shannons}|{fee_shannons}",
        variant_wire_str(variant),
        lock_args_hex.trim().to_lowercase(),
        sighash_digest_hex.trim().to_lowercase(),
        sighash_mode_wire_str(sighash_mode)
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_burn_qr_auth_msg(
    v: u32,
    device_id: &str,
    rev: u64,
    variant: VaultVariant,
    index: u32,
    lock_args_hex: &str,
    tx_hash_hex: &str,
    tombstone_nonce_b64: &str,
    tombstone_cipher_b64: &str,
) -> String {
    format!(
        "QR_BURN|{v}|{device_id}|{rev}|{}|{index}|{}|{}|{}|{}",
        variant_wire_str(variant),
        lock_args_hex.trim().to_lowercase(),
        tx_hash_hex.trim().to_lowercase(),
        tombstone_nonce_b64.trim(),
        tombstone_cipher_b64.trim()
    )
}

/// Canonical content hash for an incremental encrypted vault patch.
///
/// Formula (shared verbatim with TypeScript `computePatchContentHashHex`):
/// `"0x" + hex(SHA256("{variant}|{index}|{lock_args_hex_lowercase}|{nonce_b64}|{patch_cipher_b64}"))`
pub fn compute_patch_content_hash_hex(
    variant: VaultVariant,
    index: u32,
    lock_args_hex: &str,
    nonce_b64: &str,
    patch_cipher_b64: &str,
) -> String {
    let canonical = format!(
        "{}|{}|{}|{}|{}",
        variant_wire_str(variant),
        index,
        lock_args_hex.trim().to_lowercase(),
        nonce_b64.trim(),
        patch_cipher_b64.trim()
    );
    let digest: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
    encode_0x(&digest)
}

pub fn generate_pairing_secret_hex() -> String {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *bytes);
    encode_0x(&*bytes)
}

pub fn generate_device_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("dev_{}", hex::encode(bytes))
}

pub fn default_device_name() -> String {
    for var in ["WOOV_DEVICE_NAME", "HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.chars().take(48).collect();
            }
        }
    }
    if let Ok(user) = std::env::var("USER") {
        let trimmed = user.trim();
        if !trimmed.is_empty() {
            return format!("{trimmed}'s WOOV Desktop");
        }
    }
    "WOOV Desktop".to_string()
}

pub fn encode_guard_uri<T: Serialize>(action: &str, payload: &T) -> Result<String, String> {
    let json = serde_json::to_vec(payload)
        .map_err(|e| format!("failed serializing guard payload: {e}"))?;
    let encoded = URL_SAFE_NO_PAD.encode(json);
    Ok(format!("{GUARD_URI_PREFIX}{action}?p={encoded}"))
}

pub fn decode_guard_uri<T: for<'de> Deserialize<'de>>(
    uri: &str,
    expected_action: &str,
) -> Result<T, String> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix(GUARD_URI_PREFIX)
        .ok_or_else(|| "invalid WOOV guard URI prefix".to_string())?;
    let (action, query) = rest
        .split_once("?p=")
        .ok_or_else(|| "missing ?p= payload parameter in guard URI".to_string())?;
    if action != expected_action {
        return Err(format!(
            "unexpected guard action: expected '{expected_action}', got '{action}'"
        ));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(query)
        .map_err(|e| format!("invalid base64url guard payload: {e}"))?;
    serde_json::from_slice(&raw).map_err(|e| format!("invalid guard payload JSON: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardPairPayload {
    pub v: u32,
    pub device_id: String,
    pub device_name: String,
    pub pairing_secret_hex: String,
    pub rev: u64,
    pub kdf_salt_b64: String,
    pub keystore_digest_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_envelope: Option<EncryptedEnvelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardBackupPayload {
    pub v: u32,
    pub device_id: String,
    pub device_name: String,
    pub rev: u64,
    pub kdf_salt_b64: String,
    pub variant: VaultVariant,
    pub index: u32,
    pub lock_args_hex: String,
    pub created_at_unix: u64,
    pub nonce_b64: String,
    pub patch_cipher_b64: String,
    pub content_hash_hex: String,
    #[serde(default)]
    pub auth_tag_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardApprovePayload {
    pub v: u32,
    pub device_id: String,
    pub device_name: String,
    pub rev: u64,
    pub variant: VaultVariant,
    pub index: u32,
    pub lock_args_hex: String,
    pub sighash_digest_hex: String,
    pub sighash_mode: SighashModeArg,
    pub destination: String,
    pub amount_shannons: String,
    pub fee_shannons: String,
    #[serde(default)]
    pub auth_tag_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardBurnPayload {
    pub v: u32,
    pub device_id: String,
    pub rev: u64,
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
    #[serde(default)]
    pub auth_tag_hex: String,
    pub burn_record: BurnRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardHandoverPayload {
    pub v: u32,
    pub new_device_id: String,
    pub new_device_name: String,
    pub new_pairing_secret_hex: String,
    pub rev: u64,
    pub kdf_salt_b64: String,
    pub keystore_digest_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardStatus {
    pub device_id: String,
    pub device_name: String,
    pub paired: bool,
    pub needs_handover: bool,
    pub needs_resync: bool,
    pub recovery_pending: bool,
    pub revision: u64,
    pub updated_at_unix: u64,
    pub pending_backup_count: usize,
    pub unsynced_burn_count: usize,
    pub total_vault_count: usize,
    pub latest_vault_created_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardQrSession {
    pub action: String,
    pub uri: String,
    pub revision: u64,
    pub digest_hex: String,
    pub inline_envelope_included: bool,
}

/// Machine-local Mobile Guard device & pairing state (`~/.woov/device.json`, mode `0600`).
///
/// Anti-clone design: `device_id` and `active_pairing_secret_hex` are never stored inside
/// `.woov` encrypted backups, so copying `.woov` to another machine cannot clone pairing authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceGuardState {
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub paired: bool,
    #[serde(default)]
    pub needs_handover: bool,
    #[serde(default)]
    pub needs_resync: bool,
    #[serde(default)]
    pub recovery_pending: bool,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_pairing_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_pairing_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_pairing_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_handover_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_handover_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_kdf_salt_b64: Option<String>,
}

impl Drop for DeviceGuardState {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.active_pairing_secret_hex {
            s.zeroize();
        }
        if let Some(ref mut s) = self.pending_pairing_secret_hex {
            s.zeroize();
        }
        if let Some(ref mut s) = self.pending_handover_secret_hex {
            s.zeroize();
        }
    }
}

impl DeviceGuardState {
    pub fn load_or_init(path: &Path, now_unix: u64) -> Result<Self, String> {
        if path.exists() {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed reading device guard state {}: {e}", path.display()))?;
            let mut state: Self = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid device guard state JSON: {e}"))?;
            if state.device_id.trim().is_empty() {
                state.device_id = generate_device_id();
                state.save(path)?;
            }
            if state.device_name.trim().is_empty() {
                state.device_name = default_device_name();
                state.save(path)?;
            }
            return Ok(state);
        }

        let state = Self {
            device_id: generate_device_id(),
            device_name: default_device_name(),
            paired: false,
            needs_handover: false,
            needs_resync: false,
            recovery_pending: false,
            revision: 0,
            updated_at_unix: now_unix,
            active_pairing_secret_hex: None,
            pending_pairing_secret_hex: None,
            pending_pairing_digest_hex: None,
            pending_handover_secret_hex: None,
            pending_handover_digest_hex: None,
            paired_kdf_salt_b64: None,
        };
        state.save(path)?;
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed serializing device guard state: {e}"))?;
        write_atomic_secure(path, &json)
    }

    pub fn build_envelope_meta(&self, vault_count: usize, now_unix: u64) -> EnvelopeMetadata {
        EnvelopeMetadata {
            revision: self.revision,
            updated_at_unix: now_unix,
            last_device_id: self.device_id.clone(),
            last_device_name: self.device_name.clone(),
            vault_count,
            guard_enabled: self.paired
                || self.needs_handover
                || self.needs_resync
                || self.recovery_pending,
        }
    }

    pub fn to_status(
        &self,
        pending_backup_count: usize,
        unsynced_burn_count: usize,
        total_vault_count: usize,
        latest_vault_created_at_unix: u64,
    ) -> GuardStatus {
        GuardStatus {
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            paired: self.paired,
            needs_handover: self.needs_handover,
            needs_resync: self.needs_resync,
            recovery_pending: self.recovery_pending,
            revision: self.revision,
            updated_at_unix: self.updated_at_unix,
            pending_backup_count,
            unsynced_burn_count,
            total_vault_count,
            latest_vault_created_at_unix,
        }
    }

    pub fn clear_pending_sessions(&mut self) {
        if let Some(ref mut s) = self.pending_pairing_secret_hex {
            s.zeroize();
        }
        self.pending_pairing_secret_hex = None;
        self.pending_pairing_digest_hex = None;

        if let Some(ref mut s) = self.pending_handover_secret_hex {
            s.zeroize();
        }
        self.pending_handover_secret_hex = None;
        self.pending_handover_digest_hex = None;
    }

    pub fn clear_active_secret(&mut self) {
        if let Some(ref mut s) = self.active_pairing_secret_hex {
            s.zeroize();
        }
        self.active_pairing_secret_hex = None;
    }

    pub fn ensure_operational(&self) -> Result<(), String> {
        if self.recovery_pending {
            return Err(
                "Mobile Guard recovery pairing is pending — finish pairing your new phone before creating or signing vaults."
                    .into(),
            );
        }
        if self.needs_handover {
            return Err(
                "Mobile Guard handover required: scan the Handover QR on your paired phone to activate this PC."
                    .into(),
            );
        }
        if self.needs_resync {
            return Err(
                "Keystore passphrase changed: re-sync Mobile Guard in Settings before creating or signing vaults."
                    .into(),
            );
        }
        Ok(())
    }

    /// Reconciles local `device.json` against an unlocked keystore's AEAD-authenticated Guard binding
    /// (and outer envelope metadata). Fails closed into `needs_handover = true` if `device.json` was
    /// deleted, corrupted, or belongs to another machine.
    pub fn reconcile_with_unlocked_keystore(
        &mut self,
        device_state_path: &Path,
        ks: &UnlockedKeystore,
        env_meta: Option<&EnvelopeMetadata>,
        now_unix: u64,
    ) -> Result<(), String> {
        let guard_required = ks.guard_enabled() || env_meta.is_some_and(|m| m.guard_enabled);
        if !guard_required {
            return Ok(());
        }

        let max_rev = self
            .revision
            .max(ks.guard_revision())
            .max(env_meta.map_or(0, |m| m.revision));
        let rev_changed = max_rev != self.revision;
        self.revision = max_rev;

        let valid_resync_state = self.needs_resync
            && self.paired
            && self.active_pairing_secret_hex.is_some()
            && ks.bound_device_id().is_none_or(|id| id == self.device_id);
        let binding_ok = self.paired
            && self.active_pairing_secret_hex.is_some()
            && self.paired_kdf_salt_b64.as_deref() == Some(ks.kdf_salt_b64())
            && ks.bound_device_id().is_none_or(|id| id == self.device_id);

        if !binding_ok && !valid_resync_state && !self.recovery_pending {
            self.clear_active_secret();
            self.clear_pending_sessions();
            self.paired = false;
            self.needs_resync = false;
            self.needs_handover = true;
            self.updated_at_unix = now_unix;
            self.save(device_state_path)?;
        } else if rev_changed {
            self.updated_at_unix = now_unix;
            self.save(device_state_path)?;
        }
        Ok(())
    }

    /// Updates local machine state after importing an encrypted `.woov` backup.
    /// Uses both AEAD-authenticated plaintext binding and outer envelope metadata.
    /// Never overwrites `device_id` or `device_name`, and never copies a pairing secret.
    pub fn apply_imported_backup_state(
        &mut self,
        ks: &UnlockedKeystore,
        meta: Option<&EnvelopeMetadata>,
        now_unix: u64,
    ) {
        self.clear_active_secret();
        self.clear_pending_sessions();
        self.paired = false;
        self.needs_resync = false;
        self.recovery_pending = false;
        self.paired_kdf_salt_b64 = None;

        let guard_enabled = ks.guard_enabled() || meta.is_some_and(|m| m.guard_enabled);
        let imported_rev = ks
            .guard_revision()
            .max(meta.map_or(0, |m| m.revision));
        self.revision = self.revision.max(imported_rev);
        self.needs_handover = guard_enabled;
        self.updated_at_unix = now_unix;
    }

    pub fn begin_pairing(
        &mut self,
        device_state_path: &Path,
        base_envelope: &EncryptedEnvelope,
        now_unix: u64,
    ) -> Result<GuardQrSession, String> {
        if self.needs_handover {
            return Err(
                "This PC requires a Mobile Guard Handover (or Lost Phone Recovery) before pairing."
                    .into(),
            );
        }
        let secret_hex = generate_pairing_secret_hex();
        let digest_hex = compute_keystore_digest_hex(base_envelope);
        let compact_env_json = serde_json::to_string(base_envelope)
            .map_err(|e| format!("failed serializing base envelope: {e}"))?;
        let inline_envelope = if compact_env_json.len() <= MAX_INLINE_ENVELOPE_BYTES {
            Some(base_envelope.clone())
        } else {
            None
        };
        let inline_included = inline_envelope.is_some();

        let rev = self.revision.max(1);
        let payload = GuardPairPayload {
            v: GUARD_PROTOCOL_VERSION,
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            pairing_secret_hex: secret_hex.clone(),
            rev,
            kdf_salt_b64: base_envelope.kdf.salt_b64.clone(),
            keystore_digest_hex: digest_hex.clone(),
            inline_envelope,
        };
        let uri = encode_guard_uri("pair", &payload)?;

        self.clear_pending_sessions();
        self.pending_pairing_secret_hex = Some(secret_hex);
        self.pending_pairing_digest_hex = Some(digest_hex.clone());
        self.updated_at_unix = now_unix;
        self.save(device_state_path)?;

        Ok(GuardQrSession {
            action: "pair".into(),
            uri,
            revision: rev,
            digest_hex,
            inline_envelope_included: inline_included,
        })
    }

    pub fn confirm_pairing(
        &mut self,
        device_state_path: &Path,
        code: &str,
        kdf_salt_b64: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        let pending_secret = self
            .pending_pairing_secret_hex
            .clone()
            .ok_or_else(|| "no pending Mobile Guard pairing session".to_string())?;
        let pending_digest = self
            .pending_pairing_digest_hex
            .clone()
            .ok_or_else(|| "missing pending pairing digest".to_string())?;

        let ok = verify_guard_code6(
            &pending_secret,
            "PAIR",
            &self.device_id,
            "pair",
            &pending_digest,
            code,
        )?;
        if !ok {
            return Err("invalid 6-digit PAIR confirmation code".into());
        }

        self.clear_active_secret();
        self.active_pairing_secret_hex = Some(pending_secret);
        self.clear_pending_sessions();
        self.paired = true;
        self.needs_handover = false;
        self.needs_resync = false;
        self.recovery_pending = false;
        self.revision = self.revision.max(1);
        self.updated_at_unix = now_unix;
        self.paired_kdf_salt_b64 = Some(kdf_salt_b64.to_string());
        self.save(device_state_path)
    }

    pub fn begin_handover(
        &mut self,
        device_state_path: &Path,
        base_envelope: &EncryptedEnvelope,
        now_unix: u64,
    ) -> Result<GuardQrSession, String> {
        let secret_hex = generate_pairing_secret_hex();
        let digest_hex = compute_keystore_digest_hex(base_envelope);
        let rev = self.revision;
        let payload = GuardHandoverPayload {
            v: GUARD_PROTOCOL_VERSION,
            new_device_id: self.device_id.clone(),
            new_device_name: self.device_name.clone(),
            new_pairing_secret_hex: secret_hex.clone(),
            rev,
            kdf_salt_b64: base_envelope.kdf.salt_b64.clone(),
            keystore_digest_hex: digest_hex.clone(),
        };
        let uri = encode_guard_uri("handover", &payload)?;

        self.clear_pending_sessions();
        self.pending_handover_secret_hex = Some(secret_hex);
        self.pending_handover_digest_hex = Some(digest_hex.clone());
        self.updated_at_unix = now_unix;
        self.save(device_state_path)?;

        Ok(GuardQrSession {
            action: "handover".into(),
            uri,
            revision: rev,
            digest_hex,
            inline_envelope_included: false,
        })
    }

    pub fn confirm_handover(
        &mut self,
        device_state_path: &Path,
        code: &str,
        kdf_salt_b64: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        let pending_secret = self
            .pending_handover_secret_hex
            .clone()
            .ok_or_else(|| "no pending Mobile Guard handover session".to_string())?;
        let pending_digest = self
            .pending_handover_digest_hex
            .clone()
            .ok_or_else(|| "missing pending handover digest".to_string())?;

        let ok = verify_guard_code6(
            &pending_secret,
            "HANDOVER",
            &self.device_id,
            "handover",
            &pending_digest,
            code,
        )?;
        if !ok {
            return Err("invalid 6-digit HANDOVER confirmation code".into());
        }

        self.clear_active_secret();
        self.active_pairing_secret_hex = Some(pending_secret);
        self.clear_pending_sessions();
        self.paired = true;
        self.needs_handover = false;
        self.needs_resync = false;
        self.recovery_pending = false;
        self.revision = self.revision.saturating_add(1);
        self.updated_at_unix = now_unix;
        self.paired_kdf_salt_b64 = Some(kdf_salt_b64.to_string());
        self.save(device_state_path)
    }

    pub fn build_backup_qr_session(
        &self,
        kdf_salt_b64: &str,
        patch: &EncryptedVaultPatch,
    ) -> Result<GuardQrSession, String> {
        self.ensure_operational()?;
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .filter(|_| self.paired)
            .ok_or_else(|| "Mobile Guard is not paired on this PC".to_string())?;
        let lock_args_lower = patch.lock_args_hex.to_lowercase();
        let content_hash_lower = patch.content_hash_hex.to_lowercase();
        let auth_msg = build_backup_qr_auth_msg(
            GUARD_PROTOCOL_VERSION,
            &self.device_id,
            self.revision,
            kdf_salt_b64,
            patch.variant,
            patch.index,
            &lock_args_lower,
            patch.created_at_unix,
            &patch.nonce_b64,
            &patch.patch_cipher_b64,
            &content_hash_lower,
        );
        let auth_tag_hex = compute_qr_auth_tag_hex(secret, &auth_msg)?;
        let payload = GuardBackupPayload {
            v: GUARD_PROTOCOL_VERSION,
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            rev: self.revision,
            kdf_salt_b64: kdf_salt_b64.to_string(),
            variant: patch.variant,
            index: patch.index,
            lock_args_hex: lock_args_lower,
            created_at_unix: patch.created_at_unix,
            nonce_b64: patch.nonce_b64.clone(),
            patch_cipher_b64: patch.patch_cipher_b64.clone(),
            content_hash_hex: content_hash_lower.clone(),
            auth_tag_hex,
        };
        let uri = encode_guard_uri("backup", &payload)?;
        Ok(GuardQrSession {
            action: "backup".into(),
            uri,
            revision: self.revision,
            digest_hex: content_hash_lower,
            inline_envelope_included: false,
        })
    }

    pub fn verify_backup_code(
        &self,
        lock_args_hex: &str,
        content_hash_hex: &str,
        code: &str,
    ) -> Result<(), String> {
        self.ensure_operational()?;
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .ok_or_else(|| "Mobile Guard is not paired".to_string())?;
        let ok = verify_guard_code6(
            secret,
            "BACKUP",
            &self.device_id,
            &lock_args_hex.to_lowercase(),
            &content_hash_hex.to_lowercase(),
            code,
        )?;
        if !ok {
            return Err("invalid 6-digit BACKUP confirmation code".into());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_approve_qr_session(
        &self,
        variant: VaultVariant,
        index: u32,
        lock_args_hex: &str,
        sighash_digest_hex: &str,
        sighash_mode: SighashModeArg,
        destination: String,
        amount_shannons: String,
        fee_shannons: String,
    ) -> Result<GuardQrSession, String> {
        self.ensure_operational()?;
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .filter(|_| self.paired)
            .ok_or_else(|| "Mobile Guard is not paired on this PC".to_string())?;
        let digest_bytes = decode_hex_32(sighash_digest_hex)?;
        let normalized_digest = encode_0x(&digest_bytes);
        let lock_args_lower = lock_args_hex.to_lowercase();
        let auth_msg = build_approve_qr_auth_msg(
            GUARD_PROTOCOL_VERSION,
            &self.device_id,
            self.revision,
            variant,
            index,
            &lock_args_lower,
            &normalized_digest,
            sighash_mode,
            &destination,
            &amount_shannons,
            &fee_shannons,
        );
        let auth_tag_hex = compute_qr_auth_tag_hex(secret, &auth_msg)?;
        let payload = GuardApprovePayload {
            v: GUARD_PROTOCOL_VERSION,
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            rev: self.revision,
            variant,
            index,
            lock_args_hex: lock_args_lower,
            sighash_digest_hex: normalized_digest.clone(),
            sighash_mode,
            destination,
            amount_shannons,
            fee_shannons,
            auth_tag_hex,
        };
        let uri = encode_guard_uri("approve", &payload)?;
        Ok(GuardQrSession {
            action: "approve".into(),
            uri,
            revision: self.revision,
            digest_hex: normalized_digest,
            inline_envelope_included: false,
        })
    }

    pub fn verify_approve_code(
        &self,
        lock_args_hex: &str,
        sighash_digest_hex: &str,
        code: &str,
    ) -> Result<(), String> {
        self.ensure_operational()?;
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .ok_or_else(|| "Mobile Guard is not paired".to_string())?;
        let ok = verify_guard_code6(
            secret,
            "APPROVE",
            &self.device_id,
            &lock_args_hex.to_lowercase(),
            &sighash_digest_hex.to_lowercase(),
            code,
        )?;
        if !ok {
            return Err("invalid 6-digit APPROVE confirmation code from Mobile Guard".into());
        }
        Ok(())
    }

    pub fn build_burn_qr_session(
        &self,
        entry: &VaultEntry,
        burn_record: &BurnRecord,
        tombstone_nonce_b64: String,
        tombstone_cipher_b64: String,
    ) -> Result<GuardQrSession, String> {
        self.ensure_operational()?;
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .filter(|_| self.paired)
            .ok_or_else(|| "Mobile Guard is not paired on this PC".to_string())?;
        if !burn_record.broadcast_completed {
            return Err(
                "Cannot sync burn receipt before transaction broadcast completes; retry broadcast first."
                    .into(),
            );
        }
        if tombstone_nonce_b64.trim().is_empty() || tombstone_cipher_b64.trim().is_empty() {
            return Err("missing AEAD burn tombstone payload".into());
        }
        let compact_record = compact_burn_record_for_sync(burn_record);
        let tx_hash_norm = compact_record.tx_hash.trim().to_lowercase();
        let lock_args_lower = entry.lock_args_hex.to_lowercase();
        let auth_msg = build_burn_qr_auth_msg(
            GUARD_PROTOCOL_VERSION,
            &self.device_id,
            self.revision,
            entry.variant,
            entry.index,
            &lock_args_lower,
            &tx_hash_norm,
            &tombstone_nonce_b64,
            &tombstone_cipher_b64,
        );
        let auth_tag_hex = compute_qr_auth_tag_hex(secret, &auth_msg)?;
        let payload = GuardBurnPayload {
            v: GUARD_PROTOCOL_VERSION,
            device_id: self.device_id.clone(),
            rev: self.revision,
            variant: entry.variant,
            index: entry.index,
            lock_args_hex: lock_args_lower,
            pk_root_hex: entry.pk_root_hex.clone(),
            pub_seed_hex: entry.pub_seed_hex.clone(),
            randomizer_hex: entry.randomizer_hex.clone(),
            created_at_unix: entry.created_at_unix,
            tombstone_nonce_b64,
            tombstone_cipher_b64,
            auth_tag_hex,
            burn_record: compact_record,
        };
        let uri = encode_guard_uri("burn", &payload)?;
        Ok(GuardQrSession {
            action: "burn".into(),
            uri,
            revision: self.revision,
            digest_hex: tx_hash_norm,
            inline_envelope_included: false,
        })
    }

    pub fn verify_burn_code(
        &self,
        lock_args_hex: &str,
        tx_hash_hex: &str,
        code: &str,
    ) -> Result<(), String> {
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .ok_or_else(|| "Mobile Guard is not paired".to_string())?;
        let ok = verify_guard_code6(
            secret,
            "BURN",
            &self.device_id,
            &lock_args_hex.to_lowercase(),
            &tx_hash_hex.trim().to_lowercase(),
            code,
        )?;
        if !ok {
            return Err("invalid 6-digit BURN confirmation code".into());
        }
        Ok(())
    }

    /// Disaster recovery when the paired phone is lost or broken.
    /// Clears old pairing state, marks `recovery_pending = true` (fail-closed until new phone confirms),
    /// bumps revision, and starts a fresh `PAIR` session.
    pub fn reset_for_lost_phone(
        &mut self,
        device_state_path: &Path,
        base_envelope: &EncryptedEnvelope,
        now_unix: u64,
    ) -> Result<GuardQrSession, String> {
        self.clear_active_secret();
        self.clear_pending_sessions();
        self.paired = false;
        self.needs_handover = false;
        self.needs_resync = false;
        self.recovery_pending = true;
        self.paired_kdf_salt_b64 = None;
        self.revision = self.revision.saturating_add(1);
        self.updated_at_unix = now_unix;
        self.save(device_state_path)?;
        self.begin_pairing(device_state_path, base_envelope, now_unix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc4231_hmac_sha256_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        let data1 = b"Hi There";
        let expected1 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        assert_eq!(hex::encode(hmac_sha256(&key1, data1)), expected1);

        // RFC 4231 Test Case 2
        let key2 = b"Jefe";
        let data2 = b"what do ya want for nothing?";
        let expected2 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        assert_eq!(hex::encode(hmac_sha256(key2, data2)), expected2);

        // RFC 4231 Test Case 3
        let key3 = [0xaau8; 20];
        let data3 = [0xddu8; 50];
        let expected3 = "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe";
        assert_eq!(hex::encode(hmac_sha256(&key3, &data3)), expected3);

        // RFC 4231 Test Case 6 (key longer than 64-byte block size)
        let key6 = [0xaau8; 131];
        let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let expected6 = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54";
        assert_eq!(hex::encode(hmac_sha256(&key6, data6)), expected6);
    }

    #[test]
    fn test_deterministic_guard_code6_vector_for_ts_parity() {
        // Cross-language parity vector shared with mobileGuardProtocol.ts!
        let secret = "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let device_id = "dev_00112233445566778899aabbccddeeff";
        let lock_args = "0x9e348a10c4f82e71b30562d917440bc1f02a63d8e71a99c3810644a9c2817f04";
        let digest = "0x2e110d6aeefc6097312010872e17674d6f6425277f8333c7d060e0fbd3427bbc";

        let msg = format!("APPROVE|{device_id}|{lock_args}|{digest}");
        let tag = hmac_sha256(&decode_hex_32(secret).unwrap(), msg.as_bytes());
        let expected_num = u32::from_be_bytes([tag[0], tag[1], tag[2], tag[3]]) % 1_000_000;
        let code = compute_guard_code6(secret, "APPROVE", device_id, lock_args, digest).unwrap();
        assert_eq!(code, format!("{expected_num:06}"));
        // Verify exact pinned code value matching TypeScript WebCrypto mobileGuardProtocol.ts!
        assert_eq!(code, "564955");
        let pair_code = compute_guard_code6(secret, "PAIR", device_id, "pair", digest).unwrap();
        assert_eq!(pair_code, "305154");
        let patch_hash = compute_patch_content_hash_hex(
            VaultVariant::WotsC,
            1,
            lock_args,
            "bm9uY2U=",
            "Y2lwaGVy",
        );
        assert_eq!(
            patch_hash,
            "0x5c5d48486995a204852d1a3531f941ae20d6322c0f0e7538154defe5b7b2041d"
        );
        let env_digest = compute_keystore_digest_hex(&EncryptedEnvelope {
            format: "woov-keystore".into(),
            version: 1,
            kdf: crate::keystore::KdfParams {
                algorithm: "argon2id".into(),
                m_cost: 4096,
                t_cost: 1,
                p_cost: 1,
                salt_b64: "c2FsdA==".into(),
            },
            cipher: "aes-256-gcm".into(),
            nonce_b64: "bm9uY2U=".into(),
            ciphertext_b64: "Y2lwaGVy".into(),
            meta: None,
            incremental_patches: vec![],
            public_burn_receipts: vec![],
        });
        assert_eq!(
            env_digest,
            "0x332d536919cd863d4b3ef76783bb0cfc79f5f9c1b615b6e60c24b04c7279a593"
        );
        assert!(
            verify_guard_code6(
                secret,
                "APPROVE",
                device_id,
                &lock_args.to_uppercase(),
                &digest.to_uppercase(),
                &format!("{} {}", &code[..3], &code[3..])
            )
            .unwrap()
        );
        assert!(
            !verify_guard_code6(secret, "APPROVE", device_id, lock_args, digest, "000000")
                .unwrap()
        );
    }

    #[test]
    fn test_guard_uri_round_trip_all_five_actions() {
        let pair = GuardPairPayload {
            v: 1,
            device_id: "dev_aaa".into(),
            device_name: "MacBook Pro".into(),
            pairing_secret_hex: encode_0x(&[0x11; 32]),
            rev: 1,
            kdf_salt_b64: "c2FsdA==".into(),
            keystore_digest_hex: encode_0x(&[0x22; 32]),
            inline_envelope: None,
        };
        let uri_pair = encode_guard_uri("pair", &pair).unwrap();
        let dec_pair: GuardPairPayload = decode_guard_uri(&uri_pair, "pair").unwrap();
        assert_eq!(dec_pair.device_id, pair.device_id);
        assert_eq!(dec_pair.keystore_digest_hex, pair.keystore_digest_hex);

        let backup = GuardBackupPayload {
            v: 1,
            device_id: "dev_aaa".into(),
            device_name: "MacBook Pro".into(),
            rev: 2,
            kdf_salt_b64: "c2FsdA==".into(),
            variant: VaultVariant::WotsC,
            index: 1,
            lock_args_hex: encode_0x(&[0x33; 32]),
            created_at_unix: 1_700_000_001,
            nonce_b64: "bm9uY2U=".into(),
            patch_cipher_b64: "Y2lwaGVy".into(),
            content_hash_hex: encode_0x(&[0x44; 32]),
            auth_tag_hex: encode_0x(&[0x99; 32]),
        };
        let uri_backup = encode_guard_uri("backup", &backup).unwrap();
        let dec_backup: GuardBackupPayload = decode_guard_uri(&uri_backup, "backup").unwrap();
        assert_eq!(dec_backup.index, 1);
        assert_eq!(dec_backup.content_hash_hex, backup.content_hash_hex);
        assert_eq!(dec_backup.auth_tag_hex, backup.auth_tag_hex);

        let approve = GuardApprovePayload {
            v: 1,
            device_id: "dev_aaa".into(),
            device_name: "MacBook Pro".into(),
            rev: 2,
            variant: VaultVariant::WotsC,
            index: 1,
            lock_args_hex: encode_0x(&[0x33; 32]),
            sighash_digest_hex: encode_0x(&[0x55; 32]),
            sighash_mode: SighashModeArg::All,
            destination: "ckt1dest".into(),
            amount_shannons: "10000000000".into(),
            fee_shannons: "1164".into(),
            auth_tag_hex: encode_0x(&[0x98; 32]),
        };
        let uri_approve = encode_guard_uri("approve", &approve).unwrap();
        let dec_approve: GuardApprovePayload = decode_guard_uri(&uri_approve, "approve").unwrap();
        assert_eq!(dec_approve.sighash_digest_hex, approve.sighash_digest_hex);
        assert_eq!(dec_approve.auth_tag_hex, approve.auth_tag_hex);

        let burn = GuardBurnPayload {
            v: 1,
            device_id: "dev_aaa".into(),
            rev: 3,
            variant: VaultVariant::WotsC,
            index: 1,
            lock_args_hex: encode_0x(&[0x33; 32]),
            pk_root_hex: encode_0x(&[0x34; 16]),
            pub_seed_hex: encode_0x(&[0x35; 16]),
            randomizer_hex: Some(encode_0x(&[0x36; 32])),
            created_at_unix: 1_700_000_001,
            tombstone_nonce_b64: "bm9uY2U=".into(),
            tombstone_cipher_b64: "dG9tYg==".into(),
            auth_tag_hex: encode_0x(&[0x97; 32]),
            burn_record: BurnRecord {
                index: 1,
                message_digest_hex: encode_0x(&[0x55; 32]),
                tx_hash: encode_0x(&[0x66; 32]),
                destination: "ckt1dest".into(),
                cycles: Some(9_800_000),
                witness_bytes: 292,
                signed_at_unix: 1_700_000_010,
                variant: VaultVariant::WotsC,
                sighash_mode: SighashModeArg::All,
                witness_lock_hex: None,
                ctr: Some(1063),
                bump_count: 0,
                last_fee_shannons: Some(1164),
                partial_inputs: vec![],
                partial_output_shannons: None,
                burn_synced_to_guard: true,
                prepared_tx_json: None,
                broadcast_completed: true,
            },
        };
        let uri_burn = encode_guard_uri("burn", &burn).unwrap();
        let dec_burn: GuardBurnPayload = decode_guard_uri(&uri_burn, "burn").unwrap();
        assert_eq!(dec_burn.burn_record.tx_hash, burn.burn_record.tx_hash);

        let handover = GuardHandoverPayload {
            v: 1,
            new_device_id: "dev_bbb".into(),
            new_device_name: "New Mac".into(),
            new_pairing_secret_hex: encode_0x(&[0x77; 32]),
            rev: 3,
            kdf_salt_b64: "c2FsdA==".into(),
            keystore_digest_hex: encode_0x(&[0x88; 32]),
        };
        let uri_handover = encode_guard_uri("handover", &handover).unwrap();
        let dec_handover: GuardHandoverPayload =
            decode_guard_uri(&uri_handover, "handover").unwrap();
        assert_eq!(dec_handover.new_device_id, "dev_bbb");
        assert!(decode_guard_uri::<GuardPairPayload>(&uri_handover, "pair").is_err());
    }

    #[test]
    fn test_qr_auth_tag_hex_parity_and_tamper_rejection() {
        let secret = "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let device_id = "dev_00112233445566778899aabbccddeeff";
        let lock_args = "0x9e348a10c4f82e71b30562d917440bc1f02a63d8e71a99c3810644a9c2817f04";
        let digest = "0x2e110d6aeefc6097312010872e17674d6f6425277f8333c7d060e0fbd3427bbc";

        let backup_msg = build_backup_qr_auth_msg(
            1,
            device_id,
            2,
            "c2FsdA==",
            VaultVariant::WotsC,
            1,
            lock_args,
            1_700_000_001,
            "bm9uY2U=",
            "Y2lwaGVy",
            digest,
        );
        let backup_tag = compute_qr_auth_tag_hex(secret, &backup_msg).unwrap();
        assert_eq!(
            backup_tag,
            "0x05d61a95b746e45f2e0c5ed2687d3e928d74d6f9e5f0e3a92b6ea879de87e072"
        );

        let approve_msg = build_approve_qr_auth_msg(
            1,
            device_id,
            2,
            VaultVariant::WotsC,
            1,
            lock_args,
            digest,
            SighashModeArg::All,
            "ckt1dest",
            "10000000000",
            "1164",
        );
        let approve_tag = compute_qr_auth_tag_hex(secret, &approve_msg).unwrap();
        assert_eq!(
            approve_tag,
            "0xb22abeb5b92bb11df9d36773dc5f538dc26808f4f54ec62fbdfcb6a2a9692c78"
        );

        let burn_msg = build_burn_qr_auth_msg(
            1,
            device_id,
            3,
            VaultVariant::WotsC,
            1,
            lock_args,
            digest,
            "bm9uY2U=",
            "dG9tYg==",
        );
        let burn_tag = compute_qr_auth_tag_hex(secret, &burn_msg).unwrap();
        assert_eq!(
            burn_tag,
            "0xac2b402aefec9bc8274a8f1b199e4fe583dc72f9e6873c5312dbbf2137a4c140"
        );

        assert!(verify_qr_auth_tag_hex(secret, &approve_msg, &approve_tag).unwrap());
        assert!(!verify_qr_auth_tag_hex(secret, &approve_msg, &backup_tag).unwrap());
        assert!(!verify_qr_auth_tag_hex(secret, &approve_msg, "").unwrap());
        assert!(!verify_qr_auth_tag_hex(secret, &approve_msg, "0xdeadbeef").unwrap());
    }
}
