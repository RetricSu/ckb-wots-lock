use crate::vault::{
    BurnReceiptUpdate, BurnRecord, DualChainInspection, SignRequest, SignVaultResult, VaultInfo,
    VaultVariant, WalletSnapshot, decode_hex_32, encode_0x, inspect_message_with_mode,
    inspect_wots_c_message,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedEnvelope {
    pub format: String,
    pub version: u32,
    pub kdf: KdfParams,
    pub cipher: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

impl EncryptedEnvelope {
    fn aad_bytes(&self) -> Vec<u8> {
        format!(
            "{}-v{}|{}|{}|{}|{}",
            self.format, self.version, self.kdf.m_cost, self.kdf.t_cost, self.kdf.p_cost, self.kdf.salt_b64
        )
        .into_bytes()
    }

    fn seal(plaintext: &KeystorePlaintext, key: &[u8; 32], kdf: &KdfParams) -> Result<Self, String> {
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);

        let mut env = Self {
            format: ENVELOPE_FORMAT.into(),
            version: ENVELOPE_VERSION,
            kdf: kdf.clone(),
            cipher: CIPHER_NAME.into(),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: String::new(),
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
        Ok((parsed?, key))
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
            burn_record: self.burn_record.clone(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeystorePlaintext {
    pub entries_c: Vec<VaultEntry>,
    pub entries_plus: Vec<VaultEntry>,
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

fn create_vault_entry(variant: VaultVariant, index: u32, now_unix: u64) -> VaultEntry {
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
            }
        }
    }
}

fn write_atomic_secure(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating keystore dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let tmp_path = path.with_extension("enc.tmp");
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
            entries_c: vec![create_vault_entry(VaultVariant::WotsC, 0, now_unix)],
            entries_plus: vec![create_vault_entry(VaultVariant::WotsPlus, 0, now_unix)],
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
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading keystore {}: {e}", path.display()))?;
        let env: EncryptedEnvelope =
            serde_json::from_str(&raw).map_err(|e| format!("invalid keystore envelope: {e}"))?;
        let (plaintext, enc_key) = env.open(passphrase)?;
        Ok(Self {
            plaintext,
            enc_key,
            kdf: env.kdf,
        })
    }

    pub fn save_durable(&self, path: &Path) -> Result<(), String> {
        let env = EncryptedEnvelope::seal(&self.plaintext, &self.enc_key, &self.kdf)?;
        let json = serde_json::to_vec_pretty(&env)
            .map_err(|e| format!("failed serializing encrypted envelope: {e}"))?;
        write_atomic_secure(path, &json)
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
        let next_idx = self.entries_for(variant).len() as u32;
        let entry = create_vault_entry(variant, next_idx, now_unix);
        self.entries_for_mut(variant).push(entry);
        self.save_durable(path)?;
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
        if let Some(entry_c) = self.plaintext.entries_c.get(index as usize)
            && variant == VaultVariant::WotsC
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
            .entries_for(variant)
            .get(index as usize)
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
        let msg = decode_hex_32(&req.msg_hex)?;
        let partial = req.sighash_mode.is_partial();
        let dual_inspection =
            self.inspect_entry_dual(req.variant, req.index, &msg, partial)?;

        let (witness_lock_bytes, ctr_opt, burn_record) = {
            let entry = self
                .entries_for_mut(req.variant)
                .get_mut(req.index as usize)
                .ok_or_else(|| format!("vault #{} does not exist", req.index))?;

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
            };

            // True cryptographic burn: erase secret seed in RAM and commit burn record before returning.
            entry.wipe_secret();
            entry.burn_record = Some(record.clone());
            (witness_bytes, ctr_val, record)
        };

        let _ = ctr_opt;
        self.save_durable(path)?;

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
        let entry = self
            .entries_for_mut(variant)
            .get_mut(index as usize)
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
        let updated = record.clone();
        self.save_durable(path)?;
        Ok(updated)
    }

    pub fn change_passphrase(
        &mut self,
        path: &Path,
        current_passphrase: &str,
        new_passphrase: &str,
    ) -> Result<(), String> {
        if new_passphrase.chars().count() < MIN_PASSPHRASE_LEN {
            return Err(format!(
                "new passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
            ));
        }
        let check_key = self.kdf.derive_key(current_passphrase)?;
        let mut diff = 0u8;
        for (a, b) in check_key.iter().zip(self.enc_key.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err("current passphrase is incorrect".into());
        }

        let new_kdf = KdfParams::new_random();
        let new_key = new_kdf.derive_key(new_passphrase)?;
        self.kdf = new_kdf;
        self.enc_key = new_key;
        self.save_durable(path)
    }

    pub fn export_encrypted_backup(&self, path: &Path) -> Result<String, String> {
        self.save_durable(path)?;
        fs::read_to_string(path).map_err(|e| format!("failed reading encrypted backup: {e}"))
    }

    pub fn import_encrypted_backup(
        path: &Path,
        backup_json: &str,
        passphrase: &str,
    ) -> Result<Self, String> {
        let env: EncryptedEnvelope = serde_json::from_str(backup_json)
            .map_err(|e| format!("invalid .woov backup JSON: {e}"))?;
        let (plaintext, enc_key) = env.open(passphrase)?;
        let store = Self {
            plaintext,
            enc_key,
            kdf: env.kdf,
        };
        store.save_durable(path)?;
        Ok(store)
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
}
