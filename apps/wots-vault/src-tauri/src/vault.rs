use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use wots_plus::{
    LEN, LEN1, N, SIG_BYTES, W, WITNESS_LOCK_BYTES, base_w_with_checksum, encode_witness_lock,
    keygen, sign, verify, wots_c,
};

const SK_DERIVE_DOMAIN: &[u8] = b"ckb-wots-vault-sk-v1";
const PK_DERIVE_DOMAIN: &[u8] = b"ckb-wots-vault-pk-v1";
pub const WOTS_C_RAND_DOMAIN: &[u8] = b"ckb-wots-c-rand-v1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum VaultVariant {
    #[default]
    WotsC,
    WotsPlus,
}

impl VaultVariant {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "wots-c" | "wots_c" | "v2" => Ok(Self::WotsC),
            "wots-plus" | "wots_plus" | "v1" => Ok(Self::WotsPlus),
            other => Err(format!("unsupported vault variant: {other}")),
        }
    }
}

fn default_legacy_variant() -> VaultVariant {
    VaultVariant::WotsPlus
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SighashModeArg {
    #[default]
    All,
    Partial,
}

impl SighashModeArg {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "all" | "0x00" => Ok(Self::All),
            "partial" | "partial-single" | "0x01" => Ok(Self::Partial),
            other => Err(format!("unsupported sighash mode: {other}")),
        }
    }

    pub fn is_partial(self) -> bool {
        matches!(self, Self::Partial)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FrozenInputRef {
    pub tx_hash: String,
    pub index: u32,
    pub capacity_shannons: String,
    pub output_data_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BurnRecord {
    pub index: u32,
    pub message_digest_hex: String,
    pub tx_hash: String,
    pub destination: String,
    pub cycles: Option<u64>,
    pub witness_bytes: usize,
    pub signed_at_unix: u64,
    #[serde(default = "default_legacy_variant")]
    pub variant: VaultVariant,
    #[serde(default)]
    pub sighash_mode: SighashModeArg,
    #[serde(default)]
    pub witness_lock_hex: Option<String>,
    #[serde(default)]
    pub ctr: Option<u32>,
    #[serde(default)]
    pub bump_count: u32,
    #[serde(default)]
    pub last_fee_shannons: Option<u64>,
    #[serde(default)]
    pub partial_inputs: Vec<FrozenInputRef>,
    #[serde(default)]
    pub partial_output_shannons: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletState {
    pub master_seed_hex: String,
    pub next_index: u32,
    pub burned: BTreeMap<u32, BurnRecord>,
    #[serde(default)]
    pub burned_c: BTreeMap<u32, BurnRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultInfo {
    pub index: u32,
    pub variant: VaultVariant,
    pub lock_args_hex: String,
    pub pk_root_hex: String,
    pub pub_seed_hex: String,
    pub burn_record: Option<BurnRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletSnapshot {
    pub master_seed_hex: String,
    pub vaults: Vec<VaultInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainInspection {
    pub message_digest_hex: String,
    pub message_digits: Vec<u8>,
    pub checksum_digits: Vec<u8>,
    pub checksum_value: u32,
    pub sign_steps: u32,
    pub recovery_steps: u32,
    pub est_sha256_calls: u32,
    pub sig_bytes: usize,
    pub witness_lock_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WotsCInspection {
    pub message_digest_hex: String,
    pub digits: Vec<u8>,
    pub ctr: u32,
    pub constant_sum: u32,
    pub sign_steps: u32,
    pub recovery_steps: u32,
    pub est_sha256_calls: u32,
    pub sig_bytes: usize,
    pub witness_lock_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DualChainInspection {
    pub v1: ChainInspection,
    pub v2: WotsCInspection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignVaultResult {
    pub witness_lock_hex: String,
    pub inspection: ChainInspection,
    pub dual_inspection: DualChainInspection,
    pub burn_record: BurnRecord,
}

#[derive(Debug, Clone)]
pub struct BurnReceiptUpdate {
    pub tx_hash: String,
    pub cycles: Option<u64>,
    pub fee_shannons: Option<u64>,
    pub increment_bump: bool,
}

#[derive(Debug, Clone)]
pub struct SignRequest {
    pub variant: VaultVariant,
    pub sighash_mode: SighashModeArg,
    pub index: u32,
    pub msg_hex: String,
    pub tx_hash: String,
    pub destination: String,
    pub partial_inputs: Vec<FrozenInputRef>,
    pub partial_output_shannons: Option<String>,
    pub fee_shannons: Option<u64>,
}

pub fn decode_hex_32(hex_str: &str) -> Result<[u8; N], String> {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    let bytes = hex::decode(clean).map_err(|e| format!("invalid hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 32 bytes, got {}", v.len()))
}

pub fn encode_0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

pub fn generate_random_seed() -> [u8; N] {
    let mut seed = [0u8; N];
    rand::thread_rng().fill_bytes(&mut seed);
    seed
}

/// Deterministically derives `(sk_seed, pub_seed)` for RFC 8391 vault `index`.
pub fn derive_vault_seeds(master_seed: &[u8; N], index: u32) -> ([u8; N], [u8; N]) {
    let idx_be = index.to_be_bytes();

    let mut sk_h = Sha256::new();
    sk_h.update(SK_DERIVE_DOMAIN);
    sk_h.update(master_seed);
    sk_h.update(idx_be);
    let sk_seed: [u8; N] = sk_h.finalize().into();

    let mut pk_h = Sha256::new();
    pk_h.update(PK_DERIVE_DOMAIN);
    pk_h.update(master_seed);
    pk_h.update(idx_be);
    let pub_seed: [u8; N] = pk_h.finalize().into();

    (sk_seed, pub_seed)
}

/// Deterministically derives `(sk_seed, pk_seed, r)` for v2 One-Off `WOTS+C` vault `index`.
pub fn derive_wots_c_seeds(
    master_seed: &[u8; 32],
    index: u32,
) -> ([u8; wots_c::N], [u8; wots_c::N], [u8; wots_c::R_LEN]) {
    let (sk32, pk32) = derive_vault_seeds(master_seed, index);
    let mut sk = [0u8; wots_c::N];
    let mut pk = [0u8; wots_c::N];
    sk.copy_from_slice(&sk32[..wots_c::N]);
    pk.copy_from_slice(&pk32[..wots_c::N]);

    let mut r_h = Sha256::new();
    r_h.update(WOTS_C_RAND_DOMAIN);
    r_h.update(master_seed);
    r_h.update(index.to_be_bytes());
    let r: [u8; wots_c::R_LEN] = r_h.finalize().into();
    (sk, pk, r)
}

/// Computes v1 RFC 8391 `ChainInspection` metrics for any 32-byte message digest.
pub fn inspect_message(msg: &[u8; N]) -> ChainInspection {
    inspect_message_with_mode(msg, false)
}

pub fn inspect_message_with_mode(msg: &[u8; N], partial: bool) -> ChainInspection {
    let digits = base_w_with_checksum(msg);
    let message_digits = digits[..LEN1].to_vec();
    let checksum_digits = digits[LEN1..].to_vec();
    let checksum_value = ((checksum_digits[0] as u32) << 8)
        | ((checksum_digits[1] as u32) << 4)
        | (checksum_digits[2] as u32);
    let sign_steps: u32 = digits.iter().map(|&d| d as u32).sum();
    let max_steps = (LEN * (W - 1)) as u32; // 67 * 15 = 1005
    let recovery_steps = max_steps - sign_steps;
    // 3 SHA-256 per chain step + 66 * 4 L-tree RAND_HASH + 1 final commitment
    let est_sha256_calls = recovery_steps * 3 + 66 * 4 + 1;

    ChainInspection {
        message_digest_hex: encode_0x(msg),
        message_digits,
        checksum_digits,
        checksum_value,
        sign_steps,
        recovery_steps,
        est_sha256_calls,
        sig_bytes: SIG_BYTES,
        witness_lock_bytes: WITNESS_LOCK_BYTES + usize::from(partial),
    }
}

/// Computes v2 `WOTS+C` inspection metrics without exposing any secret chain nodes.
pub fn inspect_wots_c_message(
    pk_seed: &[u8; wots_c::N],
    pk_root: &[u8; wots_c::N],
    r: &[u8; wots_c::R_LEN],
    msg: &[u8; N],
    partial: bool,
) -> Result<WotsCInspection, String> {
    let (ctr, digits) = wots_c::grind_preview(pk_seed, pk_root, r, msg)
        .ok_or_else(|| "failed grinding WOTS+C constant sum".to_string())?;
    let total_steps = (wots_c::L as u32) * ((wots_c::W - 1) as u32); // 16 * 255 = 4080
    let sign_steps = wots_c::SWN;
    let recovery_steps = total_steps - sign_steps; // 2040
    // H_msg + grind eval + 2040 chain steps + flat compress_pk = 2043 SHA-256 calls
    let est_sha256_calls = recovery_steps + 3;

    Ok(WotsCInspection {
        message_digest_hex: encode_0x(msg),
        digits: digits.to_vec(),
        ctr,
        constant_sum: wots_c::SWN,
        sign_steps,
        recovery_steps,
        est_sha256_calls,
        sig_bytes: wots_c::SIG_BYTES,
        witness_lock_bytes: wots_c::SIG_BYTES + usize::from(partial),
    })
}

pub fn inspect_dual(
    master_seed: &[u8; 32],
    index: u32,
    msg: &[u8; 32],
    partial: bool,
) -> Result<DualChainInspection, String> {
    let (sk_c, pk_c, r) = derive_wots_c_seeds(master_seed, index);
    let (pk_root_c, _) = wots_c::keygen(&sk_c, &pk_c);
    let v1 = inspect_message_with_mode(msg, partial);
    let v2 = inspect_wots_c_message(&pk_c, &pk_root_c, &r, msg, partial)?;
    Ok(DualChainInspection { v1, v2 })
}

impl WalletState {
    pub fn new_random() -> Self {
        let seed = generate_random_seed();
        Self {
            master_seed_hex: encode_0x(&seed),
            next_index: 1,
            burned: BTreeMap::new(),
            burned_c: BTreeMap::new(),
        }
    }

    pub fn from_master_seed(seed_hex: &str) -> Result<Self, String> {
        let seed = decode_hex_32(seed_hex)?;
        Ok(Self {
            master_seed_hex: encode_0x(&seed),
            next_index: 1,
            burned: BTreeMap::new(),
            burned_c: BTreeMap::new(),
        })
    }

    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.exists() {
            let content =
                fs::read_to_string(path).map_err(|e| format!("failed reading state: {e}"))?;
            serde_json::from_str(&content).map_err(|e| format!("corrupt state json: {e}"))
        } else {
            let state = Self::new_random();
            state.save(path)?;
            Ok(state)
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("failed creating dir: {e}"))?;
        }
        let json =
            serde_json::to_string_pretty(self).map_err(|e| format!("serialize error: {e}"))?;
        let tmp_path: PathBuf = path.with_extension("json.tmp");
        fs::write(&tmp_path, json).map_err(|e| format!("write temp state failed: {e}"))?;
        fs::rename(&tmp_path, path).map_err(|e| format!("rename state failed: {e}"))?;
        Ok(())
    }

    pub fn snapshot(&self, variant: VaultVariant) -> Result<WalletSnapshot, String> {
        let master_seed = decode_hex_32(&self.master_seed_hex)?;
        let mut vaults = Vec::with_capacity(self.next_index as usize);
        for idx in 0..self.next_index {
            match variant {
                VaultVariant::WotsC => {
                    let (sk_c, pk_c, _) = derive_wots_c_seeds(&master_seed, idx);
                    let (pk_root, lock_args) = wots_c::keygen(&sk_c, &pk_c);
                    vaults.push(VaultInfo {
                        index: idx,
                        variant,
                        lock_args_hex: encode_0x(&lock_args),
                        pk_root_hex: encode_0x(&pk_root),
                        pub_seed_hex: encode_0x(&pk_c),
                        burn_record: self.burned_c.get(&idx).cloned(),
                    });
                }
                VaultVariant::WotsPlus => {
                    let (sk_seed, pub_seed) = derive_vault_seeds(&master_seed, idx);
                    let (pk_root, lock_args) = keygen(&sk_seed, &pub_seed);
                    vaults.push(VaultInfo {
                        index: idx,
                        variant,
                        lock_args_hex: encode_0x(&lock_args),
                        pk_root_hex: encode_0x(&pk_root),
                        pub_seed_hex: encode_0x(&pub_seed),
                        burn_record: self.burned.get(&idx).cloned(),
                    });
                }
            }
        }
        Ok(WalletSnapshot {
            master_seed_hex: self.master_seed_hex.clone(),
            vaults,
        })
    }

    /// Signs a 32-byte transaction digest for `(variant, index)` AT MOST ONCE.
    ///
    /// Persists the `BurnRecord` (including frozen `witness_lock_hex` for Partial Sighash
    /// Bump Fee) before returning so no double-sign can ever occur.
    pub fn sign_once_and_burn(
        &mut self,
        state_path: &Path,
        req: SignRequest,
        now_unix: u64,
    ) -> Result<SignVaultResult, String> {
        if req.index >= self.next_index {
            return Err(format!("vault #{} does not exist", req.index));
        }
        let already_burned = match req.variant {
            VaultVariant::WotsC => self.burned_c.contains_key(&req.index),
            VaultVariant::WotsPlus => self.burned.contains_key(&req.index),
        };
        if already_burned {
            return Err(format!(
                "Vault #{} ({:?}) is already BURNED — WOTS keys must never sign twice!",
                req.index, req.variant
            ));
        }

        let master_seed = decode_hex_32(&self.master_seed_hex)?;
        let msg = decode_hex_32(&req.msg_hex)?;
        let partial = req.sighash_mode.is_partial();

        let (witness_lock_bytes, ctr_opt) = match req.variant {
            VaultVariant::WotsC => {
                let (sk_c, pk_c, r) = derive_wots_c_seeds(&master_seed, req.index);
                let (_, lock_args) = wots_c::keygen(&sk_c, &pk_c);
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
                let (sk_seed, pub_seed) = derive_vault_seeds(&master_seed, req.index);
                let (_, lock_args) = keygen(&sk_seed, &pub_seed);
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

        let witness_lock_hex = encode_0x(&witness_lock_bytes);
        let dual_inspection = inspect_dual(&master_seed, req.index, &msg, partial)?;
        let inspection = dual_inspection.v1.clone();

        let burn_record = BurnRecord {
            index: req.index,
            message_digest_hex: encode_0x(&msg),
            tx_hash: req.tx_hash,
            destination: req.destination,
            cycles: None,
            witness_bytes: witness_lock_bytes.len(),
            signed_at_unix: now_unix,
            variant: req.variant,
            sighash_mode: req.sighash_mode,
            witness_lock_hex: Some(witness_lock_hex.clone()),
            ctr: ctr_opt,
            bump_count: 0,
            last_fee_shannons: req.fee_shannons,
            partial_inputs: req.partial_inputs,
            partial_output_shannons: req.partial_output_shannons,
        };

        match req.variant {
            VaultVariant::WotsC => {
                self.burned_c.insert(req.index, burn_record.clone());
            }
            VaultVariant::WotsPlus => {
                self.burned.insert(req.index, burn_record.clone());
            }
        }
        self.save(state_path)?;

        Ok(SignVaultResult {
            witness_lock_hex,
            inspection,
            dual_inspection,
            burn_record,
        })
    }

    pub fn update_burn_receipt(
        &mut self,
        state_path: &Path,
        variant: VaultVariant,
        index: u32,
        update: BurnReceiptUpdate,
    ) -> Result<BurnRecord, String> {
        let map = match variant {
            VaultVariant::WotsC => &mut self.burned_c,
            VaultVariant::WotsPlus => &mut self.burned,
        };
        let record = map
            .get_mut(&index)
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
        self.save(state_path)?;
        Ok(updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_state_path(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("wots_vault_test_{name}_{nonce}.json"))
    }

    #[test]
    fn test_deterministic_vault_derivation() {
        let seed = [0x42u8; 32];
        let (sk0, pk0) = derive_vault_seeds(&seed, 0);
        let (sk0_again, pk0_again) = derive_vault_seeds(&seed, 0);
        let (sk1, pk1) = derive_vault_seeds(&seed, 1);

        assert_eq!(sk0, sk0_again);
        assert_eq!(pk0, pk0_again);
        assert_ne!(sk0, sk1);
        assert_ne!(pk0, pk1);
    }

    #[test]
    fn test_inspect_message_sums_to_1005() {
        let msg = [0x5au8; 32];
        let insp = inspect_message(&msg);
        assert_eq!(insp.message_digits.len(), 64);
        assert_eq!(insp.checksum_digits.len(), 3);
        assert_eq!(insp.sign_steps + insp.recovery_steps, 1005);
        assert_eq!(insp.sig_bytes, 2144);
        assert_eq!(insp.witness_lock_bytes, 2176);
    }

    #[test]
    fn test_inspect_wots_c_constant_sum_2040() {
        let master = [0x24u8; 32];
        let msg = [0x7bu8; 32];
        let dual = inspect_dual(&master, 0, &msg, true).expect("dual inspect");
        assert_eq!(dual.v2.digits.len(), 16);
        let sum: u32 = dual.v2.digits.iter().map(|&b| b as u32).sum();
        assert_eq!(sum, 2040);
        assert_eq!(dual.v2.constant_sum, 2040);
        assert_eq!(dual.v2.sign_steps, 2040);
        assert_eq!(dual.v2.recovery_steps, 2040);
        assert_eq!(dual.v2.sig_bytes, 292);
        assert_eq!(dual.v2.witness_lock_bytes, 293);
        assert_eq!(dual.v1.witness_lock_bytes, 2177);
    }

    #[test]
    fn test_single_use_burn_guard_blocks_double_sign_v1_and_v2() {
        let path = temp_state_path("double_sign_v1_v2");
        let mut wallet = WalletState::from_master_seed(&encode_0x(&[0x11u8; 32])).unwrap();
        wallet.next_index = 2;

        let msg1 = encode_0x(&[0xaa; 32]);
        let msg2 = encode_0x(&[0xbb; 32]);

        // v1 WOTS+ (2176 B)
        let first_v1 = wallet
            .sign_once_and_burn(
                &path,
                SignRequest {
                    variant: VaultVariant::WotsPlus,
                    sighash_mode: SighashModeArg::All,
                    index: 0,
                    msg_hex: msg1.clone(),
                    tx_hash: "0xdead".into(),
                    destination: "ckt1dest".into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: Some(5000),
                },
                1700000000,
            )
            .expect("first v1 sign succeeds");
        assert_eq!(first_v1.witness_lock_hex.len(), 2 + WITNESS_LOCK_BYTES * 2);

        // Second v1 sign on same vault MUST fail
        assert!(
            wallet
                .sign_once_and_burn(
                    &path,
                    SignRequest {
                        variant: VaultVariant::WotsPlus,
                        sighash_mode: SighashModeArg::All,
                        index: 0,
                        msg_hex: msg2.clone(),
                        tx_hash: "0xbeef".into(),
                        destination: "ckt1dest".into(),
                        partial_inputs: vec![],
                        partial_output_shannons: None,
                        fee_shannons: None,
                    },
                    1700000001,
                )
                .is_err()
        );

        // v2 WOTS+C Partial Sighash (293 B) on index 0 has separate burn namespace & persists frozen witness
        let first_v2 = wallet
            .sign_once_and_burn(
                &path,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::Partial,
                    index: 0,
                    msg_hex: msg1,
                    tx_hash: "0x1111".into(),
                    destination: "ckt1dest".into(),
                    partial_inputs: vec![FrozenInputRef {
                        tx_hash: "0x2222".into(),
                        index: 0,
                        capacity_shannons: "15000000000".into(),
                        output_data_hex: "0x".into(),
                    }],
                    partial_output_shannons: Some("15000000000".into()),
                    fee_shannons: Some(2000),
                },
                1700000002,
            )
            .expect("first v2 sign succeeds");
        assert_eq!(first_v2.witness_lock_hex.len(), 2 + 293 * 2);
        assert!(first_v2.witness_lock_hex.starts_with("0x01"));
        assert!(first_v2.burn_record.ctr.is_some());
        assert_eq!(
            first_v2.burn_record.witness_lock_hex.as_deref(),
            Some(first_v2.witness_lock_hex.as_str())
        );

        // Second v2 sign on index 0 MUST fail
        assert!(
            wallet
                .sign_once_and_burn(
                    &path,
                    SignRequest {
                        variant: VaultVariant::WotsC,
                        sighash_mode: SighashModeArg::Partial,
                        index: 0,
                        msg_hex: msg2,
                        tx_hash: "0x3333".into(),
                        destination: "ckt1dest".into(),
                        partial_inputs: vec![],
                        partial_output_shannons: None,
                        fee_shannons: None,
                    },
                    1700000003,
                )
                .is_err()
        );

        // Bump receipt updates tx_hash & bump_count without touching private key
        let bumped = wallet
            .update_burn_receipt(
                &path,
                VaultVariant::WotsC,
                0,
                BurnReceiptUpdate {
                    tx_hash: "0x4444".into(),
                    cycles: Some(11452227),
                    fee_shannons: Some(500000),
                    increment_bump: true,
                },
            )
            .expect("bump receipt update");
        assert_eq!(bumped.tx_hash, "0x4444");
        assert_eq!(bumped.bump_count, 1);
        assert_eq!(bumped.last_fee_shannons, Some(500000));

        let reloaded = WalletState::load_or_create(&path).unwrap();
        assert!(reloaded.burned.contains_key(&0));
        assert!(reloaded.burned_c.contains_key(&0));
        assert!(!reloaded.burned_c.contains_key(&1));
        assert_eq!(reloaded.burned_c.get(&0).unwrap().bump_count, 1);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_legacy_v1_state_json_deserializes_cleanly() {
        let legacy_json = r#"{
          "masterSeedHex": "0x1111111111111111111111111111111111111111111111111111111111111111",
          "nextIndex": 1,
          "burned": {
            "0": {
              "index": 0,
              "messageDigestHex": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "txHash": "0xdead",
              "destination": "ckt1dest",
              "cycles": 15981962,
              "witnessBytes": 2176,
              "signedAtUnix": 1700000000
            }
          }
        }"#;
        let parsed: WalletState = serde_json::from_str(legacy_json).expect("legacy json parses");
        assert!(parsed.burned_c.is_empty());
        let rec = parsed.burned.get(&0).unwrap();
        assert_eq!(rec.variant, VaultVariant::WotsPlus);
        assert_eq!(rec.sighash_mode, SighashModeArg::All);
        assert_eq!(rec.bump_count, 0);
        assert!(rec.witness_lock_hex.is_none());
    }
}
