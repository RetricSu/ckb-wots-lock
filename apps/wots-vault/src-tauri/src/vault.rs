use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use wots_plus::{
    LEN, LEN1, N, SIG_BYTES, W, WITNESS_LOCK_BYTES, base_w_with_checksum, encode_witness_lock,
    keygen, sign, verify,
};

const SK_DERIVE_DOMAIN: &[u8] = b"ckb-wots-vault-sk-v1";
const PK_DERIVE_DOMAIN: &[u8] = b"ckb-wots-vault-pk-v1";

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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletState {
    pub master_seed_hex: String,
    pub next_index: u32,
    pub burned: BTreeMap<u32, BurnRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultInfo {
    pub index: u32,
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
pub struct SignVaultResult {
    pub witness_lock_hex: String,
    pub inspection: ChainInspection,
    pub burn_record: BurnRecord,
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

/// Deterministically derives `(sk_seed, pub_seed)` for vault `index` from `master_seed`.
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

/// Computes `ChainInspection` metrics for any 32-byte message digest.
pub fn inspect_message(msg: &[u8; N]) -> ChainInspection {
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
        witness_lock_bytes: WITNESS_LOCK_BYTES,
    }
}

impl WalletState {
    pub fn new_random() -> Self {
        let seed = generate_random_seed();
        Self {
            master_seed_hex: encode_0x(&seed),
            next_index: 1,
            burned: BTreeMap::new(),
        }
    }

    pub fn from_master_seed(seed_hex: &str) -> Result<Self, String> {
        let seed = decode_hex_32(seed_hex)?;
        Ok(Self {
            master_seed_hex: encode_0x(&seed),
            next_index: 1,
            burned: BTreeMap::new(),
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

    pub fn snapshot(&self) -> Result<WalletSnapshot, String> {
        let master_seed = decode_hex_32(&self.master_seed_hex)?;
        let mut vaults = Vec::with_capacity(self.next_index as usize);
        for idx in 0..self.next_index {
            let (sk_seed, pub_seed) = derive_vault_seeds(&master_seed, idx);
            let (pk_root, lock_args) = keygen(&sk_seed, &pub_seed);
            vaults.push(VaultInfo {
                index: idx,
                lock_args_hex: encode_0x(&lock_args),
                pk_root_hex: encode_0x(&pk_root),
                pub_seed_hex: encode_0x(&pub_seed),
                burn_record: self.burned.get(&idx).cloned(),
            });
        }
        Ok(WalletSnapshot {
            master_seed_hex: self.master_seed_hex.clone(),
            vaults,
        })
    }

    /// Signs a 32-byte transaction digest for Vault `index` AT MOST ONCE.
    ///
    /// Persists the `BurnRecord` before returning the signature so no double-sign can ever occur.
    pub fn sign_once_and_burn(
        &mut self,
        state_path: &Path,
        index: u32,
        msg_hex: &str,
        tx_hash: String,
        destination: String,
        now_unix: u64,
    ) -> Result<SignVaultResult, String> {
        if index >= self.next_index {
            return Err(format!("vault #{index} does not exist"));
        }
        if self.burned.contains_key(&index) {
            return Err(format!(
                "Vault #{index} is already BURNED — WOTS+ keys must never sign twice!"
            ));
        }

        let master_seed = decode_hex_32(&self.master_seed_hex)?;
        let msg = decode_hex_32(msg_hex)?;
        let (sk_seed, pub_seed) = derive_vault_seeds(&master_seed, index);
        let (_, lock_args) = keygen(&sk_seed, &pub_seed);

        let sig = sign(&sk_seed, &pub_seed, &msg);
        if !verify(&lock_args, &pub_seed, &sig, &msg) {
            return Err("internal self-verification failed".to_string());
        }

        let witness_lock = encode_witness_lock(&pub_seed, &sig);
        let inspection = inspect_message(&msg);
        let burn_record = BurnRecord {
            index,
            message_digest_hex: encode_0x(&msg),
            tx_hash,
            destination,
            cycles: None,
            witness_bytes: WITNESS_LOCK_BYTES,
            signed_at_unix: now_unix,
        };

        self.burned.insert(index, burn_record.clone());
        self.save(state_path)?;

        Ok(SignVaultResult {
            witness_lock_hex: encode_0x(&witness_lock),
            inspection,
            burn_record,
        })
    }

    pub fn update_burn_receipt(
        &mut self,
        state_path: &Path,
        index: u32,
        tx_hash: String,
        cycles: Option<u64>,
    ) -> Result<BurnRecord, String> {
        let record = self
            .burned
            .get_mut(&index)
            .ok_or_else(|| format!("vault #{index} has no burn record"))?;
        record.tx_hash = tx_hash;
        record.cycles = cycles;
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
    fn test_single_use_burn_guard_blocks_double_sign() {
        let path = temp_state_path("double_sign");
        let mut wallet = WalletState::from_master_seed(&encode_0x(&[0x11u8; 32])).unwrap();
        wallet.next_index = 2;

        let msg1 = encode_0x(&[0xaa; 32]);
        let msg2 = encode_0x(&[0xbb; 32]);

        let first = wallet
            .sign_once_and_burn(
                &path,
                0,
                &msg1,
                "0xdead".into(),
                "ckt1dest".into(),
                1700000000,
            )
            .expect("first sign succeeds");
        assert_eq!(first.witness_lock_hex.len(), 2 + WITNESS_LOCK_BYTES * 2);

        // Second sign on same vault MUST fail
        let second = wallet.sign_once_and_burn(
            &path,
            0,
            &msg2,
            "0xbeef".into(),
            "ckt1dest".into(),
            1700000001,
        );
        assert!(second.is_err());

        // Reload from disk and ensure Vault #0 remains burned while Vault #1 is untouched
        let reloaded = WalletState::load_or_create(&path).unwrap();
        assert!(reloaded.burned.contains_key(&0));
        assert!(!reloaded.burned.contains_key(&1));

        let _ = fs::remove_file(&path);
    }
}
