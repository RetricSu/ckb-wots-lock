use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wots_plus::{LEN, LEN1, N, SIG_BYTES, W, WITNESS_LOCK_BYTES, base_w_with_checksum, wots_c};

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

pub(crate) fn default_true() -> bool {
    true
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
    #[serde(default)]
    pub burn_synced_to_guard: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_tx_json: Option<String>,
    #[serde(default = "default_true")]
    pub broadcast_completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultInfo {
    pub index: u32,
    pub variant: VaultVariant,
    pub lock_args_hex: String,
    pub pk_root_hex: String,
    pub pub_seed_hex: String,
    pub has_secret_key: bool,
    #[serde(default = "default_true")]
    pub backup_confirmed: bool,
    pub burn_record: Option<BurnRecord>,
    #[serde(default)]
    pub chain_unverified: bool,
    #[serde(default)]
    pub restored_from_backup: bool,
    #[serde(default)]
    pub chain_verified_script_ids: Vec<String>,
    pub chain_confirmed_script_ids: Vec<String>,
}

/// On-chain observation for a single vault lock script, supplied by the client RPC layer
/// (`ckb.ts`) and consumed by the keystore's pure chain-safety state machine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultChainObservation {
    pub lock_args_hex: String,
    /// Exact lock-script identity (`{network}|{code_hash}|{hash_type}`) this observation was
    /// queried against — prevents cross-network/script false release of quarantine.
    #[serde(default)]
    pub script_id: String,
    /// False when RPC failed or device is offline — secrets stay quarantined (fail-closed).
    pub chain_checked: bool,
    pub live_cell_count: u64,
    pub history_tx_count: u64,
    /// Number of historical transactions that consume an input locked by this script.
    pub spend_tx_count: u64,
    pub first_spend_tx_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChainSafetyReport {
    pub wiped_on_chain_lock_args: Vec<String>,
    pub verified_active_count: usize,
    pub quarantined_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletSnapshot {
    pub vaults: Vec<VaultInfo>,
    pub active_secret_count: usize,
    pub burned_key_count: usize,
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
    pub mark_broadcast_completed: Option<bool>,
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
    pub prepared_tx_json: Option<String>,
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

/// Deterministically derives `(sk_seed, pub_seed)` for CLI/test utilities.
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

/// Deterministically derives `(sk_seed, pk_seed, r)` for v2 `wots_cli` utilities.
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let (sk_c, pk_c, r) = derive_wots_c_seeds(&master, 0);
        let (pk_root_c, _) = wots_c::keygen(&sk_c, &pk_c);
        let v1 = inspect_message_with_mode(&msg, true);
        let v2 = inspect_wots_c_message(&pk_c, &pk_root_c, &r, &msg, true).expect("v2 inspect");
        assert_eq!(v2.digits.len(), 16);
        let sum: u32 = v2.digits.iter().map(|&b| b as u32).sum();
        assert_eq!(sum, 2040);
        assert_eq!(v2.constant_sum, 2040);
        assert_eq!(v2.sign_steps, 2040);
        assert_eq!(v2.recovery_steps, 2040);
        assert_eq!(v2.sig_bytes, 292);
        assert_eq!(v2.witness_lock_bytes, 293);
        assert_eq!(v1.witness_lock_bytes, 2177);
    }

    #[test]
    fn test_legacy_burn_record_deserializes_cleanly() {
        let legacy_json = r#"{
          "index": 0,
          "messageDigestHex": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "txHash": "0xdead",
          "destination": "ckt1dest",
          "cycles": 15981962,
          "witnessBytes": 2176,
          "signedAtUnix": 1700000000
        }"#;
        let rec: BurnRecord = serde_json::from_str(legacy_json).expect("legacy record parses");
        assert_eq!(rec.variant, VaultVariant::WotsPlus);
        assert_eq!(rec.sighash_mode, SighashModeArg::All);
        assert_eq!(rec.bump_count, 0);
        assert!(rec.witness_lock_hex.is_none());
        assert!(!rec.burn_synced_to_guard);
        assert!(rec.prepared_tx_json.is_none());
        assert!(rec.broadcast_completed);
    }
}
