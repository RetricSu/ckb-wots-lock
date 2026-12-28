//! Rust CKB transaction builder, Bech32/Bech32m address codec, RFC 446 / PartialSingle
//! digest calculation, and sponsored-partial invariant verification using `ckb-gen-types`
//! Molecule types directly (zero manual Molecule encoding/parsing).

use crate::chain::{LiveInputCell, NodeFeePolicy, RpcScript, SweepRpcClient};
use crate::vault::{FrozenInputRef, SighashModeArg, VaultVariant, decode_hex_32, encode_0x};
use bech32::{FromBase32, ToBase32, Variant};
use ckb_types::packed::{
    Byte, Byte32, Bytes, BytesOpt, BytesVec, CellDep, CellDepVec, CellInput, CellInputVec,
    CellOutput, CellOutputVec, OutPoint, RawTransaction, Script, Transaction, Uint32, Uint64,
    WitnessArgs, WitnessArgsReader,
};
use ckb_types::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// 16-byte domain tag for SHA-256 `CKB_TX_MESSAGE_ALL` (RFC PR #446 Proposal).
const MSG_DOMAIN_ALL: &[u8; 16] = b"ckb-wots-msg----";
/// 16-byte domain tag for Lock-level Partial Sighash (`SIGHASH_SINGLE | ANYONECANPAY`).
const MSG_DOMAIN_PARTIAL: &[u8; 16] = b"ckb-wots-part---";

const SECP256K1_BLAKE160_CODE_HASH: [u8; 32] = [
    0x9b, 0xd7, 0xe0, 0x6f, 0x3e, 0xcf, 0x4b, 0xe0, 0xf2, 0xfc, 0xd2, 0x18, 0x8b, 0x23, 0xf1, 0xb9,
    0xfc, 0xc8, 0x8e, 0x5d, 0x4b, 0x65, 0xa8, 0x63, 0x7b, 0x17, 0x72, 0x3b, 0xbd, 0xa3, 0xcc, 0xe8,
];

const SECP256K1_MULTISIG_CODE_HASH: [u8; 32] = [
    0x5c, 0x50, 0x69, 0xeb, 0x08, 0x57, 0xef, 0xc6, 0x5e, 0x1b, 0xca, 0x0c, 0x07, 0xdf, 0x34, 0xc3,
    0x16, 0x63, 0xb3, 0x62, 0x2f, 0xd3, 0x87, 0x6c, 0x87, 0x63, 0x20, 0xfc, 0x96, 0x34, 0xe2, 0xa8,
];

const SHANNONS_PER_CKB: u64 = 100_000_000;

/// Converts a CKB script `hash_type` string into its packed Molecule byte value.
pub fn hash_type_to_byte(ht: &str) -> Result<u8, String> {
    match ht.trim().to_ascii_lowercase().as_str() {
        "data" => Ok(0),
        "type" => Ok(1),
        "data1" => Ok(2),
        "data2" => Ok(4),
        other => Err(format!("unsupported hash_type: {other}")),
    }
}

/// Converts a packed Molecule `hash_type` byte into its CKB string representation.
pub fn byte_to_hash_type(b: u8) -> Result<&'static str, String> {
    match b {
        0 => Ok("data"),
        1 => Ok("type"),
        2 => Ok("data1"),
        4 => Ok("data2"),
        other => Err(format!("unsupported hash_type byte: 0x{other:02x}")),
    }
}

fn expected_hrp_for_network(network: &str) -> Result<&'static str, String> {
    match network.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Ok("ckb"),
        "testnet" | "devnet" => Ok("ckt"),
        other => Err(format!("unsupported CKB network: {other}")),
    }
}

fn decode_hex_bytes(raw: &str, label: &str) -> Result<Vec<u8>, String> {
    let clean = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(clean).map_err(|e| format!("invalid hex for {label}: {e}"))
}

fn pack_u32(val: u32) -> Uint32 {
    Uint32::from_slice(&val.to_le_bytes()).expect("4-byte Uint32")
}

fn pack_u64(val: u64) -> Uint64 {
    Uint64::from_slice(&val.to_le_bytes()).expect("8-byte Uint64")
}

fn read_u32(val: Uint32) -> u32 {
    let mut buf = [0u8; 4];
    buf.copy_from_slice(val.as_slice());
    u32::from_le_bytes(buf)
}

fn read_u64(val: Uint64) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(val.as_slice());
    u64::from_le_bytes(buf)
}

fn pack_bytes(data: &[u8]) -> Bytes {
    Bytes::new_builder()
        .set(data.iter().copied().map(Byte::new).collect())
        .build()
}

fn pack_byte32(data: &[u8; 32]) -> Byte32 {
    Byte32::from_slice(data).expect("32-byte Byte32")
}

fn build_script(code_hash: &[u8; 32], hash_type_byte: u8, args: &[u8]) -> Script {
    Script::new_builder()
        .code_hash(pack_byte32(code_hash))
        .hash_type(Byte::new(hash_type_byte))
        .args(pack_bytes(args))
        .build()
}

fn decode_hex_32_ctx(raw: &str, label: &str) -> Result<[u8; 32], String> {
    decode_hex_32(raw).map_err(|e| format!("invalid hex for {label}: {e}"))
}

fn rpc_script_to_packed(rpc: &RpcScript) -> Result<Script, String> {
    let code_hash = decode_hex_32_ctx(&rpc.code_hash, "lock.code_hash")?;
    let hash_type = hash_type_to_byte(&rpc.hash_type)?;
    let args = decode_hex_bytes(&rpc.args, "lock.args")?;
    Ok(build_script(&code_hash, hash_type, &args))
}

fn normalize_rpc_script(s: &RpcScript) -> Result<(String, String, String), String> {
    let code_hash = encode_0x(&decode_hex_32_ctx(&s.code_hash, "script.code_hash")?);
    let ht_byte = hash_type_to_byte(&s.hash_type)?;
    let hash_type = byte_to_hash_type(ht_byte)?.to_string();
    let args = encode_0x(&decode_hex_bytes(&s.args, "script.args")?);
    Ok((code_hash, hash_type, args))
}

fn build_plain_cell_output(capacity: u64, lock: &Script) -> CellOutput {
    CellOutput::new_builder()
        .capacity(pack_u64(capacity))
        .lock(lock.clone())
        .build()
}

fn build_out_point(tx_hash_hex: &str, index: u32) -> Result<OutPoint, String> {
    let hash = decode_hex_32_ctx(tx_hash_hex, "out_point.tx_hash")?;
    Ok(OutPoint::new_builder()
        .tx_hash(pack_byte32(&hash))
        .index(pack_u32(index))
        .build())
}

/// Decodes a CKB address (RFC 0021 Bech32m full format, legacy short Bech32, or legacy full
/// Bech32 data/type) and validates its HRP against `expected_network`.
pub fn parse_ckb_address(addr: &str, expected_network: &str) -> Result<Script, String> {
    let expected_hrp = expected_hrp_for_network(expected_network)?;
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err("CKB address is empty".into());
    }
    let (hrp, data_u5, variant) =
        bech32::decode(trimmed).map_err(|e| format!("invalid CKB bech32 address: {e}"))?;
    if hrp != expected_hrp {
        return Err(format!(
            "address network mismatch: expected prefix '{expected_hrp}' for {expected_network}, got '{hrp}'"
        ));
    }
    let payload =
        Vec::<u8>::from_base32(&data_u5).map_err(|e| format!("invalid address base32: {e}"))?;
    let (&format_type, rest) = payload
        .split_first()
        .ok_or_else(|| "CKB address payload is empty".to_string())?;

    match (variant, format_type) {
        (Variant::Bech32m, 0x00) => {
            if rest.len() < 33 {
                return Err(format!(
                    "RFC 0021 full address payload too short: {} bytes",
                    payload.len()
                ));
            }
            let code_hash: [u8; 32] = rest[..32]
                .try_into()
                .map_err(|_| "failed slicing code_hash".to_string())?;
            let hash_type = rest[32];
            byte_to_hash_type(hash_type)?;
            let args = &rest[33..];
            Ok(build_script(&code_hash, hash_type, args))
        }
        (Variant::Bech32, 0x01) => {
            if rest.len() != 21 {
                return Err(format!(
                    "legacy short address payload must be 22 bytes, got {}",
                    payload.len()
                ));
            }
            let code_hash = match rest[0] {
                0x00 => SECP256K1_BLAKE160_CODE_HASH,
                0x01 => SECP256K1_MULTISIG_CODE_HASH,
                other => {
                    return Err(format!(
                        "unsupported legacy short address code_hash_index: 0x{other:02x}"
                    ));
                }
            };
            let args = &rest[1..];
            Ok(build_script(&code_hash, 1, args))
        }
        (Variant::Bech32, 0x02) => {
            if rest.len() < 32 {
                return Err(format!(
                    "legacy full data address payload too short: {} bytes",
                    payload.len()
                ));
            }
            let code_hash: [u8; 32] = rest[..32]
                .try_into()
                .map_err(|_| "failed slicing code_hash".to_string())?;
            Ok(build_script(&code_hash, 0, &rest[32..]))
        }
        (Variant::Bech32, 0x04) => {
            if rest.len() < 32 {
                return Err(format!(
                    "legacy full type address payload too short: {} bytes",
                    payload.len()
                ));
            }
            let code_hash: [u8; 32] = rest[..32]
                .try_into()
                .map_err(|_| "failed slicing code_hash".to_string())?;
            Ok(build_script(&code_hash, 1, &rest[32..]))
        }
        _ => Err(format!(
            "unsupported CKB address format (variant={variant:?}, type=0x{format_type:02x})"
        )),
    }
}

/// Encodes a CKB `Script` as an RFC 0021 full Bech32m address (`0x00`).
pub fn encode_ckb_address(script: &Script, network: &str) -> Result<String, String> {
    let hrp = expected_hrp_for_network(network)?;
    let ht = script
        .hash_type()
        .as_slice()
        .first()
        .copied()
        .ok_or_else(|| "script missing hash_type byte".to_string())?;
    byte_to_hash_type(ht)?;

    let args = script.args().raw_data();
    let mut payload = Vec::with_capacity(1 + 32 + 1 + args.len());
    payload.push(0x00);
    payload.extend_from_slice(script.code_hash().as_slice());
    payload.push(ht);
    payload.extend_from_slice(args.as_ref());

    bech32::encode(hrp, payload.to_base32(), Variant::Bech32m)
        .map_err(|e| format!("failed encoding CKB address: {e}"))
}

/// Returns true if `dest_script` matches the configured PQ lock script code_hash and hash_type.
pub fn is_same_pq_lock(dest_script: &Script, code_hash: &[u8; 32], hash_type_byte: u8) -> bool {
    dest_script.code_hash().as_slice() == code_hash.as_slice()
        && dest_script.hash_type().as_slice() == [hash_type_byte]
}

/// Minimum occupied capacity in shannons for a plain (no type script, empty data) output cell.
pub fn min_output_occupied_shannons(dest_script: &Script) -> u64 {
    let bytes = 8u64 + 32 + 1 + dest_script.args().raw_data().len() as u64;
    bytes.saturating_mul(SHANNONS_PER_CKB)
}

/// Builds a packed Molecule `CellDep` from RPC parameters.
pub fn build_cell_dep(dep_tx_hash: &str, dep_index: u32, dep_type: &str) -> Result<CellDep, String> {
    let dep_type_byte = match dep_type.trim().to_ascii_lowercase().as_str() {
        "code" => 0u8,
        "dep_group" | "depgroup" => 1u8,
        other => return Err(format!("unsupported dep_type: {other}")),
    };
    let out_point = build_out_point(dep_tx_hash, dep_index)?;
    Ok(CellDep::new_builder()
        .out_point(out_point)
        .dep_type(Byte::new(dep_type_byte))
        .build())
}

/// Queries and re-verifies every candidate live cell belonging to `lock` directly against
/// uncached `get_live_cell`, refusing dead cell deps, lock mismatches, and type-scripted cells.
pub fn collect_verified_vault_inputs(
    rpc: &dyn SweepRpcClient,
    lock: &RpcScript,
    dep_tx_hash: &str,
    dep_index: u32,
) -> Result<Vec<LiveInputCell>, String> {
    rpc.verify_cell_dep_live(dep_tx_hash, dep_index)?;

    let expected_lock = normalize_rpc_script(lock)?;
    let candidates = rpc.get_cells_by_lock(lock)?;
    if candidates.is_empty() {
        return Err("no live cells found for vault lock script".into());
    }

    let mut verified_map = BTreeMap::<(String, u32), LiveInputCell>::new();
    for cand in candidates {
        let live = rpc.get_live_cell_uncached(&cand.tx_hash, cand.index)?;
        let live_lock = normalize_rpc_script(&live.lock)?;
        if live_lock != expected_lock {
            return Err(format!(
                "uncached cell {}:{} lock script mismatch against vault lock",
                live.tx_hash, live.index
            ));
        }
        if live.type_script_present {
            return Err(format!(
                "refusing to sweep type-scripted cell {}:{} (UDT/Spore/NFT safety guard)",
                live.tx_hash, live.index
            ));
        }
        verified_map.insert((live.tx_hash.clone(), live.index), live);
    }

    Ok(verified_map.into_values().collect())
}

/// Re-verifies the exact locked `OutPoint` list directly against uncached `get_live_cell`,
/// preserving the **exact slice order** so `RawTransaction.inputs` and `message_digest_hex`
/// remain bit-for-bit stable even if new deposits arrive later.
pub fn verify_locked_vault_inputs(
    rpc: &dyn SweepRpcClient,
    lock: &RpcScript,
    locked_inputs: &[FrozenInputRef],
    dep_tx_hash: &str,
    dep_index: u32,
) -> Result<Vec<LiveInputCell>, String> {
    if locked_inputs.is_empty() {
        return Err("locked_inputs must be non-empty".into());
    }
    rpc.verify_cell_dep_live(dep_tx_hash, dep_index)?;

    let expected_lock = normalize_rpc_script(lock)?;
    let mut seen = std::collections::HashSet::new();
    let mut verified = Vec::with_capacity(locked_inputs.len());

    for item in locked_inputs {
        let key = (item.tx_hash.trim().to_ascii_lowercase(), item.index);
        if !seen.insert(key.clone()) {
            return Err(format!(
                "duplicate out_point {}:{} in locked_inputs",
                item.tx_hash, item.index
            ));
        }
        let live = rpc.get_live_cell_uncached(&item.tx_hash, item.index)?;
        let live_lock = normalize_rpc_script(&live.lock)?;
        if live_lock != expected_lock {
            return Err(format!(
                "uncached locked cell {}:{} lock script mismatch against vault lock",
                live.tx_hash, live.index
            ));
        }
        if live.type_script_present {
            return Err(format!(
                "refusing to sweep type-scripted locked cell {}:{} (UDT/Spore/NFT safety guard)",
                live.tx_hash, live.index
            ));
        }
        if live.capacity_shannons.to_string() != item.capacity_shannons.trim() {
            return Err(format!(
                "locked cell {}:{} capacity changed (expected {}, live {})",
                live.tx_hash,
                live.index,
                item.capacity_shannons.trim(),
                live.capacity_shannons
            ));
        }
        let live_data_hex = encode_0x(&live.output_data);
        if !live_data_hex.eq_ignore_ascii_case(item.output_data_hex.trim()) {
            return Err(format!(
                "locked cell {}:{} output data changed",
                live.tx_hash, live.index
            ));
        }
        verified.push(live);
    }

    Ok(verified)
}

fn write_u32_le(length: usize, hasher: &mut Sha256) -> Result<(), String> {
    let len_u32 = u32::try_from(length).map_err(|_| "hash field exceeds u32 length".to_string())?;
    hasher.update(len_u32.to_le_bytes());
    Ok(())
}

fn hash_group_witnesses(
    tx: &Transaction,
    group_indices: &[usize],
    hasher: &mut Sha256,
) -> Result<(), String> {
    let first_idx = group_indices[0];
    let first_witness = tx
        .witnesses()
        .get(first_idx)
        .ok_or_else(|| format!("missing witness at group index {first_idx}"))?;
    let first_raw = first_witness.raw_data();
    let reader = WitnessArgsReader::from_slice(first_raw.as_ref())
        .map_err(|e| format!("invalid WitnessArgs at index {first_idx}: {e}"))?;

    let input_type = reader.input_type().as_slice();
    let output_type = reader.output_type().as_slice();
    write_u32_le(input_type.len(), hasher)?;
    hasher.update(input_type);
    write_u32_le(output_type.len(), hasher)?;
    hasher.update(output_type);

    for &idx in &group_indices[1..] {
        if let Some(w) = tx.witnesses().get(idx) {
            let raw = w.raw_data();
            write_u32_le(raw.len(), hasher)?;
            hasher.update(raw.as_ref());
        }
    }
    Ok(())
}

/// Computes SHA-256 `CKB_TX_MESSAGE_ALL` (RFC PR #446 Proposal), matching
/// `crates/wots-lock-common/src/lib.rs`, `apps/wots-vault/src/rfc446.ts`, and
/// `scripts/verify_rfc446.py` bit-for-bit.
pub fn compute_tx_message_all_rust(
    tx: &Transaction,
    input_cells: &[(CellOutput, Vec<u8>)],
    group_indices: &[usize],
) -> Result<[u8; 32], String> {
    if group_indices.is_empty() {
        return Err("group_indices must be non-empty".into());
    }
    let input_count = tx.raw().inputs().len();
    if input_cells.len() != input_count {
        return Err(format!(
            "input_cells count ({}) != tx.inputs count ({input_count})",
            input_cells.len()
        ));
    }
    for &idx in group_indices {
        if idx >= input_count {
            return Err(format!(
                "group index {idx} out of bounds for {input_count} inputs"
            ));
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_ALL);

    // 1. Transaction hash
    let tx_hash = tx.calc_tx_hash();
    hasher.update(tx_hash.as_slice());

    // 2. All input cells: CellOutput || len(CellData) || CellData
    for (cell_output, cell_data) in input_cells {
        hasher.update(cell_output.as_slice());
        write_u32_le(cell_data.len(), &mut hasher)?;
        hasher.update(cell_data);
    }

    // 3-4. Group witnesses (first witness excludes lock; remaining group witnesses raw)
    hash_group_witnesses(tx, group_indices, &mut hasher)?;

    // 5. Trailing witnesses beyond inputs.len()
    for idx in input_count..tx.witnesses().len() {
        if let Some(w) = tx.witnesses().get(idx) {
            let raw = w.raw_data();
            write_u32_le(raw.len(), &mut hasher)?;
            hasher.update(raw.as_ref());
        }
    }

    Ok(hasher.finalize().into())
}

/// Computes SHA-256 `PartialSingle` (`SIGHASH_SINGLE | ANYONECANPAY`) digest, matching
/// `crates/wots-lock-common/src/lib.rs` and `apps/wots-vault/src/rfc446.ts` bit-for-bit.
pub fn compute_tx_partial_message_rust(
    tx: &Transaction,
    group_input_cells: &[(CellOutput, Vec<u8>)],
    group_indices: &[usize],
) -> Result<[u8; 32], String> {
    if group_indices.is_empty() || group_input_cells.len() != group_indices.len() {
        return Err("group_indices and group_input_cells must match and be non-empty".into());
    }
    let raw = tx.raw();
    if raw.outputs().is_empty() || raw.outputs_data().is_empty() {
        return Err("Output[0] is required in PartialSingle mode".into());
    }

    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_PARTIAL);

    // 1. Group inputs: CellInput || CellOutput || len(CellData) || CellData
    for (&idx, (cell_output, cell_data)) in group_indices.iter().zip(group_input_cells.iter()) {
        let cell_input = raw
            .inputs()
            .get(idx)
            .ok_or_else(|| format!("missing tx input at group index {idx}"))?;
        hasher.update(cell_input.as_slice());
        hasher.update(cell_output.as_slice());
        write_u32_le(cell_data.len(), &mut hasher)?;
        hasher.update(cell_data);
    }

    // 2. Global target Output[0]: CellOutput || len(CellData) || CellData
    let out0 = raw
        .outputs()
        .get(0)
        .ok_or_else(|| "Output[0] is missing".to_string())?;
    let out0_data = raw
        .outputs_data()
        .get(0)
        .ok_or_else(|| "outputs_data[0] is missing".to_string())?;
    let out0_data_raw = out0_data.raw_data();
    hasher.update(out0.as_slice());
    write_u32_le(out0_data_raw.len(), &mut hasher)?;
    hasher.update(out0_data_raw.as_ref());

    // 3. Group witnesses (first witness excludes lock; NO trailing witnesses)
    hash_group_witnesses(tx, group_indices, &mut hasher)?;

    Ok(hasher.finalize().into())
}

#[derive(Debug, Clone)]
pub struct BuiltUnsignedSweep {
    pub tx: Transaction,
    pub tx_hash_hex: String,
    pub message_digest_hex: String,
    pub total_input_shannons: u64,
    pub output_shannons: u64,
    pub fee_shannons: u64,
    pub fee_rate_sh_per_kb: u64,
    pub size_in_block_bytes: usize,
    pub destination_is_pq_vault: bool,
    pub partial_inputs: Vec<FrozenInputRef>,
    pub unsigned_tx_bytes_hex: String,
}

pub struct SweepBuildParams<'a> {
    pub variant: VaultVariant,
    pub sighash_mode: SighashModeArg,
    pub vault_inputs: &'a [LiveInputCell],
    pub dest_script: &'a Script,
    pub dep_tx_hash: &'a str,
    pub dep_index: u32,
    pub dep_type: &'a str,
    pub requested_fee_rate_sh_per_kb: Option<u64>,
    pub exact_fee_shannons: Option<u64>,
    pub fee_policy: &'a NodeFeePolicy,
    pub pq_code_hash: &'a [u8; 32],
    pub pq_hash_type_byte: u8,
}

fn placeholder_witness_lock(variant: VaultVariant, sighash_mode: SighashModeArg) -> Vec<u8> {
    let raw_len = match variant {
        VaultVariant::WotsC => wots_plus::wots_c::SIG_BYTES,
        VaultVariant::WotsPlus => wots_plus::WITNESS_LOCK_BYTES,
    };
    if sighash_mode.is_partial() {
        let mut buf = Vec::with_capacity(1 + raw_len);
        buf.push(0x01);
        buf.resize(1 + raw_len, 0u8);
        buf
    } else {
        vec![0u8; raw_len]
    }
}

fn build_sweep_transaction(
    cell_dep: &CellDep,
    cell_inputs: &[CellInput],
    dest_script: &Script,
    output_shannons: u64,
    placeholder_lock: &[u8],
) -> Transaction {
    let mut deps_builder = CellDepVec::new_builder();
    deps_builder = deps_builder.push(cell_dep.clone());

    let mut inputs_builder = CellInputVec::new_builder();
    for inp in cell_inputs {
        inputs_builder = inputs_builder.push(inp.clone());
    }

    let output = build_plain_cell_output(output_shannons, dest_script);
    let outputs = CellOutputVec::new_builder().push(output).build();
    let outputs_data = BytesVec::new_builder().push(Bytes::default()).build();

    let raw = RawTransaction::new_builder()
        .version(pack_u32(0))
        .cell_deps(deps_builder.build())
        .inputs(inputs_builder.build())
        .outputs(outputs)
        .outputs_data(outputs_data)
        .build();

    let first_witness = WitnessArgs::new_builder()
        .lock(
            BytesOpt::new_builder()
                .set(Some(pack_bytes(placeholder_lock)))
                .build(),
        )
        .build();

    let mut witnesses_builder = BytesVec::new_builder();
    witnesses_builder = witnesses_builder.push(pack_bytes(first_witness.as_slice()));
    for _ in 1..cell_inputs.len() {
        witnesses_builder = witnesses_builder.push(Bytes::default());
    }

    Transaction::new_builder()
        .raw(raw)
        .witnesses(witnesses_builder.build())
        .build()
}

fn build_input_cell_pairs(inputs: &[LiveInputCell]) -> Result<Vec<(CellOutput, Vec<u8>)>, String> {
    let mut out = Vec::with_capacity(inputs.len());
    for inp in inputs {
        if inp.type_script_present {
            return Err(format!(
                "refusing to include type-scripted input {}:{}",
                inp.tx_hash, inp.index
            ));
        }
        let lock = rpc_script_to_packed(&inp.lock)?;
        let cell_output = build_plain_cell_output(inp.capacity_shannons, &lock);
        out.push((cell_output, inp.output_data.clone()));
    }
    Ok(out)
}

/// Builds an unsigned single-destination sweep transaction in either `All` or `Partial` mode.
pub fn build_unsigned_sweep_tx(params: SweepBuildParams<'_>) -> Result<BuiltUnsignedSweep, String> {
    if params.vault_inputs.is_empty() {
        return Err("vault_inputs must be non-empty".into());
    }

    let mut total_input_shannons = 0u64;
    let mut cell_inputs = Vec::with_capacity(params.vault_inputs.len());
    let mut partial_inputs = Vec::with_capacity(params.vault_inputs.len());

    for inp in params.vault_inputs {
        total_input_shannons = total_input_shannons
            .checked_add(inp.capacity_shannons)
            .ok_or_else(|| "total input capacity overflow".to_string())?;
        let out_point = build_out_point(&inp.tx_hash, inp.index)?;
        cell_inputs.push(
            CellInput::new_builder()
                .previous_output(out_point)
                .since(pack_u64(0))
                .build(),
        );
        partial_inputs.push(FrozenInputRef {
            tx_hash: inp.tx_hash.to_ascii_lowercase(),
            index: inp.index,
            capacity_shannons: inp.capacity_shannons.to_string(),
            output_data_hex: encode_0x(&inp.output_data),
        });
    }

    let input_cell_pairs = build_input_cell_pairs(params.vault_inputs)?;
    let cell_dep = build_cell_dep(params.dep_tx_hash, params.dep_index, params.dep_type)?;
    let placeholder_lock = placeholder_witness_lock(params.variant, params.sighash_mode);
    let min_occupied = min_output_occupied_shannons(params.dest_script);
    let group_indices: Vec<usize> = (0..params.vault_inputs.len()).collect();

    let (tx, output_shannons, fee_shannons, fee_rate_sh_per_kb, size_in_block_bytes, digest) =
        match params.sighash_mode {
            SighashModeArg::Partial => {
                if total_input_shannons < min_occupied {
                    return Err(format!(
                        "total input capacity ({total_input_shannons} sh) is below destination min occupied capacity ({min_occupied} sh)"
                    ));
                }
                let tx = build_sweep_transaction(
                    &cell_dep,
                    &cell_inputs,
                    params.dest_script,
                    total_input_shannons,
                    &placeholder_lock,
                );
                let size_in_block = tx.serialized_size_in_block();
                let digest =
                    compute_tx_partial_message_rust(&tx, &input_cell_pairs, &group_indices)?;
                (tx, total_input_shannons, 0, 0, size_in_block, digest)
            }
            SighashModeArg::All => {
                let draft_tx = build_sweep_transaction(
                    &cell_dep,
                    &cell_inputs,
                    params.dest_script,
                    total_input_shannons,
                    &placeholder_lock,
                );
                let size_in_block = draft_tx.serialized_size_in_block();
                let fee_rate = params
                    .requested_fee_rate_sh_per_kb
                    .unwrap_or(params.fee_policy.normal_sh_per_kb);
                let fee_shannons = if let Some(exact_fee) = params.exact_fee_shannons {
                    let min_required_fee_u128 = (size_in_block as u128)
                        .saturating_mul(params.fee_policy.min_fee_rate_sh_per_kb as u128)
                        .saturating_add(999)
                        / 1000;
                    if (exact_fee as u128) < min_required_fee_u128 {
                        return Err(format!(
                            "locked All-mode fee ({exact_fee} sh) is below node current minimum ({min_required_fee_u128} sh at {} sh/KB)",
                            params.fee_policy.min_fee_rate_sh_per_kb
                        ));
                    }
                    exact_fee
                } else {
                    if fee_rate < params.fee_policy.min_fee_rate_sh_per_kb {
                        return Err(format!(
                            "requested fee rate ({fee_rate} sh/KB) is below node minimum ({} sh/KB)",
                            params.fee_policy.min_fee_rate_sh_per_kb
                        ));
                    }
                    let fee_u128 = (size_in_block as u128)
                        .saturating_mul(fee_rate as u128)
                        .saturating_add(999)
                        / 1000;
                    u64::try_from(fee_u128)
                        .map_err(|_| "calculated fee overflows u64".to_string())?
                };
                let output_shannons = total_input_shannons.checked_sub(fee_shannons).ok_or_else(
                    || {
                        format!(
                            "insufficient capacity ({total_input_shannons} sh) to cover fee ({fee_shannons} sh)"
                        )
                    },
                )?;
                if output_shannons < min_occupied {
                    return Err(format!(
                        "output capacity after fee ({output_shannons} sh) is below destination min occupied capacity ({min_occupied} sh)"
                    ));
                }
                let tx = build_sweep_transaction(
                    &cell_dep,
                    &cell_inputs,
                    params.dest_script,
                    output_shannons,
                    &placeholder_lock,
                );
                if tx.serialized_size_in_block() != size_in_block {
                    return Err("internal error: serialized tx size changed after fee update".into());
                }
                let digest = compute_tx_message_all_rust(&tx, &input_cell_pairs, &group_indices)?;
                (tx, output_shannons, fee_shannons, fee_rate, size_in_block, digest)
            }
        };

    let tx_hash_hex = encode_0x(tx.calc_tx_hash().as_slice());
    let message_digest_hex = encode_0x(&digest);
    let unsigned_tx_bytes_hex = encode_0x(tx.as_slice());
    let destination_is_pq_vault =
        is_same_pq_lock(params.dest_script, params.pq_code_hash, params.pq_hash_type_byte);

    Ok(BuiltUnsignedSweep {
        tx,
        tx_hash_hex,
        message_digest_hex,
        total_input_shannons,
        output_shannons,
        fee_shannons,
        fee_rate_sh_per_kb,
        size_in_block_bytes,
        destination_is_pq_vault,
        partial_inputs,
        unsigned_tx_bytes_hex,
    })
}

/// Replaces `WitnessArgs.lock` at `first_group_idx`, strictly preserving `input_type`,
/// `output_type`, all other witnesses, and the entire `RawTransaction`.
pub fn inject_wots_witness(
    tx: &Transaction,
    first_group_idx: usize,
    witness_lock_bytes: &[u8],
) -> Result<Transaction, String> {
    let witness_count = tx.witnesses().len();
    if first_group_idx >= witness_count {
        return Err(format!(
            "first_group_idx {first_group_idx} out of bounds for {witness_count} witnesses"
        ));
    }

    let existing = tx
        .witnesses()
        .get(first_group_idx)
        .ok_or_else(|| format!("missing witness at index {first_group_idx}"))?;
    let existing_raw = existing.raw_data();
    let reader = WitnessArgsReader::from_slice(existing_raw.as_ref())
        .map_err(|e| format!("invalid WitnessArgs at index {first_group_idx}: {e}"))?;

    let input_type_opt = reader
        .input_type()
        .to_opt()
        .map(|b| pack_bytes(b.raw_data()));
    let output_type_opt = reader
        .output_type()
        .to_opt()
        .map(|b| pack_bytes(b.raw_data()));

    let updated_witness = WitnessArgs::new_builder()
        .lock(
            BytesOpt::new_builder()
                .set(Some(pack_bytes(witness_lock_bytes)))
                .build(),
        )
        .input_type(BytesOpt::new_builder().set(input_type_opt).build())
        .output_type(BytesOpt::new_builder().set(output_type_opt).build())
        .build();

    let mut witnesses_builder = BytesVec::new_builder();
    for idx in 0..witness_count {
        if idx == first_group_idx {
            witnesses_builder = witnesses_builder.push(pack_bytes(updated_witness.as_slice()));
        } else {
            witnesses_builder = witnesses_builder.push(
                tx.witnesses()
                    .get(idx)
                    .ok_or_else(|| format!("missing witness at index {idx}"))?,
            );
        }
    }

    Ok(tx
        .clone()
        .as_builder()
        .witnesses(witnesses_builder.build())
        .build())
}

/// Strictly validates a sponsor-signed `PartialSingle` transaction against every invariant
/// bound by the WOTS signature, recomputes the `PartialSingle` digest, and optionally injects
/// the WOTS `WitnessArgs.lock` without touching `RawTransaction` or Sponsor witnesses.
pub fn assemble_and_verify_sponsored_partial_tx(
    sponsor_signed_tx_bytes_hex: &str,
    verified_group_inputs: &[LiveInputCell],
    dest_script: &Script,
    expected_message_digest: &[u8; 32],
    wots_witness_lock_bytes: Option<&[u8]>,
) -> Result<(Transaction, [u8; 32]), String> {
    if verified_group_inputs.is_empty() {
        return Err("verified_group_inputs must be non-empty".into());
    }
    let raw_bytes = decode_hex_bytes(sponsor_signed_tx_bytes_hex, "sponsor_signed_tx_bytes")?;
    let tx = Transaction::from_slice(&raw_bytes)
        .map_err(|e| format!("invalid sponsor-signed Molecule Transaction: {e}"))?;

    let raw = tx.raw();
    let group_len = verified_group_inputs.len();
    if raw.inputs().len() <= group_len {
        return Err(format!(
            "sponsored partial tx must include at least one sponsor input (total inputs={}, vault inputs={group_len})",
            raw.inputs().len()
        ));
    }
    if tx.witnesses().len() < group_len {
        return Err(format!(
            "sponsored partial tx has fewer witnesses ({}) than vault inputs ({group_len})",
            tx.witnesses().len()
        ));
    }

    let mut expected_output_sum = 0u64;
    for (i, expected_inp) in verified_group_inputs.iter().enumerate() {
        expected_output_sum = expected_output_sum
            .checked_add(expected_inp.capacity_shannons)
            .ok_or_else(|| "group input capacity overflow".to_string())?;
        let tx_inp = raw
            .inputs()
            .get(i)
            .ok_or_else(|| format!("missing input[{i}]"))?;
        let op = tx_inp.previous_output();
        let expected_hash = decode_hex_32_ctx(&expected_inp.tx_hash, "verified_group_input.tx_hash")?;
        if op.tx_hash().as_slice() != expected_hash.as_slice()
            || read_u32(op.index()) != expected_inp.index
        {
            return Err(format!(
                "sponsored partial tx input[{i}] out_point mismatch"
            ));
        }
        if read_u64(tx_inp.since()) != 0 {
            return Err(format!(
                "sponsored partial tx input[{i}] has non-zero since"
            ));
        }
        if i > 0 {
            let w = tx
                .witnesses()
                .get(i)
                .ok_or_else(|| format!("missing witness[{i}]"))?;
            if !w.raw_data().is_empty() {
                return Err(format!(
                    "sponsored partial tx witness[{i}] must be empty for group input"
                ));
            }
        }
    }

    let out0 = raw
        .outputs()
        .get(0)
        .ok_or_else(|| "sponsored partial tx missing Output[0]".to_string())?;
    let out0_data = raw
        .outputs_data()
        .get(0)
        .ok_or_else(|| "sponsored partial tx missing outputs_data[0]".to_string())?;

    if out0.lock().as_slice() != dest_script.as_slice() {
        return Err("sponsored partial tx Output[0] lock script mismatch".into());
    }
    if out0.type_().is_some() {
        return Err("sponsored partial tx Output[0] must not have a type script".into());
    }
    if !out0_data.raw_data().is_empty() {
        return Err("sponsored partial tx Output[0] data must be empty".into());
    }
    let out0_cap = read_u64(out0.capacity());
    if out0_cap != expected_output_sum {
        return Err(format!(
            "sponsored partial tx Output[0] capacity ({out0_cap}) != sum of vault inputs ({expected_output_sum})"
        ));
    }

    let group_cell_pairs = build_input_cell_pairs(verified_group_inputs)?;
    let group_indices: Vec<usize> = (0..group_len).collect();
    let digest = compute_tx_partial_message_rust(&tx, &group_cell_pairs, &group_indices)?;
    if &digest != expected_message_digest {
        return Err(format!(
            "sponsored partial tx digest mismatch: got {}, expected {}",
            encode_0x(&digest),
            encode_0x(expected_message_digest)
        ));
    }

    let final_tx = match wots_witness_lock_bytes {
        Some(w) => {
            let orig_hash = tx.calc_tx_hash();
            let injected = inject_wots_witness(&tx, 0, w)?;
            if injected.calc_tx_hash().as_slice() != orig_hash.as_slice() {
                return Err("internal error: injecting WOTS witness altered tx hash".into());
            }
            injected
        }
        None => tx,
    };

    Ok((final_tx, digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;
    use std::process::{Command, Stdio};

    fn sample_pq_code_hash() -> [u8; 32] {
        [0x77; 32]
    }

    fn sample_secp_script(args_byte: u8) -> Script {
        build_script(&SECP256K1_BLAKE160_CODE_HASH, 1, &[args_byte; 20])
    }

    fn sample_pq_script(args_byte: u8) -> Script {
        build_script(&sample_pq_code_hash(), 4, &[args_byte; 32])
    }

    fn sample_live_cell(tx_byte: u8, index: u32, cap_ckb: u64, lock: RpcScript) -> LiveInputCell {
        LiveInputCell {
            tx_hash: format!("0x{}", format!("{tx_byte:02x}").repeat(32)),
            index,
            capacity_shannons: cap_ckb * SHANNONS_PER_CKB,
            lock,
            type_script_present: false,
            output_data: vec![],
        }
    }

    fn sample_vault_rpc_lock() -> RpcScript {
        RpcScript {
            code_hash: encode_0x(&sample_pq_code_hash()),
            hash_type: "data2".into(),
            args: encode_0x(&[0x33; 32]),
        }
    }

    fn sample_fee_policy(min_rate: u64, normal: u64) -> NodeFeePolicy {
        NodeFeePolicy {
            min_fee_rate_sh_per_kb: min_rate,
            min_rbf_rate_sh_per_kb: min_rate,
            low_sh_per_kb: min_rate.max(1100),
            normal_sh_per_kb: normal,
            high_sh_per_kb: normal.saturating_mul(2),
            source: "tx_pool_info".into(),
        }
    }

    struct MockSweepRpc {
        dep_live: Result<(), String>,
        cells: Result<Vec<LiveInputCell>, String>,
        live_cells: BTreeMap<(String, u32), Result<LiveInputCell, String>>,
    }

    impl SweepRpcClient for MockSweepRpc {
        fn get_cells_by_lock(&self, _lock: &RpcScript) -> Result<Vec<LiveInputCell>, String> {
            self.cells.clone()
        }
        fn get_live_cell_uncached(&self, tx_hash: &str, index: u32) -> Result<LiveInputCell, String> {
            self.live_cells
                .get(&(tx_hash.to_ascii_lowercase(), index))
                .cloned()
                .unwrap_or_else(|| Err(format!("missing live cell {tx_hash}:{index}")))
        }
        fn verify_cell_dep_live(&self, _tx_hash: &str, _index: u32) -> Result<(), String> {
            self.dep_live.clone()
        }
        fn get_fee_policy(&self) -> Result<NodeFeePolicy, String> {
            Ok(sample_fee_policy(1000, 2000))
        }
        fn precheck_signed_transaction(&self, _tx: &Transaction) -> Result<u64, String> {
            Ok(100_000)
        }
    }

    fn verify_with_python(
        tx: &Transaction,
        input_cells: &[(CellOutput, Vec<u8>)],
        group_indices: &[usize],
        expected_digest: &[u8; 32],
    ) {
        let input_cells_json: Vec<serde_json::Value> = input_cells
            .iter()
            .map(|(out, data)| {
                json!({
                    "cell_output_hex": hex::encode(out.as_slice()),
                    "cell_data_hex": hex::encode(data),
                })
            })
            .collect();
        let first_idx = group_indices[0];
        let first_witness_hex = hex::encode(tx.witnesses().get(first_idx).unwrap().raw_data());
        let group_witnesses_hex: Vec<String> = group_indices[1..]
            .iter()
            .filter_map(|&idx| {
                tx.witnesses()
                    .get(idx)
                    .map(|w| hex::encode(w.raw_data().as_ref()))
            })
            .collect();
        let input_count = tx.raw().inputs().len();
        let trailing_witnesses_hex: Vec<String> = (input_count..tx.witnesses().len())
            .filter_map(|idx| {
                tx.witnesses()
                    .get(idx)
                    .map(|w| hex::encode(w.raw_data().as_ref()))
            })
            .collect();

        let payload = json!({
            "tx_hash_hex": hex::encode(tx.calc_tx_hash().as_slice()),
            "input_cells": input_cells_json,
            "first_witness_hex": first_witness_hex,
            "group_witnesses_hex": group_witnesses_hex,
            "trailing_witnesses_hex": trailing_witnesses_hex,
            "expected_digest_hex": hex::encode(expected_digest),
        });

        let script_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../scripts/verify_rfc446.py");
        let mut child = Command::new("python3")
            .arg(&script_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn python3 verify_rfc446.py");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(serde_json::to_string(&payload).unwrap().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "verify_rfc446.py failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn address_roundtrip_legacy_short_and_network_guard() {
        let secp = sample_secp_script(0x12);
        let addr_test = encode_ckb_address(&secp, "testnet").unwrap();
        assert!(addr_test.starts_with("ckt1"));
        assert_eq!(parse_ckb_address(&addr_test, "testnet").unwrap().as_slice(), secp.as_slice());
        assert_eq!(parse_ckb_address(&addr_test, "devnet").unwrap().as_slice(), secp.as_slice());
        assert!(parse_ckb_address(&addr_test, "mainnet").is_err());

        let addr_main = encode_ckb_address(&secp, "mainnet").unwrap();
        assert!(addr_main.starts_with("ckb1"));
        assert!(parse_ckb_address(&addr_main, "testnet").is_err());

        let pq = sample_pq_script(0xab);
        let pq_addr = encode_ckb_address(&pq, "testnet").unwrap();
        assert_eq!(parse_ckb_address(&pq_addr, "testnet").unwrap().as_slice(), pq.as_slice());

        // Legacy short Bech32 (format 0x01, code_hash_index 0x00, 20-byte args)
        let mut legacy_payload = Vec::with_capacity(22);
        legacy_payload.push(0x01);
        legacy_payload.push(0x00);
        legacy_payload.extend_from_slice(&[0x55; 20]);
        let legacy_addr =
            bech32::encode("ckt", legacy_payload.to_base32(), Variant::Bech32).unwrap();
        let decoded = parse_ckb_address(&legacy_addr, "testnet").unwrap();
        assert_eq!(decoded.as_slice(), sample_secp_script(0x55).as_slice());

        // Legacy full data (0x02) and type (0x04) Bech32 formats
        let mut legacy_data = vec![0x02];
        legacy_data.extend_from_slice(&[0xaa; 32]);
        legacy_data.extend_from_slice(&[0x11; 20]);
        let legacy_data_addr =
            bech32::encode("ckt", legacy_data.to_base32(), Variant::Bech32).unwrap();
        assert_eq!(
            parse_ckb_address(&legacy_data_addr, "testnet").unwrap().as_slice(),
            build_script(&[0xaa; 32], 0, &[0x11; 20]).as_slice()
        );
        let mut legacy_type = vec![0x04];
        legacy_type.extend_from_slice(&[0xbb; 32]);
        legacy_type.extend_from_slice(&[0x22; 20]);
        let legacy_type_addr =
            bech32::encode("ckt", legacy_type.to_base32(), Variant::Bech32).unwrap();
        assert_eq!(
            parse_ckb_address(&legacy_type_addr, "testnet").unwrap().as_slice(),
            build_script(&[0xbb; 32], 1, &[0x22; 20]).as_slice()
        );
    }

    #[test]
    fn pq_lock_check_and_min_occupied_capacity() {
        let pq = sample_pq_script(0x42);
        let secp = sample_secp_script(0x42);
        assert!(is_same_pq_lock(&pq, &sample_pq_code_hash(), 4));
        assert!(!is_same_pq_lock(&pq, &sample_pq_code_hash(), 2));
        assert!(!is_same_pq_lock(&secp, &sample_pq_code_hash(), 4));
        assert_eq!(min_output_occupied_shannons(&secp), 61 * SHANNONS_PER_CKB);
        assert_eq!(min_output_occupied_shannons(&pq), 73 * SHANNONS_PER_CKB);
    }

    #[test]
    fn rfc446_message_all_matches_python_reference() {
        // Case (a): empty None input_type/output_type
        let dep = build_cell_dep(&encode_0x(&[0x01; 32]), 0, "code").unwrap();
        let inp0 = CellInput::new_builder()
            .previous_output(build_out_point(&encode_0x(&[0x10; 32]), 0).unwrap())
            .since(pack_u64(0))
            .build();
        let out0 = build_plain_cell_output(99 * SHANNONS_PER_CKB, &sample_secp_script(0x22));
        let w0_empty = WitnessArgs::new_builder()
            .lock(
                BytesOpt::new_builder()
                    .set(Some(pack_bytes(&[0u8; 292])))
                    .build(),
            )
            .build();
        let tx_a = Transaction::new_builder()
            .raw(
                RawTransaction::new_builder()
                    .version(pack_u32(0))
                    .cell_deps(CellDepVec::new_builder().push(dep.clone()).build())
                    .inputs(CellInputVec::new_builder().push(inp0.clone()).build())
                    .outputs(CellOutputVec::new_builder().push(out0.clone()).build())
                    .outputs_data(BytesVec::new_builder().push(Bytes::default()).build())
                    .build(),
            )
            .witnesses(
                BytesVec::new_builder()
                    .push(pack_bytes(w0_empty.as_slice()))
                    .build(),
            )
            .build();
        let cells_a = vec![(
            build_plain_cell_output(100 * SHANNONS_PER_CKB, &sample_pq_script(0x33)),
            vec![],
        )];
        let digest_a = compute_tx_message_all_rust(&tx_a, &cells_a, &[0]).unwrap();
        verify_with_python(&tx_a, &cells_a, &[0], &digest_a);

        // Case (b): populated Some(...) input_type/output_type + multi-input + trailing witness
        let inp1 = CellInput::new_builder()
            .previous_output(build_out_point(&encode_0x(&[0x20; 32]), 1).unwrap())
            .since(pack_u64(0))
            .build();
        let w0_full = WitnessArgs::new_builder()
            .lock(
                BytesOpt::new_builder()
                    .set(Some(pack_bytes(&[0xaa; 292])))
                    .build(),
            )
            .input_type(
                BytesOpt::new_builder()
                    .set(Some(pack_bytes(&[0x01, 0x02, 0x03])))
                    .build(),
            )
            .output_type(
                BytesOpt::new_builder()
                    .set(Some(pack_bytes(&[0xde, 0xad])))
                    .build(),
            )
            .build();
        let tx_b = Transaction::new_builder()
            .raw(
                RawTransaction::new_builder()
                    .version(pack_u32(0))
                    .cell_deps(CellDepVec::new_builder().push(dep).build())
                    .inputs(
                        CellInputVec::new_builder()
                            .push(inp0)
                            .push(inp1)
                            .build(),
                    )
                    .outputs(CellOutputVec::new_builder().push(out0).build())
                    .outputs_data(
                        BytesVec::new_builder()
                            .push(pack_bytes(&[0xbe, 0xef]))
                            .build(),
                    )
                    .build(),
            )
            .witnesses(
                BytesVec::new_builder()
                    .push(pack_bytes(w0_full.as_slice()))
                    .push(pack_bytes(&[0x55, 0x66]))
                    .push(pack_bytes(&[0x99, 0x88, 0x77])) // trailing witness beyond inputs.len()
                    .build(),
            )
            .build();
        let cells_b = vec![
            (
                build_plain_cell_output(100 * SHANNONS_PER_CKB, &sample_pq_script(0x33)),
                vec![0x11, 0x22],
            ),
            (
                build_plain_cell_output(50 * SHANNONS_PER_CKB, &sample_pq_script(0x33)),
                vec![],
            ),
        ];
        let digest_b = compute_tx_message_all_rust(&tx_b, &cells_b, &[0, 1]).unwrap();
        verify_with_python(&tx_b, &cells_b, &[0, 1], &digest_b);
    }

    #[test]
    fn collect_verified_vault_inputs_enforces_safety_guards() {
        let lock = sample_vault_rpc_lock();
        let dep_hash = encode_0x(&[0x01; 32]);
        let c1 = sample_live_cell(0x22, 0, 100, lock.clone());
        let c2 = sample_live_cell(0x11, 1, 200, lock.clone());

        // 1. Dead cell dep rejected
        let rpc_dead = MockSweepRpc {
            dep_live: Err("dead".into()),
            cells: Ok(vec![c1.clone()]),
            live_cells: BTreeMap::new(),
        };
        assert!(collect_verified_vault_inputs(&rpc_dead, &lock, &dep_hash, 0).is_err());

        // 2. Type-scripted cell (UDT/Spore) rejected
        let mut typed = c1.clone();
        typed.type_script_present = true;
        let mut m_typed = BTreeMap::new();
        m_typed.insert((typed.tx_hash.clone(), typed.index), Ok(typed.clone()));
        let rpc_typed = MockSweepRpc {
            dep_live: Ok(()),
            cells: Ok(vec![c1.clone()]),
            live_cells: m_typed,
        };
        assert!(collect_verified_vault_inputs(&rpc_typed, &lock, &dep_hash, 0).is_err());

        // 3. Lock mismatch rejected
        let mut wrong_lock = c1.clone();
        wrong_lock.lock.args = encode_0x(&[0x99; 32]);
        let mut m_lock = BTreeMap::new();
        m_lock.insert((wrong_lock.tx_hash.clone(), wrong_lock.index), Ok(wrong_lock));
        let rpc_mismatch = MockSweepRpc {
            dep_live: Ok(()),
            cells: Ok(vec![c1.clone()]),
            live_cells: m_lock,
        };
        assert!(collect_verified_vault_inputs(&rpc_mismatch, &lock, &dep_hash, 0).is_err());

        // 4. Valid multi-cell sorted deterministically
        let mut m_ok = BTreeMap::new();
        m_ok.insert((c1.tx_hash.clone(), c1.index), Ok(c1.clone()));
        m_ok.insert((c2.tx_hash.clone(), c2.index), Ok(c2.clone()));
        let rpc_ok = MockSweepRpc {
            dep_live: Ok(()),
            cells: Ok(vec![c1, c2.clone()]),
            live_cells: m_ok,
        };
        let verified = collect_verified_vault_inputs(&rpc_ok, &lock, &dep_hash, 0).unwrap();
        assert_eq!(verified.len(), 2);
        assert_eq!(verified[0].tx_hash, c2.tx_hash); // 0x11... before 0x22...
    }

    #[test]
    fn build_unsigned_sweep_tx_fee_math_and_placeholder_lengths() {
        let lock = sample_vault_rpc_lock();
        let inputs = vec![sample_live_cell(0x11, 0, 200, lock)];
        let dest = sample_secp_script(0x44);
        let dep_hash = encode_0x(&[0x01; 32]);
        let pq_ch = sample_pq_code_hash();
        let policy = sample_fee_policy(1500, 2500);

        // Below min_fee_rate rejected
        assert!(
            build_unsigned_sweep_tx(SweepBuildParams {
                variant: VaultVariant::WotsC,
                sighash_mode: SighashModeArg::All,
                vault_inputs: &inputs,
                dest_script: &dest,
                dep_tx_hash: &dep_hash,
                dep_index: 0,
                dep_type: "data2",
                requested_fee_rate_sh_per_kb: Some(1499),
                exact_fee_shannons: None,
                fee_policy: &policy,
                pq_code_hash: &pq_ch,
                pq_hash_type_byte: 4,
            })
            .is_err()
        );

        // Placeholder lengths for all 4 combinations (WotsC/WotsPlus x All/Partial)
        for (variant, mode, expected_len) in [
            (VaultVariant::WotsC, SighashModeArg::All, 292usize),
            (VaultVariant::WotsC, SighashModeArg::Partial, 293usize),
            (VaultVariant::WotsPlus, SighashModeArg::All, 2176usize),
            (VaultVariant::WotsPlus, SighashModeArg::Partial, 2177usize),
        ] {
            let built = build_unsigned_sweep_tx(SweepBuildParams {
                variant,
                sighash_mode: mode,
                vault_inputs: &inputs,
                dest_script: &dest,
                dep_tx_hash: &dep_hash,
                dep_index: 0,
                dep_type: "code",
                requested_fee_rate_sh_per_kb: None,
                exact_fee_shannons: None,
                fee_policy: &policy,
                pq_code_hash: &pq_ch,
                pq_hash_type_byte: 4,
            })
            .unwrap();
            let w0 = built.tx.witnesses().get(0).unwrap();
            let w0_raw = w0.raw_data();
            let reader = WitnessArgsReader::from_slice(w0_raw.as_ref()).unwrap();
            let lock_len = reader.lock().to_opt().unwrap().raw_data().len();
            assert_eq!(lock_len, expected_len);
            if mode.is_partial() {
                assert_eq!(reader.lock().to_opt().unwrap().raw_data()[0], 0x01);
                assert_eq!(built.fee_shannons, 0);
                assert_eq!(built.output_shannons, built.total_input_shannons);
            } else {
                let expected_fee =
                    (built.size_in_block_bytes as u128 * 2500u128).div_ceil(1000) as u64;
                assert_eq!(built.fee_shannons, expected_fee);
                assert_eq!(
                    built.output_shannons,
                    built.total_input_shannons - expected_fee
                );
            }
            assert!(!built.destination_is_pq_vault);
        }
    }

    #[test]
    fn assemble_and_verify_sponsored_partial_tx_enforces_invariants() {
        let lock = sample_vault_rpc_lock();
        let vault_inputs = vec![
            sample_live_cell(0x11, 0, 100, lock.clone()),
            sample_live_cell(0x22, 1, 50, lock),
        ];
        let dest = sample_secp_script(0x55);
        let dep_hash = encode_0x(&[0x01; 32]);
        let pq_ch = sample_pq_code_hash();
        let policy = sample_fee_policy(1000, 2000);

        let built = build_unsigned_sweep_tx(SweepBuildParams {
            variant: VaultVariant::WotsC,
            sighash_mode: SighashModeArg::Partial,
            vault_inputs: &vault_inputs,
            dest_script: &dest,
            dep_tx_hash: &dep_hash,
            dep_index: 0,
            dep_type: "code",
            requested_fee_rate_sh_per_kb: None,
            exact_fee_shannons: None,
            fee_policy: &policy,
            pq_code_hash: &pq_ch,
            pq_hash_type_byte: 4,
        })
        .unwrap();
        let expected_digest = decode_hex_32(&built.message_digest_hex).unwrap();

        // Build sponsor-augmented transaction adding sponsor input + change output + sponsor witness
        let make_sponsored = |out0_cap: u64,
                              out0_lock: &Script,
                              include_sponsor_inp: bool,
                              since0: u64,
                              w1: &[u8]|
         -> String {
            let mut inputs_b = CellInputVec::new_builder();
            for (i, inp) in vault_inputs.iter().enumerate() {
                inputs_b = inputs_b.push(
                    CellInput::new_builder()
                        .previous_output(build_out_point(&inp.tx_hash, inp.index).unwrap())
                        .since(pack_u64(if i == 0 { since0 } else { 0 }))
                        .build(),
                );
            }
            if include_sponsor_inp {
                inputs_b = inputs_b.push(
                    CellInput::new_builder()
                        .previous_output(build_out_point(&encode_0x(&[0x99; 32]), 0).unwrap())
                        .since(pack_u64(0))
                        .build(),
                );
            }
            let out0 = build_plain_cell_output(out0_cap, out0_lock);
            let change = build_plain_cell_output(99 * SHANNONS_PER_CKB, &sample_secp_script(0x88));
            let raw = built
                .tx
                .raw()
                .as_builder()
                .inputs(inputs_b.build())
                .outputs(CellOutputVec::new_builder().push(out0).push(change).build())
                .outputs_data(
                    BytesVec::new_builder()
                        .push(Bytes::default())
                        .push(Bytes::default())
                        .build(),
                )
                .build();
            let mut wb = BytesVec::new_builder()
                .push(built.tx.witnesses().get(0).unwrap())
                .push(pack_bytes(w1));
            if include_sponsor_inp {
                wb = wb.push(pack_bytes(&[0xaa, 0xbb, 0xcc]));
            }
            encode_0x(
                Transaction::new_builder()
                    .raw(raw)
                    .witnesses(wb.build())
                    .build()
                    .as_slice(),
            )
        };

        let valid_hex = make_sponsored(150 * SHANNONS_PER_CKB, &dest, true, 0, &[]);
        let mut sig_lock = vec![0x01u8];
        sig_lock.resize(293, 0x7e);
        let (final_tx, digest) = assemble_and_verify_sponsored_partial_tx(
            &valid_hex,
            &vault_inputs,
            &dest,
            &expected_digest,
            Some(&sig_lock),
        )
        .unwrap();
        assert_eq!(digest, expected_digest);
        let pre_inject = Transaction::from_slice(&decode_hex_bytes(&valid_hex, "tx").unwrap()).unwrap();
        assert_eq!(final_tx.calc_tx_hash().as_slice(), pre_inject.calc_tx_hash().as_slice());

        // Tampered Output[0] capacity
        let bad_cap = make_sponsored(149 * SHANNONS_PER_CKB, &dest, true, 0, &[]);
        assert!(
            assemble_and_verify_sponsored_partial_tx(&bad_cap, &vault_inputs, &dest, &expected_digest, None).is_err()
        );
        // Tampered Output[0] lock
        let bad_lock = make_sponsored(150 * SHANNONS_PER_CKB, &sample_secp_script(0x66), true, 0, &[]);
        assert!(
            assemble_and_verify_sponsored_partial_tx(&bad_lock, &vault_inputs, &dest, &expected_digest, None).is_err()
        );
        // Missing sponsor input
        let no_sponsor = make_sponsored(150 * SHANNONS_PER_CKB, &dest, false, 0, &[]);
        assert!(
            assemble_and_verify_sponsored_partial_tx(&no_sponsor, &vault_inputs, &dest, &expected_digest, None).is_err()
        );
        // Non-zero since
        let bad_since = make_sponsored(150 * SHANNONS_PER_CKB, &dest, true, 1, &[]);
        assert!(
            assemble_and_verify_sponsored_partial_tx(&bad_since, &vault_inputs, &dest, &expected_digest, None).is_err()
        );
        // Non-empty witness[1]
        let bad_w1 = make_sponsored(150 * SHANNONS_PER_CKB, &dest, true, 0, &[0x01]);
        assert!(
            assemble_and_verify_sponsored_partial_tx(&bad_w1, &vault_inputs, &dest, &expected_digest, None).is_err()
        );
        // Mismatched expected digest
        let wrong_digest = [0xff; 32];
        assert!(
            assemble_and_verify_sponsored_partial_tx(&valid_hex, &vault_inputs, &dest, &wrong_digest, None).is_err()
        );
        // Tampered Output[0] with type script or non-empty outputs_data[0]
        let valid_tx = Transaction::from_slice(&decode_hex_bytes(&valid_hex, "tx").unwrap()).unwrap();
        let typed_out0 = valid_tx
            .raw()
            .outputs()
            .get(0)
            .unwrap()
            .as_builder()
            .type_(
                ckb_types::packed::ScriptOpt::new_builder()
                    .set(Some(sample_secp_script(0x01)))
                    .build(),
            )
            .build();
        let bad_type_tx = encode_0x(
            valid_tx
                .clone()
                .as_builder()
                .raw(
                    valid_tx
                        .raw()
                        .as_builder()
                        .outputs(
                            CellOutputVec::new_builder()
                                .push(typed_out0)
                                .push(valid_tx.raw().outputs().get(1).unwrap())
                                .build(),
                        )
                        .build(),
                )
                .build()
                .as_slice(),
        );
        assert!(
            assemble_and_verify_sponsored_partial_tx(&bad_type_tx, &vault_inputs, &dest, &expected_digest, None).is_err()
        );
        let bad_data_tx = encode_0x(
            valid_tx
                .clone()
                .as_builder()
                .raw(
                    valid_tx
                        .raw()
                        .as_builder()
                        .outputs_data(
                            BytesVec::new_builder()
                                .push(pack_bytes(&[0x01]))
                                .push(Bytes::default())
                                .build(),
                        )
                        .build(),
                )
                .build()
                .as_slice(),
        );
        assert!(
            assemble_and_verify_sponsored_partial_tx(&bad_data_tx, &vault_inputs, &dest, &expected_digest, None).is_err()
        );
    }
}
