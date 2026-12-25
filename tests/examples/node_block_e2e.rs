//! End-to-end block packing & consensus limit test on a real local CKB node (`ckb v0.210.0`).
//!
//! Spawns an isolated `ckb` dev node (Dummy PoW, `bootnodes = []`) in `/tmp`, configured with
//! **Mainnet / Pudge Testnet block limits**: `max_block_cycles = 3_500_000_000`, `max_block_bytes = 597_000`
//! (default `ckb init --chain dev` overrides cycles to 10B; here we set it explicitly to 3.5B and assert via RPC).
//!
//! Uses production contract ELFs:
//! - `wots-c-lock` (48,504 B with no debug-assertions — byte-identical to live Pudge Testnet binary)
//! - `wots-plus-lock` (52,344 B no debug-assertions)
//!
//! Run:
//!   CKB_BIN=/path/to/ckb cargo run -p tests --release --example node_block_e2e

use ckb_crypto::secp::Privkey;
use ckb_testtool::{
    ckb_types::{
        H256,
        bytes::Bytes,
        core::{DepType, ScriptHashType, TransactionBuilder, TransactionView},
        packed::{
            Byte, Byte32, CellDep, CellInput, CellOutput, OutPoint, Script, WitnessArgs,
            WitnessArgsReader,
        },
        prelude::*,
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use wots_plus::{encode_witness_lock, keygen, sign, wots_c};

const MSG_DOMAIN_TAG: &[u8; 16] = b"ckb-wots-msg----";
const MSG_DOMAIN_PARTIAL: &[u8; 16] = b"ckb-wots-part---";

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn hex_bytes(s: &str) -> Vec<u8> {
    hex::decode(s.trim_start_matches("0x")).unwrap()
}

fn hex_u64(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

fn sha256_32(tag: &str, idx: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update(idx.to_le_bytes());
    h.finalize().into()
}

struct NodeGuard {
    child: Child,
    #[allow(dead_code)]
    dir: PathBuf,
}
impl Drop for NodeGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn rpc(url: &str, method: &str, params: Value) -> Value {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1,
    }))
    .unwrap();
    let mut child = Command::new("curl")
        .args([
            "-s",
            "-m",
            "60",
            "-X",
            "POST",
            url,
            "-H",
            "Content-Type: application/json",
            "-d",
            "@-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn curl");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&body)
        .expect("write rpc body");
    let out = child.wait_with_output().expect("wait curl");
    if out.stdout.is_empty() && !out.status.success() {
        return json!({"error": {"code": -32000, "message": format!("curl transport not ready (exit {:?})", out.status.code())}});
    }
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "RPC {method} invalid JSON response: {e}\nbody: {text}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn rpc_result(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let r = rpc(url, method, params);
    if let Some(err) = r.get("error") {
        Err(format!(
            "{} (code {})",
            err["message"].as_str().unwrap_or(""),
            err["code"]
        ))
    } else {
        Ok(r["result"].clone())
    }
}

fn script_json(s: &Script) -> Value {
    let hash_type = match ScriptHashType::try_from(s.hash_type()).unwrap() {
        ScriptHashType::Data => "data",
        ScriptHashType::Type => "type",
        ScriptHashType::Data1 => "data1",
        ScriptHashType::Data2 => "data2",
        _ => "data",
    };
    json!({
        "code_hash": hex0x(s.code_hash().as_slice()),
        "hash_type": hash_type,
        "args": hex0x(&s.args().raw_data()),
    })
}

fn outpoint_json(op: &OutPoint) -> Value {
    json!({
        "tx_hash": hex0x(op.tx_hash().as_slice()),
        "index": format!("0x{:x}", Unpack::<u32>::unpack(&op.index())),
    })
}

fn tx_to_json(tx: &TransactionView) -> Value {
    let cell_deps: Vec<Value> = tx
        .cell_deps()
        .into_iter()
        .map(|cd| {
            let dep_type = match DepType::try_from(cd.dep_type()) {
                Ok(DepType::DepGroup) => "dep_group",
                _ => "code",
            };
            json!({
                "out_point": outpoint_json(&cd.out_point()),
                "dep_type": dep_type,
            })
        })
        .collect();
    let header_deps: Vec<String> = tx
        .header_deps()
        .into_iter()
        .map(|h| hex0x(h.as_slice()))
        .collect();
    let inputs: Vec<Value> = tx
        .inputs()
        .into_iter()
        .map(|i| {
            json!({
                "previous_output": outpoint_json(&i.previous_output()),
                "since": format!("0x{:x}", Unpack::<u64>::unpack(&i.since())),
            })
        })
        .collect();
    let outputs: Vec<Value> = tx
        .outputs()
        .into_iter()
        .map(|o| {
            json!({
                "capacity": format!("0x{:x}", Unpack::<u64>::unpack(&o.capacity())),
                "lock": script_json(&o.lock()),
                "type": o.type_().to_opt().map(|t| script_json(&t)),
            })
        })
        .collect();
    let outputs_data: Vec<String> = tx
        .outputs_data()
        .into_iter()
        .map(|d| hex0x(&d.raw_data()))
        .collect();
    let witnesses: Vec<String> = tx
        .witnesses()
        .into_iter()
        .map(|w| hex0x(&w.raw_data()))
        .collect();
    json!({
        "version": format!("0x{:x}", tx.version()),
        "cell_deps": cell_deps,
        "header_deps": header_deps,
        "inputs": inputs,
        "outputs": outputs,
        "outputs_data": outputs_data,
        "witnesses": witnesses,
    })
}

fn compute_tx_message_all(
    cells: &[(CellOutput, Bytes)],
    tx: &TransactionView,
    group_indices: &[usize],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_TAG);
    hasher.update(tx.hash().as_slice());
    for (cell_output, cell_data) in cells {
        hasher.update(cell_output.as_slice());
        hasher.update((cell_data.len() as u32).to_le_bytes());
        hasher.update(cell_data);
    }
    let witnesses = tx.witnesses();
    let first_raw: Bytes = witnesses.get(group_indices[0]).unwrap().unpack();
    let first_reader = WitnessArgsReader::from_slice(&first_raw).unwrap();
    let input_type = first_reader.input_type().as_slice();
    let output_type = first_reader.output_type().as_slice();
    hasher.update((input_type.len() as u32).to_le_bytes());
    hasher.update(input_type);
    hasher.update((output_type.len() as u32).to_le_bytes());
    hasher.update(output_type);
    for &idx in group_indices.iter().skip(1) {
        let w_bytes: Bytes = witnesses.get(idx).unwrap().unpack();
        hasher.update((w_bytes.len() as u32).to_le_bytes());
        hasher.update(&w_bytes);
    }
    for idx in cells.len()..witnesses.len() {
        let w_bytes: Bytes = witnesses.get(idx).unwrap().unpack();
        hasher.update((w_bytes.len() as u32).to_le_bytes());
        hasher.update(&w_bytes);
    }
    hasher.finalize().into()
}

fn compute_tx_partial_message(
    group_cells: &[(CellOutput, Bytes)],
    tx: &TransactionView,
    group_indices: &[usize],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_PARTIAL);
    for (i, (cell_output, cell_data)) in group_cells.iter().enumerate() {
        let idx = group_indices[i];
        let inp = tx.inputs().get(idx).unwrap();
        hasher.update(inp.as_slice());
        hasher.update(cell_output.as_slice());
        hasher.update((cell_data.len() as u32).to_le_bytes());
        hasher.update(cell_data);
    }
    let out0 = tx.outputs().get(0).unwrap();
    let out0_data: Bytes = tx.outputs_data().get(0).unwrap().unpack();
    hasher.update(out0.as_slice());
    hasher.update((out0_data.len() as u32).to_le_bytes());
    hasher.update(&out0_data);
    let witnesses = tx.witnesses();
    let first_raw: Bytes = witnesses.get(group_indices[0]).unwrap().unpack();
    let first_reader = WitnessArgsReader::from_slice(&first_raw).unwrap();
    let input_type = first_reader.input_type().as_slice();
    let output_type = first_reader.output_type().as_slice();
    hasher.update((input_type.len() as u32).to_le_bytes());
    hasher.update(input_type);
    hasher.update((output_type.len() as u32).to_le_bytes());
    hasher.update(output_type);
    for &idx in group_indices.iter().skip(1) {
        let w_bytes: Bytes = witnesses.get(idx).unwrap().unpack();
        hasher.update((w_bytes.len() as u32).to_le_bytes());
        hasher.update(&w_bytes);
    }
    hasher.finalize().into()
}

fn set_witness_at(tx: &TransactionView, index: usize, raw_witness: Bytes) -> TransactionView {
    let mut wits: Vec<ckb_testtool::ckb_types::packed::Bytes> = tx.witnesses().into_iter().collect();
    while wits.len() <= index {
        wits.push(Bytes::new().pack());
    }
    wits[index] = raw_witness.pack();
    tx.as_advanced_builder()
        .set_witnesses(wits)
        .build()
}

fn witness_args_with_lock(payload: Vec<u8>) -> Bytes {
    WitnessArgs::new_builder()
        .lock(Some(Bytes::from(payload)).pack())
        .build()
        .as_bytes()
}

fn sign_secp_witness(tx: &TransactionView, index: usize, group_len: usize, key: &Privkey) -> Bytes {
    let tx_hash = tx.hash();
    let mut blake2b = ckb_hash::new_blake2b();
    let mut message = [0u8; 32];
    blake2b.update(&tx_hash.raw_data());
    let zero_lock_wa = witness_args_with_lock(vec![0u8; 65]);
    blake2b.update(&(zero_lock_wa.len() as u64).to_le_bytes());
    blake2b.update(&zero_lock_wa);
    for j in (index + 1)..(index + group_len) {
        let w: Bytes = tx.witnesses().get(j).unwrap().unpack();
        blake2b.update(&(w.len() as u64).to_le_bytes());
        blake2b.update(&w);
    }
    blake2b.finalize(&mut message);
    let sig = key.sign_recoverable(&H256::from(message)).unwrap();
    witness_args_with_lock(sig.serialize().to_vec())
}

#[derive(Clone)]
struct Vault {
    variant: String,
    #[allow(dead_code)]
    lock_args: Vec<u8>,
    lock_script: Script,
    out_point: OutPoint,
    capacity: u64,
    sk: Vec<u8>,
    pk: Vec<u8>,
    r: Vec<u8>,
}

fn make_vault_script(code_hash: Byte32, lock_args: &[u8]) -> Script {
    // App uses `hashType: "type"` (deployment/scripts.json) -> VM v2 under ckb2023.
    Script::new_builder()
        .code_hash(code_hash)
        .hash_type(Into::<Byte>::into(ScriptHashType::Type))
        .args(Bytes::from(lock_args.to_vec()).pack())
        .build()
}

fn make_vault_seed(variant: &str, seq: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    match variant {
        "wots-c" => {
            let sk = sha256_32("e2e-v2-sk", seq)[..16].to_vec();
            let pk = sha256_32("e2e-v2-pk", seq)[..16].to_vec();
            let r = sha256_32("e2e-v2-r", seq).to_vec();
            let sk_a: &[u8; 16] = sk.as_slice().try_into().unwrap();
            let pk_a: &[u8; 16] = pk.as_slice().try_into().unwrap();
            let (_, la) = wots_c::keygen(sk_a, pk_a);
            (sk, pk, r, la.to_vec())
        }
        _ => {
            let sk = sha256_32("e2e-v1-sk", seq).to_vec();
            let pk = sha256_32("e2e-v1-pk", seq).to_vec();
            let sk_a: &[u8; 32] = sk.as_slice().try_into().unwrap();
            let pk_a: &[u8; 32] = pk.as_slice().try_into().unwrap();
            let (_, la) = keygen(sk_a, pk_a);
            (sk, pk, Vec::new(), la.to_vec())
        }
    }
}

fn build_vault_all_sweep(
    v: &Vault,
    code_dep: &CellDep,
    dest_lock: &Script,
) -> (TransactionView, u64, u64) {
    let placeholder_wa =
        witness_args_with_lock(vec![0u8; if v.variant == "wots-c" { 292 } else { 2176 }]);
    let tx = TransactionBuilder::default()
        .cell_dep(code_dep.clone())
        .input(
            CellInput::new_builder()
                .previous_output(v.out_point.clone())
                .build(),
        )
        .output(
            CellOutput::new_builder()
                .capacity(v.capacity)
                .lock(dest_lock.clone())
                .build(),
        )
        .output_data(Bytes::new().pack())
        .witness(placeholder_wa.pack())
        .build();
    let tx_len = tx.data().as_slice().len() as u64 + 4;
    let fee = (tx_len * 2000).div_ceil(1000);
    let out_cap = v.capacity - fee;
    let tx = tx
        .as_advanced_builder()
        .set_outputs(vec![CellOutput::new_builder()
            .capacity(out_cap)
            .lock(dest_lock.clone())
            .build()])
        .build();

    let input_cell = CellOutput::new_builder()
        .capacity(v.capacity)
        .lock(v.lock_script.clone())
        .build();
    let msg = compute_tx_message_all(&[(input_cell, Bytes::new())], &tx, &[0]);
    let payload = match v.variant.as_str() {
        "wots-c" => {
            let sk: &[u8; 16] = v.sk.as_slice().try_into().unwrap();
            let pk: &[u8; 16] = v.pk.as_slice().try_into().unwrap();
            let r: &[u8; 32] = v.r.as_slice().try_into().unwrap();
            wots_c::sign_with_randomizer(sk, pk, r, &msg)
                .unwrap()
                .0
                .to_vec()
        }
        _ => {
            let sk: &[u8; 32] = v.sk.as_slice().try_into().unwrap();
            let pk: &[u8; 32] = v.pk.as_slice().try_into().unwrap();
            encode_witness_lock(pk, &sign(sk, pk, &msg)).to_vec()
        }
    };
    let signed = set_witness_at(&tx, 0, witness_args_with_lock(payload));
    let size_in_block = signed.data().serialized_size_in_block() as u64;
    (signed, size_in_block, fee)
}

#[allow(clippy::too_many_arguments)]
fn build_vault_partial_sponsored(
    v: &Vault,
    code_dep: &CellDep,
    dest_lock: &Script,
    sponsor_outpoint: &OutPoint,
    sponsor_cap: u64,
    sponsor_lock: &Script,
    sponsor_key: &Privkey,
    secp_dep_group_dep: &CellDep,
    fee_shannons: u64,
) -> (TransactionView, u64, u64) {
    let raw_len = if v.variant == "wots-c" { 292 } else { 2176 };
    let mut init_payload = vec![0x01u8];
    init_payload.extend_from_slice(&vec![0u8; raw_len]);
    let wa0 = witness_args_with_lock(init_payload);

    let tx = TransactionBuilder::default()
        .cell_deps(vec![code_dep.clone(), secp_dep_group_dep.clone()])
        .inputs(vec![
            CellInput::new_builder()
                .previous_output(v.out_point.clone())
                .build(),
            CellInput::new_builder()
                .previous_output(sponsor_outpoint.clone())
                .build(),
        ])
        .outputs(vec![
            CellOutput::new_builder()
                .capacity(v.capacity)
                .lock(dest_lock.clone())
                .build(),
            CellOutput::new_builder()
                .capacity(sponsor_cap - fee_shannons)
                .lock(sponsor_lock.clone())
                .build(),
        ])
        .outputs_data(vec![Bytes::new().pack(), Bytes::new().pack()])
        .witnesses(vec![wa0.pack(), Bytes::new().pack()])
        .build();

    let input_cell = CellOutput::new_builder()
        .capacity(v.capacity)
        .lock(v.lock_script.clone())
        .build();
    let msg = compute_tx_partial_message(&[(input_cell, Bytes::new())], &tx, &[0]);
    let mut wots_payload = vec![0x01u8];
    match v.variant.as_str() {
        "wots-c" => {
            let sk: &[u8; 16] = v.sk.as_slice().try_into().unwrap();
            let pk: &[u8; 16] = v.pk.as_slice().try_into().unwrap();
            let r: &[u8; 32] = v.r.as_slice().try_into().unwrap();
            wots_payload.extend_from_slice(
                &wots_c::sign_with_randomizer(sk, pk, r, &msg).unwrap().0,
            );
        }
        _ => {
            let sk: &[u8; 32] = v.sk.as_slice().try_into().unwrap();
            let pk: &[u8; 32] = v.pk.as_slice().try_into().unwrap();
            wots_payload.extend_from_slice(&encode_witness_lock(pk, &sign(sk, pk, &msg)));
        }
    }
    let with_wots = set_witness_at(&tx, 0, witness_args_with_lock(wots_payload));
    let secp_w = sign_secp_witness(&with_wots, 1, 1, sponsor_key);
    let signed = set_witness_at(&with_wots, 1, secp_w);
    let size_in_block = signed.data().serialized_size_in_block() as u64;
    (signed, size_in_block, fee_shannons)
}

fn tx_hash_str(tx: &TransactionView) -> String {
    hex0x(tx.hash().as_slice())
}

fn send_tx(url: &str, tx: &TransactionView) -> Result<String, String> {
    let expected = tx_hash_str(tx);
    let r = rpc_result(
        url,
        "send_transaction",
        json!([tx_to_json(tx), "passthrough"]),
    )?;
    let got = r.as_str().unwrap_or("").to_string();
    assert_eq!(
        got.to_lowercase(),
        expected.to_lowercase(),
        "node tx hash mismatch"
    );
    Ok(got)
}

fn tip_number(url: &str) -> u64 {
    let h = rpc_result(url, "get_tip_header", json!([])).unwrap();
    hex_u64(h["number"].as_str().unwrap())
}

fn block_summary_by_number(url: &str, number: u64, target_hashes: &HashSet<String>) -> (Value, Vec<String>) {
    let num_hex = format!("0x{number:x}");
    let blk_resp = rpc_result(url, "get_block_by_number", json!([num_hex, "0x2", true])).unwrap();
    let blk = &blk_resp["block"];
    let raw_hex = rpc_result(url, "get_block_by_number", json!([num_hex, "0x0", false])).unwrap();
    let mol_bytes = (raw_hex.as_str().unwrap().len() - 2) / 2;

    let txs = blk["transactions"].as_array().unwrap();
    let mut non_cellbase_count = 0usize;
    let mut sum_cycles: u64 = 0;
    let mut sum_size: u64 = 0;
    if let Some(carr) = blk_resp["cycles"].as_array() {
        for c in carr {
            if let Some(cs) = c.as_str() {
                sum_cycles += hex_u64(cs);
            }
        }
    }
    let mut matched = Vec::new();
    for (i, tx) in txs.iter().enumerate() {
        if i == 0 {
            continue; // cellbase
        }
        non_cellbase_count += 1;
        if let Some(h) = tx["hash"].as_str()
            && target_hashes.contains(&h.to_lowercase())
        {
            matched.push(h.to_lowercase());
        }

        if let Some(s) = tx["size"].as_str() {
            sum_size += hex_u64(s);
        }
    }
    (json!({
        "hash": blk["hash"],
        "number": number,
        "total_txs_including_cellbase": txs.len(),
        "non_cellbase_tx_count": non_cellbase_count,
        "target_wots_tx_count": matched.len(),
        "sum_non_cellbase_cycles": sum_cycles,
        "sum_cycles_from_cycles_field": sum_cycles,
        "sum_non_cellbase_size": sum_size,
        "molecule_block_bytes": mol_bytes,
        "proposals_count": blk["proposals"].as_array().unwrap().len(),
        "uncles_count": blk["uncles"].as_array().unwrap().len(),
    }), matched)
}

fn run_mining_test(
    url: &str,
    label: &str,
    txs: &[TransactionView],
    expected_max_per_block: usize,
) -> Value {
    let target_hashes: HashSet<String> = txs.iter().map(|t| tx_hash_str(t).to_lowercase()).collect();
    for tx in txs {
        send_tx(url, tx).unwrap_or_else(|e| panic!("{label}: send_transaction failed: {e}"));
    }
    // Wait for all txs to enter mempool (pending or proposed) and complete verification.
    let t_pool = Instant::now();
    loop {
        let raw = rpc_result(url, "get_raw_tx_pool", json!([false])).unwrap();
        let mut in_pool = 0usize;
        if let Some(arr) = raw.as_array() {
            for h in arr {
                if target_hashes.contains(&h.as_str().unwrap().to_lowercase()) {
                    in_pool += 1;
                }
            }
        } else if let Some(obj) = raw.as_object() {
            for key in ["pending", "proposed"] {
                if let Some(m) = obj[key].as_object() {
                    for k in m.keys() {
                        if target_hashes.contains(&k.to_lowercase()) {
                            in_pool += 1;
                        }
                    }
                } else if let Some(arr) = obj[key].as_array() {
                    for h in arr {
                        if let Some(hs) = h.as_str()
                            && target_hashes.contains(&hs.to_lowercase())
                        {
                            in_pool += 1;
                        }
                    }
                }
            }
        }
        if in_pool == txs.len() {
            break;
        }
        if t_pool.elapsed() > Duration::from_secs(90) {
            let pinfo = rpc_result(url, "tx_pool_info", json!([]));
            let sample = rpc_result(url, "get_transaction", json!([tx_hash_str(&txs[0])]));
            panic!("{label}: only {in_pool}/{} txs entered mempool within timeout; pool_info={pinfo:?}; sample_tx0={sample:?}", txs.len());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let pool_wait_ms = t_pool.elapsed().as_millis();

    let pool_info = rpc_result(url, "tx_pool_info", json!([])).unwrap();

    // Mine blocks via real CKB BlockAssembler (`generate_block`) until all target txs are committed.
    let mut blocks = Vec::new();
    let mut committed_hashes: HashSet<String> = HashSet::new();
    let mine_start = Instant::now();
    let mut next_num = tip_number(url) + 1;
    for _ in 0..150 {
        if committed_hashes.len() == txs.len() {
            break;
        }
        rpc_result(url, "generate_block", json!([])).expect("generate_block");
        let cur_tip = tip_number(url);
        for num in next_num..=cur_tip {
            let (bs, matched) = block_summary_by_number(url, num, &target_hashes);
            for h in matched {
                committed_hashes.insert(h);
            }
            blocks.push(bs);
        }
        next_num = cur_tip + 1;
        std::thread::sleep(Duration::from_millis(10));
    }
    let mine_ms = mine_start.elapsed().as_millis();
    assert_eq!(
        committed_hashes.len(),
        txs.len(),
        "{label}: not all txs committed ({}/{})",
        committed_hashes.len(),
        txs.len()
    );

    let max_target_in_one_block = blocks
        .iter()
        .map(|b| b["target_wots_tx_count"].as_u64().unwrap())
        .max()
        .unwrap_or(0) as usize;
    let max_total_non_cellbase = blocks
        .iter()
        .map(|b| b["non_cellbase_tx_count"].as_u64().unwrap())
        .max()
        .unwrap_or(0) as usize;

    println!(
        "[{label}] mempool_wait={}ms, mining={}ms, total_blocks_scanned={}, committed={}, MAX target WOTS txs in a single block = {} (all txs {}, expected max ~{})",
        pool_wait_ms,
        mine_ms,
        blocks.len(),
        committed_hashes.len(),
        max_target_in_one_block,
        max_total_non_cellbase,
        expected_max_per_block
    );
    for b in &blocks {
        if b["target_wots_tx_count"].as_u64().unwrap() > 0 {
            println!(
                "   block #{}: target_wots={}, non_cb={}, sum_cycles={}, mol_bytes={}, proposals={}, uncles={}",
                b["number"], b["target_wots_tx_count"], b["non_cellbase_tx_count"], b["sum_non_cellbase_cycles"], b["molecule_block_bytes"], b["proposals_count"], b["uncles_count"]
            );
        }
    }

    json!({
        "label": label,
        "submitted": txs.len(),
        "pool_wait_ms": pool_wait_ms as u64,
        "mining_ms": mine_ms as u64,
        "pool_info_at_submission": pool_info,
        "max_target_wots_txs_in_one_block": max_target_in_one_block,
        "max_total_non_cellbase_txs_in_one_block": max_total_non_cellbase,
        "expected_max_from_math": expected_max_per_block,
        "blocks_with_wots": blocks.iter().filter(|b| b["target_wots_tx_count"].as_u64().unwrap() > 0).cloned().collect::<Vec<_>>(),
    })
}

enum OutMeta {
    Vault {
        out_idx: usize,
        variant: String,
        #[allow(dead_code)]
    lock_args: Vec<u8>,
        script: Script,
        sk: Vec<u8>,
        pk: Vec<u8>,
        r: Vec<u8>,
        cap: u64,
    },
    Sponsor {
        out_idx: usize,
        cap: u64,
    },
}

struct FundingBatch {
    tx: TransactionView,
    metas: Vec<OutMeta>,
}

fn sum_tpl_exceeded(entries: &[Value], entry_cycles: &dyn Fn(&Value) -> u64, max_block_cycles: u64) -> bool {
    let mut sum = 0u64;
    for e in entries {
        sum += entry_cycles(e);
    }
    sum > max_block_cycles
}

fn main() {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let ckb_bin = std::env::var("CKB_BIN").unwrap_or_else(|_| {
        if let Ok(out) = Command::new("which").arg("ckb").output()
            && out.status.success()
        {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() { return p; }
        }
        "/tmp/ckb-v0.210.0/ckb_v0.210.0_aarch64-apple-darwin-portable/ckb".to_string()
    });
    let rpc_port: u16 = std::env::var("BENCH_RPC_PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(19414);
    let p2p_port: u16 = std::env::var("BENCH_P2P_PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(19415);
    let v2_elf_path = if workspace.join("build/release-nodebug/wots-c-lock").exists() {
        workspace.join("build/release-nodebug/wots-c-lock")
    } else {
        workspace.join("build/release/wots-c-lock")
    };
    let v1_elf_path = if workspace.join("build/release-nodebug/wots-plus-lock").exists() {
        workspace.join("build/release-nodebug/wots-plus-lock")
    } else {
        workspace.join("build/release/wots-plus-lock")
    };
    let v2_elf = fs::read(&v2_elf_path).unwrap();
    let v1_elf = fs::read(&v1_elf_path).unwrap();
    println!(
        "Using v2 ELF: {} ({} B), v1 ELF: {} ({} B)",
        v2_elf_path.display(),
        v2_elf.len(),
        v1_elf_path.display(),
        v1_elf.len()
    );

    let node_dir = PathBuf::from(format!("/tmp/woov-node-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&node_dir);
    fs::create_dir_all(&node_dir).unwrap();

    let status = Command::new(&ckb_bin)
        .args([
            "init",
            "-C",
            node_dir.to_str().unwrap(),
            "--chain",
            "dev",
            "--rpc-port",
            &rpc_port.to_string(),
            "--p2p-port",
            &p2p_port.to_string(),
            "--ba-arg",
            "0x470dcdc5e44064909650113a274b3b36aecb6dc7",
            "--log-to",
            "file",
        ])
        .status()
        .expect("run ckb init");
    assert!(status.success());

    let ckb_toml_path = node_dir.join("ckb.toml");
    let mut ckb_toml = fs::read_to_string(&ckb_toml_path).unwrap();
    ckb_toml = ckb_toml.replace("\"Terminal\"]", "\"Terminal\", \"IntegrationTest\"]");
    fs::write(&ckb_toml_path, &ckb_toml).unwrap();

    // Patch specs/dev.toml to exact Mainnet / Pudge Testnet block limits (keep default proposal window).
    let spec_path = node_dir.join("specs/dev.toml");
    let spec_text = fs::read_to_string(&spec_path).unwrap();
    let mut faucet_priv_hex = None;
    for line in spec_text.lines() {
        if let Some(k) = line
            .trim()
            .strip_prefix("# issue for random generated private key:")
        {
            faucet_priv_hex = Some(k.trim().to_string());
            break;
        }
    }
    let faucet_priv_hex = faucet_priv_hex.expect("genesis faucet private key comment in dev.toml");
    let faucet_priv = Privkey::from_slice(&hex_bytes(&faucet_priv_hex));
    let pk_bytes = faucet_priv.pubkey().unwrap().serialize();
    let faucet_blake160 = ckb_hash::blake2b_256(&pk_bytes)[..20].to_vec();
    let faucet_args = hex0x(&faucet_blake160);

    let patched_spec = spec_text.replace(
        "max_block_cycles = 10_000_000_000",
        "max_block_cycles = 3_500_000_000\nmax_block_bytes = 597_000",
    );
    fs::write(&spec_path, &patched_spec).unwrap();

    let log_file = fs::File::create(node_dir.join("run.log")).unwrap();
    let log_err = log_file.try_clone().unwrap();
    let child = Command::new(&ckb_bin)
        .args(["run", "-C", node_dir.to_str().unwrap()])
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .expect("start ckb run");
    let mut _guard = NodeGuard {
        child,
        dir: node_dir.clone(),
    };

    let url = format!("http://127.0.0.1:{rpc_port}");
    let start = Instant::now();
    loop {
        let r = rpc(&url, "get_consensus", json!([]));
        if r.get("result").is_some() && !r["result"].is_null() {
            break;
        }
        if start.elapsed() > Duration::from_secs(40) {
            panic!(
                "node RPC did not become ready; log:\n{}",
                fs::read_to_string(node_dir.join("run.log")).unwrap()
            );
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    let consensus = rpc_result(&url, "get_consensus", json!([])).unwrap();
    let max_block_cycles = hex_u64(consensus["max_block_cycles"].as_str().unwrap());
    let max_block_bytes = hex_u64(consensus["max_block_bytes"].as_str().unwrap());
    println!(
        "Node consensus verified via RPC: max_block_cycles={max_block_cycles}, max_block_bytes={max_block_bytes}, proposal_window={}",
        consensus["tx_proposal_window"]
    );
    assert_eq!(max_block_cycles, 3_500_000_000);
    assert_eq!(max_block_bytes, 597_000);

    let pool_info = rpc_result(&url, "tx_pool_info", json!([])).unwrap();
    println!(
        "Node tx_pool_info: min_fee_rate={}, tx_size_limit={}, max_tx_pool_size={}",
        pool_info["min_fee_rate"], pool_info["tx_size_limit"], pool_info["max_tx_pool_size"]
    );

    // Genesis block info for secp256k1 depGroup and faucet cell.
    let genesis = rpc_result(&url, "get_block_by_number", json!(["0x0"])).unwrap();
    let g_txs = genesis["transactions"].as_array().unwrap();
    let dep_group_tx_hash = g_txs[1]["hash"].as_str().unwrap().to_string();
    let secp_dep_group_dep = CellDep::new_builder()
        .out_point(OutPoint::new(
            Byte32::from_slice(&hex_bytes(&dep_group_tx_hash)).unwrap(),
            0,
        ))
        .dep_type(Into::<Byte>::into(DepType::DepGroup))
        .build();

    let g_cb = &g_txs[0];
    let g_cb_hash = Byte32::from_slice(&hex_bytes(g_cb["hash"].as_str().unwrap())).unwrap();
    let mut faucet_outpoint = None;
    let mut faucet_cap = 0u64;
    for (idx, out) in g_cb["outputs"].as_array().unwrap().iter().enumerate() {
        if out["lock"]["args"].as_str() == Some(faucet_args.as_str()) {
            faucet_outpoint = Some(OutPoint::new(g_cb_hash, idx as u32));
            faucet_cap = hex_u64(out["capacity"].as_str().unwrap());
            break;
        }
    }
    let current_faucet_op = faucet_outpoint.expect("faucet cell in genesis cellbase outputs");
    let current_faucet_cap = faucet_cap;

    let secp_code_hash =
        Byte32::from_slice(&hex_bytes("0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8")).unwrap();
    let faucet_lock = Script::new_builder()
        .code_hash(secp_code_hash)
        .hash_type(Into::<Byte>::into(ScriptHashType::Type))
        .args(Bytes::from(faucet_blake160.to_vec()).pack())
        .build();

    let mine_until = |tx_hashes: &[String], label: &str| -> Vec<Value> {
        let want: HashSet<String> = tx_hashes.iter().map(|s| s.to_lowercase()).collect();
        let mut committed: HashSet<String> = HashSet::new();
        let mut blocks = Vec::new();
        let mut next_num = tip_number(&url) + 1;
        for _ in 0..80 {
            if committed.len() == want.len() {
                break;
            }
            rpc_result(&url, "generate_block", json!([])).expect("generate_block");
            let cur_tip = tip_number(&url);
            for num in next_num..=cur_tip {
                let num_hex = format!("0x{num:x}");
                let blk = rpc_result(&url, "get_block_by_number", json!([num_hex, "0x2", false])).unwrap();
                for tx in blk["transactions"].as_array().unwrap() {
                    if let Some(h) = tx["hash"].as_str()
                        && want.contains(&h.to_lowercase())
                    {
                        committed.insert(h.to_lowercase());
                    }
                }
                blocks.push(blk);
            }
            next_num = cur_tip + 1;
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            committed.len(),
            want.len(),
            "{label}: timed out waiting for commit ({}/{} committed)",
            committed.len(),
            want.len()
        );
        blocks
    };

    // Step 0: Create an `always_success` code cell (used as `type_` script host so vault locks use `hash_type: "type"` + VM v2),
    // and split faucet into 90 medium secp cells (each 200,000 CKB).
    let as_bin: Bytes = ckb_testtool::builtin::ALWAYS_SUCCESS.clone();
    let as_data_hash = CellOutput::calc_data_hash(&as_bin);
    let v2_occ = (v2_elf.len() as u64 + 10_000) * 100_000_000u64;
    let v1_occ = (v1_elf.len() as u64 + 10_000) * 100_000_000u64;

    let n_medium = 90;
    let medium_cap = 200_000u64 * 100_000_000u64; // 200,000 CKB
    let mut split_outputs = vec![
        CellOutput::new_builder().capacity(10_000_000_000u64 * 10).lock(faucet_lock.clone()).build(),
    ];
    // Give always_success cell generous capacity >= occupied (ALWAYS_SUCCESS is ~40B):
    let as_cell_cap = (as_bin.len() as u64 + 10_000) * 100_000_000u64;
    split_outputs[0] = CellOutput::new_builder().capacity(as_cell_cap).lock(faucet_lock.clone()).build();
    for _ in 0..n_medium {
        split_outputs.push(
            CellOutput::new_builder()
                .capacity(medium_cap)
                .lock(faucet_lock.clone())
                .build(),
        );
    }
    let sum_out: u64 = split_outputs.iter().map(|o| Unpack::<u64>::unpack(&o.capacity())).sum();
    let split_fee = 200_000u64;
    split_outputs.push(
        CellOutput::new_builder()
            .capacity(current_faucet_cap - sum_out - split_fee)
            .lock(faucet_lock.clone())
            .build(),
    );
    let split_tx = TransactionBuilder::default()
        .cell_dep(secp_dep_group_dep.clone())
        .input(CellInput::new_builder().previous_output(current_faucet_op.clone()).build())
        .outputs(split_outputs)
        .outputs_data({
            let mut ds = vec![as_bin.clone().pack()];
            for _ in 0..(n_medium + 1) {
                ds.push(Bytes::new().pack());
            }
            ds
        })
        .witness(witness_args_with_lock(vec![0u8; 65]).pack())
        .build();
    let sw = sign_secp_witness(&split_tx, 0, 1, &faucet_priv);
    let split_signed = set_witness_at(&split_tx, 0, sw);
    send_tx(&url, &split_signed).expect("send split tx");
    let split_hash = tx_hash_str(&split_signed);
    mine_until(&[split_hash], "split tx");

    let as_code_op = OutPoint::new(split_signed.hash(), 0);
    let as_code_dep = CellDep::new_builder().out_point(as_code_op.clone()).dep_type(Into::<Byte>::into(DepType::Code)).build();

    // Step 1: Deploy WOTS-C & WOTS+ code cells with a unique `type_` script, so `code_hash` = type_script hash, `hash_type` = Type (VM v2).
    let ts_v2 = Script::new_builder()
        .code_hash(as_data_hash.clone())
        .hash_type(Into::<Byte>::into(ScriptHashType::Data))
        .args(Bytes::from(sha256_32("wots-c-type-id", 1).to_vec()).pack())
        .build();
    let ts_v1 = Script::new_builder()
        .code_hash(as_data_hash)
        .hash_type(Into::<Byte>::into(ScriptHashType::Data))
        .args(Bytes::from(sha256_32("wots-plus-type-id", 1).to_vec()).pack())
        .build();

    let mut deploy_outputs = vec![
        CellOutput::new_builder().capacity(v2_occ).lock(faucet_lock.clone()).type_(Some(ts_v2.clone()).pack()).build(),
        CellOutput::new_builder().capacity(v1_occ).lock(faucet_lock.clone()).type_(Some(ts_v1.clone()).pack()).build(),
    ];
    let dep_in_cap = medium_cap;
    let dep_sum: u64 = deploy_outputs.iter().map(|o| Unpack::<u64>::unpack(&o.capacity())).sum();
    deploy_outputs.push(CellOutput::new_builder().capacity(dep_in_cap - dep_sum - 600_000u64).lock(faucet_lock.clone()).build());
    let deploy_tx = TransactionBuilder::default()
        .cell_deps(vec![secp_dep_group_dep.clone(), as_code_dep])
        .input(CellInput::new_builder().previous_output(OutPoint::new(split_signed.hash(), 1)).build())
        .outputs(deploy_outputs)
        .outputs_data(vec![Bytes::from(v2_elf.clone()).pack(), Bytes::from(v1_elf.clone()).pack(), Bytes::new().pack()])
        .witness(witness_args_with_lock(vec![0u8; 65]).pack())
        .build();
    let dsw = sign_secp_witness(&deploy_tx, 0, 1, &faucet_priv);
    let deploy_signed = set_witness_at(&deploy_tx, 0, dsw);
    send_tx(&url, &deploy_signed).expect("send deploy tx");
    mine_until(&[tx_hash_str(&deploy_signed)], "deploy tx");

    let deploy_op_v2 = OutPoint::new(deploy_signed.hash(), 0);
    let deploy_op_v1 = OutPoint::new(deploy_signed.hash(), 1);
    for (op, bin, label) in [
        (deploy_op_v2.clone(), v2_elf.clone(), "v2"),
        (deploy_op_v1.clone(), v1_elf.clone(), "v1"),
    ] {
        let live = rpc_result(&url, "get_live_cell", json!([outpoint_json(&op), true])).unwrap();
        let content = live["cell"]["data"]["content"].as_str().unwrap();
        assert_eq!(hex_bytes(content), bin, "{label} on-chain code bytes mismatch");
        assert!(live["cell"]["output"]["type"].is_object(), "{label} code cell must have type_ script for hashType=type");
    }
    let v2_lock_code_hash = ts_v2.calc_script_hash();
    let v1_lock_code_hash = ts_v1.calc_script_hash();
    println!("Both contracts deployed with hashType=type (VM v2) & verified live: v2 type hash {}, v1 type hash {}", hex0x(v2_lock_code_hash.as_slice()), hex0x(v1_lock_code_hash.as_slice()));

    // Medium cells start at split output index 1; index 1 was spent by deploy_tx, so available are 2..=90 (89 cells).
    let medium_ops: Vec<OutPoint> = (0..n_medium)
        .map(|i| OutPoint::new(split_signed.hash(), (1 + i) as u32))
        .collect(); // medium_ops[0] is index 1 (spent by deploy) -> skip index 0 in all uses below!

    // Build funding batches:
    // - 20 rounds of 60 WOTS-C vaults = 1,200 v2 vaults
    // - 8 rounds of 60 WOTS+ vaults = 480 v1 vaults
    // - 12 rounds of 60 secp sponsor cells = 720 sponsor cells
    let vault_cap = 100u64 * 100_000_000u64; // 100 CKB
    let mut batches: Vec<FundingBatch> = Vec::new();
    let mut seq_c = 1000u64;
    let mut seq_p = 900_000u64;
    let total_rounds = 20 + 8 + 12;
    for round in 0..total_rounds {
        let m_op = medium_ops[1 + round].clone();
        let kind = if round < 20 {
            "wots-c"
        } else if round < 28 {
            "wots-plus"
        } else {
            "sponsor"
        };
        let n_out = 60usize;
        let mut outputs: Vec<CellOutput> = Vec::new();
        let mut metas = Vec::new();
        for _ in 0..n_out {
            let out_idx = outputs.len();
            if kind == "sponsor" {
                let cap = 2_000u64 * 100_000_000u64; // 2,000 CKB sponsor cell
                outputs.push(
                    CellOutput::new_builder()
                        .capacity(cap)
                        .lock(faucet_lock.clone())
                        .build(),
                );
                metas.push(OutMeta::Sponsor { out_idx, cap });
            } else {
                let (sk, pk, r, la) = match kind {
                    "wots-c" => {
                        let s = seq_c;
                        seq_c += 1;
                        make_vault_seed(kind, s)
                    }
                    _ => {
                        let s = seq_p;
                        seq_p += 1;
                        make_vault_seed(kind, s)
                    }
                };
                let code_hash = if kind == "wots-c" {
                    v2_lock_code_hash.clone()
                } else {
                    v1_lock_code_hash.clone()
                };
                let lscript = make_vault_script(code_hash, &la);
                outputs.push(
                    CellOutput::new_builder()
                        .capacity(vault_cap)
                        .lock(lscript.clone())
                        .build(),
                );
                metas.push(OutMeta::Vault {
                    out_idx,
                    variant: kind.to_string(),
                    lock_args: la,
                    script: lscript,
                    sk,
                    pk,
                    r,
                    cap: vault_cap,
                });
            }
        }
        let out_total: u64 = outputs.iter().map(|o| Unpack::<u64>::unpack(&o.capacity())).sum();
        let tx_fee = 30_000u64;
        outputs.push(
            CellOutput::new_builder()
                .capacity(medium_cap - out_total - tx_fee)
                .lock(faucet_lock.clone())
                .build(),
        );
        let tx = TransactionBuilder::default()
            .cell_dep(secp_dep_group_dep.clone())
            .input(CellInput::new_builder().previous_output(m_op).build())
            .outputs(outputs)
            .outputs_data((0..(n_out + 1)).map(|_| Bytes::new().pack()).collect::<Vec<_>>())
            .witness(witness_args_with_lock(vec![0u8; 65]).pack())
            .build();
        let sw = sign_secp_witness(&tx, 0, 1, &faucet_priv);
        batches.push(FundingBatch {
            tx: set_witness_at(&tx, 0, sw),
            metas,
        });
    }

    println!("Funding {} batches of vault & sponsor cells...", batches.len());
    let mut vaults_c: Vec<Vault> = Vec::new();
    let mut vaults_plus: Vec<Vault> = Vec::new();
    let mut sponsor_cells: Vec<(OutPoint, u64)> = Vec::new();

    for group in batches.chunks(8) {
        let mut hashes = Vec::new();
        for b in group {
            let h = send_tx(&url, &b.tx).expect("send funding batch tx");
            hashes.push(h);
        }
        mine_until(&hashes, "funding batch group");
        for b in group {
            let th = b.tx.hash();
            for m in &b.metas {
                match m {
                    OutMeta::Vault {
                        out_idx,
                        variant,
                        lock_args,
                        script,
                        sk,
                        pk,
                        r,
                        cap,
                    } => {
                        let v = Vault {
                            variant: variant.clone(),
                            lock_args: lock_args.clone(),
                            lock_script: script.clone(),
                            out_point: OutPoint::new(th.clone(), *out_idx as u32),
                            capacity: *cap,
                            sk: sk.clone(),
                            pk: pk.clone(),
                            r: r.clone(),
                        };
                        if variant == "wots-c" {
                            vaults_c.push(v);
                        } else {
                            vaults_plus.push(v);
                        }
                    }
                    OutMeta::Sponsor { out_idx, cap } => {
                        sponsor_cells.push((OutPoint::new(th.clone(), *out_idx as u32), *cap));
                    }
                }
            }
        }
    }
    println!(
        "Funded: {} v2 vaults, {} v1 vaults, {} sponsor cells",
        vaults_c.len(),
        vaults_plus.len(),
        sponsor_cells.len()
    );

    let v2_code_dep = CellDep::new_builder()
        .out_point(deploy_op_v2.clone())
        .dep_type(Into::<Byte>::into(DepType::Code))
        .build();
    let v1_code_dep = CellDep::new_builder()
        .out_point(deploy_op_v1.clone())
        .dep_type(Into::<Byte>::into(DepType::Code))
        .build();

    let mut report = json!({
        "node_binary": Command::new(&ckb_bin).arg("--version").output().unwrap().stdout,
        "ckb_bin": ckb_bin,
        "consensus": {
            "max_block_cycles": max_block_cycles,
            "max_block_bytes": max_block_bytes,
        },
        "mempool_limits": pool_info,
        "v2_elf_bytes": v2_elf.len(),
        "v1_elf_bytes": v1_elf.len(),
    });
    report["node_version_string"] = json!(String::from_utf8_lossy(&report["node_binary"].as_array().unwrap().iter().filter_map(|v| v.as_u64()).map(|b| b as u8).collect::<Vec<_>>()).to_string());
    report.as_object_mut().unwrap().remove("node_binary");

    // --- Test 0: synchronous fee-rate check on Partial sponsored default Low fee = 2,000 shannons ---
    {
        // v1 Partial with 2,000 shannons (size ~2,750B -> fee rate ~727 < 1,000 min_fee_rate)
        let v1_test = &vaults_plus[0];
        let (v1_part_tx, v1_sib, _v1_fee) = build_vault_partial_sponsored(
            v1_test,
            &v1_code_dep,
            &faucet_lock,
            &sponsor_cells[0].0,
            sponsor_cells[0].1,
            &faucet_lock,
            &faucet_priv,
            &secp_dep_group_dep,
            2_000,
        );
        let v1_accept = rpc_result(&url, "test_tx_pool_accept", json!([tx_to_json(&v1_part_tx), "passthrough"]));

        let v2_test = &vaults_c[0];
        let (v2_part_tx, v2_sib, _v2_fee) = build_vault_partial_sponsored(
            v2_test,
            &v2_code_dep,
            &faucet_lock,
            &sponsor_cells[1].0,
            sponsor_cells[1].1,
            &faucet_lock,
            &faucet_priv,
            &secp_dep_group_dep,
            2_000,
        );
        let v2_accept = rpc_result(&url, "test_tx_pool_accept", json!([tx_to_json(&v2_part_tx), "passthrough"]));

        println!("\n[Fee rate check via real node `test_tx_pool_accept`]");
        println!("  v2 Partial 1-in (size_in_block={v2_sib}B, fee=2000sh -> rate {:.0} sh/KB): {:?}", 2000.0 * 1000.0 / v2_sib as f64, v2_accept.as_ref().map(|v| json!({"fee": v["fee"], "cycles": v["cycles"], "size": v["size"]})).map_err(|e| e.clone()));
        println!("  v1 Partial 1-in (size_in_block={v1_sib}B, fee=2000sh -> rate {:.0} sh/KB): {:?}", 2000.0 * 1000.0 / v1_sib as f64, v1_accept);

        report["partial_default_low_fee_accept_check"] = json!({
            "v2": {
                "size_in_block": v2_sib,
                "fee_shannons": 2_000,
                "fee_rate_shannons_per_kb": 2000.0 * 1000.0 / v2_sib as f64,
                "accepted": v2_accept.is_ok(),
                "result_or_err": v2_accept.map(|v| json!({"fee": v["fee"], "cycles": v["cycles"], "size": v["size"]})),
            },
            "v1": {
                "size_in_block": v1_sib,
                "fee_shannons": 2_000,
                "fee_rate_shannons_per_kb": 2000.0 * 1000.0 / v1_sib as f64,
                "accepted": v1_accept.is_ok(),
                "result_or_err": v1_accept.map(|v| json!({"fee": v["fee"], "cycles": v["cycles"], "size": v["size"]})),
            },
        });
    }

    // --- Test 1: v2 All self-paid (app default) — real BlockAssembler natural packing ---
    // Use 900 distinct v2 vaults (far above single-block capacity of ~357) so BlockAssembler hits the cap.
    let v2_all_txs: Vec<TransactionView> = vaults_c[..900]
        .iter()
        .map(|v| build_vault_all_sweep(v, &v2_code_dep, &faucet_lock).0)
        .collect();
    report["v2_all_natural_block_assembler"] = run_mining_test(
        &url,
        "v2_All_self_paid_production",
        &v2_all_txs,
        (max_block_cycles as f64 / 9_793_226.0).floor() as usize,
    );

    // Remaining v2 vaults: 1200 - 900 = 300 (plus v1 vaults 480 -> plenty).
    // --- Test 2: v2 Partial sponsored (fee = 50,000 shannons Std, meets min_fee_rate easily) ---
    // Fund extra v2 vaults? We have 300 left unused; for Partial block cap ~305, fund 500 more v2 vaults quickly OR use remaining 300 + more.
    // Let's fund 700 additional fresh v2 vaults and 400 sponsor cells in one extra funding pass so Partial & v1 tests are never starved.
    let _extra_vaults_c = 750usize;
    let mut extra_vaults_c_list = Vec::new();
    let mut extra_sponsor_cells = Vec::new();
    // We still have medium_ops[40..90] unused (50 medium cells!). Use 20 of them:
    // 13 rounds * 60 v2 vaults = 780 v2 vaults; 8 rounds * 60 sponsor cells = 480 sponsor cells -> 21 medium cells total (indices 40..61).
    let mut extra_batches = Vec::new();
    let mut seq_c_extra = 500_000u64;
    for r in 0..21usize {
        let m_op = medium_ops[41 + r].clone();
        let is_vault = r < 13;
        let mut outputs = Vec::new();
        let mut metas = Vec::new();
        for _ in 0..60 {
            let out_idx = outputs.len();
            if is_vault {
                let (sk, pk, rr, la) = make_vault_seed("wots-c", seq_c_extra);
                seq_c_extra += 1;
                let lscript = make_vault_script(v2_lock_code_hash.clone(), &la);
                outputs.push(CellOutput::new_builder().capacity(vault_cap).lock(lscript.clone()).build());
                metas.push(OutMeta::Vault {
                    out_idx,
                    variant: "wots-c".into(),
                    lock_args: la,
                    script: lscript,
                    sk,
                    pk,
                    r: rr,
                    cap: vault_cap,
                });
            } else {
                let cap = 2_000u64 * 100_000_000u64;
                outputs.push(CellOutput::new_builder().capacity(cap).lock(faucet_lock.clone()).build());
                metas.push(OutMeta::Sponsor { out_idx, cap });
            }
        }
        let out_total: u64 = outputs.iter().map(|o| Unpack::<u64>::unpack(&o.capacity())).sum();
        outputs.push(CellOutput::new_builder().capacity(medium_cap - out_total - 30_000).lock(faucet_lock.clone()).build());
        let tx = TransactionBuilder::default()
            .cell_dep(secp_dep_group_dep.clone())
            .input(CellInput::new_builder().previous_output(m_op).build())
            .outputs(outputs)
            .outputs_data((0..61).map(|_| Bytes::new().pack()).collect::<Vec<_>>())
            .witness(witness_args_with_lock(vec![0u8; 65]).pack())
            .build();
        let sw = sign_secp_witness(&tx, 0, 1, &faucet_priv);
        extra_batches.push(FundingBatch { tx: set_witness_at(&tx, 0, sw), metas });
    }
    for group in extra_batches.chunks(8) {
        let mut hashes = Vec::new();
        for b in group {
            hashes.push(send_tx(&url, &b.tx).unwrap());
        }
        mine_until(&hashes, "extra funding group");
        for b in group {
            let th = b.tx.hash();
            for m in &b.metas {
                match m {
                    OutMeta::Vault { out_idx, variant, lock_args, script, sk, pk, r, cap } => {
                        extra_vaults_c_list.push(Vault {
                            variant: variant.clone(),
                            lock_args: lock_args.clone(),
                            lock_script: script.clone(),
                            out_point: OutPoint::new(th.clone(), *out_idx as u32),
                            capacity: *cap,
                            sk: sk.clone(),
                            pk: pk.clone(),
                            r: r.clone(),
                        });
                    }
                    OutMeta::Sponsor { out_idx, cap } => {
                        extra_sponsor_cells.push((OutPoint::new(th.clone(), *out_idx as u32), *cap));
                    }
                }
            }
        }
    }
    println!("Extra funding complete: +{} v2 vaults, +{} sponsor cells", extra_vaults_c_list.len(), extra_sponsor_cells.len());

    // Partial sponsored block capacity (fee = 2,000 shannons default low — verified accepted for v2!)
    let part_count = 480usize;
    let mut v2_part_txs = Vec::new();
    let part_start = Instant::now();
    for i in 0..part_count {
        let (tx, _, _) = build_vault_partial_sponsored(
            &extra_vaults_c_list[i],
            &v2_code_dep,
            &faucet_lock,
            &extra_sponsor_cells[i].0,
            extra_sponsor_cells[i].1,
            &faucet_lock,
            &faucet_priv,
            &secp_dep_group_dep,
            2_000, // app default Low fee
        );
        v2_part_txs.push(tx);
    }
    println!("Built {} Partial txs in {}ms (local sign only)", part_count, part_start.elapsed().as_millis());
    report["v2_partial_sponsored_natural_block_assembler"] = run_mining_test(
        &url,
        "v2_Partial_sponsored_low_fee_2000sh_production",
        &v2_part_txs,
        (max_block_cycles as f64 / 11_467_838.0).floor() as usize,
    );

    // --- Test 3: v1 All self-paid — real BlockAssembler natural packing ---
    // Remaining vaults_plus: 480 total, used 0 in Test 0 (test_tx_pool_accept does NOT insert!).
    // Use 450 v1 vaults for block packing (expected ~220–240 per block).
    let v1_all_txs: Vec<TransactionView> = vaults_plus[..450]
        .iter()
        .map(|v| build_vault_all_sweep(v, &v1_code_dep, &faucet_lock).0)
        .collect();
    report["v1_all_natural_block_assembler"] = run_mining_test(
        &url,
        "v1_All_self_paid_production",
        &v1_all_txs,
        230,
    );

    // --- Test 4: Direct consensus boundary check on block cycles limit ---
    // Build fresh WOTS-C vault sweep batch (remaining extra v2 vaults: 780 - 500 = 280 unused, plus fund 150 more via remaining medium cells).
    // We want > 360 fresh proposed txs in mempool so we can test N=357 (pass) vs N=358 (exceeds 3.5B cycles -> reject).
    let mut fresh_vaults = Vec::new();
    let mut fb = Vec::new();
    for r in 0..5usize {
        let m_op = medium_ops[70 + r].clone(); // indices 70..75 unused
        let mut outputs = Vec::new();
        let mut metas = Vec::new();
        for _ in 0..80 {
            let out_idx = outputs.len();
            let (sk, pk, rr, la) = make_vault_seed("wots-c", 700_000 + (r * 80 + out_idx) as u64);
            let lscript = make_vault_script(v2_lock_code_hash.clone(), &la);
            outputs.push(CellOutput::new_builder().capacity(vault_cap).lock(lscript.clone()).build());
            metas.push(OutMeta::Vault { out_idx, variant: "wots-c".into(), lock_args: la, script: lscript, sk, pk, r: rr, cap: vault_cap });
        }
        let out_total: u64 = outputs.iter().map(|o| Unpack::<u64>::unpack(&o.capacity())).sum();
        outputs.push(CellOutput::new_builder().capacity(medium_cap - out_total - 30_000).lock(faucet_lock.clone()).build());
        let tx = TransactionBuilder::default()
            .cell_dep(secp_dep_group_dep.clone())
            .input(CellInput::new_builder().previous_output(m_op).build())
            .outputs(outputs)
            .outputs_data((0..81).map(|_| Bytes::new().pack()).collect::<Vec<_>>())
            .witness(witness_args_with_lock(vec![0u8; 65]).pack())
            .build();
        let sw = sign_secp_witness(&tx, 0, 1, &faucet_priv);
        fb.push(FundingBatch { tx: set_witness_at(&tx, 0, sw), metas });
    }
    let hashes: Vec<String> = fb.iter().map(|b| send_tx(&url, &b.tx).unwrap()).collect();
    mine_until(&hashes, "boundary funding");
    for b in &fb {
        let th = b.tx.hash();
        for m in &b.metas {
            if let OutMeta::Vault { out_idx, variant, lock_args, script, sk, pk, r, cap } = m {
                fresh_vaults.push(Vault {
                    variant: variant.clone(),
                    lock_args: lock_args.clone(),
                    lock_script: script.clone(),
                    out_point: OutPoint::new(th.clone(), *out_idx as u32),
                    capacity: *cap,
                    sk: sk.clone(),
                    pk: pk.clone(),
                    r: r.clone(),
                });
            }
        }
    }
    // Build 400 fresh All sweep txs (each independent vault), submit to mempool, and advance proposal window.
    let fresh_sweeps: Vec<TransactionView> = fresh_vaults
        .iter()
        .map(|v| build_vault_all_sweep(v, &v2_code_dep, &faucet_lock).0)
        .collect();
    for t in &fresh_sweeps {
        send_tx(&url, t).unwrap();
    }
    // 1) Propose block at height h_p (proposes all 400 fresh txs).
    rpc_result(&url, "generate_block", json!([])).unwrap();
    let hp = tip_number(&url);
    let hp_blk = rpc_result(&url, "get_block_by_number", json!([format!("0x{hp:x}"), "0x2", false])).unwrap();
    println!(
        "\n[Boundary test] proposal block h_p={hp} proposals_count={}",
        hp_blk["proposals"].as_array().unwrap().len()
    );
    // 2) Mine 1 block to reach h_p+1 (w_close=2 so still cannot commit at h_p+1 -> all 400 stay uncommitted).
    rpc_result(&url, "generate_block", json!([])).unwrap();
    let tip_now = tip_number(&url);
    // Verify all 400 are still uncommitted:
    let mut still_uncommitted = 0usize;
    for t in &fresh_sweeps {
        let tr = rpc_result(&url, "get_transaction", json!([tx_hash_str(t)])).unwrap();
        let st = tr["tx_status"]["status"].as_str().unwrap_or("").to_string();
        if st != "committed" {
            still_uncommitted += 1;
        }
    }
    println!("  tip now = {tip_now} (expected next block height {}), fresh txs still uncommitted = {}/400", tip_now + 1, still_uncommitted);

    let tpl = rpc_result(&url, "get_block_template", json!([])).unwrap();
    let tpl_txs = tpl["transactions"].as_array().unwrap();
    println!(
        "  get_block_template at next height {}: transactions len = {} (bytes_limit={}, cycles_limit={})",
        tip_now + 1,
        tpl_txs.len(),
        tpl["bytes_limit"],
        tpl["cycles_limit"]
    );
    if let Some(first) = tpl_txs.first() {
        let s = serde_json::to_string(first).unwrap();
        println!("  template.transactions[0] sample: {}...", &s[..s.len().min(220)]);
    }

    let entry_cycles = |entry: &Value| -> u64 {
        if let Some(cs) = entry["cycles"].as_str() {
            return hex_u64(cs);
        }
        let r = rpc_result(&url, "test_tx_pool_accept", json!([entry["data"], "passthrough"])).unwrap();
        hex_u64(r["cycles"].as_str().unwrap())
    };

    // Pick maximal prefix k of template transactions that fits within max_block_cycles, and append 1 extra proposed WOTS tx.
    let tpl_cycles: Vec<u64> = tpl_txs.iter().map(&entry_cycles).collect();
    println!("  template txs sum of cycles (prefix {}): {}", tpl_cycles.len(), tpl_cycles.iter().sum::<u64>());

    // Find 1 extra fresh tx that is NOT in template.transactions (still proposed & uncommitted).
    let tpl_hash_set: HashSet<String> = tpl_txs.iter().map(|e| e["hash"].as_str().unwrap().to_lowercase()).collect();
    let mut extra_entry: Option<Value> = None;
    for t in &fresh_sweeps {
        let h = tx_hash_str(t);
        if !tpl_hash_set.contains(&h.to_lowercase()) {
            let cyc_str = format!("0x{:x}", 9_793_226u64); // exact metadata hint; node computes real cycles during block verify
            let mut obj = if let Some(sample) = tpl_txs.first() {
                sample.clone()
            } else {
                json!({"data": null, "hash": null, "cycles": null})
            };
            obj["data"] = tx_to_json(t);
            obj["hash"] = json!(h);
            obj["cycles"] = json!(cyc_str);
            extra_entry = Some(obj);
            break;
        }
    }
    let extra_entry = extra_entry.expect("expected at least 1 fresh proposed tx not in template.transactions");
    let extra_cyc = entry_cycles(&extra_entry);

    let sum_tpl: u64 = tpl_cycles.iter().sum();
    println!("  BlockAssembler template packed {} txs, sum_cycles = {} (limit {}); extra 1 tx cycles = {}", tpl_txs.len(), sum_tpl, max_block_cycles, extra_cyc);

    let mut set_pass = tpl_txs.clone();
    // Ensure sum_pass <= max_block_cycles (it should already hold for BlockAssembler output).
    while sum_tpl_exceeded(&set_pass, &entry_cycles, max_block_cycles) {
        set_pass.pop();
    }
    let sum_pass: u64 = set_pass.iter().map(&entry_cycles).sum();
    let mut set_fail = set_pass.clone();
    set_fail.push(extra_entry.clone());
    let sum_fail: u64 = set_fail.iter().map(&entry_cycles).sum();

    let mut tpl_pass = tpl.clone();
    tpl_pass["transactions"] = json!(set_pass);
    // Test N+1 FIRST while all input cells are still live on chain (rejection leaves chain unchanged),
    // then test N (accepted & committed, spending those inputs).
    let mut tpl_fail = tpl.clone();
    tpl_fail["transactions"] = json!(set_fail);
    let res_fail = rpc(&url, "generate_block_with_template", json!([tpl_fail]));

    let res_pass = rpc(&url, "generate_block_with_template", json!([tpl_pass]));

    println!(
        "  N = {} (sum_cycles={sum_pass}) generate_block_with_template result: {}",
        set_pass.len(),
        if res_pass.get("result").is_some() {
            format!("ACCEPTED block hash {}", res_pass["result"])
        } else {
            format!("ERROR: {}", res_pass["error"])
        }
    );
    println!(
        "  N+1 = {} (sum_cycles={sum_fail}) generate_block_with_template result: {}",
        set_fail.len(),
        if res_fail.get("result").is_some() {
            format!("ACCEPTED (UNEXPECTED!) block hash {}", res_fail["result"])
        } else {
            format!("REJECTED (expected): {}", res_fail["error"])
        }
    );

    let pass_block_info = if res_pass.get("result").is_some() {
        let tip = tip_number(&url);
        let (bs, _) = block_summary_by_number(&url, tip, &HashSet::new());
        println!("  Committed block summary: {}", bs);
        Some(bs)
    } else {
        None
    };

    let n_pass_len = set_pass.len();
    let n_fail_len = set_fail.len();

    report["consensus_boundary_block_test"] = json!({
        "n_max_txs_in_set": n_pass_len,
        "n_max_sum_cycles": sum_pass,
        "n_max_template_response": res_pass,
        "n_max_committed_block": pass_block_info,
        "n_plus_1_txs_in_set": n_fail_len,
        "n_plus_1_sum_cycles": sum_fail,
        "n_plus_1_template_response": res_fail,
    });

    let ws_build = workspace.join("build");
    std::fs::create_dir_all(&ws_build).ok();
    fs::write(ws_build.join("bench-node-e2e-results.json"), serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!("\nWrote real-node E2E results to {}", ws_build.join("bench-node-e2e-results.json").display());
    // _guard Drop kills node cleanly.
}
