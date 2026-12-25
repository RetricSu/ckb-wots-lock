//! Empirical block-capacity and cycles benchmark for WOOV one-off PQ sweep transactions.
//!
//! Reproduces the exact transaction shapes built by `apps/wots-vault/src/ckb.ts`:
//! - Self-paid `All` sweep (`prepareSweepTx` + `finalizeAndBroadcastSweep`): `WitnessArgs.lock` = 292 B
//!   (v2 WOTS+C) or 2,176 B (v1 WOTS+), implicit `All` mode (no `0x00` prefix), fee = 2,000 shannons/KB.
//! - Partial Sighash + BYO secp256k1 sponsor (`broadcastSponsoredPartialTx`): `WitnessArgs.lock` = 293 B
//!   (`0x01` prefix + 292 B sig), 1 WOTS group + 1 secp256k1 sponsor group, secp256k1 `depGroup` cell dep.
//!
//! Run:
//!   cargo test -p tests bench_block_capacity -- --ignored --nocapture

use ckb_chain_spec::consensus::ConsensusBuilder;
use ckb_crypto::secp::Privkey;
use ckb_system_scripts::BUNDLED_CELL;
use ckb_testtool::{
    ckb_types::{
        H256,
        bytes::Bytes,
        core::{
            Capacity, Cycle, DepType, HeaderBuilder, TransactionBuilder,
            TransactionView,
        },
        packed,
        packed::{
            Byte,
            Byte32, CellDep, CellInput, CellOutput, OutPoint, OutPointVec, Script, WitnessArgs,
            WitnessArgsReader,
        },
        prelude::*,
    },
    context::Context,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use wots_plus::{
    base_w_with_checksum, encode_witness_lock, keygen, sign,
    wots_c::{self},
};

const MAX_CYCLES: Cycle = 50_000_000;
const MSG_DOMAIN_TAG: &[u8; 16] = b"ckb-wots-msg----";
const MSG_DOMAIN_PARTIAL: &[u8; 16] = b"ckb-wots-part---";
const MODE_PARTIAL: u8 = 0x01;

// CKB Mainnet & Pudge Testnet consensus limits (verified via live `get_consensus` RPC).
const MAINNET_MAX_BLOCK_CYCLES: u64 = 3_500_000_000;
const MAINNET_MAX_BLOCK_BYTES: u64 = 597_000;

fn sha256_32(tag: &str, idx: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update(idx.to_le_bytes());
    h.finalize().into()
}

fn read_binary(candidates: &[&str]) -> Option<Vec<u8>> {
    for p in candidates {
        if let Ok(b) = std::fs::read(p) {
            return Some(b);
        }
    }
    None
}

fn deploy_elf(context: &mut Context, bytes: &[u8]) -> OutPoint {
    context.deploy_cell(Bytes::from(bytes.to_vec()))
}

fn compute_tx_message_all(
    context: &Context,
    tx: &TransactionView,
    group_indices: &[usize],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_TAG);
    hasher.update(tx.hash().as_slice());

    let inputs = tx.inputs();
    let input_count = inputs.len();
    for input in inputs {
        let (cell_output, cell_data) = context
            .get_cell(&input.previous_output())
            .expect("input cell must exist");
        hasher.update(cell_output.as_slice());
        hasher.update((cell_data.len() as u32).to_le_bytes());
        hasher.update(&cell_data);
    }

    let witnesses = tx.witnesses();
    let first_raw: Bytes = witnesses.get(group_indices[0]).unwrap().unpack();
    let first_reader = WitnessArgsReader::from_slice(&first_raw).expect("valid WitnessArgs");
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
    for idx in input_count..witnesses.len() {
        let w_bytes: Bytes = witnesses.get(idx).unwrap().unpack();
        hasher.update((w_bytes.len() as u32).to_le_bytes());
        hasher.update(&w_bytes);
    }
    hasher.finalize().into()
}

fn compute_tx_partial_message(
    context: &Context,
    tx: &TransactionView,
    group_indices: &[usize],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_PARTIAL);
    let inputs = tx.inputs();
    for &idx in group_indices {
        let inp = inputs.get(idx).expect("group input");
        hasher.update(inp.as_slice());
        let (cell_output, cell_data) = context
            .get_cell(&inp.previous_output())
            .expect("group input cell must exist");
        hasher.update(cell_output.as_slice());
        hasher.update((cell_data.len() as u32).to_le_bytes());
        hasher.update(&cell_data);
    }
    let out0 = tx.outputs().get(0).expect("Output[0]");
    let out0_data: Bytes = tx.outputs_data().get(0).expect("OutputData[0]").unpack();
    hasher.update(out0.as_slice());
    hasher.update((out0_data.len() as u32).to_le_bytes());
    hasher.update(&out0_data);

    let witnesses = tx.witnesses();
    let first_raw: Bytes = witnesses.get(group_indices[0]).unwrap().unpack();
    let first_reader = WitnessArgsReader::from_slice(&first_raw).expect("valid WitnessArgs");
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

fn set_witness_lock(tx: TransactionView, index: usize, lock_payload: Vec<u8>) -> TransactionView {
    let mut witnesses: Vec<packed::Bytes> = tx.witnesses().into_iter().collect();
    while witnesses.len() <= index {
        witnesses.push(Bytes::new().pack());
    }
    let updated = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(lock_payload)).pack())
        .build();
    witnesses[index] = updated.as_bytes().pack();
    tx.as_advanced_builder()
        .set_witnesses(witnesses)
        .build()
}

struct SecpEnv {
    script: Script,
    dep_group_dep: CellDep,
    privkey: Privkey,
}

fn setup_secp(context: &mut Context, seed_label: &str) -> SecpEnv {
    let sighash_bin = BUNDLED_CELL
        .get("specs/cells/secp256k1_blake160_sighash_all")
        .expect("bundled secp256k1 binary")
        .to_vec();
    let data_bin = BUNDLED_CELL
        .get("specs/cells/secp256k1_data")
        .expect("bundled secp256k1_data binary")
        .to_vec();

    let code_op = context.deploy_cell(Bytes::from(sighash_bin));
    let data_op = context.deploy_cell(Bytes::from(data_bin));

    // DepGroup cell containing OutPointVec [code_op, data_op], matching CCC `depType: "depGroup"`.
    let dep_group_data = OutPointVec::from(vec![code_op.clone(), data_op]).as_bytes();
    let dep_group_outpoint = context.create_cell(CellOutput::default(), dep_group_data);
    let dep_group_dep = CellDep::new_builder()
        .out_point(dep_group_outpoint)
        .dep_type(Into::<Byte>::into(DepType::DepGroup))
        .build();

    let privkey = Privkey::from_slice(&sha256_32(seed_label, 1));
    let args = secp_blake160(&privkey);
    let script = context
        .build_script(&code_op, Bytes::from(args.to_vec()))
        .unwrap();

    SecpEnv {
        script,
        dep_group_dep,
        privkey,
    }
}

fn secp_blake160(privkey: &Privkey) -> [u8; 20] {
    let pk = privkey.pubkey().unwrap().serialize();
    ckb_hash::blake2b_256(&pk)[..20].try_into().unwrap()
}

fn sign_secp_witness(tx: &TransactionView, index: usize, group_len: usize, key: &Privkey) -> Bytes {
    let tx_hash = tx.hash();
    let mut blake2b = ckb_hash::new_blake2b();
    let mut message = [0u8; 32];
    blake2b.update(&tx_hash.raw_data());
    let _ = index;
    let zero_lock_wa = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; 65]).pack()))
        .build();
    let bytes = zero_lock_wa.as_bytes();
    blake2b.update(&(bytes.len() as u64).to_le_bytes());
    blake2b.update(&bytes);
    for j in (index + 1)..(index + group_len) {
        let w: Bytes = tx.witnesses().get(j).unwrap().unpack();
        blake2b.update(&(w.len() as u64).to_le_bytes());
        blake2b.update(&w);
    }
    blake2b.finalize(&mut message);
    let h256 = H256::from(message);
    let sig = key.sign_recoverable(&h256).unwrap();
    WitnessArgs::new_builder()
        .lock(Some(Bytes::from(sig.serialize().to_vec())).pack())
        .build()
        .as_bytes()
}

fn summarize(values: &mut [u64]) -> (u64, u64, u64, u64, f64) {
    values.sort_unstable();
    let min = *values.first().unwrap();
    let max = *values.last().unwrap();
    let p50 = values[values.len() / 2];
    let p95 = values[values.len() * 95 / 100];
    let mean = values.iter().sum::<u64>() as f64 / values.len() as f64;
    (min, p50, p95, max, mean)
}

fn vault_lock_and_keys(
    context: &mut Context,
    code_op: &OutPoint,
    variant: &str,
    idx: u64,
) -> (Script, OutPoint, Vec<u8>, Vec<u8>, Vec<u8>) {
    let input_cap = 200_00000000u64; // 200 CKB per cell
    match variant {
        "wots-c" => {
            let sk_full = sha256_32("v2-sk", idx);
            let pk_full = sha256_32("v2-pk", idx);
            let sk: [u8; 16] = sk_full[..16].try_into().unwrap();
            let pk: [u8; 16] = pk_full[..16].try_into().unwrap();
            let r: [u8; 32] = sha256_32("v2-r", idx);
            let (_, lock_args) = wots_c::keygen(&sk, &pk);
            let script = context
                .build_script(code_op, Bytes::from(lock_args.to_vec()))
                .unwrap();
            let op = context.create_cell(
                CellOutput::new_builder()
                    .capacity(input_cap)
                    .lock(script.clone())
                    .build(),
                Bytes::new(),
            );
            (script, op, sk.to_vec(), pk.to_vec(), r.to_vec())
        }
        "wots-plus" => {
            let sk: [u8; 32] = sha256_32("v1-sk", idx);
            let pk: [u8; 32] = sha256_32("v1-pk", idx);
            let (_, lock_args) = keygen(&sk, &pk);
            let script = context
                .build_script(code_op, Bytes::from(lock_args.to_vec()))
                .unwrap();
            let op = context.create_cell(
                CellOutput::new_builder()
                    .capacity(input_cap)
                    .lock(script.clone())
                    .build(),
                Bytes::new(),
            );
            (script, op, sk.to_vec(), pk.to_vec(), Vec::new())
        }
        _ => panic!("bad variant"),
    }
}

struct UnsignedAllTx {
    tx: TransactionView,
    total_input: u64,
    n_inputs: usize,
    keys: (Vec<u8>, Vec<u8>, Vec<u8>),
}

fn build_unsigned_all_sweep(
    context: &mut Context,
    code_op: &OutPoint,
    variant: &str,
    n_inputs: usize,
    seed_offset: u64,
    dest_lock: &Script,
    extra_trailing_witness: Option<Vec<u8>>,
) -> UnsignedAllTx {
    let code_dep = CellDep::new_builder()
        .out_point(code_op.clone())
        .dep_type(Into::<Byte>::into(DepType::Code))
        .build();

    // App `liveCells` are ALL cells of ONE vault (`lock_args`) -> same lock script -> one script group.
    let (lock_script, _, sk, pk, r) = vault_lock_and_keys(context, code_op, variant, seed_offset);
    let input_cap = 200_00000000u64;
    let mut inputs = Vec::new();
    for _ in 0..n_inputs {
        let op = context.create_cell(
            CellOutput::new_builder()
                .capacity(input_cap)
                .lock(lock_script.clone())
                .build(),
            Bytes::new(),
        );
        inputs.push(CellInput::new_builder().previous_output(op).build());
    }
    let total_input = input_cap * n_inputs as u64;
    let keys = (sk, pk, r);

    let base_raw_len = match variant {
        "wots-c" => 292,
        _ => 2176,
    };
    let placeholder_wa = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; base_raw_len]).pack()))
        .build();

    let mut witnesses: Vec<packed::Bytes> = vec![placeholder_wa.as_bytes().pack()];
    for _ in 1..n_inputs {
        witnesses.push(Bytes::new().pack()); // ckb.ts uses "0x" for non-first group witnesses
    }
    if let Some(tw) = extra_trailing_witness {
        witnesses.push(Bytes::from(tw).pack());
    }

    let placeholder_out = CellOutput::new_builder()
        .capacity(total_input)
        .lock(dest_lock.clone())
        .build();

    let placeholder_tx = TransactionBuilder::default()
        .cell_dep(code_dep)
        .inputs(inputs)
        .outputs(vec![placeholder_out])
        .outputs_data(vec![Bytes::new().pack()])
        .set_witnesses(witnesses)
        .build();

    // ckb.ts: fee = ceil((txBytesLen + 4) * 2000 / 1000) computed on placeholder tx
    let tx_bytes_len = placeholder_tx.data().as_slice().len() as u64 + 4;
    let fee_shannons = (tx_bytes_len * 2000).div_ceil(1000);
    let output_shannons = total_input - fee_shannons;
    let out0_min = placeholder_tx
        .outputs()
        .get(0)
        .unwrap()
        .occupied_capacity(Capacity::bytes(0).unwrap())
        .unwrap()
        .as_u64();
    assert!(output_shannons >= out0_min, "output below min capacity");

    let tx = placeholder_tx
        .as_advanced_builder()
        .set_outputs(vec![CellOutput::new_builder()
            .capacity(output_shannons)
            .lock(dest_lock.clone())
            .build()])
        .build();

    UnsignedAllTx {
        tx,
        total_input,
        n_inputs,
        keys,
    }
}

fn sign_all_sweep(unsigned: &UnsignedAllTx, variant: &str, context: &Context) -> TransactionView {
    let group_indices: Vec<usize> = (0..unsigned.n_inputs).collect();
    let msg = compute_tx_message_all(context, &unsigned.tx, &group_indices);
    let (sk, pk, r) = &unsigned.keys;
    match variant {
        "wots-c" => {
            let sk_a: &[u8; 16] = sk.as_slice().try_into().unwrap();
            let pk_a: &[u8; 16] = pk.as_slice().try_into().unwrap();
            let r_a: &[u8; 32] = r.as_slice().try_into().unwrap();
            let (sig, _) = wots_c::sign_with_randomizer(sk_a, pk_a, r_a, &msg).expect("wots-c sign");
            set_witness_lock(unsigned.tx.clone(), 0, sig.to_vec())
        }
        "wots-plus" => {
            let sk_a: &[u8; 32] = sk.as_slice().try_into().unwrap();
            let pk_a: &[u8; 32] = pk.as_slice().try_into().unwrap();
            let sig = sign(sk_a, pk_a, &msg);
            set_witness_lock(
                unsigned.tx.clone(),
                0,
                encode_witness_lock(pk_a, &sig).to_vec(),
            )
        }
        _ => unreachable!(),
    }
}

/// Builds exact app sponsored `Partial` transaction (`broadcastSponsoredPartialTx`).
#[allow(clippy::too_many_arguments)]
fn build_partial_sponsored(
    context: &mut Context,
    wots_code_op: &OutPoint,
    variant: &str,
    n_wots_inputs: usize,
    seed_offset: u64,
    dest_lock: &Script,
    sponsor: &SecpEnv,
    sponsor_fee_shannons: u64,
) -> (TransactionView, u64) {
    let wots_code_dep = CellDep::new_builder()
        .out_point(wots_code_op.clone())
        .dep_type(Into::<Byte>::into(DepType::Code))
        .build();

    // Same vault lock for all N vault cells -> one WOTS group.
    let (wots_script, _, sk0, pk0, r0) =
        vault_lock_and_keys(context, wots_code_op, variant, seed_offset);
    let input_cap = 200_00000000u64;
    let mut inputs = Vec::new();
    for _ in 0..n_wots_inputs {
        let op = context.create_cell(
            CellOutput::new_builder()
                .capacity(input_cap)
                .lock(wots_script.clone())
                .build(),
            Bytes::new(),
        );
        inputs.push(CellInput::new_builder().previous_output(op).build());
    }

    let sponsor_cap = 500_00000000u64;
    let sponsor_op = context.create_cell(
        CellOutput::new_builder()
            .capacity(sponsor_cap)
            .lock(sponsor.script.clone())
            .build(),
        Bytes::new(),
    );
    inputs.push(
        CellInput::new_builder()
            .previous_output(sponsor_op)
            .build(),
    );

    let total_vault_input = input_cap * n_wots_inputs as u64;
    let out0 = CellOutput::new_builder()
        .capacity(total_vault_input)
        .lock(dest_lock.clone())
        .build();
    let out1 = CellOutput::new_builder()
        .capacity(sponsor_cap - sponsor_fee_shannons)
        .lock(sponsor.script.clone())
        .build();

    let raw_len = match variant {
        "wots-c" => 292,
        _ => 2176,
    };
    let wa0 = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; raw_len + 1]).pack()))
        .build();
    let mut witnesses: Vec<packed::Bytes> = vec![wa0.as_bytes().pack()];
    for _ in 1..n_wots_inputs {
        witnesses.push(Bytes::new().pack());
    }
    witnesses.push(Bytes::new().pack());

    let tx = TransactionBuilder::default()
        .cell_deps(vec![wots_code_dep, sponsor.dep_group_dep.clone()])
        .inputs(inputs)
        .outputs(vec![out0, out1])
        .outputs_data(vec![Bytes::new().pack(), Bytes::new().pack()])
        .set_witnesses(witnesses)
        .build();

    let group_indices: Vec<usize> = (0..n_wots_inputs).collect();
    let msg = compute_tx_partial_message(context, &tx, &group_indices);

    let tx_with_wots = match variant {
        "wots-c" => {
            let sk_a: &[u8; 16] = sk0.as_slice().try_into().unwrap();
            let pk_a: &[u8; 16] = pk0.as_slice().try_into().unwrap();
            let r_a: &[u8; 32] = r0.as_slice().try_into().unwrap();
            let (sig, _) = wots_c::sign_with_randomizer(sk_a, pk_a, r_a, &msg).unwrap();
            let mut payload = vec![MODE_PARTIAL];
            payload.extend_from_slice(&sig);
            set_witness_lock(tx, 0, payload)
        }
        "wots-plus" => {
            let sk_a: &[u8; 32] = sk0.as_slice().try_into().unwrap();
            let pk_a: &[u8; 32] = pk0.as_slice().try_into().unwrap();
            let sig = sign(sk_a, pk_a, &msg);
            let mut payload = vec![MODE_PARTIAL];
            payload.extend_from_slice(&encode_witness_lock(pk_a, &sig));
            set_witness_lock(tx, 0, payload)
        }
        _ => unreachable!(),
    };

    let secp_w = sign_secp_witness(&tx_with_wots, n_wots_inputs, 1, &sponsor.privkey);
    let mut final_witnesses: Vec<packed::Bytes> = tx_with_wots.witnesses().into_iter().collect();
    final_witnesses[n_wots_inputs] = secp_w.pack();
    let signed = tx_with_wots
        .as_advanced_builder()
        .set_witnesses(final_witnesses)
        .build();

    let cycles = context
        .verify_tx(&signed, MAX_CYCLES)
        .expect("Partial sponsored tx must pass CKB-VM verification");
    (signed, cycles)
}

fn make_realistic_cellbase(number: u64, miner_lock: &Script) -> TransactionView {
    let cb_wa = packed::CellbaseWitness::new_builder()
        .lock(miner_lock.clone())
        .message(Bytes::from(vec![0u8; 32]).pack())
        .build();
    TransactionBuilder::default()
        .input(CellInput::new_cellbase_input(number))
        .output(
            CellOutput::new_builder()
                .capacity(50_00000000u64)
                .lock(miner_lock.clone())
                .build(),
        )
        .output_data(Bytes::new().pack())
        .witness(cb_wa.as_bytes().pack())
        .build()
}

/// Exact CKB `BlockAssembler` + `TxSelector` packing math for independent (ancestor-free) txs.
fn block_packing_math(
    miner_lock: &Script,
    per_tx_in_block_bytes: usize,
    per_tx_cycles: u64,
    max_block_bytes: u64,
    max_block_cycles: u64,
    uncles: usize,
    proposals: usize,
) -> (usize, usize, usize, usize) {
    let cellbase = make_realistic_cellbase(100, miner_lock);
    let uncle_blocks: Vec<packed::UncleBlock> = (0..uncles)
        .map(|_i| {
            packed::UncleBlock::new_builder()
                .header(
                    HeaderBuilder::default()
                        .number(0)
                        .build()
                        .data(),
                )
                .proposals(packed::ProposalShortIdVec::default())
                .build()
        })
        .collect();
    let proposal_ids: Vec<packed::ProposalShortId> = (0..proposals)
        .map(|_| packed::ProposalShortId::default())
        .collect();

    let empty_dao = Byte32::default();
    let raw_header = packed::RawHeader::new_builder().dao(empty_dao).build();
    let header = packed::Header::new_builder().raw(raw_header).build();
    let basic_block = packed::Block::new_builder()
        .header(header)
        .transactions(vec![cellbase.data()])
        .uncles(uncle_blocks)
        .proposals(proposal_ids)
        .build();
    let basic_size = basic_block.serialized_size_without_uncle_proposals();
    let size_limit = max_block_bytes.saturating_sub(basic_size as u64);

    let max_by_bytes = (size_limit / per_tx_in_block_bytes as u64) as usize;
    let max_by_cycles = (max_block_cycles / per_tx_cycles) as usize;
    let n = max_by_bytes.min(max_by_cycles);
    (max_by_bytes, max_by_cycles, n, basic_size)
}

fn verify_molecule_block_size_consistency(
    miner_lock: &Script,
    tx: &TransactionView,
    n: usize,
) {
    // Prove `basic_block_size + sum(serialized_size_in_block())` equals exact `Block` molecule size
    // (`serialized_size_without_uncle_proposals()`), with 0 uncles / 0 proposals.
    let cellbase = make_realistic_cellbase(100, miner_lock);
    let header = HeaderBuilder::default().number(0).build().data();
    let basic_block = packed::Block::new_builder()
        .header(header.clone())
        .transactions(vec![cellbase.data()])
        .uncles(Vec::<packed::UncleBlock>::new())
        .proposals(Vec::<packed::ProposalShortId>::new())
        .build();
    let basic_size = basic_block.serialized_size_without_uncle_proposals();
    let mut all_txs = vec![cellbase.data()];
    for _ in 0..n {
        all_txs.push(tx.data());
    }
    let full_block = packed::Block::new_builder()
        .header(header)
        .transactions(all_txs)
        .uncles(Vec::<packed::UncleBlock>::new())
        .proposals(Vec::<packed::ProposalShortId>::new())
        .build();
    let exact_size = full_block.serialized_size_without_uncle_proposals();
    let sib = tx.data().serialized_size_in_block();
    assert_eq!(
        exact_size,
        basic_size + n * sib,
        "molecule block size accounting must be exact"
    );
}

#[test]
#[ignore = "benchmark — run explicitly with: cargo test -p tests bench_block_capacity -- --ignored --nocapture"]
fn bench_block_capacity() {
    let consensus = ConsensusBuilder::default().build();
    assert_eq!(consensus.max_block_cycles(), MAINNET_MAX_BLOCK_CYCLES);
    assert_eq!(consensus.max_block_bytes(), MAINNET_MAX_BLOCK_BYTES);

    let v2_prod = read_binary(&[
        "build/release-nodebug/wots-c-lock",
        "../build/release-nodebug/wots-c-lock",
    ]);
    let v1_prod = read_binary(&[
        "build/release-nodebug/wots-plus-lock",
        "../build/release-nodebug/wots-plus-lock",
    ]);
    let v2_da = read_binary(&["build/release/wots-c-lock", "../build/release/wots-c-lock"])
        .expect("build/release/wots-c-lock missing — run make build first");
    let v1_da = read_binary(&[
        "build/release/wots-plus-lock",
        "../build/release/wots-plus-lock",
    ])
    .expect("build/release/wots-plus-lock missing — run make build first");

    let mut context = Context::new_with_deterministic_rng();
    let sponsor = setup_secp(&mut context, "sponsor-main");
    let miner_lock = sponsor.script.clone();

    let mut results = serde_json::Map::new();

    let mut elf_sets: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![(
        "debug_assertions",
        v2_da.clone(),
        v1_da.clone(),
    )];
    if let (Some(vp), Some(v1p)) = (v2_prod.clone(), v1_prod.clone()) {
        elf_sets.push(("production_no_debug_assertions", vp, v1p));
    }

    for (tag, v2_bin, v1_bin) in &elf_sets {
        let v2_op = deploy_elf(&mut context, v2_bin);
        let v1_op = deploy_elf(&mut context, v1_bin);

        // Secp256k1 baseline (1-in-1-out) for reference.
        let (secp_baseline_cycles, secp_sib) = {
            let op = context.create_cell(
                CellOutput::new_builder()
                    .capacity(100_00000000u64)
                    .lock(sponsor.script.clone())
                    .build(),
                Bytes::new(),
            );
            let tx = TransactionBuilder::default()
                .cell_dep(sponsor.dep_group_dep.clone())
                .input(CellInput::new_builder().previous_output(op).build())
                .output(
                    CellOutput::new_builder()
                        .capacity(99_00000000u64)
                        .lock(sponsor.script.clone())
                        .build(),
                )
                .output_data(Bytes::new().pack())
                .witness(Bytes::new().pack())
                .build();
            let w = sign_secp_witness(&tx, 0, 1, &sponsor.privkey);
            let wa = WitnessArgs::from_slice(&w).unwrap();
            let signed = tx.as_advanced_builder().set_witnesses(vec![wa.as_bytes().pack()]).build();
            let c = context.verify_tx(&signed, MAX_CYCLES).expect("secp baseline verify");
            (c, signed.data().serialized_size_in_block())
        };

        println!("\n================ ELF profile: {tag} ================");
        println!(
            "secp256k1 1-in-1-out reference: {secp_baseline_cycles} cycles, tx_in_block_bytes = {secp_sib}"
        );

        for variant in ["wots-c", "wots-plus"] {
            let code_op = if variant == "wots-c" { &v2_op } else { &v1_op };
            let vtag = format!("{tag}_{variant}");

            // --- Single-input All (app default sweep), 32 vaults, destination = secp256k1 lock ---
            let mut sample_cycles = Vec::new();
            let mut first_tx: Option<TransactionView> = None;
            for i in 0..32u64 {
                let u = build_unsigned_all_sweep(
                    &mut context,
                    code_op,
                    variant,
                    1,
                    10_000 + i * 10,
                    &sponsor.script,
                    None,
                );
                let signed = sign_all_sweep(&u, variant, &context);
                let c = context
                    .verify_tx(&signed, MAX_CYCLES)
                    .expect("All sweep verify");
                sample_cycles.push(c);
                if first_tx.is_none() {
                    first_tx = Some(signed);
                }
            }
            let (min_c, p50_c, p95_c, max_c, mean_c) = summarize(&mut sample_cycles);
            let first_tx = first_tx.unwrap();
            let tx_size = first_tx.data().as_slice().len();
            let size_in_block = first_tx.data().serialized_size_in_block();

            // --- Multi-input All (same vault lock group), N = 2, 4, 8, 16 ---
            let mut multi_input = Vec::new();
            for &n_in in &[2usize, 4, 8, 16] {
                let u = build_unsigned_all_sweep(
                    &mut context,
                    code_op,
                    variant,
                    n_in,
                    50_000 + n_in as u64 * 100,
                    &sponsor.script,
                    None,
                );
                let signed = sign_all_sweep(&u, variant, &context);
                let c = context.verify_tx(&signed, MAX_CYCLES).unwrap();
                multi_input.push(json!({
                    "n_inputs": n_in,
                    "tx_bytes": signed.data().as_slice().len(),
                    "size_in_block": signed.data().serialized_size_in_block(),
                    "cycles": c,
                }));
            }

            // --- Destination = WOTS lock (32-byte args) ---
            let wots_dest_script = context
                .build_script(code_op, Bytes::from(vec![0xabu8; 32]))
                .unwrap();
            let u_dest_wots = build_unsigned_all_sweep(
                &mut context,
                code_op,
                variant,
                1,
                777_001,
                &wots_dest_script,
                None,
            );
            let dest_wots_tx = sign_all_sweep(&u_dest_wots, variant, &context);
            let dest_wots_cycles = context.verify_tx(&dest_wots_tx, MAX_CYCLES).unwrap();

            // --- Partial sponsored (BYO secp256k1 fee payer), app default low fee 2,000 shannons ---
            let (part_tx, part_c) = build_partial_sponsored(
                &mut context,
                code_op,
                variant,
                1,
                900_001,
                &sponsor.script,
                &sponsor,
                2_000,
            );
            let part_size_in_block = part_tx.data().serialized_size_in_block();
            let part_fee_rate_low = 2_000.0 * 1000.0 / part_size_in_block as f64;

            let mut part_multi = Vec::new();
            for &n_in in &[2usize, 4] {
                let (tx, c) = build_partial_sponsored(
                    &mut context,
                    code_op,
                    variant,
                    n_in,
                    910_000 + n_in as u64 * 10,
                    &sponsor.script,
                    &sponsor,
                    2_000,
                );
                let sib = tx.data().serialized_size_in_block();
                part_multi.push(json!({
                    "n_wots_inputs": n_in,
                    "size_in_block": sib,
                    "cycles": c,
                    "fee_rate_at_default_2000_shannons": 2000.0 * 1000.0 / sib as f64,
                    "meets_min_fee_rate_1000": 2000.0 * 1000.0 / sib as f64 >= 1000.0,
                }));
            }

            // --- Block packing capacity ---
            verify_molecule_block_size_consistency(&miner_lock, &first_tx, 300);
            let mut packing = serde_json::Map::new();
            for (name, sib, cyc) in [
                ("all_1in_p50_cycles", size_in_block, p50_c),
                ("all_1in_max_sampled_cycles", size_in_block, max_c),
                (
                    "partial_sponsored_1in_cycles",
                    part_size_in_block,
                    part_c,
                ),
                ("secp256k1_baseline", secp_sib, secp_baseline_cycles),
            ] {
                let best = block_packing_math(
                    &miner_lock,
                    sib,
                    cyc,
                    MAINNET_MAX_BLOCK_BYTES,
                    MAINNET_MAX_BLOCK_CYCLES,
                    0,
                    0,
                );
                let realistic = block_packing_math(
                    &miner_lock,
                    sib,
                    cyc,
                    MAINNET_MAX_BLOCK_BYTES,
                    MAINNET_MAX_BLOCK_CYCLES,
                    2,
                    500,
                );
                packing.insert(
                    name.into(),
                    json!({
                        "tx_size_in_block_bytes": sib,
                        "tx_bytes": tx_size,
                        "cycles_used_for_capacity": cyc,
                        "best_case_0_uncles_0_proposals": {
                            "basic_block_bytes": best.3,
                            "max_by_bytes": best.0,
                            "max_by_cycles": best.1,
                            "max_per_block": best.2,
                            "block_bytes_at_max": best.3 + best.2 * sib,
                        },
                        "realistic_2_uncles_500_proposals": {
                            "basic_block_bytes": realistic.3,
                            "max_by_bytes": realistic.0,
                            "max_by_cycles": realistic.1,
                            "max_per_block": realistic.2,
                            "block_bytes_at_max": realistic.3 + realistic.2 * sib,
                        },
                    }),
                );
            }

            let fee_shannons_all = (size_in_block * 2000).div_ceil(1000);
            let actual_fee_rate_all = (fee_shannons_all * 1000) as f64 / size_in_block as f64;
            let elf_len = if variant == "wots-c" { v2_bin.len() } else { v1_bin.len() };
            results.insert(
                vtag.clone(),
                json!({
                    "elf_bytes": elf_len,
                    "secp256k1_baseline": {
                        "tx_size_in_block_bytes": secp_sib,
                        "cycles": secp_baseline_cycles,
                    },
                    "all_1in_secp_dest": {
                        "tx_bytes": tx_size,
                        "serialized_size_in_block": size_in_block,
                        "cycles_min": min_c,
                        "cycles_p50": p50_c,
                        "cycles_p95": p95_c,
                        "cycles_max": max_c,
                        "cycles_mean": mean_c,
                        "fee_shannons_at_2000_per_kb": fee_shannons_all,
                        "actual_fee_rate_shannons_per_kb": actual_fee_rate_all,
                    },
                    "all_1in_wots_dest": {
                        "tx_bytes": dest_wots_tx.data().as_slice().len(),
                        "serialized_size_in_block": dest_wots_tx.data().serialized_size_in_block(),
                        "cycles": dest_wots_cycles,
                    },
                    "all_multi_input_same_vault": multi_input,
                    "partial_sponsored_1in": {
                        "tx_bytes": part_tx.data().as_slice().len(),
                        "serialized_size_in_block": part_size_in_block,
                        "cycles": part_c,
                        "default_low_fee_2000_shannons_rate": part_fee_rate_low,
                        "default_low_fee_meets_1000_min": part_fee_rate_low >= 1000.0,
                    },
                    "partial_sponsored_multi_input": part_multi,
                    "block_packing": packing,
                }),
            );
        }

        // v1 worst-case / best-case digest chain-step search (pure CPU search, only 2 VM verifications).
        if !v1_bin.is_empty() {
            // 1) Distribution over 200k pure random digests.
            let mut sums: Vec<u32> = (0..200_000u64)
                .map(|i| {
                    let d = sha256_32("v1-digest-dist", i);
                    base_w_with_checksum(&d).iter().map(|&x| x as u32).sum()
                })
                .collect();
            sums.sort_unstable();
            let pure_min = *sums.first().unwrap();
            let pure_max = *sums.last().unwrap();
            let pure_p50 = sums[sums.len() / 2];

            // 2) Grind an extra trailing witness (only hashed in All digest, doesn't change witness[0]) for extreme tx digests.
            let base_u = build_unsigned_all_sweep(
                &mut context,
                &v1_op,
                "wots-plus",
                1,
                888_001,
                &sponsor.script,
                Some(vec![0u8; 32]),
            );
            let mut lo_best = (u32::MAX, 0u64);
            let mut hi_best = (0u32, 0u64);
            for nonce in 0..30_000u64 {
                let tw = sha256_32("tw-nonce", nonce);
                let mut wits: Vec<packed::Bytes> = base_u.tx.witnesses().into_iter().collect();
                wits.pop(); // remove trailing witness from base_u
                wits.push(Bytes::from(tw.to_vec()).pack());
                let cand = base_u
                    .tx
                    .as_advanced_builder()
                    .set_witnesses(wits)
                    .build();
                // tx.hash() includes witnesses -> changes digest without touching input cells
                let msg = compute_tx_message_all(&context, &cand, &[0]);
                let s: u32 = base_w_with_checksum(&msg)
                    .iter()
                    .map(|&x| x as u32)
                    .sum();
                if s < lo_best.0 {
                    lo_best = (s, nonce);
                }
                if s > hi_best.0 {
                    hi_best = (s, nonce);
                }
            }
            let run_with_nonce = |nonce: u64| -> (u64, u32) {
                let tw = sha256_32("tw-nonce", nonce);
                let mut wits: Vec<packed::Bytes> = base_u.tx.witnesses().into_iter().collect();
                wits.pop();
                wits.push(Bytes::from(tw.to_vec()).pack());
                let cand = base_u
                    .tx
                    .as_advanced_builder()
                    .set_witnesses(wits)
                    .build();
                let u = UnsignedAllTx {
                    tx: cand,
                    total_input: base_u.total_input,
                    n_inputs: base_u.n_inputs,
                    keys: base_u.keys.clone(),
                };
                let signed = sign_all_sweep(&u, "wots-plus", &context);
                let c = context.verify_tx(&signed, MAX_CYCLES).unwrap();
                let msg = compute_tx_message_all(&context, &signed, &[0]);
                let s: u32 = base_w_with_checksum(&msg).iter().map(|&x| x as u32).sum();
                (c, s)
            };
            let (lo_cycles, lo_sum) = run_with_nonce(lo_best.1);
            let (hi_cycles, hi_sum) = run_with_nonce(hi_best.1);
            println!(
                "[{tag}] v1 All digest digit-sum extremes: lo_sum={lo_sum} -> {lo_cycles} cycles, hi_sum={hi_sum} -> {hi_cycles} cycles (pure dist min={pure_min}, p50={pure_p50}, max={pure_max})"
            );
            results.insert(
                format!("{tag}_wots_plus_v1_digest_extremes"),
                json!({
                    "pure_200k_digit_sum_min": pure_min,
                    "pure_200k_digit_sum_p50": pure_p50,
                    "pure_200k_digit_sum_max": pure_max,
                    "tx_lo_digit_sum": lo_sum,
                    "tx_lo_vm_cycles": lo_cycles,
                    "tx_hi_digit_sum": hi_sum,
                    "tx_hi_vm_cycles": hi_cycles,
                    "note": "extra trailing witness varies tx hash only; single-vault app txs have no trailing witness, same digest distribution",
                }),
            );

            // Also compute block capacity using worst-case v1 cycles found.
            let w1 = block_packing_math(
                &miner_lock,
                1000,
                lo_cycles,
                MAINNET_MAX_BLOCK_BYTES,
                MAINNET_MAX_BLOCK_CYCLES,
                0,
                0,
            );
            let _ = w1;
        }
    }

    println!("\n==================== SUMMARY (mainnet/testnet block limits) ====================");
    for (k, v) in &results {
        if v.get("block_packing").is_none() {
            continue;
        }
        let bp = &v["block_packing"];
        println!(
            "[{k}] elf={}B | All 1-in: tx={}B (in-block {}B), cycles min/p50/p95/max = {}/{}/{}/{} | Partial 1-in: in-block {}B, cycles {} (fee rate @2000sh = {:.0})",
            v["elf_bytes"],
            v["all_1in_secp_dest"]["tx_bytes"],
            v["all_1in_secp_dest"]["serialized_size_in_block"],
            v["all_1in_secp_dest"]["cycles_min"],
            v["all_1in_secp_dest"]["cycles_p50"],
            v["all_1in_secp_dest"]["cycles_p95"],
            v["all_1in_secp_dest"]["cycles_max"],
            v["partial_sponsored_1in"]["serialized_size_in_block"],
            v["partial_sponsored_1in"]["cycles"],
            v["partial_sponsored_1in"]["default_low_fee_2000_shannons_rate"].as_f64().unwrap(),
        );
        for mode in [
            "all_1in_p50_cycles",
            "all_1in_max_sampled_cycles",
            "partial_sponsored_1in_cycles",
            "secp256k1_baseline",
        ] {
            let m = &bp[mode];
            println!(
                "   {mode}: best-case by_cycles={} by_bytes={} -> MAX={} (block bytes {}) | realistic(2 uncles,500 proposals) MAX={}",
                m["best_case_0_uncles_0_proposals"]["max_by_cycles"],
                m["best_case_0_uncles_0_proposals"]["max_by_bytes"],
                m["best_case_0_uncles_0_proposals"]["max_per_block"],
                m["best_case_0_uncles_0_proposals"]["block_bytes_at_max"],
                m["realistic_2_uncles_500_proposals"]["max_per_block"],
            );
        }
    }

    let ws_build = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("build");
    std::fs::create_dir_all(&ws_build).ok();
    let out_path = ws_build.join("bench-chain-results.json");
    std::fs::write(
        &out_path,
        serde_json::to_string_pretty(&serde_json::Value::Object(results)).unwrap(),
    )
    .expect("write bench json");
    println!("Wrote chain benchmark JSON to {}", out_path.display());
}
