use ckb_testtool::{
    builtin::ALWAYS_SUCCESS,
    ckb_error::Error as CkbError,
    ckb_types::{
        bytes::Bytes,
        core::{Cycle, TransactionBuilder, TransactionView},
        packed::*,
        prelude::*,
    },
    context::Context,
};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use wots_plus::{
    N, WITNESS_LOCK_BYTES, base_w_with_checksum, encode_witness_lock, keygen, sign,
    wots_c::{self, R_LEN as C_R_LEN, SIG_BYTES as C_SIG_BYTES},
};

const MAX_CYCLES: Cycle = 50_000_000;
const MSG_DOMAIN_TAG: &[u8; 16] = b"ckb-wots-msg----";
const MSG_DOMAIN_PARTIAL: &[u8; 16] = b"ckb-wots-part---";
const MODE_PARTIAL: u8 = 0x01;

fn sample_seeds(salt: u8) -> ([u8; N], [u8; N]) {
    let mut sk_seed = [0u8; N];
    let mut pub_seed = [0u8; N];
    for i in 0..N {
        sk_seed[i] = (i as u8).wrapping_mul(17).wrapping_add(1 ^ salt);
        pub_seed[i] = (i as u8).wrapping_mul(31).wrapping_add(7 ^ salt);
    }
    (sk_seed, pub_seed)
}

fn deploy_wots_lock(context: &mut Context) -> OutPoint {
    context.deploy_cell_by_name("wots-plus-lock")
}

fn deploy_wots_c_lock(context: &mut Context) -> OutPoint {
    context.deploy_cell_by_name("wots-c-lock")
}

fn binary_len(name: &str) -> usize {
    let rel = format!("build/release/{name}");
    let parent = format!("../build/release/{name}");
    for p in [&rel, &parent] {
        if let Ok(meta) = std::fs::metadata(p) {
            return meta.len() as usize;
        }
    }
    panic!("could not locate build/release/{name}");
}

fn contract_binary_len() -> usize {
    binary_len("wots-plus-lock")
}

fn sample_wots_c_seeds(salt: u8) -> ([u8; wots_c::N], [u8; wots_c::N], [u8; C_R_LEN]) {
    let mut sk = [0u8; wots_c::N];
    let mut pk = [0u8; wots_c::N];
    let mut r = [0u8; C_R_LEN];
    for i in 0..wots_c::N {
        sk[i] = (i as u8).wrapping_mul(23).wrapping_add(3 ^ salt);
        pk[i] = (i as u8).wrapping_mul(37).wrapping_add(11 ^ salt);
    }
    for (i, b) in r.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(43).wrapping_add(9 ^ salt);
    }
    (sk, pk, r)
}

/// Computes `CKB_TX_MESSAGE_ALL` (RFC PR #446 Proposal + SHA-256) matching `wots-lock-common`.
fn compute_tx_message_all(
    context: &Context,
    tx: &TransactionView,
    group_indices: &[usize],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_TAG);

    // 1. tx_hash
    hasher.update(tx.hash().as_slice());

    // 2. all input cells: CellOutput || len(CellData) || CellData
    let inputs = tx.inputs();
    let input_count = inputs.len();
    for input in inputs {
        let (cell_output, cell_data) = context
            .get_cell(&input.previous_output())
            .expect("input cell must exist in Context");
        hasher.update(cell_output.as_slice());
        hasher.update((cell_data.len() as u32).to_le_bytes());
        hasher.update(&cell_data);
    }

    // 3. first witness of group (`input_type` & `output_type` only, `lock` excluded)
    let witnesses = tx.witnesses();
    let first_idx = group_indices[0];
    let first_raw: Bytes = witnesses.get(first_idx).expect("first witness").unpack();
    let first_reader = WitnessArgsReader::from_slice(&first_raw).expect("valid WitnessArgs");
    let input_type = first_reader.input_type().as_slice();
    let output_type = first_reader.output_type().as_slice();
    hasher.update((input_type.len() as u32).to_le_bytes());
    hasher.update(input_type);
    hasher.update((output_type.len() as u32).to_le_bytes());
    hasher.update(output_type);

    // 4. remaining group witnesses
    for &idx in group_indices.iter().skip(1) {
        if let Some(w) = witnesses.get(idx) {
            let w_bytes: Bytes = w.unpack();
            hasher.update((w_bytes.len() as u32).to_le_bytes());
            hasher.update(&w_bytes);
        }
    }

    // 5. trailing witnesses beyond inputs.len()
    for idx in input_count..witnesses.len() {
        let w_bytes: Bytes = witnesses.get(idx).expect("witness").unpack();
        hasher.update((w_bytes.len() as u32).to_le_bytes());
        hasher.update(&w_bytes);
    }

    hasher.finalize().into()
}

fn set_witness_lock(
    tx: TransactionView,
    first_idx: usize,
    lock_payload: Vec<u8>,
) -> TransactionView {
    let mut witnesses: Vec<Bytes> = tx.witnesses().into_iter().map(|w| w.unpack()).collect();
    while witnesses.len() <= first_idx {
        witnesses.push(Bytes::new());
    }
    let existing = WitnessArgsReader::from_slice(&witnesses[first_idx])
        .map(|r| r.to_entity())
        .unwrap_or_default();
    let updated = existing
        .as_builder()
        .lock(Some(Bytes::from(lock_payload)).pack())
        .build();
    witnesses[first_idx] = updated.as_bytes();

    let packed_witnesses: Vec<_> = witnesses.into_iter().map(|w| w.pack()).collect();
    tx.as_advanced_builder()
        .set_witnesses(packed_witnesses)
        .build()
}

/// Computes `PartialSingle` (`SIGHASH_SINGLE | ANYONECANPAY`) digest matching `wots-lock-common`.
fn compute_tx_partial_message(
    context: &Context,
    tx: &TransactionView,
    group_indices: &[usize],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MSG_DOMAIN_PARTIAL);

    // 1. Group inputs (CellInput || CellOutput || len(CellData) || CellData)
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

    // 2. Output[0] (CellOutput || len(CellData) || CellData)
    let out0 = tx.outputs().get(0).expect("Output[0] must exist");
    let out0_data: Bytes = tx.outputs_data().get(0).expect("Output[0] data").unpack();
    hasher.update(out0.as_slice());
    hasher.update((out0_data.len() as u32).to_le_bytes());
    hasher.update(&out0_data);

    // 3. Group witnesses
    let witnesses = tx.witnesses();
    let first_raw: Bytes = witnesses.get(group_indices[0]).expect("first witness").unpack();
    let first_reader = WitnessArgsReader::from_slice(&first_raw).expect("valid WitnessArgs");
    let input_type = first_reader.input_type().as_slice();
    let output_type = first_reader.output_type().as_slice();
    hasher.update((input_type.len() as u32).to_le_bytes());
    hasher.update(input_type);
    hasher.update((output_type.len() as u32).to_le_bytes());
    hasher.update(output_type);

    for &idx in group_indices.iter().skip(1) {
        if let Some(w) = witnesses.get(idx) {
            let w_bytes: Bytes = w.unpack();
            hasher.update((w_bytes.len() as u32).to_le_bytes());
            hasher.update(&w_bytes);
        }
    }

    hasher.finalize().into()
}

fn sign_tx_wots(
    context: &Context,
    tx: TransactionView,
    group_indices: &[usize],
    sk_seed: &[u8; N],
    pub_seed: &[u8; N],
) -> TransactionView {
    let msg = compute_tx_message_all(context, &tx, group_indices);
    let sig = sign(sk_seed, pub_seed, &msg);
    let lock_payload = encode_witness_lock(pub_seed, &sig);
    set_witness_lock(tx, group_indices[0], lock_payload.to_vec())
}

fn sign_tx_wots_partial(
    context: &Context,
    tx: TransactionView,
    group_indices: &[usize],
    sk_seed: &[u8; N],
    pub_seed: &[u8; N],
) -> TransactionView {
    let msg = compute_tx_partial_message(context, &tx, group_indices);
    let sig = sign(sk_seed, pub_seed, &msg);
    let raw = encode_witness_lock(pub_seed, &sig);
    let mut payload = Vec::with_capacity(1 + raw.len());
    payload.push(MODE_PARTIAL);
    payload.extend_from_slice(&raw);
    set_witness_lock(tx, group_indices[0], payload)
}

fn sign_tx_wots_c(
    context: &Context,
    tx: TransactionView,
    group_indices: &[usize],
    sk_seed: &[u8; wots_c::N],
    pk_seed: &[u8; wots_c::N],
    r: &[u8; C_R_LEN],
) -> TransactionView {
    let msg = compute_tx_message_all(context, &tx, group_indices);
    let (sig, _) = wots_c::sign_with_randomizer(sk_seed, pk_seed, r, &msg).expect("wots-c sign");
    set_witness_lock(tx, group_indices[0], sig.to_vec())
}

fn sign_tx_wots_c_partial(
    context: &Context,
    tx: TransactionView,
    group_indices: &[usize],
    sk_seed: &[u8; wots_c::N],
    pk_seed: &[u8; wots_c::N],
    r: &[u8; C_R_LEN],
) -> TransactionView {
    let msg = compute_tx_partial_message(context, &tx, group_indices);
    let (sig, _) = wots_c::sign_with_randomizer(sk_seed, pk_seed, r, &msg).expect("wots-c sign");
    let mut payload = Vec::with_capacity(1 + sig.len());
    payload.push(MODE_PARTIAL);
    payload.extend_from_slice(&sig);
    set_witness_lock(tx, group_indices[0], payload)
}

fn assert_script_error(err: CkbError, expected_code: i8) {
    let msg = err.to_string();
    let needle = format!("error code {expected_code}");
    assert!(
        msg.contains(&needle),
        "expected `{needle}`, got error: {msg}"
    );
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}

#[test]
fn test_wots_unlock_success() {
    let mut context = Context::default();
    let contract_out_point = deploy_wots_lock(&mut context);

    let (sk_seed, pub_seed) = sample_seeds(0);
    let (_, lock_args) = keygen(&sk_seed, &pub_seed);
    let lock_script = context
        .build_script(&contract_out_point, Bytes::from(lock_args.to_vec()))
        .expect("script");

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(1000)
            .lock(lock_script.clone())
            .build(),
        Bytes::new(),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();
    let output = CellOutput::new_builder()
        .capacity(900)
        .lock(lock_script)
        .build();
    let placeholder = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; WITNESS_LOCK_BYTES])).pack())
        .build();

    let tx = TransactionBuilder::default()
        .input(input)
        .output(output)
        .output_data(Bytes::new().pack())
        .witness(placeholder.as_bytes().pack())
        .build();
    let tx = context.complete_tx(tx);
    let tx = sign_tx_wots(&context, tx, &[0], &sk_seed, &pub_seed);

    let cycles = context.verify_tx(&tx, MAX_CYCLES).expect("pass verification");
    let elf_size = contract_binary_len();
    println!(
        "[benchmark] single-input unlock: cycles = {cycles}, elf_bytes = {elf_size} ({:.2} KiB)",
        elf_size as f64 / 1024.0
    );
    assert!(elf_size < 100 * 1024, "contract binary should stay < 100 KiB");
}

#[test]
fn test_wots_near_worst_case_cycles() {
    let mut context = Context::default();
    let contract_out_point = deploy_wots_lock(&mut context);

    let (sk_seed, pub_seed) = sample_seeds(1);
    let (_, lock_args) = keygen(&sk_seed, &pub_seed);
    let lock_script = context
        .build_script(&contract_out_point, Bytes::from(lock_args.to_vec()))
        .expect("script");

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(10_000)
            .lock(lock_script.clone())
            .build(),
        Bytes::new(),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();
    let placeholder = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; WITNESS_LOCK_BYTES])).pack())
        .build();

    // Search for a tx output capacity producing maximum recovery chain steps on-chain
    let mut best_tx: Option<TransactionView> = None;
    let mut best_recovery_steps = 0u32;

    for cap in 1000u64..3000u64 {
        let output = CellOutput::new_builder()
            .capacity(cap)
            .lock(lock_script.clone())
            .build();
        let tx = TransactionBuilder::default()
            .input(input.clone())
            .output(output)
            .output_data(Bytes::new().pack())
            .witness(placeholder.as_bytes().pack())
            .build();
        let tx = context.complete_tx(tx);
        let msg = compute_tx_message_all(&context, &tx, &[0]);
        let digits = base_w_with_checksum(&msg);
        let recovery_steps: u32 = digits.iter().map(|&d| 15u32 - d as u32).sum();
        if recovery_steps > best_recovery_steps {
            best_recovery_steps = recovery_steps;
            best_tx = Some(tx);
        }
    }

    let worst_tx = sign_tx_wots(&context, best_tx.unwrap(), &[0], &sk_seed, &pub_seed);
    let cycles = context
        .verify_tx(&worst_tx, MAX_CYCLES)
        .expect("near-worst-case tx must pass");
    println!(
        "[benchmark] near-worst-case unlock: recovery_steps = {best_recovery_steps}/1005, cycles = {cycles}"
    );
}

#[test]
fn test_wots_multi_input_same_lock_group_and_witnesses() {
    let mut context = Context::default();
    let contract_out_point = deploy_wots_lock(&mut context);

    let (sk_seed, pub_seed) = sample_seeds(2);
    let (_, lock_args) = keygen(&sk_seed, &pub_seed);
    let lock_script = context
        .build_script(&contract_out_point, Bytes::from(lock_args.to_vec()))
        .expect("script");

    let in1 = context.create_cell(
        CellOutput::new_builder()
            .capacity(500)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(b"cell-0".to_vec()),
    );
    let in2 = context.create_cell(
        CellOutput::new_builder()
            .capacity(600)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(b"cell-1".to_vec()),
    );

    let inputs = vec![
        CellInput::new_builder().previous_output(in1).build(),
        CellInput::new_builder().previous_output(in2).build(),
    ];
    let output = CellOutput::new_builder()
        .capacity(1000)
        .lock(lock_script)
        .build();

    let w0 = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; WITNESS_LOCK_BYTES])).pack())
        .input_type(Some(Bytes::from(b"in-meta".to_vec())).pack())
        .output_type(Some(Bytes::from(b"out-meta".to_vec())).pack())
        .build();
    let w1 = Bytes::from(b"extra-group-witness".to_vec());
    let w2 = Bytes::from(b"trailing-witness-beyond-inputs".to_vec());

    let tx = TransactionBuilder::default()
        .inputs(inputs)
        .output(output)
        .output_data(Bytes::new().pack())
        .witness(w0.as_bytes().pack())
        .witness(w1.pack())
        .witness(w2.pack())
        .build();
    let tx = context.complete_tx(tx);
    let tx = sign_tx_wots(&context, tx, &[0, 1], &sk_seed, &pub_seed);

    let cycles = context
        .verify_tx(&tx, MAX_CYCLES)
        .expect("multi-input same group must pass");
    println!("[benchmark] multi-input (2 cells, shared group): cycles = {cycles}");

    // Tampering extra group witness w1 must fail with 13
    let raw_witnesses: Vec<Bytes> = tx.witnesses().into_iter().map(|w| w.unpack()).collect();
    let mut bad_w1 = raw_witnesses.clone();
    bad_w1[1] = Bytes::from(b"extra-group-witnesS".to_vec());
    let bad_tx1 = tx
        .as_advanced_builder()
        .set_witnesses(bad_w1.into_iter().map(|w| w.pack()).collect())
        .build();
    assert_script_error(context.verify_tx(&bad_tx1, MAX_CYCLES).unwrap_err(), 13);

    // Tampering trailing witness w2 must fail with 13
    let mut bad_w2 = raw_witnesses.clone();
    bad_w2[2] = Bytes::from(b"trailing-witness-beyond-inputS".to_vec());
    let bad_tx2 = tx
        .as_advanced_builder()
        .set_witnesses(bad_w2.into_iter().map(|w| w.pack()).collect())
        .build();
    assert_script_error(context.verify_tx(&bad_tx2, MAX_CYCLES).unwrap_err(), 13);

    // Tampering input_type / output_type in w0 must fail with 13
    let w0_reader = WitnessArgsReader::from_slice(&raw_witnesses[0]).unwrap().to_entity();
    let bad_w0_in = w0_reader
        .clone()
        .as_builder()
        .input_type(Some(Bytes::from(b"in-metA".to_vec())).pack())
        .build();
    let mut bad_in_type = raw_witnesses.clone();
    bad_in_type[0] = bad_w0_in.as_bytes();
    let bad_tx3 = tx
        .as_advanced_builder()
        .set_witnesses(bad_in_type.into_iter().map(|w| w.pack()).collect())
        .build();
    assert_script_error(context.verify_tx(&bad_tx3, MAX_CYCLES).unwrap_err(), 13);

    let bad_w0_out = w0_reader
        .as_builder()
        .output_type(Some(Bytes::from(b"out-metA".to_vec())).pack())
        .build();
    let mut bad_out_type = raw_witnesses;
    bad_out_type[0] = bad_w0_out.as_bytes();
    let bad_tx4 = tx
        .as_advanced_builder()
        .set_witnesses(bad_out_type.into_iter().map(|w| w.pack()).collect())
        .build();
    assert_script_error(context.verify_tx(&bad_tx4, MAX_CYCLES).unwrap_err(), 13);
}

#[test]
fn test_wots_mixed_heterogeneous_lock_groups() {
    let mut context = Context::default();
    let wots_out_point = deploy_wots_lock(&mut context);
    let always_out_point = context.deploy_cell(ALWAYS_SUCCESS.clone());

    let always_lock = context
        .build_script(&always_out_point, Bytes::from(vec![1]))
        .expect("always script");

    let (sk_seed, pub_seed) = sample_seeds(3);
    let (_, lock_args) = keygen(&sk_seed, &pub_seed);
    let wots_lock = context
        .build_script(&wots_out_point, Bytes::from(lock_args.to_vec()))
        .expect("wots script");

    let in0 = context.create_cell(
        CellOutput::new_builder()
            .capacity(500)
            .lock(always_lock.clone())
            .build(),
        Bytes::new(),
    );
    let in1 = context.create_cell(
        CellOutput::new_builder()
            .capacity(500)
            .lock(wots_lock)
            .build(),
        Bytes::new(),
    );

    let w1 = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; WITNESS_LOCK_BYTES])).pack())
        .build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in0).build())
        .input(CellInput::new_builder().previous_output(in1).build())
        .output(
            CellOutput::new_builder()
                .capacity(900)
                .lock(always_lock)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .witness(Bytes::from(b"always-witness".to_vec()).pack())
        .witness(w1.as_bytes().pack())
        .build();
    let tx = context.complete_tx(tx);
    let tx = sign_tx_wots(&context, tx, &[1], &sk_seed, &pub_seed);

    context
        .verify_tx(&tx, MAX_CYCLES)
        .expect("mixed lock groups must succeed");
}

#[test]
fn test_wots_streaming_32kb_boundaries() {
    for &size in &[32767usize, 32768usize, 32769usize, 70_000usize] {
        let mut context = Context::default();
        let contract_out_point = deploy_wots_lock(&mut context);

        let (sk_seed, pub_seed) = sample_seeds(4);
        let (_, lock_args) = keygen(&sk_seed, &pub_seed);
        let lock_script = context
            .build_script(&contract_out_point, Bytes::from(lock_args.to_vec()))
            .expect("script");

        let mut large_data = vec![0x3au8; size];
        large_data[size - 1] = 0x7f;

        let mut large_trailing = vec![0x5bu8; size];
        large_trailing[size - 1] = 0x9e;

        let in_out_point = context.create_cell(
            CellOutput::new_builder()
                .capacity(200_000)
                .lock(lock_script.clone())
                .build(),
            Bytes::from(large_data.clone()),
        );
        let w0 = WitnessArgs::new_builder()
            .lock(Some(Bytes::from(vec![0u8; WITNESS_LOCK_BYTES])).pack())
            .build();

        let tx = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(in_out_point).build())
            .output(
                CellOutput::new_builder()
                    .capacity(190_000)
                    .lock(lock_script)
                    .build(),
            )
            .output_data(Bytes::new().pack())
            .witness(w0.as_bytes().pack())
            .witness(Bytes::from(large_trailing.clone()).pack())
            .build();
        let tx = context.complete_tx(tx);
        let tx = sign_tx_wots(&context, tx, &[0], &sk_seed, &pub_seed);

        context
            .verify_tx(&tx, MAX_CYCLES)
            .unwrap_or_else(|e| panic!("streaming size {size} should pass: {e}"));

        // On the 70,000-byte run, mutate the very last byte of trailing witness to verify full-length hashing
        if size == 70_000 {
            let mut tampered_trailing = large_trailing;
            tampered_trailing[size - 1] ^= 0x01;
            let raw_w0 = tx.witnesses().get(0).unwrap();
            let bad_tx = tx
                .as_advanced_builder()
                .set_witnesses(vec![raw_w0, Bytes::from(tampered_trailing).pack()])
                .build();
            assert_script_error(context.verify_tx(&bad_tx, MAX_CYCLES).unwrap_err(), 13);
        }
    }
}

#[test]
fn test_wots_input_content_tamper_fails() {
    // Sign a transaction against original input cell, then swap the underlying cell contents
    // in a second Context while keeping OutPoint and tx_hash identical -> must fail (13).
    let (sk_seed, pub_seed) = sample_seeds(5);
    let (_, lock_args) = keygen(&sk_seed, &pub_seed);

    let mut ctx_orig = Context::default();
    let contract_op_orig = deploy_wots_lock(&mut ctx_orig);
    let lock_script = ctx_orig
        .build_script(&contract_op_orig, Bytes::from(lock_args.to_vec()))
        .expect("script");
    let always_op_orig = ctx_orig.deploy_cell(ALWAYS_SUCCESS.clone());
    let dummy_type = ctx_orig
        .build_script(&always_op_orig, Bytes::from(vec![9]))
        .expect("type script");

    let input_op = ctx_orig.create_cell(
        CellOutput::new_builder()
            .capacity(1000)
            .lock(lock_script.clone())
            .type_(Some(dummy_type.clone()).pack())
            .build(),
        Bytes::from(b"orig-data".to_vec()),
    );
    let w0 = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; WITNESS_LOCK_BYTES])).pack())
        .build();
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(input_op.clone()).build())
        .output(
            CellOutput::new_builder()
                .capacity(900)
                .lock(lock_script.clone())
                .build(),
        )
        .output_data(Bytes::new().pack())
        .witness(w0.as_bytes().pack())
        .build();
    let tx = ctx_orig.complete_tx(tx);
    let signed_tx = sign_tx_wots(&ctx_orig, tx, &[0], &sk_seed, &pub_seed);
    ctx_orig
        .verify_tx(&signed_tx, MAX_CYCLES)
        .expect("original context passes");

    // Helper: create a cloned context where the same `input_op` has altered cell content
    for (label, altered_cap, altered_data, altered_type) in [
        (
            "capacity",
            1001u64,
            Bytes::from(b"orig-data".to_vec()),
            Some(dummy_type.clone()),
        ),
        (
            "data",
            1000u64,
            Bytes::from(b"orig-datA".to_vec()),
            Some(dummy_type),
        ),
        ("type_script", 1000u64, Bytes::from(b"orig-data".to_vec()), None),
    ] {
        let mut ctx_alt = ctx_orig.clone();
        ctx_alt.cells.insert(
            input_op.clone(),
            (
                CellOutput::new_builder()
                    .capacity(altered_cap)
                    .lock(lock_script.clone())
                    .type_(altered_type.pack())
                    .build(),
                altered_data,
            ),
        );
        let err = ctx_alt
            .verify_tx(&signed_tx, MAX_CYCLES)
            .unwrap_err();
        assert_script_error(err, 13);
        let _ = label;
    }
}

#[test]
fn test_wots_all_error_codes_and_malformed_inputs() {
    let mut context = Context::default();
    let contract_out_point = deploy_wots_lock(&mut context);
    let (sk_seed, pub_seed) = sample_seeds(6);
    let (_, lock_args) = keygen(&sk_seed, &pub_seed);

    let valid_lock = context
        .build_script(&contract_out_point, Bytes::from(lock_args.to_vec()))
        .expect("script");

    // 1. Error 10: InvalidArgsLength for 0, 20, 31, 33 bytes
    for bad_len in [0usize, 20, 31, 33] {
        let bad_lock = context
            .build_script(&contract_out_point, Bytes::from(vec![0x11u8; bad_len]))
            .expect("script");
        let in_op = context.create_cell(
            CellOutput::new_builder().capacity(1000).lock(bad_lock.clone()).build(),
            Bytes::new(),
        );
        let tx = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(in_op).build())
            .output(CellOutput::new_builder().capacity(900).lock(bad_lock).build())
            .output_data(Bytes::new().pack())
            .build();
        let tx = context.complete_tx(tx);
        assert_script_error(context.verify_tx(&tx, MAX_CYCLES).unwrap_err(), 10);
    }

    // Prepare a valid input cell for witness & signature error cases
    let in_op = context.create_cell(
        CellOutput::new_builder()
            .capacity(1000)
            .lock(valid_lock.clone())
            .build(),
        Bytes::new(),
    );
    let base_tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).build())
        .output(
            CellOutput::new_builder()
                .capacity(900)
                .lock(valid_lock)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .build();
    let base_tx = context.complete_tx(base_tx);

    // 2. Error 6: ItemMissing (no witnesses)
    assert_script_error(context.verify_tx(&base_tx, MAX_CYCLES).unwrap_err(), 6);

    // 3. Error 8: Encoding (corrupted Molecule WitnessArgs bytes)
    let bad_mol_tx = base_tx
        .as_advanced_builder()
        .set_witnesses(vec![Bytes::from(vec![0xffu8; 12]).pack()])
        .build();
    assert_script_error(context.verify_tx(&bad_mol_tx, MAX_CYCLES).unwrap_err(), 8);

    // 4. Error 11: EmptyWitnessLock (WitnessArgs.lock = None)
    let none_lock_w = WitnessArgs::new_builder()
        .input_type(Some(Bytes::from(vec![1, 2, 3])).pack())
        .build();
    let empty_lock_tx = base_tx
        .as_advanced_builder()
        .set_witnesses(vec![none_lock_w.as_bytes().pack()])
        .build();
    assert_script_error(context.verify_tx(&empty_lock_tx, MAX_CYCLES).unwrap_err(), 11);

    // 5. Error 12: InvalidWitnessLockLength (0, 2175, 2178, 100_000 bytes; 2177 is mode-prefixed)
    for bad_wlen in [0usize, WITNESS_LOCK_BYTES - 1, WITNESS_LOCK_BYTES + 2, 100_000] {
        let bad_w = WitnessArgs::new_builder()
            .lock(Some(Bytes::from(vec![0u8; bad_wlen])).pack())
            .build();
        let bad_len_tx = base_tx
            .as_advanced_builder()
            .set_witnesses(vec![bad_w.as_bytes().pack()])
            .build();
        assert_script_error(context.verify_tx(&bad_len_tx, MAX_CYCLES).unwrap_err(), 12);
    }

    // 5b. Error 15: InvalidSighashMode for invalid 1-byte prefix (0x02, 0xff)
    for bad_mode in [0x02u8, 0xffu8] {
        let mut bad_payload = vec![bad_mode];
        bad_payload.extend(vec![0u8; WITNESS_LOCK_BYTES]);
        let bad_mode_w = WitnessArgs::new_builder()
            .lock(Some(Bytes::from(bad_payload)).pack())
            .build();
        let bad_mode_tx = base_tx
            .as_advanced_builder()
            .set_witnesses(vec![bad_mode_w.as_bytes().pack()])
            .build();
        assert_script_error(context.verify_tx(&bad_mode_tx, MAX_CYCLES).unwrap_err(), 15);
    }

    // 6. Error 13: SignatureVerificationFailed (bit flip in witness lock, output capacity tamper)
    let valid_w = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; WITNESS_LOCK_BYTES])).pack())
        .build();
    let signed_tx = sign_tx_wots(
        &context,
        base_tx
            .as_advanced_builder()
            .set_witnesses(vec![valid_w.as_bytes().pack()])
            .build(),
        &[0],
        &sk_seed,
        &pub_seed,
    );

    // Flip 1 bit in signature
    let w0_raw: Bytes = signed_tx.witnesses().get(0).unwrap().unpack();
    let w0_ent = WitnessArgsReader::from_slice(&w0_raw).unwrap().to_entity();
    let mut lock_vec = w0_ent.lock().to_opt().unwrap().raw_data().to_vec();
    lock_vec[N + 123] ^= 0x01;
    let bad_sig_w0 = w0_ent
        .as_builder()
        .lock(Some(Bytes::from(lock_vec)).pack())
        .build();
    let bad_sig_tx = signed_tx
        .as_advanced_builder()
        .set_witnesses(vec![bad_sig_w0.as_bytes().pack()])
        .build();
    assert_script_error(context.verify_tx(&bad_sig_tx, MAX_CYCLES).unwrap_err(), 13);

    // Tamper output capacity after signing
    let old_out = signed_tx.outputs().get(0).unwrap();
    let tampered_out = old_out.as_builder().capacity(899u64).build();
    let bad_out_tx = signed_tx
        .as_advanced_builder()
        .set_outputs(vec![tampered_out])
        .build();
    assert_script_error(context.verify_tx(&bad_out_tx, MAX_CYCLES).unwrap_err(), 13);
}

#[test]
fn test_rfc446_python_crosscheck() {
    let mut context = Context::default();
    let contract_out_point = deploy_wots_lock(&mut context);
    let always_out_point = context.deploy_cell(ALWAYS_SUCCESS.clone());
    let always_lock = context
        .build_script(&always_out_point, Bytes::from(vec![7]))
        .expect("always");

    let (sk_seed, pub_seed) = sample_seeds(7);
    let (_, lock_args) = keygen(&sk_seed, &pub_seed);
    let wots_lock = context
        .build_script(&contract_out_point, Bytes::from(lock_args.to_vec()))
        .expect("wots");

    let in0 = context.create_cell(
        CellOutput::new_builder().capacity(500).lock(always_lock).build(),
        Bytes::from(b"input-0-data".to_vec()),
    );
    let in1 = context.create_cell(
        CellOutput::new_builder().capacity(700).lock(wots_lock.clone()).build(),
        Bytes::from(b"input-1-data".to_vec()),
    );
    let in2 = context.create_cell(
        CellOutput::new_builder().capacity(800).lock(wots_lock.clone()).build(),
        Bytes::new(),
    );

    let w1 = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; WITNESS_LOCK_BYTES])).pack())
        .input_type(Some(Bytes::from(b"py-in-type".to_vec())).pack())
        .output_type(Some(Bytes::from(b"py-out-type".to_vec())).pack())
        .build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in0).build())
        .input(CellInput::new_builder().previous_output(in1).build())
        .input(CellInput::new_builder().previous_output(in2).build())
        .output(
            CellOutput::new_builder()
                .capacity(1900)
                .lock(wots_lock)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .witness(Bytes::from(b"always-w".to_vec()).pack())
        .witness(w1.as_bytes().pack())
        .witness(Bytes::from(b"group-extra-w".to_vec()).pack())
        .witness(Bytes::from(b"trailing-w".to_vec()).pack())
        .build();
    let tx = context.complete_tx(tx);
    let tx = sign_tx_wots(&context, tx, &[1, 2], &sk_seed, &pub_seed);

    // Must verify in CKB-VM as well
    context.verify_tx(&tx, MAX_CYCLES).expect("crosscheck tx passes VM");

    let rust_digest = compute_tx_message_all(&context, &tx, &[1, 2]);
    let input_cells_json: Vec<_> = tx
        .inputs()
        .into_iter()
        .map(|inp| {
            let (out, data) = context.get_cell(&inp.previous_output()).unwrap();
            serde_json::json!({
                "cell_output_hex": to_hex(out.as_slice()),
                "cell_data_hex": to_hex(&data),
            })
        })
        .collect();

    let w_all: Vec<Bytes> = tx.witnesses().into_iter().map(|w| w.unpack()).collect();
    let payload = serde_json::json!({
        "tx_hash_hex": to_hex(tx.hash().as_slice()),
        "input_cells": input_cells_json,
        "first_witness_hex": to_hex(&w_all[1]),
        "group_witnesses_hex": [to_hex(&w_all[2])],
        "trailing_witnesses_hex": [to_hex(&w_all[3])],
        "expected_digest_hex": to_hex(&rust_digest),
    });

    let script_path = if PathBuf::from("scripts/verify_rfc446.py").exists() {
        "scripts/verify_rfc446.py"
    } else {
        "../scripts/verify_rfc446.py"
    };

    let mut child = Command::new("python3")
        .arg(script_path)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3 should be available");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "Python RFC 446 cross-check failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_wots_c_unlock_success() {
    let mut context = Context::default();
    let contract_out_point = deploy_wots_c_lock(&mut context);

    let (sk_seed, pk_seed, r) = sample_wots_c_seeds(0);
    let (_, lock_args) = wots_c::keygen(&sk_seed, &pk_seed);
    let lock_script = context
        .build_script(&contract_out_point, Bytes::from(lock_args.to_vec()))
        .expect("script");

    let input_op = context.create_cell(
        CellOutput::new_builder()
            .capacity(1000)
            .lock(lock_script.clone())
            .build(),
        Bytes::new(),
    );
    let w0 = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; C_SIG_BYTES])).pack())
        .build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(input_op).build())
        .output(
            CellOutput::new_builder()
                .capacity(900)
                .lock(lock_script)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .witness(w0.as_bytes().pack())
        .build();
    let tx = context.complete_tx(tx);
    let tx = sign_tx_wots_c(&context, tx, &[0], &sk_seed, &pk_seed, &r);

    let cycles = context.verify_tx(&tx, MAX_CYCLES).expect("wots-c passes");
    let elf_size = binary_len("wots-c-lock");
    println!(
        "[benchmark] wots-c single-input unlock (292 B witness): cycles = {cycles}, elf_bytes = {elf_size} ({:.2} KiB)",
        elf_size as f64 / 1024.0
    );
    assert!(elf_size < 100 * 1024);
}

#[test]
fn test_wots_c_multi_input_same_lock_group() {
    let mut context = Context::default();
    let contract_out_point = deploy_wots_c_lock(&mut context);

    let (sk_seed, pk_seed, r) = sample_wots_c_seeds(1);
    let (_, lock_args) = wots_c::keygen(&sk_seed, &pk_seed);
    let lock_script = context
        .build_script(&contract_out_point, Bytes::from(lock_args.to_vec()))
        .expect("script");

    let in0 = context.create_cell(
        CellOutput::new_builder()
            .capacity(500)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(b"wc-0".to_vec()),
    );
    let in1 = context.create_cell(
        CellOutput::new_builder()
            .capacity(600)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(b"wc-1".to_vec()),
    );
    let w0 = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; C_SIG_BYTES])).pack())
        .input_type(Some(Bytes::from(b"wc-in".to_vec())).pack())
        .output_type(Some(Bytes::from(b"wc-out".to_vec())).pack())
        .build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in0).build())
        .input(CellInput::new_builder().previous_output(in1).build())
        .output(
            CellOutput::new_builder()
                .capacity(1000)
                .lock(lock_script)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .witness(w0.as_bytes().pack())
        .witness(Bytes::from(b"wc-extra-group-w".to_vec()).pack())
        .witness(Bytes::from(b"wc-trailing-w".to_vec()).pack())
        .build();
    let tx = context.complete_tx(tx);
    let tx = sign_tx_wots_c(&context, tx, &[0, 1], &sk_seed, &pk_seed, &r);

    let cycles = context
        .verify_tx(&tx, MAX_CYCLES)
        .expect("wots-c multi-input passes");
    println!("[benchmark] wots-c multi-input (2 cells, shared group): cycles = {cycles}");

    // Tampering trailing witness must fail with 13
    let mut w_all: Vec<Bytes> = tx.witnesses().into_iter().map(|w| w.unpack()).collect();
    w_all[2] = Bytes::from(b"wc-trailing-W".to_vec());
    let bad_tx = tx
        .as_advanced_builder()
        .set_witnesses(w_all.into_iter().map(|w| w.pack()).collect())
        .build();
    assert_script_error(context.verify_tx(&bad_tx, MAX_CYCLES).unwrap_err(), 13);
}

#[test]
fn test_wots_c_error_codes_and_malformed_inputs() {
    let mut context = Context::default();
    let contract_out_point = deploy_wots_c_lock(&mut context);
    let (sk_seed, pk_seed, r) = sample_wots_c_seeds(2);
    let (_, lock_args) = wots_c::keygen(&sk_seed, &pk_seed);
    let valid_lock = context
        .build_script(&contract_out_point, Bytes::from(lock_args.to_vec()))
        .expect("script");

    // Error 10: invalid args length
    for bad_len in [0usize, 16, 31, 33] {
        let bad_lock = context
            .build_script(&contract_out_point, Bytes::from(vec![0x22u8; bad_len]))
            .expect("script");
        let in_op = context.create_cell(
            CellOutput::new_builder().capacity(1000).lock(bad_lock.clone()).build(),
            Bytes::new(),
        );
        let tx = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(in_op).build())
            .output(CellOutput::new_builder().capacity(900).lock(bad_lock).build())
            .output_data(Bytes::new().pack())
            .build();
        let tx = context.complete_tx(tx);
        assert_script_error(context.verify_tx(&tx, MAX_CYCLES).unwrap_err(), 10);
    }

    let in_op = context.create_cell(
        CellOutput::new_builder()
            .capacity(1000)
            .lock(valid_lock.clone())
            .build(),
        Bytes::new(),
    );
    let base_tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(in_op).build())
        .output(
            CellOutput::new_builder()
                .capacity(900)
                .lock(valid_lock)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .build();
    let base_tx = context.complete_tx(base_tx);

    // Error 6: ItemMissing
    assert_script_error(context.verify_tx(&base_tx, MAX_CYCLES).unwrap_err(), 6);

    // Error 8: Encoding
    let bad_mol = base_tx
        .as_advanced_builder()
        .set_witnesses(vec![Bytes::from(vec![0xffu8; 10]).pack()])
        .build();
    assert_script_error(context.verify_tx(&bad_mol, MAX_CYCLES).unwrap_err(), 8);

    // Error 11: EmptyWitnessLock
    let empty_lock = WitnessArgs::new_builder()
        .input_type(Some(Bytes::from(vec![1])).pack())
        .build();
    let empty_tx = base_tx
        .as_advanced_builder()
        .set_witnesses(vec![empty_lock.as_bytes().pack()])
        .build();
    assert_script_error(context.verify_tx(&empty_tx, MAX_CYCLES).unwrap_err(), 11);

    // Error 12: InvalidWitnessLockLength (0, 291, 294, 100_000)
    for bad_wlen in [0usize, C_SIG_BYTES - 1, C_SIG_BYTES + 2, 100_000] {
        let bad_w = WitnessArgs::new_builder()
            .lock(Some(Bytes::from(vec![0u8; bad_wlen])).pack())
            .build();
        let bad_len_tx = base_tx
            .as_advanced_builder()
            .set_witnesses(vec![bad_w.as_bytes().pack()])
            .build();
        assert_script_error(context.verify_tx(&bad_len_tx, MAX_CYCLES).unwrap_err(), 12);
    }

    // Error 15: InvalidSighashMode (0x02)
    let mut bad_mode = vec![0x02u8];
    bad_mode.extend(vec![0u8; C_SIG_BYTES]);
    let bad_mode_w = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(bad_mode)).pack())
        .build();
    let bad_mode_tx = base_tx
        .as_advanced_builder()
        .set_witnesses(vec![bad_mode_w.as_bytes().pack()])
        .build();
    assert_script_error(context.verify_tx(&bad_mode_tx, MAX_CYCLES).unwrap_err(), 15);

    // Error 16: MissingTargetOutput (0 outputs in Partial mode)
    let mut partial_placeholder = vec![MODE_PARTIAL];
    partial_placeholder.extend(vec![0u8; C_SIG_BYTES]);
    let no_out_tx = base_tx
        .as_advanced_builder()
        .set_outputs(vec![])
        .set_outputs_data(vec![])
        .set_witnesses(vec![
            WitnessArgs::new_builder()
                .lock(Some(Bytes::from(partial_placeholder)).pack())
                .build()
                .as_bytes()
                .pack(),
        ])
        .build();
    assert_script_error(context.verify_tx(&no_out_tx, MAX_CYCLES).unwrap_err(), 16);

    // Error 13: tampered signature bit
    let valid_w = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; C_SIG_BYTES])).pack())
        .build();
    let signed_tx = sign_tx_wots_c(
        &context,
        base_tx
            .as_advanced_builder()
            .set_witnesses(vec![valid_w.as_bytes().pack()])
            .build(),
        &[0],
        &sk_seed,
        &pk_seed,
        &r,
    );
    let w0_raw: Bytes = signed_tx.witnesses().get(0).unwrap().unpack();
    let w0_ent = WitnessArgsReader::from_slice(&w0_raw).unwrap().to_entity();
    let mut lock_vec = w0_ent.lock().to_opt().unwrap().raw_data().to_vec();
    lock_vec[C_R_LEN + 20] ^= 0x01;
    let bad_sig_w = w0_ent
        .as_builder()
        .lock(Some(Bytes::from(lock_vec)).pack())
        .build();
    let bad_sig_tx = signed_tx
        .as_advanced_builder()
        .set_witnesses(vec![bad_sig_w.as_bytes().pack()])
        .build();
    assert_script_error(context.verify_tx(&bad_sig_tx, MAX_CYCLES).unwrap_err(), 13);
}

#[test]
fn test_partial_sighash_fee_bump_without_resigning_both_locks() {
    let mut context = Context::default();
    let wots_plus_op = deploy_wots_lock(&mut context);
    let wots_c_op = deploy_wots_c_lock(&mut context);
    let always_op = context.deploy_cell(ALWAYS_SUCCESS.clone());
    let sponsor_lock = context
        .build_script(&always_op, Bytes::from(vec![1]))
        .expect("sponsor");
    let recipient_lock = context
        .build_script(&always_op, Bytes::from(vec![99]))
        .expect("recipient");

    // Create two sponsor fee cells: sponsor_a (low fee) and sponsor_b (replacement 10x fee bump)
    let sponsor_a = context.create_cell(
        CellOutput::new_builder()
            .capacity(500)
            .lock(sponsor_lock.clone())
            .build(),
        Bytes::new(),
    );
    let sponsor_b = context.create_cell(
        CellOutput::new_builder()
            .capacity(800)
            .lock(sponsor_lock.clone())
            .build(),
        Bytes::new(),
    );

    // --- Part A: wots-plus-lock Partial Sighash ---
    let (sk1, pub1) = sample_seeds(10);
    let (_, args1) = keygen(&sk1, &pub1);
    let lock1 = context
        .build_script(&wots_plus_op, Bytes::from(args1.to_vec()))
        .unwrap();
    let vault1 = context.create_cell(
        CellOutput::new_builder().capacity(1000).lock(lock1).build(),
        Bytes::new(),
    );
    let w1_placeholder = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; 1 + WITNESS_LOCK_BYTES])).pack())
        .build();

    let tx1_low_fee = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(vault1).build())
        .input(CellInput::new_builder().previous_output(sponsor_a.clone()).build())
        .output(
            CellOutput::new_builder()
                .capacity(1000)
                .lock(recipient_lock.clone())
                .build(),
        )
        .output(
            CellOutput::new_builder()
                .capacity(490) // fee = 10
                .lock(sponsor_lock.clone())
                .build(),
        )
        .outputs_data([Bytes::new(), Bytes::new()].pack())
        .witness(w1_placeholder.as_bytes().pack())
        .witness(Bytes::from(b"sponsor-a".to_vec()).pack())
        .build();
    let tx1_low_fee = context.complete_tx(tx1_low_fee);
    let tx1_signed = sign_tx_wots_partial(&context, tx1_low_fee, &[0], &sk1, &pub1);
    context
        .verify_tx(&tx1_signed, MAX_CYCLES)
        .expect("wots-plus Partial Sighash passes with sponsor A");

    // Bump fee by swapping sponsor_a -> sponsor_b & lowering Output[1] WITHOUT re-signing!
    let vault1_signed_w = tx1_signed.witnesses().get(0).unwrap();
    let tx1_bumped = tx1_signed
        .as_advanced_builder()
        .set_inputs(vec![
            tx1_signed.inputs().get(0).unwrap(),
            CellInput::new_builder().previous_output(sponsor_b.clone()).build(),
        ])
        .set_outputs(vec![
            tx1_signed.outputs().get(0).unwrap(),
            CellOutput::new_builder()
                .capacity(700) // fee = 100 (10x bump!)
                .lock(sponsor_lock.clone())
                .build(),
        ])
        .set_witnesses(vec![vault1_signed_w, Bytes::from(b"sponsor-b".to_vec()).pack()])
        .build();
    let cycles_plus_partial = context
        .verify_tx(&tx1_bumped, MAX_CYCLES)
        .expect("wots-plus Partial Sighash fee bump passes WITHOUT re-signing");
    println!("[benchmark] wots-plus Partial Sighash (2,177 B) fee-bumped: cycles = {cycles_plus_partial}");

    // --- Part B: wots-c-lock Partial Sighash ---
    let (sk_c, pk_c, r_c) = sample_wots_c_seeds(11);
    let (_, args_c) = wots_c::keygen(&sk_c, &pk_c);
    let lock_c = context
        .build_script(&wots_c_op, Bytes::from(args_c.to_vec()))
        .unwrap();
    let vault_c = context.create_cell(
        CellOutput::new_builder().capacity(1000).lock(lock_c).build(),
        Bytes::new(),
    );
    let wc_placeholder = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; 1 + C_SIG_BYTES])).pack())
        .build();

    let txc_low_fee = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(vault_c).build())
        .input(CellInput::new_builder().previous_output(sponsor_a).build())
        .output(
            CellOutput::new_builder()
                .capacity(1000)
                .lock(recipient_lock)
                .build(),
        )
        .output(
            CellOutput::new_builder()
                .capacity(490)
                .lock(sponsor_lock.clone())
                .build(),
        )
        .outputs_data([Bytes::new(), Bytes::new()].pack())
        .witness(wc_placeholder.as_bytes().pack())
        .witness(Bytes::from(b"sponsor-a".to_vec()).pack())
        .build();
    let txc_low_fee = context.complete_tx(txc_low_fee);
    let txc_signed = sign_tx_wots_c_partial(&context, txc_low_fee, &[0], &sk_c, &pk_c, &r_c);
    context
        .verify_tx(&txc_signed, MAX_CYCLES)
        .expect("wots-c Partial Sighash passes with sponsor A");

    let vault_c_signed_w = txc_signed.witnesses().get(0).unwrap();
    let txc_bumped = txc_signed
        .as_advanced_builder()
        .set_inputs(vec![
            txc_signed.inputs().get(0).unwrap(),
            CellInput::new_builder().previous_output(sponsor_b).build(),
        ])
        .set_outputs(vec![
            txc_signed.outputs().get(0).unwrap(),
            CellOutput::new_builder()
                .capacity(700)
                .lock(sponsor_lock)
                .build(),
        ])
        .set_witnesses(vec![vault_c_signed_w, Bytes::from(b"sponsor-b".to_vec()).pack()])
        .build();
    let cycles_c_partial = context
        .verify_tx(&txc_bumped, MAX_CYCLES)
        .expect("wots-c Partial Sighash fee bump passes WITHOUT re-signing");
    println!("[benchmark] wots-c Partial Sighash (293 B) fee-bumped: cycles = {cycles_c_partial}");
}

#[test]
fn test_partial_sighash_multi_cell_sweep_and_attack_defenses() {
    let mut context = Context::default();
    let wots_c_op = deploy_wots_c_lock(&mut context);
    let always_op = context.deploy_cell(ALWAYS_SUCCESS.clone());
    let sponsor_lock = context
        .build_script(&always_op, Bytes::from(vec![1]))
        .expect("sponsor");
    let recipient_lock = context
        .build_script(&always_op, Bytes::from(vec![2]))
        .expect("recipient");
    let attacker_lock = context
        .build_script(&always_op, Bytes::from(vec![3]))
        .expect("attacker");

    let (sk_c, pk_c, r_c) = sample_wots_c_seeds(12);
    let (_, args_c) = wots_c::keygen(&sk_c, &pk_c);
    let lock_c = context
        .build_script(&wots_c_op, Bytes::from(args_c.to_vec()))
        .unwrap();

    // Two Vault cells in same Script Group + third unrelated cell with identical lock_args for replay test
    let vault_a = context.create_cell(
        CellOutput::new_builder().capacity(600).lock(lock_c.clone()).build(),
        Bytes::new(),
    );
    let vault_b = context.create_cell(
        CellOutput::new_builder().capacity(400).lock(lock_c.clone()).build(),
        Bytes::new(),
    );
    let vault_replay = context.create_cell(
        CellOutput::new_builder().capacity(600).lock(lock_c).build(),
        Bytes::new(),
    );
    let sponsor_in = context.create_cell(
        CellOutput::new_builder()
            .capacity(500)
            .lock(sponsor_lock.clone())
            .build(),
        Bytes::new(),
    );

    let wc_placeholder = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; 1 + C_SIG_BYTES])).pack())
        .build();
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(vault_a).build())
        .input(CellInput::new_builder().previous_output(vault_b.clone()).build())
        .input(CellInput::new_builder().previous_output(sponsor_in).build())
        .output(
            CellOutput::new_builder()
                .capacity(1000)
                .lock(recipient_lock)
                .build(),
        )
        .output(
            CellOutput::new_builder()
                .capacity(490)
                .lock(sponsor_lock)
                .build(),
        )
        .outputs_data([Bytes::new(), Bytes::new()].pack())
        .witness(wc_placeholder.as_bytes().pack())
        .witness(Bytes::from(b"group-extra".to_vec()).pack())
        .witness(Bytes::from(b"sponsor".to_vec()).pack())
        .build();
    let tx = context.complete_tx(tx);
    let signed_tx = sign_tx_wots_c_partial(&context, tx, &[0, 1], &sk_c, &pk_c, &r_c);
    context
        .verify_tx(&signed_tx, MAX_CYCLES)
        .expect("multi-cell Partial Sighash sweep passes");

    // Attack 1: Steal 1 shannon from Output[0] -> must fail (13)
    let orig_out0 = signed_tx.outputs().get(0).unwrap();
    let steal_tx = signed_tx
        .as_advanced_builder()
        .set_outputs(vec![
            orig_out0.clone().as_builder().capacity(999u64).build(),
            signed_tx.outputs().get(1).unwrap(),
        ])
        .build();
    assert_script_error(context.verify_tx(&steal_tx, MAX_CYCLES).unwrap_err(), 13);

    // Attack 2: Redirect Output[0] to attacker lock -> must fail (13)
    let redirect_tx = signed_tx
        .as_advanced_builder()
        .set_outputs(vec![
            orig_out0.as_builder().lock(attacker_lock).build(),
            signed_tx.outputs().get(1).unwrap(),
        ])
        .build();
    assert_script_error(context.verify_tx(&redirect_tx, MAX_CYCLES).unwrap_err(), 13);

    // Attack 3: Replay signature against `vault_replay` (same lock_args, different OutPoint) -> must fail (13)
    let replay_tx = signed_tx
        .as_advanced_builder()
        .set_inputs(vec![
            CellInput::new_builder().previous_output(vault_replay).build(),
            CellInput::new_builder().previous_output(vault_b).build(),
            signed_tx.inputs().get(2).unwrap(),
        ])
        .build();
    assert_script_error(context.verify_tx(&replay_tx, MAX_CYCLES).unwrap_err(), 13);

    // Attack 4: Flip mode byte 0x01 -> 0x00 -> must fail (13)
    let w0_raw: Bytes = signed_tx.witnesses().get(0).unwrap().unpack();
    let w0_ent = WitnessArgsReader::from_slice(&w0_raw).unwrap().to_entity();
    let mut lock_bytes = w0_ent.lock().to_opt().unwrap().raw_data().to_vec();
    lock_bytes[0] = 0x00;
    let flipped_w0 = w0_ent
        .as_builder()
        .lock(Some(Bytes::from(lock_bytes)).pack())
        .build();
    let flipped_tx = signed_tx
        .as_advanced_builder()
        .set_witnesses(vec![
            flipped_w0.as_bytes().pack(),
            signed_tx.witnesses().get(1).unwrap(),
            signed_tx.witnesses().get(2).unwrap(),
        ])
        .build();
    assert_script_error(context.verify_tx(&flipped_tx, MAX_CYCLES).unwrap_err(), 13);
}
