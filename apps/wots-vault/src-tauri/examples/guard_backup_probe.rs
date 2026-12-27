//! Probes real `src-tauri` keystore & Mobile Guard serialization to measure QR URI byte lengths,
//! inline envelope boundaries, `.woov` backup file growth, and phone-side backup entry sizes.
//!
//! Run:
//!   cargo run --manifest-path apps/wots-vault/src-tauri/Cargo.toml --release --example guard_backup_probe

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use wots_vault_lib::guard::{
    DeviceGuardState, GuardBackupPayload, GuardBurnPayload, GuardPairPayload, compute_guard_code6,
    decode_guard_uri,
};
use wots_vault_lib::keystore::{PublicBurnReceipt, UnlockedKeystore};
use wots_vault_lib::vault::{BurnReceiptUpdate, SighashModeArg, SignRequest, VaultVariant};

#[allow(clippy::too_many_arguments)]
fn burn_one(
    ks: &mut UnlockedKeystore,
    ks_path: &Path,
    guard: &DeviceGuardState,
    variant: VaultVariant,
    mode: SighashModeArg,
    dest: &str,
    n_partial_inputs: usize,
    qr_cases: &mut Vec<Value>,
    burn_receipt_samples: &mut Vec<Value>,
    label: &str,
) -> Value {
    let snap = ks.snapshot(variant);
    let entry_info = snap
        .vaults
        .iter()
        .find(|v| v.has_secret_key && v.backup_confirmed)
        .expect("an unburned, confirmed vault must exist");
    let idx = entry_info.index;

    let msg_hex = format!("0x{}", "cd".repeat(32));
    let mut partial_inputs = Vec::new();
    if mode == SighashModeArg::Partial {
        for j in 0..n_partial_inputs {
            partial_inputs.push(wots_vault_lib::vault::FrozenInputRef {
                tx_hash: format!("0x{:064x}", 1000 + j as u64),
                index: j as u32,
                capacity_shannons: "10000000000".into(),
                output_data_hex: "0x".into(),
            });
        }
    }

    // App `App.tsx` passes `serializePreparedAllTx(prepared)` for `All` and JSON for `Partial`.
    let tx_hex_fake = "ab".repeat(if mode == SighashModeArg::All { 578 } else { 862 });
    let prepared_tx_json = Some(format!(
        "{{\"mode\":\"{}\",\"unsignedTxBytesHex\":\"0x{}\",\"feeShannons\":\"{}\",\"outputShannons\":\"{}\"}}",
        if mode == SighashModeArg::All { "all" } else { "partial" },
        tx_hex_fake,
        if mode == SighashModeArg::All { "1200" } else { "0" },
        "9999999999"
    ));

    ks.sign_once_and_burn(
        ks_path,
        SignRequest {
            variant,
            sighash_mode: mode,
            index: idx,
            msg_hex,
            tx_hash: format!("0x{:064x}", idx as u64 + 7777),
            destination: dest.to_string(),
            partial_inputs,
            partial_output_shannons: if mode == SighashModeArg::Partial {
                Some("9999999999".into())
            } else {
                None
            },
            fee_shannons: Some(2000),
            prepared_tx_json: prepared_tx_json.clone(),
         signed_tx_bytes_hex: None, cycles: None, },
        1_760_001_000,
    )
    .expect("sign_once_and_burn must succeed");

    ks.update_burn_receipt(
        ks_path,
        variant,
        idx,
        BurnReceiptUpdate {
            tx_hash: format!("0x{:064x}", idx as u64 + 7777),
            cycles: Some(9_793_226),
            fee_shannons: Some(2000),
            increment_bump: false,
            mark_broadcast_completed: Some(true),
                signed_tx_bytes_hex: None,
                broadcast_outcome: None,
            },
    )
    .expect("update_burn_receipt");
    ks.record_tx_observation(ks_path, variant, idx, "committed", Some(6), 1_760_001_100, None)
        .unwrap();

    let (tomb_nonce, tomb_cipher) = ks.seal_entry_burn_tombstone(variant, idx).unwrap();
    let entry_ref = ks.get_entry_summary(variant, idx).unwrap();
    let record = entry_ref.burn_record.as_ref().unwrap();
    let burn_session = guard
        .build_burn_qr_session(entry_ref, record, tomb_nonce, tomb_cipher)
        .expect("build_burn_qr_session");

    qr_cases.push(json!({
        "label": format!("burn_{label}"),
        "action": "burn",
        "uri": burn_session.uri,
        "render_px": 220,
    }));

    let p: GuardBurnPayload = decode_guard_uri(&burn_session.uri, "burn").unwrap();
    let sample_receipt = PublicBurnReceipt {
        variant: p.variant,
        index: p.index,
        lock_args_hex: p.lock_args_hex.clone(),
        pk_root_hex: p.pk_root_hex.clone(),
        pub_seed_hex: p.pub_seed_hex.clone(),
        randomizer_hex: p.randomizer_hex.clone(),
        created_at_unix: p.created_at_unix,
        tombstone_nonce_b64: p.tombstone_nonce_b64.clone(),
        tombstone_cipher_b64: p.tombstone_cipher_b64.clone(),
        burn_record: p.burn_record.clone(),
    };
    let sample_receipt_json = serde_json::to_value(&sample_receipt).unwrap();
    burn_receipt_samples.push(sample_receipt_json.clone());

    // Import PC keystore size after burn (before vs after `mark_burn_synced_to_guard`):
    let file_after_burn = fs::metadata(ks_path).unwrap().len() as usize;

    // Simulate `confirm_burn_receipt_sync` PC-side effect (`mark_burn_synced_to_guard`):
    let pc_wit_chars = record.witness_lock_hex.as_ref().map(|s| s.len()).unwrap_or(0);
    let pc_prep_chars = record.prepared_tx_json.as_ref().map(|s| s.len()).unwrap_or(0);
    ks.mark_burn_synced_to_guard(ks_path, variant, idx, None).unwrap();
    let file_after_burn_sync = fs::metadata(ks_path).unwrap().len() as usize;

    json!({
        "label": label,
        "index": idx,
        "tombstone_cipher_raw_bytes": B64.decode(&p.tombstone_cipher_b64).unwrap().len(),
        "burn_uri_bytes": burn_session.uri.len(),
        "compact_burn_record_witness_lock_chars": p.burn_record.witness_lock_hex.as_ref().map(|s| s.len()).unwrap_or(0),
        "compact_burn_record_partial_inputs_count": p.burn_record.partial_inputs.len(),
        "pc_woov_file_bytes_after_burn": file_after_burn,
        "pc_woov_file_bytes_after_burn_sync": file_after_burn_sync,
        "pc_keeps_witness_lock_hex_chars_on_pc": pc_wit_chars,
        "pc_keeps_prepared_tx_json_chars_on_pc": pc_prep_chars,
        "public_burn_receipt_json_bytes_on_phone": serde_json::to_vec(&sample_receipt_json).unwrap().len(),
        "note_same_file_ks_index": ks.total_vault_count(),
    })
}

fn workspace_early() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).unwrap().to_path_buf()
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--verify-shadow" {
        let file = &args[2];
        let backup_json = fs::read_to_string(file).unwrap();
        let case: Value = serde_json::from_str(
            &fs::read_to_string(
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).unwrap().join("build/bench-guard-recovery-case.json")
            ).unwrap(),
        ).unwrap();
        let pass = case["passphrase"].as_str().unwrap();
        let dest_path = PathBuf::from(format!("/tmp/woov-shadow-import-verify-{}.enc", std::process::id()));
        let _ = fs::remove_file(&dest_path);
        let imported = UnlockedKeystore::import_encrypted_backup(&dest_path, &backup_json, pass)
            .expect("real import_encrypted_backup on phone-assembled shadow must succeed");
        let snap = imported.snapshot(VaultVariant::WotsC);
        let find_v = |la: &str| -> Option<&wots_vault_lib::vault::VaultInfo> {
            snap.vaults.iter().find(|v| v.lock_args_hex.eq_ignore_ascii_case(la))
        };
        let exp = &case["expected"];
        let la_a = exp["a"]["lock_args_hex"].as_str().unwrap();
        let la_b = exp["b"]["lock_args_hex"].as_str().unwrap();
        let la_c = exp["c"]["lock_args_hex"].as_str().unwrap();
        let va = find_v(la_a);
        let vb = find_v(la_b);
        let vc = find_v(la_c);
        let summary = json!({
            "import_succeeded": true,
            "total_wots_c_vaults_restored": snap.vaults.len(),
            "active_secret_count": snap.active_secret_count,
            "burned_key_count": snap.burned_key_count,
            "vault_A_unburned_patch_on_phone": {
                "present": va.is_some(),
                "has_secret_key_restored": va.map(|v| v.has_secret_key).unwrap_or(false),
            },
            "vault_B_burned_and_BURN_synced_to_phone": {
                "present": vb.is_some(),
                "has_secret_key_restored": vb.map(|v| v.has_secret_key).unwrap_or(false),
                "has_burn_record": vb.map(|v| v.burn_record.is_some()).unwrap_or(false),
            },
            "vault_C_burned_on_PC_but_BURN_QR_not_synced_to_phone": {
                "present": vc.is_some(),
                "sk_seed_resurrected_on_new_pc": vc.map(|v| v.has_secret_key).unwrap_or(false),
                "sk_seed_hex_matches_pc_pre_burn_key": vc.map(|v| {
                    imported.get_entry_summary(VaultVariant::WotsC, v.index).unwrap().sk_seed_hex.as_deref() == exp["c"]["orig_sk_before_burn_on_pc"].as_str()
                }).unwrap_or(false),
                "has_burn_record_in_keystore": vc.map(|v| v.burn_record.is_some()).unwrap_or(false),
                "note": "Chain UTXO is already spent so chain rejects double-spend, but keystore cryptographically regains sk_seed because phone still holds incremental patch without burn receipt",
            },
        });
        println!("RECOVERY_VERIFY_RESULT={}", serde_json::to_string(&summary).unwrap());
        fs::write(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).unwrap().join("build/bench-guard-recovery-verify.json"),
            serde_json::to_string_pretty(&summary).unwrap(),
        ).unwrap();
        return;
    }
    let dir = PathBuf::from(format!("/tmp/woov-guard-probe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let pass = "probe-passphrase-123";
    let now = 1_760_000_000u64;
    let mut out = serde_json::Map::new();
    let mut qr_cases: Vec<Value> = Vec::new();

    // --- 1. PAIR inline_envelope boundary & URI size vs vault count ---
    // Measure with all entries backup_confirmed = true (confirmed flow, no nested pending patches).
    let mut ks_pair = UnlockedKeystore::create_new(&dir.join("ks_pair.enc"), pass, now).unwrap();
    let mut guard_pair = DeviceGuardState::load_or_init(&dir.join("dev_pair.json"), now).unwrap();
    guard_pair.device_name = "MacBook-Pro.local".into();
    guard_pair.save(&dir.join("dev_pair.json")).unwrap();

    let mut pair_rows = Vec::new();
    let mut max_inline_uri_len = 0usize;
    let mut min_non_inline_uri_len = usize::MAX;
    let mut over_2331_inline_total_vaults: Vec<usize> = Vec::new();
    let mut inline_transition_at: Vec<Value> = Vec::new();
    let mut prev_inline: Option<bool> = None;
    let mut non_inline_example_added = None;

    for add in 0..=120usize {
        let ks_path = dir.join("ks_pair.enc");
        let meta = guard_pair.build_envelope_meta(ks_pair.total_vault_count(), now + add as u64);
        ks_pair.save_durable_with_meta(&ks_path, Some(meta.clone())).unwrap();
        let env = ks_pair.read_or_seal_envelope(&ks_path, Some(meta)).unwrap();
        let env_json_len = serde_json::to_string(&env).unwrap().len();
        let file_len = fs::metadata(&ks_path).unwrap().len() as usize;
        let session = guard_pair.begin_pairing(&dir.join("dev_pair.json"), &env, now + add as u64).unwrap();
        let uri_len = session.uri.len();
        if session.inline_envelope_included {
            max_inline_uri_len = max_inline_uri_len.max(uri_len);
            if uri_len > 2331 {
                over_2331_inline_total_vaults.push(ks_pair.total_vault_count());
            }
            // Save a sample near upper end for QR rendering tests:
            if uri_len > 2000 {
                qr_cases.push(json!({
                    "label": format!("pair_inline_large_v{}", ks_pair.total_vault_count()),
                    "action": "pair",
                    "uri": session.uri,
                    "render_px": 220,
                }));
            }
        } else {
            min_non_inline_uri_len = min_non_inline_uri_len.min(uri_len);
            if non_inline_example_added.is_none() {
                non_inline_example_added = Some(add);
                qr_cases.push(json!({
                    "label": format!("pair_non_inline_v{}", ks_pair.total_vault_count()),
                    "action": "pair",
                    "uri": session.uri,
                    "render_px": 220,
                }));
            }
        }
        if prev_inline != Some(session.inline_envelope_included) {
            inline_transition_at.push(json!({
                "total_vaults": ks_pair.total_vault_count(),
                "inline": session.inline_envelope_included,
                "compact_env_json_b": env_json_len,
                "pair_uri_b": uri_len,
            }));
            prev_inline = Some(session.inline_envelope_included);
        }
        if add <= 8 || session.inline_envelope_included && uri_len > 2200 {
            pair_rows.push(json!({
                "total_vaults": ks_pair.total_vault_count(),
                "compact_env_json_bytes": env_json_len,
                "pretty_woov_file_bytes": file_len,
                "inline_envelope_included": session.inline_envelope_included,
                "pair_uri_bytes": uri_len,
                "fits_qr_v40_m_2331": uri_len <= 2331,
            }));
        }
        ks_pair
            .create_next_vault_with_options(&ks_path, VaultVariant::WotsC, now + 1000 + add as u64, true, None)
            .unwrap();
    }

    let fresh_ks_path = dir.join("ks_fresh.enc");
    let ks_fresh_init = UnlockedKeystore::create_new(&fresh_ks_path, pass, now).unwrap();
    let fresh_file_b = fs::metadata(&fresh_ks_path).unwrap().len() as usize;
    let fresh_env = ks_fresh_init.read_or_seal_envelope(&fresh_ks_path, None).unwrap();
    let fresh_compact_env_b = serde_json::to_string(&fresh_env).unwrap().len();

    // Fresh inline PAIR QR URI sample:
    {
        let env = fresh_env.clone();
        let s = guard_pair.begin_pairing(&dir.join("dev_pair.json"), &env, now).unwrap();
        qr_cases.push(json!({"label": "pair_inline_fresh", "action": "pair", "uri": s.uri, "render_px": 220}));
    }

    println!(
        "PAIR boundary: max inline URI = {} B, min non-inline URI = {} B, inline URIs >2331 B at total_vaults = {:?}",
        max_inline_uri_len, min_non_inline_uri_len, over_2331_inline_total_vaults
    );
    println!("Inline transitions: {}", serde_json::to_string(&inline_transition_at).unwrap());

    // Also test `meta = None` envelope (compact 1,480 B <= 1,600 -> inline_envelope IS included):
    // If inline is ever included, how long is the PAIR QR URI?
    let ks_nomet_path = dir.join("ks_nomet.enc");
    let ks_nomet = UnlockedKeystore::create_new(&ks_nomet_path, pass, now).unwrap();
    // create_new already saved with meta=None -> read_or_seal_envelope returns envelope without meta
    let env_nomet = ks_nomet.read_or_seal_envelope(&ks_nomet_path, None).unwrap();
    let s_inline_nomet = guard_pair.begin_pairing(&dir.join("dev_pair.json"), &env_nomet, now).unwrap();
    let inline_meta_none_env_json_b = serde_json::to_string(&env_nomet).unwrap().len();
    let inline_meta_none_uri_b = s_inline_nomet.uri.len();
    let inline_meta_none_included = s_inline_nomet.inline_envelope_included;
    qr_cases.push(json!({
        "label": "pair_inline_meta_none_would_be_emitted",
        "action": "pair",
        "uri": s_inline_nomet.uri,
        "render_px": 220,
    }));
    out.insert("pair_inline_meta_none_test".into(), json!({
        "note": "In real app create_keystore writes meta into keystore.enc so fresh compact env JSON is 1656 B (>1600 -> inline never emitted). If meta were absent (env 1480 B), inline IS emitted and URI length is:",
        "env_json_b": inline_meta_none_env_json_b,
        "inline_included": inline_meta_none_included,
        "pair_uri_b": inline_meta_none_uri_b,
    }));

    out.insert(
        "pair".into(),
        json!({
            "max_inline_envelope_bytes_const": 1600,
            "fresh_total_vaults": 2,
            "fresh_compact_env_json_bytes": fresh_compact_env_b,
            "fresh_pretty_woov_file_bytes": fresh_file_b,
            "max_inline_uri_bytes_observed": max_inline_uri_len,
            "min_non_inline_uri_bytes_observed": min_non_inline_uri_len,
            "over_2331_inline_total_vaults": over_2331_inline_total_vaults,
            "inline_transitions": inline_transition_at,
            "non_inline_first_at_added": non_inline_example_added,
            "sample_rows": pair_rows,
            "qr_v40_m_byte_capacity": 2331,
        }),
    );

    // --- Setup paired keystore for BACKUP / APPROVE / BURN probes ---
    let ks_path = dir.join("keystore.enc");
    let dev_path = dir.join("device.json");
    let mut ks = UnlockedKeystore::create_new(&ks_path, pass, now).unwrap();
    let mut guard = DeviceGuardState::load_or_init(&dev_path, now).unwrap();
    guard.device_name = "MacBook-Pro.local".into();
    guard.save(&dev_path).unwrap();

    let env_for_pair = ks.read_or_seal_envelope(&ks_path, None).unwrap();
    let ps = guard.begin_pairing(&dev_path, &env_for_pair, now).unwrap();
    let pp: GuardPairPayload = decode_guard_uri(&ps.uri, "pair").unwrap();
    let code = compute_guard_code6(
        &pp.pairing_secret_hex,
        "PAIR",
        &guard.device_id,
        "pair",
        &pp.keystore_digest_hex,
    )
    .unwrap();
    guard
        .confirm_pairing(&dev_path, &code, ks.kdf_salt_b64(), now)
        .unwrap();
    assert!(guard.paired);

    // --- 2. BACKUP QR sizes ---
    let mut backup_info = serde_json::Map::new();
    let mut sample_patches = Vec::new();
    for (variant, label) in [(VaultVariant::WotsC, "wots_c"), (VaultVariant::WotsPlus, "wots_plus")] {
        guard.revision += 1;
        let meta = guard.build_envelope_meta(ks.total_vault_count() + 1, now + 10);
        ks.create_next_vault_with_options(&ks_path, variant, now + 10, false, Some(meta.clone()))
            .unwrap();
        let snap = ks.snapshot(variant);
        let vinfo = &snap.vaults[snap.vaults.len() - 1];
        let patch = ks
            .get_or_create_backup_patch(&ks_path, variant, vinfo.index, Some(meta.clone()))
            .unwrap();
        let sess = guard
            .build_backup_qr_session(ks.kdf_salt_b64(), &patch)
            .unwrap();
        let bp: GuardBackupPayload = decode_guard_uri(&sess.uri, "backup").unwrap();
        let _ = bp;
        let patch_ct_bytes = B64.decode(&patch.patch_cipher_b64).unwrap().len();
        let patch_plain_bytes = patch_ct_bytes - 16;
        backup_info.insert(
            format!("{label}_backup"),
            json!({
                "index": patch.index,
                "patch_cipher_b64_chars": patch.patch_cipher_b64.len(),
                "patch_cipher_raw_bytes": patch_ct_bytes,
                "patch_plaintext_json_bytes_est": patch_plain_bytes,
                "uri_bytes": sess.uri.len(),
                "spec_doc_claimed_patch_bytes": 180,
            }),
        );
        qr_cases.push(json!({"label": format!("backup_{label}"), "action": "backup", "uri": sess.uri, "render_px": 220}));
        sample_patches.push(patch.clone());

        let code_b = compute_guard_code6(
            guard.active_pairing_secret_hex.as_deref().unwrap(),
            "BACKUP",
            &guard.device_id,
            &patch.lock_args_hex.to_lowercase(),
            &patch.content_hash_hex.to_lowercase(),
        )
        .unwrap();
        guard
            .verify_backup_code(&patch.lock_args_hex, &patch.content_hash_hex, &code_b)
            .unwrap();
        ks.confirm_vault_backup_entry(&ks_path, variant, vinfo.index, Some(meta))
            .unwrap();
    }

    // Unconfirmed vault nested patch bloat in PC `.woov` vs confirmed vault size:
    guard.revision += 1;
    let meta_u = guard.build_envelope_meta(ks.total_vault_count() + 1, now + 20);
    ks.create_next_vault_with_options(&ks_path, VaultVariant::WotsC, now + 20, false, Some(meta_u.clone()))
        .unwrap();
    let size_with_1_unconfirmed = fs::metadata(&ks_path).unwrap().len() as usize;
    let unconf_snap = ks.snapshot(VaultVariant::WotsC);
    let unconf_idx = unconf_snap.vaults[unconf_snap.vaults.len() - 1].index;
    ks.confirm_vault_backup_entry(&ks_path, VaultVariant::WotsC, unconf_idx, Some(meta_u))
        .unwrap();
    let size_after_confirming = fs::metadata(&ks_path).unwrap().len() as usize;

    // Long device name (64 chars, max allowed by `set_guard_device_name`):
    guard.device_name = "D".repeat(64);
    let sess_long = guard.build_backup_qr_session(ks.kdf_salt_b64(), &sample_patches[0]).unwrap();
    qr_cases.push(json!({"label": "backup_long_device_name", "action": "backup", "uri": sess_long.uri, "render_px": 220}));
    guard.device_name = "MacBook-Pro.local".into();

    out.insert("backup".into(), json!({
        "details": backup_info,
        "long_64char_device_name_backup_uri_bytes": sess_long.uri.len(),
        "pc_woov_size_with_unconfirmed_pending_patch_entry": size_with_1_unconfirmed,
        "pc_woov_size_after_confirming_same_entry": size_after_confirming,
        "nested_pending_patch_overhead_per_unconfirmed_vault": size_with_1_unconfirmed as i64 - size_after_confirming as i64,
    }));

    // --- 3. APPROVE QR sizes (rendered at size=156 px in Send sheet!) ---
    let dest_testnet = "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew";
    let dest_mainnet_like = format!("ckb1{}", &dest_testnet[4..]);
    let digest_hex = format!("0x{}", "ab".repeat(32));

    let v2_snap = ks.snapshot(VaultVariant::WotsC);
    let v2_unburned = v2_snap
        .vaults
        .iter()
        .find(|v| v.has_secret_key && v.backup_confirmed)
        .unwrap();
    let approve_v2_all = guard
        .build_approve_qr_session(
            VaultVariant::WotsC,
            v2_unburned.index,
            &v2_unburned.lock_args_hex,
            &digest_hex,
            SighashModeArg::All,
            dest_testnet.to_string(),
            "9999999999999".into(),
            "2000".into(),
        )
        .unwrap();
    let approve_v2_partial = guard
        .build_approve_qr_session(
            VaultVariant::WotsC,
            v2_unburned.index,
            &v2_unburned.lock_args_hex,
            &digest_hex,
            SighashModeArg::Partial,
            dest_mainnet_like.clone(),
            "9999999999999".into(),
            "50000".into(),
        )
        .unwrap();
    let approve_v1_all = guard
        .build_approve_qr_session(
            VaultVariant::WotsPlus,
            0,
            &ks.snapshot(VaultVariant::WotsPlus).vaults[0].lock_args_hex,
            &digest_hex,
            SighashModeArg::All,
            dest_testnet.to_string(),
            "9999999999999".into(),
            "2000".into(),
        )
        .unwrap();

    qr_cases.push(json!({"label": "approve_v2_all", "action": "approve", "uri": approve_v2_all.uri, "render_px": 156}));
    qr_cases.push(json!({"label": "approve_v2_partial", "action": "approve", "uri": approve_v2_partial.uri, "render_px": 156}));
    qr_cases.push(json!({"label": "approve_v1_all", "action": "approve", "uri": approve_v1_all.uri, "render_px": 156}));
    let dest_short45 = format!("ckb1q{}", "y".repeat(40)); // 5 + 40 = 45 chars
    let approve_short = guard.build_approve_qr_session(
        VaultVariant::WotsC, v2_unburned.index, &v2_unburned.lock_args_hex, &digest_hex,
        SighashModeArg::All, dest_short45.clone(), "999999999".into(), "2000".into(),
    ).unwrap();
    qr_cases.push(json!({"label": "approve_short45_addr", "action": "approve", "uri": approve_short.uri, "render_px": 156}));
    out.insert("approve_short45_uri_bytes".into(), json!({"uri_bytes": approve_short.uri.len(), "dest_chars": dest_short45.chars().count()}));

    out.insert("approve".into(), json!({
        "destination_testnet_chars": dest_testnet.chars().count(),
        "destination_mainnet_like_chars": dest_mainnet_like.chars().count(),
        "approve_v2_all_uri_bytes": approve_v2_all.uri.len(),
        "approve_v2_partial_uri_bytes": approve_v2_partial.uri.len(),
        "approve_v1_all_uri_bytes": approve_v1_all.uri.len(),
        "rendered_at_px_in_send_sheet": 156,
    }));

    // --- 4. BURN QR + `.woov` growth after burns ---
    let mut burn_receipt_samples = Vec::new();
    let mut burn_rows = Vec::new();
    // Track `.woov` file size deltas for each burn on `ks`:
    let mut prev_woov_size = fs::metadata(&ks_path).unwrap().len() as usize;
    for (variant, mode, label, np) in [
        (VaultVariant::WotsC, SighashModeArg::All, "wots_c_all", 0),
        (VaultVariant::WotsC, SighashModeArg::Partial, "wots_c_partial", 2),
        (VaultVariant::WotsPlus, SighashModeArg::All, "wots_plus_all", 0),
        (VaultVariant::WotsPlus, SighashModeArg::Partial, "wots_plus_partial", 2),
    ] {
        // Ensure vault is confirmed before burning (initial vaults #0 and newly confirmed ones):
        let row = burn_one(
            &mut ks,
            &ks_path,
            &guard,
            variant,
            mode,
            dest_testnet,
            np,
            &mut qr_cases,
            &mut burn_receipt_samples,
            label,
        );
        let cur_woov = fs::metadata(&ks_path).unwrap().len() as usize;
        burn_rows.push(json!({
            "burn_case": row,
            "pc_woov_growth_delta_bytes_for_this_burn": cur_woov as i64 - prev_woov_size as i64,
        }));
        prev_woov_size = cur_woov;
    }

    // HANDOVER QR sample:
    let ho = guard.begin_handover(&dev_path, &ks.read_or_seal_envelope(&ks_path, None).unwrap(), now + 9999).unwrap();
    qr_cases.push(json!({"label": "handover", "action": "handover", "uri": ho.uri, "render_px": 220}));
    out.insert("handover_uri_bytes".into(), json!(ho.uri.len()));

    out.insert("burn".into(), json!(burn_rows));

    // --- 5. PC `.woov` backup file size vs N vaults (unburned, confirmed) ---
    let mut woov_growth_rows = Vec::new();
    let ks_grow_path = dir.join("ks_grow.enc");
    let mut ks_grow = UnlockedKeystore::create_new(&ks_grow_path, pass, now).unwrap();
    for target in [2usize, 10, 50, 100, 200, 500, 1000] {
        while ks_grow.total_vault_count() < target {
            ks_grow
                .create_next_vault_with_options(&ks_grow_path, VaultVariant::WotsC, now, true, None)
                .unwrap();
        }
        let fsize = fs::metadata(&ks_grow_path).unwrap().len() as usize;
        woov_growth_rows.push(json!({"total_vaults": ks_grow.total_vault_count(), "woov_file_bytes": fsize}));
    }
    out.insert("woov_unburned_growth".into(), json!(woov_growth_rows));

    // --- 6. Clean A/B/C phone-shadow recovery simulation on a dedicated keystore ---
    // Passphrase is the same `pass` so Node-assembled shadow `.woov` can be imported by real Rust `import_encrypted_backup`.
    let rec_ks_path = dir.join("ks_rec.enc");
    let rec_dev_path = dir.join("dev_rec.json");
    let mut ks_rec = UnlockedKeystore::create_new(&rec_ks_path, pass, now).unwrap();
    let mut guard_rec = DeviceGuardState::load_or_init(&rec_dev_path, now).unwrap();
    guard_rec.device_name = "MacBook-Pro.local".into();
    guard_rec.save(&rec_dev_path).unwrap();

    // Ensure on-disk file has meta matching real app `.woov` shape:
    ks_rec.save_durable_with_meta(&rec_ks_path, Some(guard_rec.build_envelope_meta(2, now))).unwrap();
    let env_pair_time = ks_rec.read_or_seal_envelope(&rec_ks_path, None).unwrap();

    let psr = guard_rec.begin_pairing(&rec_dev_path, &env_pair_time, now).unwrap();
    let ppr: GuardPairPayload = decode_guard_uri(&psr.uri, "pair").unwrap();
    let pcode = compute_guard_code6(&ppr.pairing_secret_hex, "PAIR", &guard_rec.device_id, "pair", &ppr.keystore_digest_hex).unwrap();
    guard_rec.confirm_pairing(&rec_dev_path, &pcode, ks_rec.kdf_salt_b64(), now).unwrap();
    ks_rec.mark_all_backups_confirmed(&rec_ks_path, Some(guard_rec.build_envelope_meta(2, now))).unwrap();
    ks_rec.set_guard_binding(true, guard_rec.revision, Some(guard_rec.device_id.clone()));
    ks_rec.save_durable_with_meta(&rec_ks_path, Some(guard_rec.build_envelope_meta(2, now))).unwrap();
    let env_pair_time = ks_rec.read_or_seal_envelope(&rec_ks_path, None).unwrap();

    // Helper to create+backup+confirm one vault and return (lock_args_hex, index, patch):
    let make_backed_vault = |ks: &mut UnlockedKeystore, guard: &mut DeviceGuardState, offset: u64| -> (String, u32, wots_vault_lib::keystore::EncryptedVaultPatch) {
        guard.revision += 1;
        let meta = guard.build_envelope_meta(ks.total_vault_count() + 1, now + offset);
        ks.create_next_vault_with_options(&rec_ks_path, VaultVariant::WotsC, now + offset, false, Some(meta.clone())).unwrap();
        let snap = ks.snapshot(VaultVariant::WotsC);
        let vi = &snap.vaults[snap.vaults.len() - 1];
        let patch = ks.get_or_create_backup_patch(&rec_ks_path, VaultVariant::WotsC, vi.index, Some(meta.clone())).unwrap();
        let code_b = compute_guard_code6(
            guard.active_pairing_secret_hex.as_deref().unwrap(), "BACKUP", &guard.device_id,
            &patch.lock_args_hex.to_lowercase(), &patch.content_hash_hex.to_lowercase(),
        ).unwrap();
        guard.verify_backup_code(&patch.lock_args_hex, &patch.content_hash_hex, &code_b).unwrap();
        ks.confirm_vault_backup_entry(&rec_ks_path, VaultVariant::WotsC, vi.index, Some(meta)).unwrap();
        (patch.lock_args_hex.clone(), patch.index, patch)
    };

    // Vault A: backed up on phone, still unspent on PC (unburned)
    let (lock_a, idx_a, patch_a) = make_backed_vault(&mut ks_rec, &mut guard_rec, 100);
    // Vault B: backed up on phone, burned on PC, BURN receipt synced to phone
    let (lock_b, idx_b, _patch_b) = make_backed_vault(&mut ks_rec, &mut guard_rec, 200);
    // Vault C: backed up on phone, burned on PC, BURN NOT synced to phone (e.g. QR too big to scan / skipped)
    let (lock_c, idx_c, patch_c) = make_backed_vault(&mut ks_rec, &mut guard_rec, 300);

    let orig_sk_c = ks_rec.get_entry_summary(VaultVariant::WotsC, idx_c).unwrap().sk_seed_hex.clone();

    let do_burn_all = |ks: &mut UnlockedKeystore, idx: u32, tx_tag: u64, guard: &DeviceGuardState| -> PublicBurnReceipt {
        ks.sign_once_and_burn(
            &rec_ks_path,
            SignRequest {
                variant: VaultVariant::WotsC,
                sighash_mode: SighashModeArg::All,
                index: idx,
                msg_hex: format!("0x{:064x}", tx_tag),
                tx_hash: format!("0x{:064x}", tx_tag + 5000),
                destination: dest_testnet.to_string(),
                partial_inputs: vec![],
                partial_output_shannons: None,
                fee_shannons: Some(2000),
                prepared_tx_json: Some(format!("{{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x{}\",\"feeShannons\":\"1200\",\"outputShannons\":\"9999999999\"}}", "ab".repeat(578))),
             signed_tx_bytes_hex: None, cycles: None, },
            now + 1000 + tx_tag,
        ).unwrap();
        ks.update_burn_receipt(
            &rec_ks_path, VaultVariant::WotsC, idx,
            BurnReceiptUpdate {
                tx_hash: format!("0x{:064x}", tx_tag + 5000),
                cycles: Some(9_793_226),
                fee_shannons: Some(2000),
                increment_bump: false,
                mark_broadcast_completed: Some(true),
                signed_tx_bytes_hex: None,
                broadcast_outcome: None,
            },
        ).unwrap();
        ks.record_tx_observation(&rec_ks_path, VaultVariant::WotsC, idx, "committed", Some(6), now + 1100 + tx_tag, None).unwrap();
        let (tn, tc) = ks.seal_entry_burn_tombstone(VaultVariant::WotsC, idx).unwrap();
        let entry_ref = ks.get_entry_summary(VaultVariant::WotsC, idx).unwrap();
        let sess = guard.build_burn_qr_session(entry_ref, entry_ref.burn_record.as_ref().unwrap(), tn, tc).unwrap();
        let p: GuardBurnPayload = decode_guard_uri(&sess.uri, "burn").unwrap();
        PublicBurnReceipt {
            variant: p.variant, index: p.index, lock_args_hex: p.lock_args_hex,
            pk_root_hex: p.pk_root_hex, pub_seed_hex: p.pub_seed_hex, randomizer_hex: p.randomizer_hex,
            created_at_unix: p.created_at_unix, tombstone_nonce_b64: p.tombstone_nonce_b64,
            tombstone_cipher_b64: p.tombstone_cipher_b64, burn_record: p.burn_record,
        }
    };

    let receipt_b = do_burn_all(&mut ks_rec, idx_b, 1111, &guard_rec);
    ks_rec.mark_burn_synced_to_guard(&rec_ks_path, VaultVariant::WotsC, idx_b, None).unwrap();
    let _receipt_c_for_pc_only = do_burn_all(&mut ks_rec, idx_c, 2222, &guard_rec); // NOT given to phone!

    // Save PC pre-recovery sk_seed for A (still present on PC):
    let orig_sk_a = ks_rec.get_entry_summary(VaultVariant::WotsC, idx_a).unwrap().sk_seed_hex.clone().unwrap_or_default();

    let rec_case_val = json!({
        "passphrase": pass,
        "base_envelope": env_pair_time,
        "patch_a": patch_a,
        "patch_c": patch_c,
        "receipt_b": receipt_b,
        "expected": {
            "a": {"lock_args_hex": lock_a, "index": idx_a, "orig_sk_on_pc": orig_sk_a},
            "b": {"lock_args_hex": lock_b, "index": idx_b},
            "c": {"lock_args_hex": lock_c, "index": idx_c, "orig_sk_before_burn_on_pc": orig_sk_c},
        },
    });
    out.insert("recovery_case".into(), rec_case_val.clone());
    fs::create_dir_all(workspace_early().join("build")).ok();
    fs::write(workspace_early().join("build/bench-guard-recovery-case.json"), serde_json::to_string_pretty(&rec_case_val).unwrap()).unwrap();

    // Export baseEnvelope + sample patches + burn samples for Node TS/localStorage/QR probes.
    let base_for_node = ks.read_or_seal_envelope(&ks_path, None).unwrap();
    out.insert("node_inputs".into(), json!({
        "base_envelope": base_for_node,
        "sample_patches": sample_patches,
        "sample_burn_receipts": burn_receipt_samples,
        "qr_cases": qr_cases,
    }));

    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .to_path_buf();
    let build_dir = workspace.join("build");
    fs::create_dir_all(&build_dir).unwrap();
    let out_path = build_dir.join("bench-guard-rust.json");
    fs::write(&out_path, serde_json::to_string_pretty(&Value::Object(out.clone())).unwrap()).unwrap();

    println!("\n=== SUMMARY OF REAL RUST SERIALIZATION ===");
    println!("BACKUP wots-c URI bytes: {}", out["backup"]["details"]["wots_c_backup"]["uri_bytes"]);
    println!("BACKUP wots-plus URI bytes: {}", out["backup"]["details"]["wots_plus_backup"]["uri_bytes"]);
    println!("APPROVE v2 all URI bytes (at 156px): {}", out["approve"]["approve_v2_all_uri_bytes"]);
    for row in &burn_rows {
        println!("BURN {}: uri={}B, woov_delta={}B", row["burn_case"]["label"], row["burn_case"]["burn_uri_bytes"], row["pc_woov_growth_delta_bytes_for_this_burn"]);
    }
    println!("HANDOVER URI bytes: {}", out["handover_uri_bytes"]);
    println!("Wrote {}", out_path.display());
}
