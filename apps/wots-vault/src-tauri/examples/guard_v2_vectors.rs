//! Generates real production `v: 2` Mobile Guard QR URIs across all acceptance parameter
//! combinations and prints a JSON report to stdout for Node/TS cross-language parity,
//! `QRCode.create` capacity/density checks, and `jsQR` decoding verification.
//!
//! Run: `cargo run --manifest-path apps/wots-vault/src-tauri/Cargo.toml --example guard_v2_vectors`

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use wots_vault_lib::guard::{
    DeviceGuardState, GuardApprovePayload, GuardBackupPayload, GuardBurnPayload, GuardPairPayload,
    compute_guard_code6, compute_qr_auth_tag_bytes, decode_guard_uri, encode_guard_uri,
};
use wots_vault_lib::keystore::{EncryptedVaultPatch, UnlockedKeystore};
use wots_vault_lib::vault::{
    BurnReceiptUpdate, FrozenInputRef, SighashModeArg, SignRequest, VaultVariant, encode_0x,
};

const DEST_97: &str =
    "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew";
const SECRET: &str = "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const SCRIPT_ID: &str = "testnet|0xfe32c5|type";

fn burn_case(
    ks: &mut UnlockedKeystore,
    ks_path: &Path,
    guard: &DeviceGuardState,
    variant: VaultVariant,
    mode: SighashModeArg,
    n_partial_inputs: usize,
    tag: u64,
) -> (Value, GuardBurnPayload) {
    let snap = ks.snapshot(variant);
    let vinfo = snap
        .vaults
        .iter()
        .find(|v| v.has_secret_key && v.backup_confirmed)
        .expect("confirmed unburned vault available");
    let partial_inputs: Vec<FrozenInputRef> = (0..n_partial_inputs)
        .map(|j| FrozenInputRef {
            tx_hash: format!("0x{:064x}", 50_000 + tag * 10 + j as u64),
            index: j as u32,
            capacity_shannons: "20000000000".into(),
            output_data_hex: "0x".into(),
        })
        .collect();
    ks.sign_once_and_burn(
        ks_path,
        SignRequest {
            variant,
            sighash_mode: mode,
            index: vinfo.index,
            msg_hex: encode_0x(&[tag as u8; 32]),
            tx_hash: format!("0x{:064x}", 900_000 + tag),
            destination: DEST_97.into(),
            partial_inputs,
            partial_output_shannons: if mode.is_partial() {
                Some("99990000000".into())
            } else {
                None
            },
            fee_shannons: Some(2000),
            prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
         signed_tx_bytes_hex: None, cycles: None, },
        1_700_010_000 + tag,
    )
    .expect("sign succeeds");
    let updated = ks
        .update_burn_receipt(
            ks_path,
            variant,
            vinfo.index,
            BurnReceiptUpdate {
                tx_hash: format!("0x{:064x}", 900_000 + tag),
                cycles: Some(9_800_000),
                fee_shannons: Some(2000),
                increment_bump: false,
                mark_broadcast_completed: Some(true), signed_tx_bytes_hex: None, broadcast_outcome: None },
        )
        .unwrap();
    assert_eq!(updated.lifecycle, wots_vault_lib::vault::BurnLifecycle::RpcAcceptedPending);
    let updated = ks
        .record_tx_observation(ks_path, variant, vinfo.index, "committed", Some(6), 1_700_010_500 + tag, None)
        .unwrap();
    let (tn, tc) = ks
        .seal_entry_burn_tombstone(variant, vinfo.index)
        .expect("seal compact tombstone");
    let entry_ref = ks.get_entry_summary(variant, vinfo.index).unwrap();
    let sess = guard
        .build_burn_qr_session(entry_ref, &updated, tn, tc)
        .expect("build burn qr");
    let p: GuardBurnPayload = decode_guard_uri(&sess.uri, "burn").unwrap();
    let secret = guard.active_pairing_secret_hex.as_deref().unwrap();
    let code6 = compute_guard_code6(
        secret,
        "BURN",
        &p.device_id,
        &p.lock_args_hex,
        &p.burn_record.tx_hash,
    )
    .unwrap();
    (
        json!({
            "label": format!("burn_{}_{}_pin{}", if variant == VaultVariant::WotsC { "v2" } else { "v1" }, if mode.is_partial() { "partial" } else { "all" }, n_partial_inputs),
            "action": "burn",
            "uri": sess.uri,
            "device_id": p.device_id,
            "pairing_secret_hex": secret,
            "expected_code6": code6,
            "expected_auth_tag_hex": p.auth_tag_hex,
            "render_size": 356,
        }),
        p,
    )
}

fn run_verify_shadow(args: &[String]) {
    // Usage: --verify-shadow <shadow.woov> <case_json>
    let woov_json = fs::read_to_string(&args[2]).expect("read assembled shadow .woov");
    let case: Value = serde_json::from_str(
        &fs::read_to_string(&args[3]).expect("read expected case json"),
    )
    .unwrap();
    let pass = case["passphrase"].as_str().unwrap();
    let dest_path = std::env::temp_dir().join(format!(
        "woov_ts_shadow_verify_{}.enc",
        std::process::id()
    ));
    let _ = fs::remove_file(&dest_path);

    let (mut store, _meta) = UnlockedKeystore::import_encrypted_backup_with_meta(
        &dest_path,
        &woov_json,
        pass,
    )
    .expect("real import_encrypted_backup of TS-assembled shadow must succeed");

    let vaults = case["vaults"].as_array().unwrap();
    let find_idx = |store: &UnlockedKeystore, la: &str| -> u32 {
        [&VaultVariant::WotsC, &VaultVariant::WotsPlus]
            .into_iter()
            .flat_map(|v| store.snapshot(*v).vaults)
            .find(|v| v.lock_args_hex.eq_ignore_ascii_case(la))
            .unwrap_or_else(|| panic!("vault {la} missing after import"))
            .index
    };

    let mut idx_map = std::collections::HashMap::new();
    for v in vaults {
        let role = v["role"].as_str().unwrap();
        let la = v["lock_args_hex"].as_str().unwrap();
        idx_map.insert(role.to_string(), find_idx(&store, la));
    }

    let ia = idx_map["A"];
    let ib = idx_map["B"];
    let ic = idx_map["C"];

    assert!(
        store.get_entry_summary(VaultVariant::WotsC, ia).unwrap().sk_seed_hex.is_some(),
        "A secret must be restored from TS patch"
    );
    let b_e = store.get_entry_summary(VaultVariant::WotsC, ib).unwrap();
    assert!(b_e.sk_seed_hex.is_none(), "B secret must be wiped by TS-carried compact tombstone");
    assert!(b_e.burn_record.is_some(), "B burn_record must be restored");

    // Import already quarantines before first durable write — verify offline signing blocked immediately.
    assert!(store.quarantined_secret_count() > 0, "import must quarantine restored secrets");
    store.save_durable_with_meta(&dest_path, None).unwrap();
    for (idx, variant) in [(ia, VaultVariant::WotsC), (ib, VaultVariant::WotsC), (ic, VaultVariant::WotsC)] {
        let res = store.sign_once_and_burn(
            &dest_path,
            SignRequest {
                variant,
                sighash_mode: SighashModeArg::All,
                index: idx,
                msg_hex: encode_0x(&[0x55; 32]),
                tx_hash: encode_0x(&[0x56; 32]),
                destination: "ckt1dest".into(),
                partial_inputs: vec![],
                partial_output_shannons: None,
                fee_shannons: Some(1200),
                prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
             signed_tx_bytes_hex: None, cycles: None, },
            1_700_099_000,
        );
        assert!(res.is_err(), "offline quarantined signing must be blocked for idx {idx}");
    }

    // Apply chain observations produced from Node's mock RPC layer.
    let obs: Vec<wots_vault_lib::vault::VaultChainObservation> =
        serde_json::from_value(case["online_observations"].clone()).unwrap();
    let report = store
        .apply_chain_safety_observations(&dest_path, &obs, None)
        .expect("apply chain safety observations");

    // Reload from disk to prove durable on-disk secret state.
    let reloaded = UnlockedKeystore::unlock(&dest_path, pass).unwrap();
    assert!(reloaded.get_entry_summary(VaultVariant::WotsC, ia).unwrap().sk_seed_hex.is_some());
    assert!(reloaded.get_entry_summary(VaultVariant::WotsC, ib).unwrap().sk_seed_hex.is_none());
    assert!(reloaded.get_entry_summary(VaultVariant::WotsC, ic).unwrap().sk_seed_hex.is_none());
    assert!(reloaded.get_entry_summary(VaultVariant::WotsC, ic).unwrap().burn_record.is_some());
    // Online check alone must NOT release A for signing — explicit confirmation is required.
    assert!(store.get_entry_summary(VaultVariant::WotsC, ia).unwrap().chain_unverified);
    let la_a = vaults.iter().find(|v| v["role"] == "A").unwrap()["lock_args_hex"].as_str().unwrap();
    assert!(store.sign_once_and_burn(
        &dest_path,
        SignRequest {
            variant: VaultVariant::WotsC, sighash_mode: SighashModeArg::All, index: ia,
            msg_hex: encode_0x(&[0x51; 32]), tx_hash: encode_0x(&[0x52; 32]), destination: "ckt1d".into(),
            partial_inputs: vec![], partial_output_shannons: None, fee_shannons: Some(1000), prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
         signed_tx_bytes_hex: None, cycles: None, },
        1_700_099_200,
    ).is_err(), "A must remain blocked between online check and explicit confirmation");
    store.confirm_restored_vaults_chain_status(&dest_path, &[la_a.to_string()], SCRIPT_ID, None).unwrap();
    assert_eq!(store.quarantined_secret_count(), 2, "only A confirmed; 2 unconfirmed base vaults remain isolated");
    // Burned B/C cannot be un-quarantined by confirmation.
    let la_c = vaults.iter().find(|v| v["role"] == "C").unwrap()["lock_args_hex"].as_str().unwrap();
    assert_eq!(store.confirm_restored_vaults_chain_status(&dest_path, &[la_c.to_string()], SCRIPT_ID, None).unwrap(), 0);

    // A can sign (then burns cleanly); C cannot sign.
    let sign_a = store.sign_once_and_burn(
        &dest_path,
        SignRequest {
            variant: VaultVariant::WotsC,
            sighash_mode: SighashModeArg::All,
            index: ia,
            msg_hex: encode_0x(&[0x88; 32]),
            tx_hash: encode_0x(&[0x89; 32]),
            destination: "ckt1dest_a".into(),
            partial_inputs: vec![],
            partial_output_shannons: None,
            fee_shannons: Some(1200),
            prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
         signed_tx_bytes_hex: None, cycles: None, },
        1_700_099_500,
    );
    assert!(sign_a.is_ok(), "A must sign after online unspent verification");

    let _ = fs::remove_file(&dest_path);
    println!(
        "{}",
        serde_json::to_string(&json!({
            "import_succeeded": true,
            "a_has_key_after_verify": true,
            "blocked_before_confirm": true,
            "a_sign_succeeded": true,
            "b_wiped_by_tombstone": true,
            "c_wiped_by_chain_safety": true,
            "c_burn_record_tx_hash": reloaded.get_entry_summary(VaultVariant::WotsC, ic).unwrap().burn_record.as_ref().unwrap().tx_hash,
            "wiped_count_in_apply": report.wiped_on_chain_lock_args.len(),
        }))
        .unwrap()
    );
}

fn build_shadow_fixture() -> Value {
    let dir = std::env::temp_dir().join(format!("woov_ts_shadow_fixture_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ks_path = dir.join("pc.enc");
    let dev_path = dir.join("device.json");
    let pass = "ts-shadow-crosslang-pass";
    let now = 1_700_000_000u64;

    let mut ks = UnlockedKeystore::create_new(&ks_path, pass, now).unwrap();
    let mut guard = DeviceGuardState::load_or_init(&dev_path, now).unwrap();
    guard.revision = 1;
    ks.save_durable_with_meta(&ks_path, Some(guard.build_envelope_meta(2, now))).unwrap();
    let base_env = ks.read_or_seal_envelope(&ks_path, Some(guard.build_envelope_meta(2, now))).unwrap();
    let ps = guard.begin_pairing(&dev_path, &base_env, now).unwrap();
    let pp: GuardPairPayload = decode_guard_uri(&ps.uri, "pair").unwrap();
    let pcode = compute_guard_code6(
        &pp.pairing_secret_hex, "PAIR", &pp.device_id, "pair", &pp.keystore_digest_hex,
    ).unwrap();
    guard.confirm_pairing(&dev_path, &pcode, ks.kdf_salt_b64(), now).unwrap();

    let mut entries = Vec::new();
    for (role, tag, burn_synced_to_phone) in [("A", 101u64, false), ("B", 202u64, true), ("C", 303u64, false)] {
        guard.revision += 1;
        let meta = guard.build_envelope_meta(ks.total_vault_count() + 1, now + tag);
        ks.create_next_vault_with_options(&ks_path, VaultVariant::WotsC, now + tag, false, Some(meta.clone())).unwrap();
        let snap = ks.snapshot(VaultVariant::WotsC);
        let vinfo = snap.vaults.last().unwrap().clone();
        let patch = ks.get_or_create_backup_patch(&ks_path, VaultVariant::WotsC, vinfo.index, Some(meta.clone())).unwrap();
        let b_sess = guard.build_backup_qr_session(ks.kdf_salt_b64(), &patch).unwrap();
        let bp: GuardBackupPayload = decode_guard_uri(&b_sess.uri, "backup").unwrap();
        let bcode = compute_guard_code6(
            guard.active_pairing_secret_hex.as_deref().unwrap(),
            "BACKUP", &bp.device_id, &bp.lock_args_hex, &bp.content_hash_hex,
        ).unwrap();
        guard.verify_backup_code(&bp.lock_args_hex, &bp.content_hash_hex, &bcode).unwrap();
        ks.confirm_vault_backup_entry(&ks_path, VaultVariant::WotsC, vinfo.index, Some(meta)).unwrap();

        let mut orig_sk = None;
        let mut burn_uri_for_phone = None;
        let mut chain_obs = json!({
            "lockArgsHex": vinfo.lock_args_hex.to_lowercase(),
            "scriptId": SCRIPT_ID,
            "chainChecked": true,
            "liveCellCount": 1,
            "historyTxCount": 1,
            "spendTxCount": 0,
            "firstSpendTxHash": null,
        });

        if role != "A" {
            orig_sk = ks.get_entry_summary(VaultVariant::WotsC, vinfo.index).unwrap().sk_seed_hex.clone();
            let tx_hash = format!("0x{:064x}", 777_000 + tag);
            ks.sign_once_and_burn(
                &ks_path,
                SignRequest {
                    variant: VaultVariant::WotsC,
                    sighash_mode: SighashModeArg::All,
                    index: vinfo.index,
                    msg_hex: encode_0x(&[tag as u8; 32]),
                    tx_hash: tx_hash.clone(),
                    destination: DEST_97.into(),
                    partial_inputs: vec![],
                    partial_output_shannons: None,
                    fee_shannons: Some(1200),
                    prepared_tx_json: Some("{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x00\"}".into()),
                 signed_tx_bytes_hex: None, cycles: None, },
                now + 5000 + tag,
            ).unwrap();
            let _rpc_accepted = ks.update_burn_receipt(&ks_path, VaultVariant::WotsC, vinfo.index, BurnReceiptUpdate {
                tx_hash: tx_hash.clone(), cycles: Some(9_800_000), fee_shannons: Some(1200),
                increment_bump: false, mark_broadcast_completed: Some(true), signed_tx_bytes_hex: None, broadcast_outcome: None }).unwrap();
            let updated = ks.record_tx_observation(
                &ks_path, VaultVariant::WotsC, vinfo.index, "committed", Some(6), now + 6000 + tag, None,
            ).unwrap();
            let (tn, tc) = ks.seal_entry_burn_tombstone(VaultVariant::WotsC, vinfo.index).unwrap();
            let e_ref = ks.get_entry_summary(VaultVariant::WotsC, vinfo.index).unwrap();
            let sess = guard.build_burn_qr_session(e_ref, &updated, tn, tc).unwrap();
            if burn_synced_to_phone {
                burn_uri_for_phone = Some(sess.uri);
            }
            chain_obs = json!({
                "lockArgsHex": vinfo.lock_args_hex.to_lowercase(),
                "scriptId": SCRIPT_ID,
                "chainChecked": true,
                "liveCellCount": 0,
                "historyTxCount": 1,
                "spendTxCount": 1,
                "firstSpendTxHash": tx_hash,
            });
        }

        entries.push(json!({
            "role": role,
            "index": vinfo.index,
            "lock_args_hex": vinfo.lock_args_hex.to_lowercase(),
            "orig_sk_before_burn": orig_sk,
            "backup_uri": b_sess.uri,
            "burn_uri_for_phone": burn_uri_for_phone,
            "chain_observation": chain_obs,
        }));
    }

    // Base envelope vaults (wots-c #0 and wots-plus #0): unspent on chain.
    let mut base_obs = Vec::new();
    for snap in [ks.snapshot(VaultVariant::WotsC), ks.snapshot(VaultVariant::WotsPlus)] {
        if let Some(v0) = snap.vaults.iter().find(|v| v.index == 0) {
            base_obs.push(json!({
                "lockArgsHex": v0.lock_args_hex.to_lowercase(),
                "scriptId": SCRIPT_ID,
                "chainChecked": true,
                "liveCellCount": 0,
                "historyTxCount": 0,
                "spendTxCount": 0,
                "firstSpendTxHash": null,
            }));
        }
    }

    let secret = guard.active_pairing_secret_hex.clone();
    let device_id = guard.device_id.clone();
    let kdf_salt_b64 = ks.kdf_salt_b64().to_string();
    let revision = guard.revision;
    let _ = fs::remove_dir_all(&dir);

    json!({
        "passphrase": pass,
        "base_envelope": base_env,
        "pairing_secret_hex": secret,
        "device_id": device_id,
        "kdf_salt_b64": kdf_salt_b64,
        "revision": revision,
        "vaults": entries,
        "base_observations": base_obs,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 4 && args[1] == "--verify-shadow" {
        run_verify_shadow(&args);
        return;
    }

    let dir: PathBuf =
        std::env::temp_dir().join(format!("woov_guard_v2_vectors_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let pass = "vectors-passphrase-1";
    let now = 1_700_000_000u64;

    // --- PAIR cases ---
    let mut pair_cases = Vec::new();

    // 1) Fresh keystore with outer meta header (lib.rs create_keystore behavior).
    {
        let p = dir.join("ks_meta.enc");
        let dp = dir.join("dev_meta.json");
        let ks = UnlockedKeystore::create_new(&p, pass, now).unwrap();
        let mut guard = DeviceGuardState::load_or_init(&dp, now).unwrap();
        guard.revision = 1;
        let meta = guard.build_envelope_meta(ks.total_vault_count(), now);
        ks.save_durable_with_meta(&p, Some(meta)).unwrap();
        let env = ks.read_or_seal_envelope(&p, Some(guard.build_envelope_meta(2, now))).unwrap();
        let sess = guard.begin_pairing(&dp, &env, now).unwrap();
        let pp: GuardPairPayload = decode_guard_uri(&sess.uri, "pair").unwrap();
        let code6 = compute_guard_code6(
            &pp.pairing_secret_hex,
            "PAIR",
            &pp.device_id,
            "pair",
            &pp.keystore_digest_hex,
        )
        .unwrap();
        pair_cases.push(json!({
            "label": "pair_fresh_with_meta",
            "action": "pair",
            "uri": sess.uri,
            "device_id": pp.device_id,
            "pairing_secret_hex": pp.pairing_secret_hex,
            "expected_code6": code6,
            "expected_auth_tag_hex": null,
            "render_size": 356,
        }));
    }

    // 2) Legacy keystore with meta: None on disk -> PAIR still lightweight & never overflows.
    {
        let p = dir.join("ks_nometa.enc");
        let dp = dir.join("dev_nometa.json");
        let ks = UnlockedKeystore::create_new(&p, pass, now).unwrap();
        let mut guard = DeviceGuardState::load_or_init(&dp, now).unwrap();
        guard.device_name = "LegacyUpgradeNoMetaPC".into();
        let env = ks.read_or_seal_envelope(&p, None).unwrap();
        assert!(env.meta.is_none());
        let sess = guard.begin_pairing(&dp, &env, now).unwrap();
        let pp: GuardPairPayload = decode_guard_uri(&sess.uri, "pair").unwrap();
        let code6 = compute_guard_code6(
            &pp.pairing_secret_hex,
            "PAIR",
            &pp.device_id,
            "pair",
            &pp.keystore_digest_hex,
        )
        .unwrap();
        pair_cases.push(json!({
            "label": "pair_legacy_meta_none",
            "action": "pair",
            "uri": sess.uri,
            "device_id": pp.device_id,
            "pairing_secret_hex": pp.pairing_secret_hex,
            "expected_code6": code6,
            "expected_auth_tag_hex": null,
            "render_size": 356,
        }));
    }

    // 3 & 4) Long deviceName: 64 ASCII chars and 64 CJK UTF-8 chars.
    for (label, name) in [
        ("pair_devname_64_ascii", "W".repeat(64)),
        ("pair_devname_64_cjk", "长".repeat(64)),
        ("pair_devname_bom", "\u{feff}MacBook\u{feff}".to_string()),
    ] {
        let p = dir.join(format!("ks_{label}.enc"));
        let dp = dir.join(format!("dev_{label}.json"));
        let ks = UnlockedKeystore::create_new(&p, pass, now).unwrap();
        let mut guard = DeviceGuardState::load_or_init(&dp, now).unwrap();
        guard.device_name = name;
        guard.revision = 12;
        let env = ks.read_or_seal_envelope(&p, Some(guard.build_envelope_meta(2, now))).unwrap();
        let sess = guard.begin_pairing(&dp, &env, now).unwrap();
        let pp: GuardPairPayload = decode_guard_uri(&sess.uri, "pair").unwrap();
        let code6 = compute_guard_code6(
            &pp.pairing_secret_hex,
            "PAIR",
            &pp.device_id,
            "pair",
            &pp.keystore_digest_hex,
        )
        .unwrap();
        pair_cases.push(json!({
            "label": label,
            "action": "pair",
            "uri": sess.uri,
            "device_id": pp.device_id,
            "pairing_secret_hex": pp.pairing_secret_hex,
            "expected_code6": code6,
            "expected_auth_tag_hex": null,
            "render_size": 356,
        }));
    }

    // --- Shared paired keystore for BACKUP / APPROVE / BURN / HANDOVER ---
    let ks_path = dir.join("shared_ks.enc");
    let dev_path = dir.join("shared_dev.json");
    let mut ks = UnlockedKeystore::create_new(&ks_path, pass, now).unwrap();
    let mut guard = DeviceGuardState::load_or_init(&dev_path, now).unwrap();
    guard.revision = 3;
    let meta = guard.build_envelope_meta(ks.total_vault_count(), now);
    ks.save_durable_with_meta(&ks_path, Some(meta)).unwrap();
    let env = ks.read_or_seal_envelope(&ks_path, Some(guard.build_envelope_meta(2, now))).unwrap();
    let ps = guard.begin_pairing(&dev_path, &env, now).unwrap();
    let pp: GuardPairPayload = decode_guard_uri(&ps.uri, "pair").unwrap();
    let pcode = compute_guard_code6(
        &pp.pairing_secret_hex,
        "PAIR",
        &pp.device_id,
        "pair",
        &pp.keystore_digest_hex,
    )
    .unwrap();
    guard
        .confirm_pairing(&dev_path, &pcode, ks.kdf_salt_b64(), now)
        .unwrap();

    let mut qr_cases = pair_cases;
    let mut backup_cases = Vec::new();

    // BACKUP: real patches for wots-c / wots-plus across varying index digit counts.
    for (variant, vname) in [(VaultVariant::WotsC, "v2"), (VaultVariant::WotsPlus, "v1")] {
        for idx in [0u32, 7, 42, 123, 4567, 89_123, 9_999_999] {
            let snap = ks.snapshot(variant);
            let base_v = &snap.vaults[0];
            guard.revision += 1;
            // Seal a real patch for vault #0 to get real AEAD patch ciphertext, then override index
            // for header layout stress testing (build_backup_qr_session serializes patch fields).
            ks.create_next_vault_with_options(&ks_path, variant, now + idx as u64 + 100, false, None)
                .unwrap();
            let snap2 = ks.snapshot(variant);
            let new_idx = snap2.vaults.last().unwrap().index;
            let real_patch = ks
                .get_or_create_backup_patch(&ks_path, variant, new_idx, None)
                .unwrap();
            let patch_for_uri = EncryptedVaultPatch {
                index: idx,
                created_at_unix: 1_700_000_000 + u64::from(idx % 100_000),
                ..real_patch
            };
            let _ = base_v;
            let sess = guard
                .build_backup_qr_session(ks.kdf_salt_b64(), &patch_for_uri)
                .unwrap();
            let bp: GuardBackupPayload = decode_guard_uri(&sess.uri, "backup").unwrap();
            assert_eq!(
                bp.content_hash_hex,
                wots_vault_lib::guard::compute_patch_content_hash_hex(
                    variant,
                    idx,
                    &patch_for_uri.lock_args_hex,
                    &patch_for_uri.nonce_b64,
                    &patch_for_uri.patch_cipher_b64,
                )
            );
            let code6 = compute_guard_code6(
                guard.active_pairing_secret_hex.as_deref().unwrap(),
                "BACKUP",
                &bp.device_id,
                &bp.lock_args_hex,
                &bp.content_hash_hex,
            )
            .unwrap();
            backup_cases.push(json!({
                "label": format!("backup_{vname}_idx_{idx}"),
                "action": "backup",
                "uri": sess.uri,
                "device_id": bp.device_id,
                "pairing_secret_hex": guard.active_pairing_secret_hex,
                "expected_code6": code6,
                "expected_auth_tag_hex": bp.auth_tag_hex,
                "render_size": 356,
            }));
        }
    }

    // APPROVE: v2/v1 × All/Partial × 97-char/45-char addresses × small/large amounts.
    let mut approve_cases = Vec::new();
    for (variant, vname) in [(VaultVariant::WotsC, "v2"), (VaultVariant::WotsPlus, "v1")] {
        for mode in [SighashModeArg::All, SighashModeArg::Partial] {
            for (dest_label, dest) in [("long97", DEST_97), ("short45", &DEST_97[..45])] {
                for (amt_label, amt, fee) in [
                    ("small", "100000000", "1164"),
                    ("large", "99999999999999999999", "1500000"),
                    ("zero", "0", "0"),
                ] {
                    guard.revision += 1;
                    let lock_args = encode_0x(&[if variant == VaultVariant::WotsC { 0x31 } else { 0x61 }; 32]);
                    let sighash = encode_0x(&[0x77; 32]);
                    let sess = guard
                        .build_approve_qr_session(
                            variant,
                            12,
                            &lock_args,
                            &sighash,
                            mode,
                            dest.to_string(),
                            amt.to_string(),
                            fee.to_string(),
                        )
                        .unwrap();
                    let ap: GuardApprovePayload = decode_guard_uri(&sess.uri, "approve").unwrap();
                    assert_eq!(ap.destination, dest);
                    assert_eq!(ap.amount_shannons, amt);
                    assert_eq!(ap.fee_shannons, fee);
                    let code6 = compute_guard_code6(
                        guard.active_pairing_secret_hex.as_deref().unwrap(),
                        "APPROVE",
                        &ap.device_id,
                        &ap.lock_args_hex,
                        &ap.sighash_digest_hex,
                    )
                    .unwrap();
                    approve_cases.push(json!({
                        "label": format!("approve_{vname}_{}_{dest_label}_{amt_label}", if mode.is_partial() { "partial" } else { "all" }),
                        "action": "approve",
                        "uri": sess.uri,
                        "device_id": ap.device_id,
                        "pairing_secret_hex": guard.active_pairing_secret_hex,
                        "expected_code6": code6,
                        "expected_auth_tag_hex": ap.auth_tag_hex,
                        "render_size": 336,
                    }));
                }
            }
        }
    }

    // BURN: v2/v1 × All/Partial with 1/2/4 partialInputs.
    for variant in [VaultVariant::WotsC, VaultVariant::WotsPlus] {
        for _ in 0..5 {
            ks.create_next_vault(&ks_path, variant, now + 50_000).unwrap();
        }
    }
    let mut burn_cases = Vec::new();
    let mut tag = 1u64;
    for variant in [VaultVariant::WotsC, VaultVariant::WotsPlus] {
        let (case, _) = burn_case(&mut ks, &ks_path, &guard, variant, SighashModeArg::All, 0, tag);
        burn_cases.push(case);
        tag += 1;
        for n_in in [1usize, 2, 4] {
            let (case, _) =
                burn_case(&mut ks, &ks_path, &guard, variant, SighashModeArg::Partial, n_in, tag);
            burn_cases.push(case);
            tag += 1;
        }
    }

    // HANDOVER (normal + 64-char name)
    let mut handover_cases = Vec::new();
    {
        let env = ks.read_or_seal_envelope(&ks_path, None).unwrap();
        let sess = guard.begin_handover(&dev_path, &env, now + 90_000).unwrap();
        let hp: wots_vault_lib::guard::GuardHandoverPayload = decode_guard_uri(&sess.uri, "handover").unwrap();
        let code6 = compute_guard_code6(
            &hp.new_pairing_secret_hex,
            "HANDOVER",
            &hp.new_device_id,
            "handover",
            &hp.keystore_digest_hex,
        )
        .unwrap();
        handover_cases.push(json!({
            "label": "handover_normal",
            "action": "handover",
            "uri": sess.uri,
            "device_id": hp.new_device_id,
            "pairing_secret_hex": hp.new_pairing_secret_hex,
            "expected_code6": code6,
            "expected_auth_tag_hex": null,
            "render_size": 356,
        }));
    }
    guard.device_name = "Z".repeat(64);
    {
        let env = ks.read_or_seal_envelope(&ks_path, None).unwrap();
        let sess = guard.begin_handover(&dev_path, &env, now + 90_001).unwrap();
        handover_cases.push(json!({
            "label": "handover_devname_64",
            "action": "handover",
            "uri": sess.uri,
            "device_id": guard.device_id,
            "pairing_secret_hex": guard.pending_handover_secret_hex,
            "expected_code6": compute_guard_code6(
                guard.pending_handover_secret_hex.as_deref().unwrap(),
                "HANDOVER", &guard.device_id, "handover", &sess.digest_hex,
            ).unwrap(),
            "expected_auth_tag_hex": null,
            "render_size": 356,
        }));
    }

    // Fixed pinned parity vectors (identical fixed inputs shared with TS unit checks)
    let device_id = "dev_00112233445566778899aabbccddeeff";
    let device_name = "MacBook-Pro 测试 64";
    let lock_args = "0x9e348a10c4f82e71b30562d917440bc1f02a63d8e71a99c3810644a9c2817f04";
    let digest = "0x2e110d6aeefc6097312010872e17674d6f6425277f8333c7d060e0fbd3427bbc";
    let keystore_digest = "0x332d536919cd863d4b3ef76783bb0cfc79f5f9c1b615b6e60c24b04c7279a593";
    let salt_b64 = "AQIDBAUGBwgJCgsMDQ4PEA==";

    let pair_vec = GuardPairPayload {
        v: 2,
        device_id: device_id.into(),
        device_name: device_name.into(),
        pairing_secret_hex: SECRET.into(),
        rev: 42,
        kdf_salt_b64: salt_b64.into(),
        keystore_digest_hex: keystore_digest.into(),
        inline_envelope: None,
    };
    let mut backup_vec = GuardBackupPayload {
        v: 2,
        device_id: device_id.into(),
        device_name: String::new(),
        rev: 42,
        kdf_salt_b64: String::new(),
        variant: VaultVariant::WotsC,
        index: 7,
        lock_args_hex: lock_args.into(),
        created_at_unix: 1_700_000_001,
        nonce_b64: "MTIzNDU2Nzg5MDEy".into(),
        patch_cipher_b64: B64.encode((0u8..81).collect::<Vec<u8>>()),
        content_hash_hex: String::new(),
        auth_tag_hex: String::new(),
    };
    backup_vec.auth_tag_hex = compute_qr_auth_tag_bytes(SECRET, &backup_vec.v2_auth_message().unwrap()).unwrap();
    let mut approve_vec = GuardApprovePayload {
        v: 2,
        device_id: device_id.into(),
        device_name: String::new(),
        rev: 42,
        variant: VaultVariant::WotsC,
        index: 7,
        lock_args_hex: lock_args.into(),
        sighash_digest_hex: digest.into(),
        sighash_mode: SighashModeArg::Partial,
        destination: DEST_97.into(),
        amount_shannons: "15000000000".into(),
        fee_shannons: "1164".into(),
        auth_tag_hex: String::new(),
    };
    approve_vec.auth_tag_hex = compute_qr_auth_tag_bytes(SECRET, &approve_vec.v2_auth_message().unwrap()).unwrap();
    let mut burn_vec = GuardBurnPayload {
        v: 2,
        device_id: device_id.into(),
        rev: 42,
        variant: VaultVariant::WotsC,
        index: 7,
        lock_args_hex: lock_args.into(),
        pk_root_hex: String::new(),
        pub_seed_hex: String::new(),
        randomizer_hex: None,
        created_at_unix: 1_700_000_001,
        tombstone_nonce_b64: "8PHy8/T19vf4+fr7".into(),
        tombstone_cipher_b64: "AAMGCQwPEhUYGx4hJCcqLTAzNjk8".into(),
        auth_tag_hex: String::new(),
        confirmed_on_chain: true,
        burn_record: wots_vault_lib::vault::BurnRecord {
            index: 7,
            message_digest_hex: String::new(),
            tx_hash: format!("0x{}", "ab".repeat(32)),
            destination: String::new(),
            cycles: None,
            witness_bytes: 293,
            signed_at_unix: 1_700_000_001,
            variant: VaultVariant::WotsC,
            sighash_mode: SighashModeArg::Partial,
            witness_lock_hex: None,
            ctr: None,
            bump_count: 0,
            last_fee_shannons: None,
            partial_inputs: vec![],
            partial_output_shannons: None,
            burn_synced_to_guard: true,
            prepared_tx_json: None,
            signed_tx_bytes_hex: None,
            lifecycle: wots_vault_lib::vault::BurnLifecycle::ConfirmedOnChain,
            last_observed_status: None,
            confirmations: None,
            confirmed_at_unix: None,
            broadcast_completed: true,
        },
    };
    burn_vec.auth_tag_hex = compute_qr_auth_tag_bytes(SECRET, &burn_vec.v2_auth_message().unwrap()).unwrap();
    let handover_vec = wots_vault_lib::guard::GuardHandoverPayload {
        v: 2,
        new_device_id: device_id.into(),
        new_device_name: device_name.into(),
        new_pairing_secret_hex: format!("0x{}", "11".repeat(32)),
        rev: 42,
        kdf_salt_b64: salt_b64.into(),
        keystore_digest_hex: keystore_digest.into(),
    };

    let parity_uris = [
        ("pair", encode_guard_uri("pair", &pair_vec).unwrap()),
        ("backup", encode_guard_uri("backup", &backup_vec).unwrap()),
        ("approve", encode_guard_uri("approve", &approve_vec).unwrap()),
        ("burn", encode_guard_uri("burn", &burn_vec).unwrap()),
        ("handover", encode_guard_uri("handover", &handover_vec).unwrap()),
    ]
    .into_iter()
    .map(|(action, uri)| {
        json!({
            "action": action,
            "uri": uri,
            "pairing_secret_hex": if action == "handover" { format!("0x{}", "11".repeat(32)) } else { SECRET.to_string() },
            "expected_code6": match action {
                "pair" => compute_guard_code6(SECRET, "PAIR", device_id, "pair", keystore_digest).unwrap(),
                "backup" => {
                    let b: GuardBackupPayload = decode_guard_uri(&uri, "backup").unwrap();
                    compute_guard_code6(SECRET, "BACKUP", device_id, lock_args, &b.content_hash_hex).unwrap()
                }
                "approve" => compute_guard_code6(SECRET, "APPROVE", device_id, lock_args, digest).unwrap(),
                "burn" => compute_guard_code6(SECRET, "BURN", device_id, lock_args, &format!("0x{}", "ab".repeat(32))).unwrap(),
                _ => compute_guard_code6(&format!("0x{}", "11".repeat(32)), "HANDOVER", device_id, "handover", keystore_digest).unwrap(),
            },
        })
    })
    .collect::<Vec<_>>();

    qr_cases.extend(backup_cases.iter().cloned());
    qr_cases.extend(approve_cases.iter().cloned());
    qr_cases.extend(burn_cases.iter().cloned());
    qr_cases.extend(handover_cases.iter().cloned());

    let out = json!({
        "protocol_version": wots_vault_lib::guard::GUARD_PROTOCOL_VERSION,
        "qr_cases": qr_cases,
        "parity_uris": parity_uris,
        "shadow_fixture": build_shadow_fixture(),
    });
    let _ = fs::remove_dir_all(&dir);
    println!("{}", serde_json::to_string(&out).unwrap());
}
