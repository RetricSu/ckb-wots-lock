//! Isolated measurement of PC `.woov` file growth per unburned vs burned vault.
use std::fs;
use std::path::PathBuf;
use wots_vault_lib::keystore::UnlockedKeystore;
use wots_vault_lib::vault::{BurnReceiptUpdate, SighashModeArg, SignRequest, VaultVariant};

fn main() {
    let dir = PathBuf::from(format!("/tmp/woov-ks-growth-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let p = dir.join("ks.enc");
    let pass = "growth-passphrase-1";
    let now = 1_760_000_000u64;
    let mut ks = UnlockedKeystore::create_new(&p, pass, now).unwrap();
    let _ = ks.read_or_seal_envelope(&p, None).unwrap();

    let measure = |label: &str, n: usize, ks: &UnlockedKeystore, p: &PathBuf| -> serde_json::Value {
        let file_b = fs::metadata(p).unwrap().len() as usize;
        let compact_b = serde_json::to_string(&ks.read_or_seal_envelope(p, None).unwrap()).unwrap().len();
        serde_json::json!({"stage": label, "count": n, "woov_pretty_file_bytes": file_b, "envelope_compact_json_bytes": compact_b})
    };

    // Unburned additions (create_next_vault default backup_confirmed = true)
    let mut unburned_rows = Vec::new();
    for target in [2usize, 3, 10, 50, 100] {
        while ks.total_vault_count() < target {
            ks.create_next_vault(&p, VaultVariant::WotsC, now).unwrap();
        }
        unburned_rows.push(measure("unburned_confirmed_wots_c_total", ks.total_vault_count(), &ks, &p));
    }

    // Now burn k vaults on a separate fresh keystore (All self-paid mode, exact app SignRequest sizes):
    let p2 = dir.join("ks_burn_all.enc");
    let mut ks2 = UnlockedKeystore::create_new(&p2, pass, now).unwrap();
    // Pre-create 20 confirmed vaults first and measure baseline before any burn:
    while ks2.total_vault_count() < 22 {
        ks2.create_next_vault(&p2, VaultVariant::WotsC, now).unwrap();
    }
    let base_size = fs::metadata(&p2).unwrap().len() as usize;
    let mut burn_all_rows = Vec::new();
    for k in 1..=20usize {
        let idx = (k - 1) as u32; // burn vault #0, #1, ...
        ks2.sign_once_and_burn(
            &p2,
            SignRequest {
                variant: VaultVariant::WotsC,
                sighash_mode: SighashModeArg::All,
                index: idx,
                msg_hex: format!("0x{:064x}", k),
                tx_hash: format!("0x{:064x}", 1000 + k as u64),
                destination: "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew".into(),
                partial_inputs: vec![],
                partial_output_shannons: None,
                fee_shannons: Some(1200),
                prepared_tx_json: Some(format!("{{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x{}\",\"feeShannons\":\"1160\",\"outputShannons\":\"9999999824\"}}", "ab".repeat(578))),
             signed_tx_bytes_hex: None, cycles: None, },
            now + k as u64,
        )
        .unwrap();
        ks2.update_burn_receipt(
            &p2,
            VaultVariant::WotsC,
            idx,
            BurnReceiptUpdate {
                tx_hash: format!("0x{:064x}", 1000 + k as u64),
                cycles: Some(9_793_226),
                fee_shannons: Some(1200),
                increment_bump: false,
                mark_broadcast_completed: Some(true), signed_tx_bytes_hex: None, broadcast_outcome: None },
        )
        .unwrap();
        ks2.record_tx_observation(&p2, VaultVariant::WotsC, idx, "committed", Some(6), now + 2000 + k as u64, None).unwrap();
        ks2.mark_burn_synced_to_guard(&p2, VaultVariant::WotsC, idx, None).unwrap();
        let size = fs::metadata(&p2).unwrap().len() as usize;
        burn_all_rows.push(serde_json::json!({
            "burned_vaults": k,
            "woov_file_bytes": size,
            "delta_vs_unburned_same_vault_count": size as i64 - base_size as i64,
            "avg_bytes_per_burned_vault": (size as f64 - base_size as f64) / k as f64,
        }));
    }

    // Partial burn on fresh keystore (v2 Partial keeps witnessLockHex + partialInputs + preparedTxJson):
    let p3 = dir.join("ks_burn_part.enc");
    let mut ks3 = UnlockedKeystore::create_new(&p3, pass, now).unwrap();
    while ks3.total_vault_count() < 6 {
        ks3.create_next_vault(&p3, VaultVariant::WotsPlus, now).unwrap();
    }
    let base3 = fs::metadata(&p3).unwrap().len() as usize;
    ks3.sign_once_and_burn(
        &p3,
        SignRequest {
            variant: VaultVariant::WotsPlus,
            sighash_mode: SighashModeArg::All,
            index: 0,
            msg_hex: format!("0x{:064x}", 999),
            tx_hash: format!("0x{:064x}", 9999),
            destination: "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew".into(),
            partial_inputs: vec![],
            partial_output_shannons: None,
            fee_shannons: Some(5000),
            prepared_tx_json: Some(format!("{{\"mode\":\"all\",\"unsignedTxBytesHex\":\"0x{}\",\"feeShannons\":\"4932\",\"outputShannons\":\"9999995068\"}}", "ab".repeat(2462))),
         signed_tx_bytes_hex: None, cycles: None, },
        now + 50,
    )
    .unwrap();
    ks3.update_burn_receipt(&p3, VaultVariant::WotsPlus, 0, BurnReceiptUpdate {
        tx_hash: format!("0x{:064x}", 9999), cycles: Some(14_341_431), fee_shannons: Some(5000),
        increment_bump: false, mark_broadcast_completed: Some(true),signed_tx_bytes_hex: None, broadcast_outcome: None}).unwrap();
    let after_v1_all_burn = fs::metadata(&p3).unwrap().len() as usize;

    let out = serde_json::json!({
        "unburned_growth": unburned_rows,
        "v2_all_burn_growth": burn_all_rows,
        "v1_all_burn_1_vault_delta_bytes": after_v1_all_burn as i64 - base3 as i64,
    });
    let ws = PathBuf::from(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).unwrap().to_path_buf();
    fs::write(ws.join("build/bench-ks-growth.json"), serde_json::to_string_pretty(&out).unwrap()).unwrap();
    println!("unburned rows: {:?}", unburned_rows);
    println!("burn_all first 3 & last: {:?} ... {:?}", burn_all_rows[0], burn_all_rows[19]);
    println!("v1 All burn 1 vault delta bytes = {}", after_v1_all_burn as i64 - base3 as i64);
}
