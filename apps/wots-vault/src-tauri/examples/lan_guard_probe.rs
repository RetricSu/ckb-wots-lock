//! Starts the production `LanGuardServer` (embedded frontend `dist/` + LAN TLS key/cert) in a
//! temp directory with a pending PAIR session and real base `.woov` envelope, prints one JSON
//! line describing how to connect, serves for `--duration-secs` (default 60), then cleans up.
//!
//! Used by `apps/wots-vault/scripts/verify-lan-guard.mjs` for end-to-end phone-page verification.

use std::fs;
use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wots_vault_lib::guard::{
    DeviceGuardState, GuardPairPayload, compute_guard_code6, decode_guard_uri,
};
use wots_vault_lib::keystore::UnlockedKeystore;
use wots_vault_lib::lan_server::{
    LanGuardServer, PAIR_BASE_TTL_SECS, build_pair_base_json, compute_lan_pair_base_token_hex,
};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut duration_secs: u64 = 60;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--duration-secs" && i + 1 < args.len() {
            duration_secs = args[i + 1].parse().unwrap_or(60);
            i += 2;
        } else {
            i += 1;
        }
    }

    let dir = std::env::temp_dir().join(format!("woov_lan_probe_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let ks_path = dir.join("keystore.enc");
    let dev_path = dir.join("device.json");
    let now = now_unix();
    let ks = UnlockedKeystore::create_new(&ks_path, "lan-probe-pass", now).unwrap();
    let mut guard = DeviceGuardState::load_or_init(&dev_path, now).unwrap();
    guard.revision = 1;
    ks.save_durable_with_meta(&ks_path, Some(guard.build_envelope_meta(0, now)))
        .unwrap();
    let base_env = ks
        .read_or_seal_envelope(&ks_path, Some(guard.build_envelope_meta(0, now)))
        .unwrap();

    let pair_base_json = build_pair_base_json(&base_env).unwrap();
    let lan = LanGuardServer::start(&dir.join("woov"));

    let session = guard.begin_pairing(&dev_path, &base_env, now).unwrap();
    let pp: GuardPairPayload = decode_guard_uri(&session.uri, "pair").unwrap();
    let token_hex = compute_lan_pair_base_token_hex(&pp.pairing_secret_hex, &pp.keystore_digest_hex);
    lan.set_pair_base_with_token(pair_base_json.clone(), token_hex.clone(), PAIR_BASE_TTL_SECS);
    let info = lan.info();
    let code6 = compute_guard_code6(
        &pp.pairing_secret_hex,
        "PAIR",
        &pp.device_id,
        "pair",
        &pp.keystore_digest_hex,
    )
    .unwrap();

    println!(
        "{}",
        serde_json::json!({
            "running": info.running,
            "port": info.port,
            "primaryUrl": info.primary_url,
            "candidateUrls": info.candidate_urls,
            "certFingerprintSha256": info.cert_fingerprint_sha256,
            "pairBaseTokenHex": token_hex,
            "pairUri": session.uri,
            "expectedPairCode6": code6,
            "baseEnvelopeJson": serde_json::from_str::<serde_json::Value>(&pair_base_json).unwrap(),
        })
    );
    let _ = std::io::stdout().flush();

    std::thread::sleep(Duration::from_secs(duration_secs));
    drop(lan);
    let _ = fs::remove_dir_all(&dir);
}
