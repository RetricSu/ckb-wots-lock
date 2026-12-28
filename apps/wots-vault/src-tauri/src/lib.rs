pub mod chain;
pub mod guard;
pub mod keystore;
pub mod lan_server;
pub mod mobile_sandbox;
pub mod tx_builder;
pub mod vault;

use chain::{
    BURN_MIN_CONFIRMATIONS, CkbRpcClient, RpcScript, SweepRpcClient, TxRpcQuerier,
    query_uncached_tx,
};
use ckb_types::prelude::Entity;
use guard::{DeviceGuardState, GuardQrSession, GuardStatus};
use keystore::{KeystoreStatus, UnlockedKeystore, disable_core_dumps};
use mobile_sandbox::{MobileGuardRuntimeInfo, MobileGuardSandbox, MobileGuardSaveResult};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{Manager, State};
use tx_builder::{
    SweepBuildParams, assemble_and_verify_sponsored_partial_tx, build_unsigned_sweep_tx,
    collect_verified_vault_inputs, hash_type_to_byte, inject_wots_witness, parse_ckb_address,
    verify_locked_vault_inputs,
};
use vault::{
    BurnLifecycle, BurnReceiptUpdate, BurnRecord, ChainInspection, ChainSafetyReport,
    DualChainInspection, FrozenInputRef, LockedSweepIntent, PreparedSweepQuote, SighashModeArg,
    SignRequest, SignVaultResult, VaultChainObservation, VaultVariant, WalletSnapshot,
    decode_hex_32, encode_0x, inspect_message,
};
use wots_plus::{encode_witness_lock, sign, verify, wots_c};
use zeroize::{Zeroize, Zeroizing};

struct AppState {
    keystore: Mutex<Option<UnlockedKeystore>>,
    guard: Mutex<DeviceGuardState>,
    keystore_path: PathBuf,
    device_state_path: PathBuf,
    /// Held for the lifetime of the process to prevent a second app process from concurrently
    /// mutating the same keystore directory from stale RAM (kernel releases flock on exit/crash).
    _instance_lock: std::fs::File,
}

fn acquire_instance_lock(keystore_path: &std::path::Path) -> Result<std::fs::File, String> {
    let dir = keystore_path.parent().unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| format!("failed creating keystore dir for instance lock: {e}"))?;
    // Fixed directory-level lock file: device.json lives per directory, so two keystore
    // filenames in the same directory must also share one single-instance lock.
    let lock_path = keystore_path.with_file_name(".woov-instance.lock");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path).map_err(|e| format!("failed opening instance lock: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `file` owns a valid open fd; non-blocking exclusive flock for process lifetime.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(format!(
                "another WOOV instance is already using this keystore directory ({}); refusing concurrent access",
                dir.display()
            ));
        }
    }
    Ok(file)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentConfig {
    pub network: String,
    pub variant: String,
    pub rpc_url: String,
    pub explorer_tx_base_url: Option<String>,
    pub code_hash: String,
    pub hash_type: String,
    pub dep_tx_hash: String,
    pub dep_index: u32,
    pub dep_type: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

const EMBEDDED_SCRIPTS_JSON: &str = include_str!("../../../../deployment/scripts.json");

fn find_deployment_scripts_json() -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    if let Ok(custom) = std::env::var("WOTS_DEPLOYMENT_PATH") {
        candidates.push(PathBuf::from(custom));
    }
    if let Ok(cwd) = std::env::current_dir() {
        for ancestor in cwd.ancestors().take(5) {
            candidates.push(ancestor.join("deployment").join("scripts.json"));
        }
    }
    let manifest_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(repo_root) = manifest_root
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
    {
        candidates.push(repo_root.join("deployment").join("scripts.json"));
    }

    candidates
        .into_iter()
        .find(|p| p.exists())
        .ok_or_else(|| "deployment/scripts.json not found — run `make deploy-devnet` or `make deploy-testnet` first".into())
}

fn parse_deployment_entry(
    json: &serde_json::Value,
    network: &str,
    script_key: &str,
    variant: &str,
) -> Option<DeploymentConfig> {
    let entry = json.get(network)?.get(script_key)?;
    let cell_dep = entry.get("cellDeps")?.get(0)?.get("cellDep")?;
    let out_point = cell_dep.get("outPoint")?;

    let rpc_url = match network {
        "testnet" => "https://testnet.ckb.dev/rpc",
        "devnet" => "http://127.0.0.1:8114",
        _ => "http://127.0.0.1:8114",
    };
    let explorer_tx_base_url = match network {
        "testnet" => Some("https://pudge.explorer.nervos.org/transaction/".to_string()),
        _ => None,
    };

    Some(DeploymentConfig {
        network: network.to_string(),
        variant: variant.to_string(),
        rpc_url: rpc_url.to_string(),
        explorer_tx_base_url,
        code_hash: entry.get("codeHash")?.as_str()?.to_string(),
        hash_type: entry.get("hashType")?.as_str()?.to_string(),
        dep_tx_hash: out_point.get("txHash")?.as_str()?.to_string(),
        dep_index: out_point.get("index")?.as_u64()? as u32,
        dep_type: cell_dep.get("depType")?.as_str()?.to_string(),
    })
}

fn parse_deployments_from_str(raw: &str) -> Result<Vec<DeploymentConfig>, String> {
    let json: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid scripts.json: {e}"))?;

    let mut out = Vec::new();
    for network in ["testnet", "devnet"] {
        for (script_key, variant) in [("wots-c-lock", "wots-c"), ("wots-plus-lock", "wots-plus")] {
            if let Some(cfg) = parse_deployment_entry(&json, network, script_key, variant) {
                out.push(cfg);
            }
        }
    }
    if out.is_empty() {
        return Err("no deployed scripts found in deployment/scripts.json".into());
    }
    Ok(out)
}

fn read_all_deployments() -> Result<Vec<DeploymentConfig>, String> {
    #[cfg(not(debug_assertions))]
    let allow_custom = std::env::var("WOOV_ALLOW_CUSTOM_DEPLOYMENT").ok().as_deref() == Some("1");
    #[cfg(debug_assertions)]
    let allow_custom = true;

    if allow_custom
        && let Ok(path) = find_deployment_scripts_json()
    {
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        return parse_deployments_from_str(&raw);
    }
    parse_deployments_from_str(EMBEDDED_SCRIPTS_JSON)
}

pub fn find_deployment(network: &str, variant: VaultVariant) -> Result<DeploymentConfig, String> {
    let want_net = network.trim().to_ascii_lowercase();
    let want_var = guard::variant_wire_str(variant);
    let all = read_all_deployments()?;
    all.into_iter()
        .find(|d| d.network.eq_ignore_ascii_case(&want_net) && d.variant == want_var)
        .ok_or_else(|| format!("deployment not found for network='{want_net}', variant='{want_var}'"))
}

fn parse_variant_opt(variant: Option<String>) -> Result<VaultVariant, String> {
    match variant {
        Some(raw) => VaultVariant::parse(&raw),
        None => Ok(VaultVariant::WotsC),
    }
}

/// Enforces fail-closed post-restore rules for restored secrets (`restored_from_backup == true`).
/// Native local vaults (`restored_from_backup == false`) are never restricted by this guard.
///
/// A restored secret signs on `script_id` ONLY when that EXACT script is BOTH online-verified
/// (`chain_verified_script_ids`) AND explicitly confirmed by the user (`chain_confirmed_script_ids`).
/// Confirming script A never authorizes script B, and confirming vault A never authorizes vault B.
fn ensure_entry_chain_cleared(
    entry: &keystore::VaultEntry,
    script_id: Option<&str>,
) -> Result<(), String> {
    if !entry.restored_from_backup {
        return Ok(());
    }
    let s = script_id.unwrap_or("");
    if entry.chain_unverified || s.is_empty() {
        return Err(format!(
            "Vault #{} restored secret key is isolated pending online chain check and explicit per-vault confirmation on this network — connect to CKB RPC, run chain sync, and confirm chain status before signing.",
            entry.index
        ));
    }
    let verified = entry.chain_verified_script_ids.iter().any(|v| v == s);
    let confirmed = entry.chain_confirmed_script_ids.iter().any(|v| v == s);
    if !verified || !confirmed {
        return Err(format!(
            "Vault #{} restored key is not explicitly confirmed for this network/script (verified={}, confirmed={}) — verify and confirm chain status on this network before signing.",
            entry.index, verified, confirmed
        ));
    }
    Ok(())
}

#[tauri::command]
fn get_deployments() -> Result<Vec<DeploymentConfig>, String> {
    read_all_deployments()
}

#[tauri::command]
fn get_deployment_config() -> Result<DeploymentConfig, String> {
    let all = read_all_deployments()?;
    all.into_iter()
        .next()
        .ok_or_else(|| "no deployment config available".to_string())
}

#[tauri::command]
fn get_keystore_status(state: State<'_, AppState>) -> Result<KeystoreStatus, String> {
    let guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    Ok(KeystoreStatus {
        initialized: state.keystore_path.exists(),
        unlocked: guard.is_some(),
        keystore_path: state.keystore_path.display().to_string(),
    })
}

#[tauri::command]
fn create_keystore(
    state: State<'_, AppState>,
    passphrase: String,
) -> Result<KeystoreStatus, String> {
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let now = now_unix();
    let store = UnlockedKeystore::create_new_production(&state.keystore_path, &passphrase, now)?;
    guard_st.clear_active_secret();
    guard_st.clear_pending_sessions();
    guard_st.paired = false;
    guard_st.needs_handover = false;
    guard_st.needs_resync = false;
    guard_st.recovery_pending = false;
    guard_st.revision = guard_st.revision.max(1);
    guard_st.updated_at_unix = now;
    guard_st.paired_kdf_salt_b64 = None;
    let meta = guard_st.build_envelope_meta(store.total_vault_count(), now);
    store.save_durable_with_meta(&state.keystore_path, Some(meta))?;
    guard_st.save(&state.device_state_path)?;
    *ks_guard = Some(store);
    Ok(KeystoreStatus {
        initialized: true,
        unlocked: true,
        keystore_path: state.keystore_path.display().to_string(),
    })
}

#[tauri::command]
fn unlock_keystore(
    state: State<'_, AppState>,
    passphrase: String,
) -> Result<KeystoreStatus, String> {
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let (store, env_meta) = UnlockedKeystore::unlock_with_meta(&state.keystore_path, &passphrase)?;
    let now = now_unix();
    guard_st.reconcile_with_unlocked_keystore(
        &state.device_state_path,
        &store,
        env_meta.as_ref(),
        now,
    )?;
    // Legacy keystores (e.g. upgraded from v0.2.2) may lack the outer `meta` header — backfill it.
    if env_meta.is_none() {
        let meta = guard_st.build_envelope_meta(store.total_vault_count(), now);
        store.save_durable_with_meta(&state.keystore_path, Some(meta))?;
    }
    *ks_guard = Some(store);
    Ok(KeystoreStatus {
        initialized: true,
        unlocked: true,
        keystore_path: state.keystore_path.display().to_string(),
    })
}

#[tauri::command]
fn lock_keystore(
    state: State<'_, AppState>,
    lan: State<'_, lan_server::LanGuardServer>,
) -> Result<KeystoreStatus, String> {
    let mut guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    *guard = None;
    lan.stop();
    Ok(KeystoreStatus {
        initialized: state.keystore_path.exists(),
        unlocked: false,
        keystore_path: state.keystore_path.display().to_string(),
    })
}

#[tauri::command]
fn change_passphrase(
    state: State<'_, AppState>,
    current_passphrase: String,
    new_passphrase: String,
) -> Result<(), String> {
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let now = now_unix();
    let was_paired = guard_st.paired;
    let next_rev = guard_st.revision.saturating_add(1);
    let mut next_meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
    next_meta.revision = next_rev;
    if was_paired {
        next_meta.guard_enabled = true;
    }
    ks.set_guard_binding(
        next_meta.guard_enabled,
        next_rev,
        if next_meta.guard_enabled {
            Some(guard_st.device_id.clone())
        } else {
            None
        },
    );
    ks.change_passphrase_with_meta(
        &state.keystore_path,
        &current_passphrase,
        &new_passphrase,
        Some(next_meta),
    )?;
    guard_st.revision = next_rev;
    guard_st.updated_at_unix = now;
    if was_paired {
        guard_st.needs_resync = true;
    }
    guard_st.save(&state.device_state_path)?;
    Ok(())
}

#[tauri::command]
fn export_encrypted_backup(state: State<'_, AppState>) -> Result<String, String> {
    let guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let ks = guard.as_ref().ok_or("keystore is locked")?;
    ks.ensure_io_durable()?;
    ks.export_encrypted_backup(&state.keystore_path)
}

#[tauri::command]
fn import_encrypted_backup(
    state: State<'_, AppState>,
    lan: State<'_, lan_server::LanGuardServer>,
    backup_json: String,
    passphrase: String,
    local_passphrase: Option<String>,
) -> Result<keystore::ImportBackupResult, String> {
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let res = keystore::import_backup_transactional(
        &state.keystore_path,
        &state.device_state_path,
        &mut ks_guard,
        &mut guard_st,
        &backup_json,
        &passphrase,
        local_passphrase.as_deref(),
    );
    // Only clear the LAN-served PAIR base after a committed/successful import; on failed imports
    // local keystore was untouched so an in-progress PAIR base remains valid.
    if res.is_ok() {
        lan.clear_pair_base();
    }
    res
}

#[tauri::command]
fn load_wallet(
    state: State<'_, AppState>,
    variant: Option<String>,
) -> Result<WalletSnapshot, String> {
    let v = parse_variant_opt(variant)?;
    let guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let ks = guard.as_ref().ok_or("keystore is locked")?;
    ks.ensure_io_durable()?;
    Ok(ks.snapshot(v))
}

#[tauri::command]
fn create_next_vault(
    state: State<'_, AppState>,
    variant: Option<String>,
    allow_legacy_v1: Option<bool>,
) -> Result<WalletSnapshot, String> {
    let v = parse_variant_opt(variant)?;
    if v == VaultVariant::WotsPlus && allow_legacy_v1 != Some(true) {
        return Err(
            "v1 (RFC 8391 WOTS+) is reserved for educational inspection and legacy vault recovery; create v2 WOTS+C (292 B) vaults for funds."
                .into(),
        );
    }
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    guard_st.ensure_operational()?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let now = now_unix();
    let next_rev = guard_st.revision.saturating_add(1);
    let mut meta = guard_st.build_envelope_meta(ks.total_vault_count() + 1, now);
    meta.revision = next_rev;
    if meta.guard_enabled {
        ks.set_guard_binding(true, next_rev, Some(guard_st.device_id.clone()));
    }
    let snap = ks.create_next_vault_production(
        &state.keystore_path,
        v,
        now,
        guard_st.paired,
        Some(meta),
    )?;
    guard_st.revision = next_rev;
    guard_st.updated_at_unix = now;
    guard_st.save(&state.device_state_path)?;
    Ok(snap)
}

#[tauri::command]
fn confirm_local_backup_verified(
    state: State<'_, AppState>,
    backup_json: String,
    passphrase: String,
) -> Result<WalletSnapshot, String> {
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let now = now_unix();
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
    ks.confirm_local_backup_verified(
        &state.keystore_path,
        &backup_json,
        &passphrase,
        guard_st.paired,
        now,
        Some(meta),
    )
}

#[tauri::command]
fn acknowledge_unbacked_vault_risk(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    confirmation_phrase: String,
) -> Result<WalletSnapshot, String> {
    let v = parse_variant_opt(variant)?;
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let now = now_unix();
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
    ks.acknowledge_unbacked_vault_risk(
        &state.keystore_path,
        v,
        index,
        &confirmation_phrase,
        now,
        Some(meta),
    )
}

#[tauri::command]
fn preview_message_chains(message_digest_hex: String) -> Result<ChainInspection, String> {
    let msg = decode_hex_32(&message_digest_hex)?;
    Ok(inspect_message(&msg))
}

#[tauri::command]
fn inspect_dual_chains(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    message_digest_hex: String,
    partial: Option<bool>,
) -> Result<DualChainInspection, String> {
    let v = parse_variant_opt(variant)?;
    let msg = decode_hex_32(&message_digest_hex)?;
    let guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let ks = guard.as_ref().ok_or("keystore is locked")?;
    ks.inspect_entry_dual(v, index, &msg, partial.unwrap_or(false))
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn sign_vault_tx(
    _state: State<'_, AppState>,
    _variant: Option<String>,
    _sighash_mode: Option<String>,
    _index: u32,
    _message_digest_hex: String,
    _tx_hash: String,
    _destination: String,
    _partial_inputs: Option<Vec<FrozenInputRef>>,
    _partial_output_shannons: Option<String>,
    _fee_shannons: Option<u64>,
    _guard_approval_code: Option<String>,
    _prepared_tx_json: Option<String>,
    _script_id: Option<String>,
) -> Result<SignVaultResult, String> {
    Err("Direct raw digest signing is disabled for P0-2 safety; use sign_and_precheck_vault_tx".into())
}

struct VaultPublicSnapshot {
    variant: VaultVariant,
    lock_args_hex: String,
    pk_root_hex: String,
    pub_seed_hex: String,
    randomizer_hex: Option<String>,
}

struct VaultSignKeySnapshot {
    variant: VaultVariant,
    lock_args_hex: String,
    pub_seed_hex: String,
    randomizer_hex: Option<String>,
    sk_seed_hex: Zeroizing<String>,
}

impl VaultSignKeySnapshot {
    fn sign_digest_in_ram(
        &self,
        msg: &[u8; 32],
        partial: bool,
    ) -> Result<(Zeroizing<Vec<u8>>, Option<u32>), String> {
        match self.variant {
            VaultVariant::WotsC => {
                let sk_clean = self
                    .sk_seed_hex
                    .trim()
                    .strip_prefix("0x")
                    .unwrap_or(self.sk_seed_hex.trim());
                let mut sk_raw = Zeroizing::new(
                    hex::decode(sk_clean).map_err(|e| format!("invalid sk_seed hex: {e}"))?,
                );
                if sk_raw.len() != wots_c::N {
                    return Err(format!("expected {} byte WOTS+C sk_seed", wots_c::N));
                }
                let mut sk_c = Zeroizing::new([0u8; wots_c::N]);
                sk_c.copy_from_slice(&sk_raw);
                sk_raw.zeroize();

                let pk_raw = hex::decode(
                    self.pub_seed_hex
                        .trim()
                        .strip_prefix("0x")
                        .unwrap_or(self.pub_seed_hex.trim()),
                )
                .map_err(|e| format!("invalid pub_seed hex: {e}"))?;
                let pk_c: [u8; wots_c::N] = pk_raw
                    .try_into()
                    .map_err(|_| "expected 16 byte WOTS+C pub_seed".to_string())?;
                let lock_args: [u8; wots_c::LOCK_ARGS_BYTES] = decode_hex_32(&self.lock_args_hex)?;
                let r_hex = self
                    .randomizer_hex
                    .as_deref()
                    .ok_or_else(|| "missing WOTS+C randomizer".to_string())?;
                let r = decode_hex_32(r_hex)?;

                let (sig, ctr) = wots_c::sign_with_randomizer(&sk_c, &pk_c, &r, msg)
                    .ok_or_else(|| "WOTS+C grinding failed".to_string())?;
                if !wots_c::verify(&lock_args, &sig, msg) {
                    return Err("internal WOTS+C self-verification failed".to_string());
                }
                let mut payload = Zeroizing::new(Vec::with_capacity(sig.len() + usize::from(partial)));
                if partial {
                    payload.push(0x01);
                }
                payload.extend_from_slice(&sig);
                Ok((payload, Some(ctr)))
            }
            VaultVariant::WotsPlus => {
                let sk_clean = self
                    .sk_seed_hex
                    .trim()
                    .strip_prefix("0x")
                    .unwrap_or(self.sk_seed_hex.trim());
                let mut sk_raw = Zeroizing::new(
                    hex::decode(sk_clean).map_err(|e| format!("invalid sk_seed hex: {e}"))?,
                );
                if sk_raw.len() != 32 {
                    return Err("expected 32 byte WOTS+ sk_seed".into());
                }
                let mut sk_seed = Zeroizing::new([0u8; 32]);
                sk_seed.copy_from_slice(&sk_raw);
                sk_raw.zeroize();

                let pub_seed = decode_hex_32(&self.pub_seed_hex)?;
                let lock_args = decode_hex_32(&self.lock_args_hex)?;

                let sig = sign(&sk_seed, &pub_seed, msg);
                if !verify(&lock_args, &pub_seed, &sig, msg) {
                    return Err("internal WOTS+ self-verification failed".to_string());
                }
                let raw = encode_witness_lock(&pub_seed, &sig);
                let mut payload = Zeroizing::new(Vec::with_capacity(raw.len() + usize::from(partial)));
                if partial {
                    payload.push(0x01);
                }
                payload.extend_from_slice(&raw);
                Ok((payload, None))
            }
        }
    }
}

fn build_sweep_quote_from_rpc(
    rpc: &dyn SweepRpcClient,
    dep: &DeploymentConfig,
    snap: &VaultPublicSnapshot,
    destination: &str,
    sighash_mode: SighashModeArg,
    fee_rate_sh_per_kb: Option<u64>,
    network: &str,
) -> Result<(tx_builder::BuiltUnsignedSweep, chain::NodeFeePolicy), String> {
    let lock = RpcScript {
        code_hash: dep.code_hash.clone(),
        hash_type: dep.hash_type.clone(),
        args: snap.lock_args_hex.clone(),
    };
    let pq_code_hash = decode_hex_32(&dep.code_hash)?;
    let pq_hash_type_byte = hash_type_to_byte(&dep.hash_type)?;
    let dest_script = parse_ckb_address(destination, network)?;
    let verified_inputs =
        collect_verified_vault_inputs(rpc, &lock, &dep.dep_tx_hash, dep.dep_index)?;
    let fee_policy = rpc.get_fee_policy()?;
    let built = build_unsigned_sweep_tx(SweepBuildParams {
        variant: snap.variant,
        sighash_mode,
        vault_inputs: &verified_inputs,
        dest_script: &dest_script,
        dep_tx_hash: &dep.dep_tx_hash,
        dep_index: dep.dep_index,
        dep_type: &dep.dep_type,
        requested_fee_rate_sh_per_kb: fee_rate_sh_per_kb,
        exact_fee_shannons: None,
        fee_policy: &fee_policy,
        pq_code_hash: &pq_code_hash,
        pq_hash_type_byte,
    })?;
    Ok((built, fee_policy))
}

fn inspect_dual_from_public_snapshot(
    snap: &VaultPublicSnapshot,
    msg: &[u8; 32],
    partial: bool,
) -> Result<DualChainInspection, String> {
    let v1 = vault::inspect_message_with_mode(msg, partial);
    let (pk_seed, pk_root, r) = if snap.variant == VaultVariant::WotsC {
        let pk_seed_vec = hex::decode(
            snap.pub_seed_hex
                .trim()
                .strip_prefix("0x")
                .unwrap_or(snap.pub_seed_hex.trim()),
        )
        .map_err(|e| format!("invalid pub_seed hex: {e}"))?;
        let pk_root_vec = hex::decode(
            snap.pk_root_hex
                .trim()
                .strip_prefix("0x")
                .unwrap_or(snap.pk_root_hex.trim()),
        )
        .map_err(|e| format!("invalid pk_root hex: {e}"))?;
        let pk_seed: [u8; 16] = pk_seed_vec
            .try_into()
            .map_err(|_| "expected 16 byte WOTS+C pub_seed".to_string())?;
        let pk_root: [u8; 16] = pk_root_vec
            .try_into()
            .map_err(|_| "expected 16 byte WOTS+C pk_root".to_string())?;
        let r_hex = snap
            .randomizer_hex
            .as_deref()
            .ok_or_else(|| "missing WOTS+C randomizer".to_string())?;
        let r = decode_hex_32(r_hex)?;
        (pk_seed, pk_root, r)
    } else {
        use sha2::{Digest, Sha256};
        let mut h_pk = Sha256::new();
        h_pk.update(b"woov-preview-v2-pk");
        h_pk.update(snap.pub_seed_hex.as_bytes());
        let pk_hash: [u8; 32] = h_pk.finalize().into();
        let pk_seed: [u8; 16] = pk_hash[..16].try_into().expect("16 bytes");
        let pk_root: [u8; 16] = pk_hash[16..].try_into().expect("16 bytes");
        let mut h_r = Sha256::new();
        h_r.update(b"woov-preview-v2-r");
        h_r.update(snap.lock_args_hex.as_bytes());
        let r: [u8; 32] = h_r.finalize().into();
        (pk_seed, pk_root, r)
    };
    let v2 = vault::inspect_wots_c_message(&pk_seed, &pk_root, &r, msg, partial)?;
    Ok(DualChainInspection { v1, v2 })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn prepare_vault_sweep_tx(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    destination: String,
    sighash_mode: Option<String>,
    fee_rate_sh_per_kb: Option<u64>,
    network: String,
    rpc_url: String,
    script_id: Option<String>,
) -> Result<PreparedSweepQuote, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let parsed_mode = match sighash_mode {
        Some(raw) => SighashModeArg::parse(&raw)?,
        None => SighashModeArg::All,
    };
    let dep = find_deployment(&network, parsed_variant)?;

    let (snap, existing_intent) = {
        let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
        let ks = ks_guard.as_ref().ok_or("keystore is locked")?;
        let entry = ks.get_entry_summary(parsed_variant, index)?;
        if entry.burn_record.is_some() || entry.sk_seed_hex.is_none() {
            return Err(format!("Vault #{index} is already burned."));
        }
        if !ks.entry_is_address_unlocked(entry) {
            return Err(format!(
                "Vault #{index} backup is not yet verified — verify Guard backup, local .woov backup, or acknowledge disk-only risk first."
            ));
        }
        ensure_entry_chain_cleared(entry, script_id.as_deref())?;
        (
            VaultPublicSnapshot {
                variant: entry.variant,
                lock_args_hex: entry.lock_args_hex.clone(),
                pk_root_hex: entry.pk_root_hex.clone(),
                pub_seed_hex: entry.pub_seed_hex.clone(),
                randomizer_hex: entry.randomizer_hex.clone(),
            },
            entry.locked_intent.clone(),
        )
    };

    if let Some(intent) = existing_intent {
        let msg_bytes = decode_hex_32(&intent.message_digest_hex)?;
        let dual_inspection = inspect_dual_from_public_snapshot(
            &snap,
            &msg_bytes,
            intent.sighash_mode.is_partial(),
        )?;
        let fee_policy = CkbRpcClient::new(&rpc_url)
            .and_then(|r| r.get_fee_policy())
            .unwrap_or_else(|_| chain::NodeFeePolicy {
                min_fee_rate_sh_per_kb: 1000,
                min_rbf_rate_sh_per_kb: 1000,
                low_sh_per_kb: intent.fee_rate_sh_per_kb.max(1000),
                normal_sh_per_kb: intent.fee_rate_sh_per_kb.max(1000),
                high_sh_per_kb: intent.fee_rate_sh_per_kb.max(2000),
                source: "locked-intent-offline".into(),
            });
        return Ok(PreparedSweepQuote {
            variant: parsed_variant,
            index,
            lock_args_hex: snap.lock_args_hex,
            sighash_mode: intent.sighash_mode,
            destination: intent.destination,
            destination_is_pq_vault: intent.destination_is_pq_vault,
            total_input_shannons: intent.total_input_shannons,
            output_shannons: intent.output_shannons,
            fee_shannons: intent.fee_shannons,
            fee_rate_sh_per_kb: intent.fee_rate_sh_per_kb,
            size_in_block_bytes: intent.size_in_block_bytes,
            tx_hash: intent.tx_hash,
            message_digest_hex: intent.message_digest_hex,
            unsigned_tx_bytes_hex: intent.unsigned_tx_bytes_hex,
            partial_inputs: intent.locked_inputs,
            fee_policy,
            dual_inspection,
        });
    }

    // Perform network RPC I/O outside mutexes.
    let rpc = CkbRpcClient::new(&rpc_url)?;
    let (built, fee_policy) = build_sweep_quote_from_rpc(
        &rpc,
        &dep,
        &snap,
        &destination,
        parsed_mode,
        fee_rate_sh_per_kb,
        &network,
    )?;
    let msg_bytes = decode_hex_32(&built.message_digest_hex)?;
    let dual_inspection =
        inspect_dual_from_public_snapshot(&snap, &msg_bytes, parsed_mode.is_partial())?;

    Ok(PreparedSweepQuote {
        variant: parsed_variant,
        index,
        lock_args_hex: snap.lock_args_hex,
        sighash_mode: parsed_mode,
        destination,
        destination_is_pq_vault: built.destination_is_pq_vault,
        total_input_shannons: built.total_input_shannons.to_string(),
        output_shannons: built.output_shannons.to_string(),
        fee_shannons: built.fee_shannons,
        fee_rate_sh_per_kb: built.fee_rate_sh_per_kb,
        size_in_block_bytes: built.size_in_block_bytes,
        tx_hash: built.tx_hash_hex,
        message_digest_hex: built.message_digest_hex,
        unsigned_tx_bytes_hex: built.unsigned_tx_bytes_hex,
        partial_inputs: built.partial_inputs,
        fee_policy,
        dual_inspection,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LockSweepIntentResult {
    pub locked_intent: LockedSweepIntent,
    pub approve_session: Option<GuardQrSession>,
    pub wallet: WalletSnapshot,
}

#[allow(clippy::too_many_arguments)]
struct LockSweepIntentArgs<'a> {
    variant: VaultVariant,
    index: u32,
    destination: &'a str,
    sighash_mode: SighashModeArg,
    fee_rate_sh_per_kb: Option<u64>,
    expected_message_digest_hex: &'a str,
    expected_output_shannons: &'a str,
    expected_fee_shannons: u64,
    quoted_sponsor_fee_shannons: Option<&'a str>,
    locked_inputs: Option<&'a [FrozenInputRef]>,
    network: &'a str,
    script_id: Option<&'a str>,
}

fn lock_vault_sweep_intent_inner<R: SweepRpcClient>(
    state: &AppState,
    rpc: &R,
    dep: &DeploymentConfig,
    args: LockSweepIntentArgs<'_>,
) -> Result<LockSweepIntentResult, String> {
    let expected_digest = decode_hex_32(args.expected_message_digest_hex)?;
    let expected_digest_hex = encode_0x(&expected_digest);
    let now = now_unix();

    let (lock_args_hex, existing_intent_opt, paired_mode) = {
        let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
        let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
        guard_st.ensure_operational()?;
        let ks = ks_guard.as_ref().ok_or("keystore is locked")?;
        let entry = ks.get_entry_summary(args.variant, args.index)?;

        if !ks.entry_is_address_unlocked(entry) {
            return Err(format!(
                "Vault #{} backup is not yet verified — verify Guard backup, local .woov backup, or acknowledge disk-only risk before locking a sweep intent.",
                args.index
            ));
        }
        if entry.burn_record.is_some() || entry.sk_seed_hex.is_none() {
            return Err(format!(
                "Vault #{} ({:?}) is already burned.",
                args.index, args.variant
            ));
        }
        ensure_entry_chain_cleared(entry, args.script_id)?;
        guard_st.ensure_vault_not_locked_out(&entry.lock_args_hex, now)?;
        (
            entry.lock_args_hex.clone(),
            entry.locked_intent.clone(),
            guard_st.paired,
        )
    };

    if let Some(existing) = existing_intent_opt {
        if !existing
            .message_digest_hex
            .eq_ignore_ascii_case(&expected_digest_hex)
            || existing.sighash_mode != args.sighash_mode
            || existing.destination.trim() != args.destination.trim()
        {
            return Err(format!(
                "Vault #{} already has a locked sweep intent (digest {}); monotonic state machine forbids overwriting it with a different transaction.",
                args.index, existing.message_digest_hex
            ));
        }
        let approve_session = if paired_mode {
            let display_fee = if existing.sighash_mode.is_partial() {
                args.quoted_sponsor_fee_shannons
                    .map(str::to_string)
                    .or_else(|| existing.quoted_sponsor_fee_shannons.clone())
                    .unwrap_or_else(|| "0".to_string())
            } else {
                existing.fee_shannons.to_string()
            };
            let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
            Some(guard_st.build_approve_qr_session_with_persisted(
                &state.device_state_path,
                args.variant,
                args.index,
                &lock_args_hex,
                &existing.message_digest_hex,
                existing.sighash_mode,
                existing.destination.clone(),
                existing.output_shannons.clone(),
                display_fee,
                now,
            )?)
        } else {
            None
        };
        let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
        let wallet = ks_guard
            .as_ref()
            .ok_or("keystore is locked")?
            .snapshot(args.variant);
        return Ok(LockSweepIntentResult {
            locked_intent: existing,
            approve_session,
            wallet,
        });
    }

    // Fresh lock: verify inputs & rebuild unsigned sweep outside mutexes.
    let lock = RpcScript {
        code_hash: dep.code_hash.clone(),
        hash_type: dep.hash_type.clone(),
        args: lock_args_hex.clone(),
    };
    let pq_code_hash = decode_hex_32(&dep.code_hash)?;
    let pq_hash_type_byte = hash_type_to_byte(&dep.hash_type)?;
    let dest_script = parse_ckb_address(args.destination, args.network)?;
    let verified_inputs = match args.locked_inputs {
        Some(list) if !list.is_empty() => {
            verify_locked_vault_inputs(rpc, &lock, list, &dep.dep_tx_hash, dep.dep_index)?
        }
        _ => collect_verified_vault_inputs(rpc, &lock, &dep.dep_tx_hash, dep.dep_index)?,
    };
    let fee_policy = rpc.get_fee_policy()?;
    let built = build_unsigned_sweep_tx(SweepBuildParams {
        variant: args.variant,
        sighash_mode: args.sighash_mode,
        vault_inputs: &verified_inputs,
        dest_script: &dest_script,
        dep_tx_hash: &dep.dep_tx_hash,
        dep_index: dep.dep_index,
        dep_type: &dep.dep_type,
        requested_fee_rate_sh_per_kb: args.fee_rate_sh_per_kb,
        exact_fee_shannons: if args.sighash_mode == SighashModeArg::All {
            Some(args.expected_fee_shannons)
        } else {
            None
        },
        fee_policy: &fee_policy,
        pq_code_hash: &pq_code_hash,
        pq_hash_type_byte,
    })?;
    if !built
        .message_digest_hex
        .eq_ignore_ascii_case(&expected_digest_hex)
    {
        return Err(format!(
            "recomputed digest ({}) does not match quoted digest ({expected_digest_hex}) — live UTXOs changed; re-review before locking",
            built.message_digest_hex
        ));
    }
    if built.output_shannons.to_string() != args.expected_output_shannons {
        return Err(format!(
            "recomputed output ({}) does not match quoted output ({})",
            built.output_shannons, args.expected_output_shannons
        ));
    }

    let intent = LockedSweepIntent {
        network: args.network.to_string(),
        script_id: args.script_id.map(str::to_string),
        destination: args.destination.trim().to_string(),
        destination_is_pq_vault: built.destination_is_pq_vault,
        sighash_mode: args.sighash_mode,
        locked_inputs: built.partial_inputs,
        total_input_shannons: built.total_input_shannons.to_string(),
        output_shannons: built.output_shannons.to_string(),
        fee_shannons: built.fee_shannons,
        fee_rate_sh_per_kb: built.fee_rate_sh_per_kb,
        quoted_sponsor_fee_shannons: args.quoted_sponsor_fee_shannons.map(str::to_string),
        size_in_block_bytes: built.size_in_block_bytes,
        unsigned_tx_bytes_hex: built.unsigned_tx_bytes_hex,
        tx_hash: built.tx_hash_hex,
        message_digest_hex: built.message_digest_hex,
        locked_at_unix: now,
    };

    // Persist LockedSweepIntent durably BEFORE generating any Mobile Guard APPROVE QR.
    let (locked_intent, approve_session, wallet) = {
        let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
        let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
        guard_st.ensure_operational()?;
        let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
        let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
        let saved_intent = ks.lock_vault_sweep_intent_with_meta(
            &state.keystore_path,
            args.variant,
            args.index,
            intent,
            Some(meta),
        )?;
        let session = if guard_st.paired {
            let display_fee = if saved_intent.sighash_mode.is_partial() {
                saved_intent
                    .quoted_sponsor_fee_shannons
                    .clone()
                    .unwrap_or_else(|| "0".to_string())
            } else {
                saved_intent.fee_shannons.to_string()
            };
            Some(guard_st.build_approve_qr_session_with_persisted(
                &state.device_state_path,
                args.variant,
                args.index,
                &lock_args_hex,
                &saved_intent.message_digest_hex,
                saved_intent.sighash_mode,
                saved_intent.destination.clone(),
                saved_intent.output_shannons.clone(),
                display_fee,
                now,
            )?)
        } else {
            None
        };
        let snap = ks.snapshot(args.variant);
        (saved_intent, session, snap)
    };

    Ok(LockSweepIntentResult {
        locked_intent,
        approve_session,
        wallet,
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn lock_vault_sweep_intent(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    destination: String,
    sighash_mode: Option<String>,
    fee_rate_sh_per_kb: Option<u64>,
    expected_message_digest_hex: String,
    expected_output_shannons: String,
    expected_fee_shannons: u64,
    quoted_sponsor_fee_shannons: Option<String>,
    locked_inputs: Option<Vec<FrozenInputRef>>,
    network: String,
    rpc_url: String,
    script_id: Option<String>,
) -> Result<LockSweepIntentResult, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let parsed_mode = match sighash_mode {
        Some(raw) => SighashModeArg::parse(&raw)?,
        None => SighashModeArg::All,
    };
    let dep = find_deployment(&network, parsed_variant)?;
    let rpc = CkbRpcClient::new(&rpc_url)?;
    lock_vault_sweep_intent_inner(
        state.inner(),
        &rpc,
        &dep,
        LockSweepIntentArgs {
            variant: parsed_variant,
            index,
            destination: &destination,
            sighash_mode: parsed_mode,
            fee_rate_sh_per_kb,
            expected_message_digest_hex: &expected_message_digest_hex,
            expected_output_shannons: &expected_output_shannons,
            expected_fee_shannons,
            quoted_sponsor_fee_shannons: quoted_sponsor_fee_shannons.as_deref(),
            locked_inputs: locked_inputs.as_deref(),
            network: &network,
            script_id: script_id.as_deref(),
        },
    )
}

#[allow(clippy::too_many_arguments)]
struct SignPrecheckArgs<'a> {
    variant: VaultVariant,
    index: u32,
    destination: &'a str,
    sighash_mode: SighashModeArg,
    fee_rate_sh_per_kb: Option<u64>,
    expected_message_digest_hex: &'a str,
    expected_output_shannons: &'a str,
    expected_fee_shannons: u64,
    sponsor_signed_tx_bytes_hex: Option<&'a str>,
    approval_session_id: Option<&'a str>,
    guard_approval_code: Option<&'a str>,
    network: &'a str,
    script_id: Option<&'a str>,
}

/// 3-phase precheck-before-burn signing pipeline.
///
/// Phase A (under mutex): auth, backup gate, chain clearance, lockout, approval verification
///   (persists failed attempts & lockout before returning Err), snapshot secret key into `Zeroizing`.
/// Phase B (no mutex, key intact): uncached input re-verification, Rust tx rebuild/verify,
///   RAM sign + self-verify, node `precheck_signed_transaction`. On Err, zeroizes signature & returns
///   immediately while `sk_seed` remains intact on disk and RAM and approval session stays unconsumed.
/// Phase C (under mutex): re-verify unburned, consume approval session, atomically commit
///   `wipe_secret()` + `signed_tx_bytes_hex` + `cycles` + `fsync`.
fn sign_and_precheck_inner<R: SweepRpcClient>(
    state: &AppState,
    rpc: &R,
    dep: &DeploymentConfig,
    args: SignPrecheckArgs<'_>,
) -> Result<SignVaultResult, String> {
    let expected_digest = decode_hex_32(args.expected_message_digest_hex)?;
    let expected_digest_hex = encode_0x(&expected_digest);
    let expected_fee_str = args.expected_fee_shannons.to_string();
    let now_a = now_unix();

    // --- Phase A: Pre-IO Auth, Lockout Gate & Secret Snapshot ---
    let (key_snap, paired_mode, session_id_owned, locked_intent_opt) = {
        let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
        let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
        guard_st.ensure_operational()?;
        let ks = ks_guard.as_ref().ok_or("keystore is locked")?;
        let entry = ks.get_entry_summary(args.variant, args.index)?;

        if !ks.entry_is_address_unlocked(entry) {
            return Err(format!(
                "Vault #{} backup is not yet verified — verify Guard backup, local .woov backup, or acknowledge disk-only risk before signing.",
                args.index
            ));
        }
        if entry.burn_record.is_some() || entry.sk_seed_hex.is_none() {
            return Err(format!(
                "Vault #{} ({:?}) has no usable signing key in this active keystore (key already wiped or absent).",
                args.index, args.variant
            ));
        }
        ensure_entry_chain_cleared(entry, args.script_id)?;
        guard_st.ensure_vault_not_locked_out(&entry.lock_args_hex, now_a)?;

        let locked_intent = entry.locked_intent.clone();
        if let Some(ref intent) = locked_intent {
            if args.sighash_mode != intent.sighash_mode
                || args.destination.trim() != intent.destination.trim()
                || !expected_digest_hex.eq_ignore_ascii_case(&intent.message_digest_hex)
                || args.expected_output_shannons != intent.output_shannons
                || (intent.sighash_mode == SighashModeArg::All
                    && args.expected_fee_shannons != intent.fee_shannons)
            {
                return Err(format!(
                    "Vault #{} has a locked sweep intent (digest {}); refusing to sign mismatched parameters.",
                    args.index, intent.message_digest_hex
                ));
            }
        }

        let paired = guard_st.paired;
        let sid_owned = if paired {
            let sid = args
                .approval_session_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "Mobile Guard approval session_id is required before signing.".to_string()
                })?;
            let code = args
                .guard_approval_code
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "Mobile Guard 6-digit APPROVE code is required before signing.".to_string()
                })?;
            guard_st.verify_approval_session_code(
                &state.device_state_path,
                sid,
                args.variant,
                args.index,
                &entry.lock_args_hex,
                &expected_digest_hex,
                args.sighash_mode,
                args.destination,
                args.expected_output_shannons,
                &expected_fee_str,
                code,
                now_a,
            )?;
            Some(sid.to_string())
        } else {
            None
        };

        let sk_hex = entry
            .sk_seed_hex
            .as_deref()
            .ok_or_else(|| "vault secret key missing".to_string())?;
        (
            VaultSignKeySnapshot {
                variant: entry.variant,
                lock_args_hex: entry.lock_args_hex.clone(),
                pub_seed_hex: entry.pub_seed_hex.clone(),
                randomizer_hex: entry.randomizer_hex.clone(),
                sk_seed_hex: Zeroizing::new(sk_hex.to_string()),
            },
            paired,
            sid_owned,
            locked_intent,
        )
    };

    // --- Phase B: Uncached Re-Verification, Rust Tx Build, RAM Sign & Node Precheck ---
    let lock = RpcScript {
        code_hash: dep.code_hash.clone(),
        hash_type: dep.hash_type.clone(),
        args: key_snap.lock_args_hex.clone(),
    };
    let pq_code_hash = decode_hex_32(&dep.code_hash)?;
    let pq_hash_type_byte = hash_type_to_byte(&dep.hash_type)?;
    let dest_script = parse_ckb_address(args.destination, args.network)?;
    let verified_inputs = if let Some(ref intent) = locked_intent_opt {
        verify_locked_vault_inputs(
            rpc,
            &lock,
            &intent.locked_inputs,
            &dep.dep_tx_hash,
            dep.dep_index,
        )?
    } else {
        collect_verified_vault_inputs(rpc, &lock, &dep.dep_tx_hash, dep.dep_index)?
    };
    let fee_policy = rpc.get_fee_policy()?;

    let (
        final_tx,
        tx_hash_hex,
        partial_inputs,
        partial_output_shannons,
        fee_shannons_opt,
        prepared_tx_json,
        precheck_cycles,
    ) = match args.sighash_mode {
        SighashModeArg::All => {
            let built = build_unsigned_sweep_tx(SweepBuildParams {
                variant: args.variant,
                sighash_mode: SighashModeArg::All,
                vault_inputs: &verified_inputs,
                dest_script: &dest_script,
                dep_tx_hash: &dep.dep_tx_hash,
                dep_index: dep.dep_index,
                dep_type: &dep.dep_type,
                requested_fee_rate_sh_per_kb: locked_intent_opt
                    .as_ref()
                    .map(|i| i.fee_rate_sh_per_kb)
                    .or(args.fee_rate_sh_per_kb),
                exact_fee_shannons: locked_intent_opt.as_ref().map(|i| i.fee_shannons),
                fee_policy: &fee_policy,
                pq_code_hash: &pq_code_hash,
                pq_hash_type_byte,
            })?;
            if let Some(ref intent) = locked_intent_opt
                && !built
                    .unsigned_tx_bytes_hex
                    .eq_ignore_ascii_case(&intent.unsigned_tx_bytes_hex)
            {
                return Err(
                    "rebuilt All-mode transaction bytes do not match locked sweep intent".into(),
                );
            }
            if !built.message_digest_hex.eq_ignore_ascii_case(&expected_digest_hex) {
                return Err(format!(
                    "recomputed digest ({}) does not match quoted digest ({expected_digest_hex}) — live UTXOs changed; re-prepare before signing",
                    built.message_digest_hex
                ));
            }
            if built.output_shannons.to_string() != args.expected_output_shannons {
                return Err(format!(
                    "recomputed output ({}) does not match quoted output ({})",
                    built.output_shannons, args.expected_output_shannons
                ));
            }
            if built.fee_shannons != args.expected_fee_shannons {
                return Err(format!(
                    "recomputed fee ({}) does not match quoted fee ({})",
                    built.fee_shannons, args.expected_fee_shannons
                ));
            }

            let (mut witness_bytes, _ctr) =
                key_snap.sign_digest_in_ram(&expected_digest, false)?;
            let signed_tx = inject_wots_witness(&built.tx, 0, &witness_bytes).inspect_err(|_| {
                witness_bytes.zeroize();
            })?;
            let cycles = match rpc.precheck_signed_transaction(&signed_tx) {
                Ok(c) => c,
                Err(e) => {
                    witness_bytes.zeroize();
                    return Err(format!(
                        "Precheck failed BEFORE burning key (sk_seed preserved intact): {e}"
                    ));
                }
            };
            witness_bytes.zeroize();

            let prep = serde_json::json!({
                "mode": "all",
                "unsignedTxBytesHex": built.unsigned_tx_bytes_hex,
                "outputShannons": built.output_shannons.to_string(),
                "feeShannons": built.fee_shannons.to_string(),
                "feeRateShPerKb": built.fee_rate_sh_per_kb.to_string(),
                "destination": args.destination,
                "txHash": built.tx_hash_hex,
            })
            .to_string();
            (
                signed_tx,
                built.tx_hash_hex,
                built.partial_inputs,
                None,
                Some(built.fee_shannons),
                prep,
                cycles,
            )
        }
        SighashModeArg::Partial => {
            let sponsor_hex = args
                .sponsor_signed_tx_bytes_hex
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "sponsor_signed_tx_bytes_hex is required for PartialSingle precheck-before-burn signing"
                        .to_string()
                })?;
            let expected_sum: u64 = verified_inputs.iter().try_fold(0u64, |acc, c| {
                acc.checked_add(c.capacity_shannons)
                    .ok_or_else(|| "group input capacity overflow".to_string())
            })?;
            if expected_sum.to_string() != args.expected_output_shannons {
                return Err(format!(
                    "verified live vault inputs sum ({expected_sum}) does not match quoted output ({})",
                    args.expected_output_shannons
                ));
            }
            // Verify sponsor-signed tx invariants & digest BEFORE generating the WOTS signature.
            assemble_and_verify_sponsored_partial_tx(
                sponsor_hex,
                &verified_inputs,
                &dest_script,
                &expected_digest,
                None,
            )?;

            let (mut witness_bytes, _ctr) =
                key_snap.sign_digest_in_ram(&expected_digest, true)?;
            let (signed_tx, _digest) = assemble_and_verify_sponsored_partial_tx(
                sponsor_hex,
                &verified_inputs,
                &dest_script,
                &expected_digest,
                Some(&witness_bytes),
            )
            .inspect_err(|_| {
                witness_bytes.zeroize();
            })?;
            let cycles = match rpc.precheck_signed_transaction(&signed_tx) {
                Ok(c) => c,
                Err(e) => {
                    witness_bytes.zeroize();
                    return Err(format!(
                        "Precheck failed BEFORE burning key (sk_seed preserved intact): {e}"
                    ));
                }
            };
            witness_bytes.zeroize();

            let tx_hash_hex = encode_0x(signed_tx.calc_tx_hash().as_slice());
            let partial_inputs: Vec<FrozenInputRef> = verified_inputs
                .iter()
                .map(|inp| FrozenInputRef {
                    tx_hash: inp.tx_hash.to_ascii_lowercase(),
                    index: inp.index,
                    capacity_shannons: inp.capacity_shannons.to_string(),
                    output_data_hex: encode_0x(&inp.output_data),
                })
                .collect();
            let prep = serde_json::json!({
                "mode": "partial",
                "partialInputs": partial_inputs,
                "outputShannons": expected_sum.to_string(),
                "feeShannons": args.expected_fee_shannons.to_string(),
                "destination": args.destination,
                "txHash": tx_hash_hex,
            })
            .to_string();
            (
                signed_tx,
                tx_hash_hex,
                partial_inputs,
                Some(expected_sum.to_string()),
                Some(args.expected_fee_shannons),
                prep,
                cycles,
            )
        }
    };

    let signed_tx_bytes_hex = encode_0x(final_tx.as_slice());
    drop(key_snap);

    // --- Phase C: Atomic Commit (consume approval session + wipe_secret + fsync) ---
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    guard_st.ensure_operational()?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let entry_check = ks.get_entry_summary(args.variant, args.index)?;
    if entry_check.burn_record.is_some() || entry_check.sk_seed_hex.is_none() {
        return Err(format!(
            "Vault #{} was already burned while precheck was in flight.",
            args.index
        ));
    }

    let now_c = now_unix();
    let next_rev = guard_st.revision.saturating_add(1);
    let mut meta = guard_st.build_envelope_meta(ks.total_vault_count(), now_c);
    meta.revision = next_rev;
    if meta.guard_enabled {
        ks.set_guard_binding(true, next_rev, Some(guard_st.device_id.clone()));
    }

    let sign_res = ks.sign_once_and_burn_with_meta(
        &state.keystore_path,
        SignRequest {
            variant: args.variant,
            sighash_mode: args.sighash_mode,
            index: args.index,
            msg_hex: expected_digest_hex,
            tx_hash: tx_hash_hex,
            destination: args.destination.to_string(),
            partial_inputs,
            partial_output_shannons,
            fee_shannons: fee_shannons_opt,
            prepared_tx_json: Some(prepared_tx_json),
            signed_tx_bytes_hex: Some(signed_tx_bytes_hex),
            cycles: Some(precheck_cycles),
        },
        now_c,
        Some(meta),
    );
    let res = match sign_res {
        Ok(r) => r,
        Err(e) => {
            if ks.ensure_io_durable().is_err() {
                *ks_guard = None;
            }
            return Err(e);
        }
    };

    if paired_mode
        && let Some(sid) = session_id_owned.as_deref()
    {
        guard_st.consume_approval_session(&state.device_state_path, sid, now_c)?;
    }
    guard_st.revision = next_rev;
    guard_st.updated_at_unix = now_c;
    guard_st.save(&state.device_state_path)?;
    Ok(res)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn sign_and_precheck_vault_tx(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    destination: String,
    sighash_mode: Option<String>,
    fee_rate_sh_per_kb: Option<u64>,
    expected_message_digest_hex: String,
    expected_output_shannons: String,
    expected_fee_shannons: u64,
    sponsor_signed_tx_bytes_hex: Option<String>,
    approval_session_id: Option<String>,
    guard_approval_code: Option<String>,
    network: String,
    rpc_url: String,
    script_id: Option<String>,
) -> Result<SignVaultResult, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let parsed_mode = match sighash_mode {
        Some(raw) => SighashModeArg::parse(&raw)?,
        None => SighashModeArg::All,
    };
    let dep = find_deployment(&network, parsed_variant)?;
    let rpc = CkbRpcClient::new(&rpc_url)?;
    sign_and_precheck_inner(
        state.inner(),
        &rpc,
        &dep,
        SignPrecheckArgs {
            variant: parsed_variant,
            index,
            destination: &destination,
            sighash_mode: parsed_mode,
            fee_rate_sh_per_kb,
            expected_message_digest_hex: &expected_message_digest_hex,
            expected_output_shannons: &expected_output_shannons,
            expected_fee_shannons,
            sponsor_signed_tx_bytes_hex: sponsor_signed_tx_bytes_hex.as_deref(),
            approval_session_id: approval_session_id.as_deref(),
            guard_approval_code: guard_approval_code.as_deref(),
            network: &network,
            script_id: script_id.as_deref(),
        },
    )
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn update_burn_receipt(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    tx_hash: String,
    cycles: Option<u64>,
    fee_shannons: Option<u64>,
    increment_bump: Option<bool>,
    mark_broadcast_completed: Option<bool>,
    signed_tx_bytes_hex: Option<String>,
    broadcast_outcome: Option<String>,
) -> Result<BurnRecord, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now_unix());
    ks.update_burn_receipt_with_meta(
        &state.keystore_path,
        parsed_variant,
        index,
        BurnReceiptUpdate {
            tx_hash,
            cycles,
            fee_shannons,
            increment_bump: increment_bump.unwrap_or(false),
            mark_broadcast_completed,
            signed_tx_bytes_hex,
            broadcast_outcome,
        },
        Some(meta),
    )
}

#[tauri::command]
fn get_guard_status(state: State<'_, AppState>) -> Result<GuardStatus, String> {
    let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let (pending_backups, unsynced_burns, total_vaults, latest_created) = match ks_guard.as_ref() {
        Some(ks) => (
            ks.pending_backup_count(),
            ks.unsynced_burn_count(),
            ks.total_vault_count(),
            ks.latest_vault_created_at_unix(),
        ),
        None => (0, 0, 0, 0),
    };
    Ok(guard_st.to_status(
        pending_backups,
        unsynced_burns,
        total_vaults,
        latest_created,
    ))
}

#[tauri::command]
fn set_guard_device_name(
    state: State<'_, AppState>,
    device_name: String,
) -> Result<GuardStatus, String> {
    let trimmed = device_name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return Err("device name must be between 1 and 64 characters".into());
    }
    let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let now = now_unix();
    guard_st.device_name = trimmed.to_string();
    guard_st.updated_at_unix = now;
    guard_st.save(&state.device_state_path)?;
    if let Some(ks) = ks_guard.as_ref() {
        let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
        ks.save_durable_with_meta(&state.keystore_path, Some(meta))?;
    }
    let (pending_backups, unsynced_burns, total_vaults, latest_created) = match ks_guard.as_ref() {
        Some(ks) => (
            ks.pending_backup_count(),
            ks.unsynced_burn_count(),
            ks.total_vault_count(),
            ks.latest_vault_created_at_unix(),
        ),
        None => (0, 0, 0, 0),
    };
    Ok(guard_st.to_status(
        pending_backups,
        unsynced_burns,
        total_vaults,
        latest_created,
    ))
}

fn begin_guard_pairing_inner(
    state: &AppState,
    lan: &lan_server::LanGuardServer,
    passphrase: Option<&str>,
) -> Result<GuardQrSession, String> {
    let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_ref().ok_or("keystore is locked")?;
    if guard_st.paired || guard_st.needs_resync {
        let pass = passphrase
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "Keystore passphrase is required to re-pair or resync Mobile Guard.".to_string()
            })?;
        ks.verify_passphrase(pass)?;
    }
    let now = now_unix();
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
    let env = ks.read_or_seal_envelope(&state.keystore_path, Some(meta))?;
    let pair_base_json = lan_server::build_pair_base_json(&env)?;
    let session = guard_st.begin_pairing(&state.device_state_path, &env, now)?;
    if let Some(pending_secret) = guard_st.pending_pairing_secret() {
        let _ = lan.ensure_started();
        let token_hex =
            lan_server::compute_lan_pair_base_token_hex(pending_secret, &session.digest_hex);
        lan.set_pair_base_with_token(pair_base_json, token_hex, lan_server::PAIR_BASE_TTL_SECS);
    }
    Ok(session)
}

#[tauri::command]
fn begin_guard_pairing(
    state: State<'_, AppState>,
    lan: State<'_, lan_server::LanGuardServer>,
    passphrase: Option<String>,
) -> Result<GuardQrSession, String> {
    begin_guard_pairing_inner(state.inner(), lan.inner(), passphrase.as_deref())
}

#[tauri::command]
fn cancel_guard_pairing(
    state: State<'_, AppState>,
    lan: State<'_, lan_server::LanGuardServer>,
) -> Result<(), String> {
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    guard_st.cancel_pending_pairing(&state.device_state_path, now_unix())?;
    // Closing/cancelling the PAIR dialog must also unmount the LAN-served base envelope so
    // encrypted keystores are not left downloadable on the LAN indefinitely.
    lan.clear_pair_base();
    Ok(())
}

#[tauri::command]
fn confirm_guard_pairing(
    state: State<'_, AppState>,
    code: String,
    lan: State<'_, lan_server::LanGuardServer>,
) -> Result<GuardStatus, String> {
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let now = now_unix();
    guard_st.confirm_pairing(&state.device_state_path, &code, ks.kdf_salt_b64(), now)?;
    lan.clear_pair_base();
    ks.set_guard_binding(true, guard_st.revision, Some(guard_st.device_id.clone()));
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
    ks.mark_all_backups_confirmed(&state.keystore_path, Some(meta))?;
    Ok(guard_st.to_status(
        ks.pending_backup_count(),
        ks.unsynced_burn_count(),
        ks.total_vault_count(),
        ks.latest_vault_created_at_unix(),
    ))
}

#[tauri::command]
fn get_vault_backup_qr(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
) -> Result<GuardQrSession, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now_unix());
    let patch =
        ks.get_or_create_backup_patch(&state.keystore_path, parsed_variant, index, Some(meta))?;
    guard_st.build_backup_qr_session(ks.kdf_salt_b64(), &patch)
}

#[tauri::command]
fn confirm_vault_backup(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    code: String,
) -> Result<WalletSnapshot, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let entry = ks.get_entry_summary(parsed_variant, index)?;
    if entry.backup_confirmed {
        return Ok(ks.snapshot(parsed_variant));
    }
    let patch = entry.pending_backup_patch.as_ref().ok_or_else(|| {
        "no pending shadow backup QR found for this vault; open Backup QR first".to_string()
    })?;
    guard_st.verify_backup_code(&entry.lock_args_hex, &patch.content_hash_hex, &code)?;
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now_unix());
    ks.confirm_vault_backup_entry(&state.keystore_path, parsed_variant, index, Some(meta))
}

fn build_approve_session_from_locked_intent(
    state: &AppState,
    variant: VaultVariant,
    index: u32,
    expected_fee_shannons: Option<String>,
    script_id: Option<&str>,
) -> Result<GuardQrSession, String> {
    let (lock_args_hex, intent) = {
        let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
        let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
        guard_st.ensure_operational()?;
        let ks = ks_guard.as_ref().ok_or("keystore is locked")?;
        let entry = ks.get_entry_summary(variant, index)?;
        if !ks.entry_is_address_unlocked(entry) {
            return Err(format!(
                "Vault #{index} shadow backup must be confirmed before requesting sign approval."
            ));
        }
        if entry.burn_record.is_some() || entry.sk_seed_hex.is_none() {
            return Err(format!("Vault #{index} is already burned."));
        }
        ensure_entry_chain_cleared(entry, script_id)?;
        guard_st.ensure_vault_not_locked_out(&entry.lock_args_hex, now_unix())?;
        let locked = entry.locked_intent.clone().ok_or_else(|| {
            "Lock sweep intent first before generating Mobile Guard APPROVE QR.".to_string()
        })?;
        (entry.lock_args_hex.clone(), locked)
    };

    let display_fee = if intent.sighash_mode.is_partial() {
        expected_fee_shannons
            .or(intent.quoted_sponsor_fee_shannons.clone())
            .unwrap_or_else(|| "0".to_string())
    } else {
        intent.fee_shannons.to_string()
    };

    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    guard_st.build_approve_qr_session_with_persisted(
        &state.device_state_path,
        variant,
        index,
        &lock_args_hex,
        &intent.message_digest_hex,
        intent.sighash_mode,
        intent.destination,
        intent.output_shannons,
        display_fee,
        now_unix(),
    )
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn get_sign_approval_qr(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    destination: String,
    sighash_mode: Option<String>,
    rpc_url: String,
    network: String,
    fee_rate_sh_per_kb: Option<u64>,
    expected_fee_shannons: Option<String>,
    script_id: Option<String>,
    // Legacy parameters kept optional for backward compatibility — NEVER trusted for digest or amount.
    sighash_digest_hex: Option<String>,
    amount_shannons: Option<String>,
    fee_shannons: Option<String>,
) -> Result<GuardQrSession, String> {
    let _ = (
        sighash_digest_hex,
        amount_shannons,
        rpc_url,
        network,
        fee_rate_sh_per_kb,
        destination,
        sighash_mode,
    );
    let parsed_variant = parse_variant_opt(variant)?;
    build_approve_session_from_locked_intent(
        state.inner(),
        parsed_variant,
        index,
        expected_fee_shannons.or(fee_shannons),
        script_id.as_deref(),
    )
}

fn require_rpc_url(rpc_url: Option<String>) -> Result<String, String> {
    rpc_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "rpc_url is required for uncached on-chain confirmation".to_string())
}

/// Queries CKB node RPC directly (no CCC memory cache) and persists the observation.
/// Destructive cleanup requires `ConfirmedOnChain` (committed + >= 6 confirmations).
fn refresh_burn_from_uncached_rpc(
    state: &AppState,
    variant: VaultVariant,
    index: u32,
    rpc_url: &str,
    require_confirmed: bool,
) -> Result<BurnRecord, String> {
    let tx_hash = {
        let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
        let ks = ks_guard.as_ref().ok_or("keystore is locked")?;
        ks.get_entry_summary(variant, index)?
            .burn_record
            .as_ref()
            .map(|r| r.tx_hash.clone())
            .ok_or_else(|| format!("Vault #{index} has no burn record"))?
    };

    // Do network I/O without holding keystore/guard mutexes.
    let client = CkbRpcClient::new(rpc_url)?;
    let query_result = query_uncached_tx(&client, &tx_hash);
    let now = now_unix();

    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);

    match query_result {
        Ok(obs) => {
            // Guard against cross-transaction TOCTOU: a Partial RBF bump (or another
            // command) may have changed burn_record.tx_hash while HTTP RPC was in flight.
            // Never apply a confirmation result obtained for a different tx hash.
            let current_tx_hash = ks
                .get_entry_summary(variant, index)?
                .burn_record
                .as_ref()
                .map(|r| r.tx_hash.as_str())
                .unwrap_or("");
            if current_tx_hash != tx_hash {
                return Err(format!(
                    "burn tx_hash changed from {tx_hash} to {current_tx_hash} during uncached chain check; discarding stale observation"
                ));
            }
            let updated = ks.record_tx_observation(
                &state.keystore_path,
                variant,
                index,
                &obs.status,
                obs.confirmations,
                now,
                Some(meta),
            )?;
            // Gate BOTH on the fresh query result itself AND the persisted lifecycle:
            // never trust a previously stored ConfirmedOnChain flag if this fresh check
            // did not return committed with >= BURN_MIN_CONFIRMATIONS confirmations.
            let fresh_meets_policy = obs.status == "committed"
                && obs.confirmations.unwrap_or(0) >= BURN_MIN_CONFIRMATIONS;
            if require_confirmed
                && (!fresh_meets_policy
                    || updated.lifecycle != BurnLifecycle::ConfirmedOnChain)
            {
                return Err(format!(
                    "Transaction is not confirmed_on_chain (fresh uncached status={}, confirmations={:?}, required >= {}); recovery materials and phone patches are retained",
                    obs.status, obs.confirmations, BURN_MIN_CONFIRMATIONS
                ));
            }
            Ok(updated)
        }
        Err(err) => {
            // Persist rpc_error for UI honesty ONLY if the record still refers to the
            // exact tx hash we queried (same TOCTOU rule as the Ok branch above).
            let current_tx_hash = ks
                .get_entry_summary(variant, index)?
                .burn_record
                .as_ref()
                .map(|r| r.tx_hash.as_str())
                .unwrap_or("");
            if current_tx_hash == tx_hash {
                let _ = ks.record_tx_observation(
                    &state.keystore_path,
                    variant,
                    index,
                    "rpc_error",
                    None,
                    now,
                    Some(meta),
                );
            }
            Err(format!(
                "Uncached CKB RPC verification failed ({err}); fail-closed, all recovery materials retained"
            ))
        }
    }
}

#[tauri::command]
fn check_burn_tx_status(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    rpc_url: String,
) -> Result<BurnRecord, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let url = require_rpc_url(Some(rpc_url))?;
    // Non-fatal for UI refresh: RPC failures are recorded in last_observed_status and returned.
    match refresh_burn_from_uncached_rpc(state.inner(), parsed_variant, index, &url, false) {
        Ok(rec) => Ok(rec),
        Err(err) => {
            // Return the updated record if keystore still has it; only surface hard errors
            // when record itself is unavailable.
            let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
            let ks = ks_guard.as_ref().ok_or("keystore is locked")?;
            let fallback = ks
                .get_entry_summary(parsed_variant, index)?
                .burn_record
                .clone()
                .ok_or_else(|| err.clone())?;
            if fallback.last_observed_status.as_deref() == Some("rpc_error") {
                Ok(fallback)
            } else {
                Err(err)
            }
        }
    }
}

#[tauri::command]
fn get_burn_receipt_qr(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    rpc_url: Option<String>,
) -> Result<GuardQrSession, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let url = require_rpc_url(rpc_url)?;
    let refreshed =
        refresh_burn_from_uncached_rpc(state.inner(), parsed_variant, index, &url, true)?;
    let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_ref().ok_or("keystore is locked")?;
    let entry = ks.get_entry_summary(parsed_variant, index)?;
    let record = entry
        .burn_record
        .as_ref()
        .ok_or_else(|| format!("Vault #{index} has no burn record to sync"))?;
    if record.tx_hash != refreshed.tx_hash || record.lifecycle != BurnLifecycle::ConfirmedOnChain {
        return Err("Transaction confirmation state changed; re-check before BURN sync".into());
    }
    let (tombstone_nonce_b64, tombstone_cipher_b64) =
        ks.seal_entry_burn_tombstone(parsed_variant, index)?;
    guard_st.build_burn_qr_session(entry, record, tombstone_nonce_b64, tombstone_cipher_b64)
}

#[tauri::command]
fn confirm_burn_receipt_sync(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    code: String,
    rpc_url: Option<String>,
) -> Result<BurnRecord, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let url = require_rpc_url(rpc_url)?;
    // Verify 6-digit code and snapshot tx hash before uncached chain query.
    {
        let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
        let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
        guard_st.ensure_operational()?;
        let ks = ks_guard.as_ref().ok_or("keystore is locked")?;
        let entry = ks.get_entry_summary(parsed_variant, index)?;
        let record = entry
            .burn_record
            .as_ref()
            .ok_or_else(|| format!("Vault #{index} has no burn record"))?;
        guard_st.verify_burn_code(&entry.lock_args_hex, &record.tx_hash, &code)?;
    }

    // Fresh uncached check right before PC deletes prepared_tx_json / enters guard_burn_archived.
    let refreshed =
        refresh_burn_from_uncached_rpc(state.inner(), parsed_variant, index, &url, true)?;

    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    guard_st.ensure_operational()?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let entry = ks.get_entry_summary(parsed_variant, index)?;
    let record = entry
        .burn_record
        .as_ref()
        .ok_or_else(|| format!("Vault #{index} has no burn record"))?;
    if record.tx_hash != refreshed.tx_hash || record.lifecycle != BurnLifecycle::ConfirmedOnChain {
        return Err(
            "Transaction is no longer in confirmed_on_chain state; refusing BURN sync".into(),
        );
    }
    guard_st.verify_burn_code(&entry.lock_args_hex, &record.tx_hash, &code)?;

    let now = now_unix();
    let next_rev = guard_st.revision.saturating_add(1);
    ks.set_guard_binding(true, next_rev, Some(guard_st.device_id.clone()));
    let mut meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
    meta.revision = next_rev;
    let updated =
        ks.mark_burn_synced_to_guard(&state.keystore_path, parsed_variant, index, Some(meta))?;
    guard_st.revision = next_rev;
    guard_st.updated_at_unix = now;
    guard_st.save(&state.device_state_path)?;
    Ok(updated)
}

#[tauri::command]
fn begin_guard_handover(state: State<'_, AppState>) -> Result<GuardQrSession, String> {
    let ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_ref().ok_or("keystore is locked")?;
    let now = now_unix();
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
    let env = ks.read_or_seal_envelope(&state.keystore_path, Some(meta))?;
    guard_st.begin_handover(&state.device_state_path, &env, now)
}

#[tauri::command]
fn confirm_guard_handover(state: State<'_, AppState>, code: String) -> Result<GuardStatus, String> {
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let now = now_unix();
    guard_st.confirm_handover(&state.device_state_path, &code, ks.kdf_salt_b64(), now)?;
    ks.set_guard_binding(true, guard_st.revision, Some(guard_st.device_id.clone()));
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
    ks.save_durable_with_meta(&state.keystore_path, Some(meta))?;
    Ok(guard_st.to_status(
        ks.pending_backup_count(),
        ks.unsynced_burn_count(),
        ks.total_vault_count(),
        ks.latest_vault_created_at_unix(),
    ))
}

#[tauri::command]
fn reset_guard_for_lost_phone(
    state: State<'_, AppState>,
    lan: State<'_, lan_server::LanGuardServer>,
    passphrase: String,
    confirmed_primary: bool,
    rpc_url: Option<String>,
    synced_tip_block: Option<u64>,
) -> Result<GuardQrSession, String> {
    // Never trust caller-supplied `synced_tip_block`.
    let _ = synced_tip_block;
    if !confirmed_primary {
        return Err(
            "You must explicitly confirm that this PC is your latest primary keystore before resetting Mobile Guard."
                .into(),
        );
    }
    let url = require_rpc_url(rpc_url)?;
    // Query live chain tip outside mutexes to prove online reachability in Rust.
    let live_tip = CkbRpcClient::new(&url)?.get_tip_block_number()?;
    if live_tip == 0 {
        return Err(
            "Online on-chain history sync must succeed (live tip block > 0) before resetting Mobile Guard."
                .into(),
        );
    }

    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let mut guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    ks.verify_passphrase(&passphrase)?;
    let now = now_unix();
    let next_rev = guard_st.revision.saturating_add(1);
    // Fail closed: keep `guard_enabled = true` in both encrypted plaintext and envelope meta
    // until the new phone completes `confirm_guard_pairing`.
    ks.set_guard_binding(true, next_rev, Some(guard_st.device_id.clone()));
    let mut meta = guard_st.build_envelope_meta(ks.total_vault_count(), now);
    meta.revision = next_rev;
    meta.guard_enabled = true;
    ks.save_durable_with_meta(&state.keystore_path, Some(meta))?;
    let env = ks.read_or_seal_envelope(&state.keystore_path, None)?;
    let pair_base_json = lan_server::build_pair_base_json(&env)?;
    let session = guard_st.reset_for_lost_phone(&state.device_state_path, &env, now)?;
    if let Some(pending_secret) = guard_st.pending_pairing_secret() {
        let _ = lan.ensure_started();
        let token_hex =
            lan_server::compute_lan_pair_base_token_hex(pending_secret, &session.digest_hex);
        lan.set_pair_base_with_token(pair_base_json, token_hex, lan_server::PAIR_BASE_TTL_SECS);
    }
    Ok(session)
}

#[tauri::command]
fn confirm_restored_vaults_chain_status(
    state: State<'_, AppState>,
    lock_args_hex: Vec<String>,
    script_id: String,
) -> Result<usize, String> {
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now_unix());
    ks.confirm_restored_vaults_chain_status(
        &state.keystore_path,
        &lock_args_hex,
        &script_id,
        Some(meta),
    )
}

#[tauri::command]
fn apply_chain_safety_observations(
    state: State<'_, AppState>,
    observations: Vec<VaultChainObservation>,
) -> Result<ChainSafetyReport, String> {
    let mut ks_guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let guard_st = state.guard.lock().map_err(|_| "lock poisoned")?;
    let ks = ks_guard.as_mut().ok_or("keystore is locked")?;
    let meta = guard_st.build_envelope_meta(ks.total_vault_count(), now_unix());
    ks.apply_chain_safety_observations(&state.keystore_path, &observations, Some(meta))
}

fn resolve_keystore_path() -> PathBuf {
    if let Ok(custom) = std::env::var("WOOV_KEYSTORE_PATH") {
        return PathBuf::from(custom);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".woov").join("keystore.enc")
}

fn validate_external_url(url: &str) -> Result<&str, String> {
    let trimmed = url.trim();
    if trimmed.len() <= 8
        || !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err("only http(s) URLs without control characters are supported".into());
    }
    Ok(trimmed)
}

#[tauri::command]
fn get_guard_lan_info(lan: State<'_, lan_server::LanGuardServer>) -> lan_server::GuardLanInfo {
    lan.info()
}

#[tauri::command]
fn start_guard_lan_server(
    lan: State<'_, lan_server::LanGuardServer>,
) -> Result<lan_server::GuardLanInfo, String> {
    lan.ensure_started()
}

#[tauri::command]
fn stop_guard_lan_server(lan: State<'_, lan_server::LanGuardServer>) -> lan_server::GuardLanInfo {
    lan.stop();
    lan.info()
}

#[tauri::command]
fn mobile_guard_runtime_info(
    sandbox: State<'_, MobileGuardSandbox>,
) -> MobileGuardRuntimeInfo {
    sandbox.runtime_info()
}

#[tauri::command]
fn mobile_guard_load_state(
    sandbox: State<'_, MobileGuardSandbox>,
) -> Result<Option<String>, String> {
    sandbox.load_state()
}

#[tauri::command]
fn mobile_guard_save_state(
    sandbox: State<'_, MobileGuardSandbox>,
    state_json: String,
    allow_destructive_replace: bool,
) -> Result<MobileGuardSaveResult, String> {
    sandbox.save_state(&state_json, allow_destructive_replace)
}

#[tauri::command]
fn mobile_guard_export_snapshot(
    sandbox: State<'_, MobileGuardSandbox>,
    file_name: String,
    content: String,
) -> Result<String, String> {
    sandbox.export_snapshot(&file_name, &content)
}

#[tauri::command]
fn mobile_guard_fetch_lan_pair_base(
    sandbox: State<'_, MobileGuardSandbox>,
    url: String,
    token_hex: String,
    expected_cert_sha256: Option<String>,
    expected_kdf_salt_b64: String,
    expected_keystore_digest_hex: String,
) -> Result<String, String> {
    sandbox.fetch_lan_pair_base_verified(
        &url,
        &token_hex,
        expected_cert_sha256.as_deref(),
        &expected_kdf_salt_b64,
        &expected_keystore_digest_hex,
        |val| {
            let env: keystore::EncryptedEnvelope = serde_json::from_value(val.clone())
                .map_err(|e| format!("invalid pairing base envelope structure: {e}"))?;
            Ok(guard::compute_keystore_digest_hex(&env))
        },
    )
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let validated = validate_external_url(&url)?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = validated;
        return Err("external browser launch unsupported on this platform".into());
    }
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        #[cfg(target_os = "macos")]
        let mut cmd = {
            let mut c = std::process::Command::new("open");
            c.arg(validated);
            c
        };
        #[cfg(target_os = "linux")]
        let mut cmd = {
            let mut c = std::process::Command::new("xdg-open");
            c.arg(validated);
            c
        };
        #[cfg(target_os = "windows")]
        let mut cmd = {
            let mut c = std::process::Command::new("rundll32");
            c.args(["url.dll,FileProtocolHandler", validated]);
            c
        };
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("failed opening browser: {e}"))
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    disable_core_dumps();
    tauri::Builder::default()
        .setup(|app| {
            let is_mobile_mode = cfg!(mobile)
                || std::env::var("WOOV_FORCE_MOBILE_GUARD").ok().as_deref() == Some("1");

            let app_data_dir = app.path().app_data_dir().ok();
            let keystore_path = if cfg!(mobile) {
                let dir = app_data_dir
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(".woov"));
                std::fs::create_dir_all(&dir)?;
                dir.join("keystore.enc")
            } else {
                resolve_keystore_path()
            };
            let device_state_path = keystore_path.with_file_name("device.json");
            let woov_dir = keystore_path
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".woov"));
            let instance_lock = acquire_instance_lock(&keystore_path)
                .expect("failed acquiring WOOV single-instance keystore lock");

            let lan_server = if cfg!(mobile) {
                lan_server::LanGuardServer::disabled()
            } else {
                lan_server::LanGuardServer::new_on_demand(woov_dir.clone())
            };
            let sandbox_dir = if let Ok(custom) = std::env::var("WOOV_MOBILE_GUARD_DIR") {
                PathBuf::from(custom)
            } else if let Some(dir) = app_data_dir {
                dir.join("mobile-guard")
            } else {
                woov_dir.join("mobile-guard")
            };
            let mobile_sandbox = MobileGuardSandbox::new(sandbox_dir, is_mobile_mode);
            let guard_state = DeviceGuardState::load_or_init(&device_state_path, now_unix())
                .expect("failed initializing WOOV device guard state");

            app.manage(AppState {
                keystore: Mutex::new(None),
                guard: Mutex::new(guard_state),
                keystore_path,
                device_state_path,
                _instance_lock: instance_lock,
            });
            app.manage(lan_server);
            app.manage(mobile_sandbox);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_deployments,
            get_deployment_config,
            get_keystore_status,
            create_keystore,
            unlock_keystore,
            lock_keystore,
            change_passphrase,
            export_encrypted_backup,
            import_encrypted_backup,
            load_wallet,
            create_next_vault,
            confirm_local_backup_verified,
            acknowledge_unbacked_vault_risk,
            preview_message_chains,
            inspect_dual_chains,
            prepare_vault_sweep_tx,
            lock_vault_sweep_intent,
            sign_and_precheck_vault_tx,
            sign_vault_tx,
            update_burn_receipt,
            check_burn_tx_status,
            open_external_url,
            get_guard_status,
            set_guard_device_name,
            begin_guard_pairing,
            cancel_guard_pairing,
            confirm_guard_pairing,
            get_vault_backup_qr,
            confirm_vault_backup,
            get_sign_approval_qr,
            get_burn_receipt_qr,
            confirm_burn_receipt_sync,
            begin_guard_handover,
            confirm_guard_handover,
            reset_guard_for_lost_phone,
            apply_chain_safety_observations,
            confirm_restored_vaults_chain_status,
            get_guard_lan_info,
            start_guard_lan_server,
            stop_guard_lan_server,
            mobile_guard_runtime_info,
            mobile_guard_load_state,
            mobile_guard_save_state,
            mobile_guard_export_snapshot,
            mobile_guard_fetch_lan_pair_base,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_scripts_json_parses_testnet_wots_c() {
        let configs =
            parse_deployments_from_str(EMBEDDED_SCRIPTS_JSON).expect("embedded scripts.json valid");
        let testnet = configs
            .iter()
            .find(|c| c.network == "testnet" && c.variant == "wots-c")
            .expect("testnet wots-c entry must exist");
        assert_eq!(testnet.hash_type, "type");
        assert!(testnet.code_hash.starts_with("0x"));
    }

    #[test]
    fn test_validate_external_url_allows_https_and_rejects_bad_schemes() {
        assert_eq!(
            validate_external_url(" https://faucet.nervos.org/ ").unwrap(),
            "https://faucet.nervos.org/"
        );
        assert!(validate_external_url("file:///etc/passwd").is_err());
        assert!(validate_external_url("javascript:alert(1)").is_err());
        assert!(validate_external_url("https://a\nb").is_err());
    }

    #[test]
    fn test_chain_clearance_requires_both_verified_and_confirmed_for_exact_script() {
        let entry = keystore::VaultEntry {
            index: 0,
            variant: VaultVariant::WotsC,
            lock_args_hex: encode_0x(&[1u8; 32]),
            pk_root_hex: encode_0x(&[2u8; 16]),
            pub_seed_hex: encode_0x(&[3u8; 16]),
            randomizer_hex: None,
            sk_seed_hex: Some(encode_0x(&[4u8; 16])),
            burn_record: None,
            locked_intent: None,
            created_at_unix: 1,
            backup_confirmed: true,
            guard_backup_verified: true,
            local_backup_exported_at: None,
            unbacked_risk_acknowledged: false,
            pending_backup_patch: None,
            chain_unverified: true,
            restored_from_backup: true,
            chain_verified_script_ids: vec![],
            chain_confirmed_script_ids: vec![],
        };
        assert!(ensure_entry_chain_cleared(&entry, Some("testnet|0xabc|type")).is_err());

        // Native local vault (restored_from_backup == false) is NEVER restricted.
        let native = keystore::VaultEntry {
            chain_unverified: false,
            restored_from_backup: false,
            ..entry
        };
        assert!(ensure_entry_chain_cleared(&native, None).is_ok());

        // Multi-script case: BOTH scripts A and B verified online, but ONLY A explicitly confirmed!
        let restored = keystore::VaultEntry {
            chain_unverified: false,
            restored_from_backup: true,
            chain_verified_script_ids: vec![
                "testnet|0xabc|type".to_string(),
                "testnet|0xdef|type".to_string(),
            ],
            chain_confirmed_script_ids: vec!["testnet|0xabc|type".to_string()],
            ..native
        };
        assert!(ensure_entry_chain_cleared(&restored, Some("testnet|0xabc|type")).is_ok());
        assert!(ensure_entry_chain_cleared(&restored, Some("testnet|0xdef|type")).is_err());
        assert!(ensure_entry_chain_cleared(&restored, Some("devnet|0xabc|type")).is_err());
        assert!(ensure_entry_chain_cleared(&restored, None).is_err());
        // Even if both verified+confirmed flags set on A, a lingering chain_unverified blocks:
        let still_quarantined = keystore::VaultEntry {
            chain_unverified: true,
            ..restored
        };
        assert!(
            ensure_entry_chain_cleared(&still_quarantined, Some("testnet|0xabc|type")).is_err()
        );
    }

    #[test]
    fn test_data_dir_instance_lock_excludes_second_holder_until_drop() {
        let dir = std::env::temp_dir().join(format!(
            "woov_instance_lock_test_{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ks_path = dir.join("keystore.enc");
        let first = acquire_instance_lock(&ks_path).expect("first instance lock acquired");
        assert!(acquire_instance_lock(&ks_path).is_err(), "second holder must be rejected");
        assert!(acquire_instance_lock(&dir.join("second-keystore.enc")).is_err(),
            "different keystore filename in same directory also shares instance lock (device.json is shared)");
        drop(first);
        let second = acquire_instance_lock(&ks_path).expect("lock released after first dropped");
        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct MockSweepRpc {
        live_cell: chain::LiveInputCell,
        fee_policy: chain::NodeFeePolicy,
        precheck_res: Mutex<Result<u64, String>>,
    }

    impl SweepRpcClient for MockSweepRpc {
        fn get_cells_by_lock(&self, _lock: &RpcScript) -> Result<Vec<chain::LiveInputCell>, String> {
            Ok(vec![self.live_cell.clone()])
        }
        fn get_live_cell_uncached(
            &self,
            _tx_hash: &str,
            _index: u32,
        ) -> Result<chain::LiveInputCell, String> {
            Ok(self.live_cell.clone())
        }
        fn verify_cell_dep_live(&self, _tx_hash: &str, _index: u32) -> Result<(), String> {
            Ok(())
        }
        fn get_fee_policy(&self) -> Result<chain::NodeFeePolicy, String> {
            Ok(self.fee_policy.clone())
        }
        fn precheck_signed_transaction(
            &self,
            _tx: &ckb_types::packed::Transaction,
        ) -> Result<u64, String> {
            self.precheck_res.lock().unwrap().clone()
        }
    }

    #[test]
    fn test_precheck_failure_preserves_key_and_success_commits_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "woov_precheck_burn_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ks_path = dir.join("keystore.enc");
        let dev_path = dir.join("device.json");
        let pass = "StrongPrecheck!9";
        let now = now_unix();
        let mut ks = UnlockedKeystore::create_new_production(&ks_path, pass, now).unwrap();
        let mut guard_st = DeviceGuardState::load_or_init(&dev_path, now).unwrap();
        let env = ks
            .read_or_seal_envelope(&ks_path, Some(guard_st.build_envelope_meta(ks.total_vault_count(), now)))
            .unwrap();
        let pair_sess = guard_st.begin_pairing(&dev_path, &env, now).unwrap();
        let pp: guard::GuardPairPayload = guard::decode_guard_uri(&pair_sess.uri, "pair").unwrap();
        let pair_code = guard::compute_guard_code6(
            &pp.pairing_secret_hex,
            "PAIR",
            &pp.device_id,
            "pair",
            &pp.keystore_digest_hex,
        )
        .unwrap();
        guard_st
            .confirm_pairing(&dev_path, &pair_code, ks.kdf_salt_b64(), now)
            .unwrap();
        ks.set_guard_binding(true, guard_st.revision, Some(guard_st.device_id.clone()));
        ks.mark_all_backups_confirmed(
            &ks_path,
            Some(guard_st.build_envelope_meta(ks.total_vault_count(), now)),
        )
        .unwrap();

        let lock_args = ks.snapshot(VaultVariant::WotsC).vaults[0].lock_args_hex.clone();
        let orig_sk = ks
            .get_entry_summary(VaultVariant::WotsC, 0)
            .unwrap()
            .sk_seed_hex
            .clone()
            .unwrap();
        let lock_file = acquire_instance_lock(&ks_path).unwrap();
        let state = AppState {
            keystore: Mutex::new(Some(ks)),
            guard: Mutex::new(guard_st),
            keystore_path: ks_path.clone(),
            device_state_path: dev_path.clone(),
            _instance_lock: lock_file,
        };

        // Re-pairing while already paired MUST require passphrase.
        let lan_disabled = lan_server::LanGuardServer::disabled();
        assert!(begin_guard_pairing_inner(&state, &lan_disabled, None).is_err());
        assert!(begin_guard_pairing_inner(&state, &lan_disabled, Some("wrong-passphrase-99")).is_err());

        let dep = find_deployment("testnet", VaultVariant::WotsC).unwrap();
        let dest_script = tx_builder::parse_ckb_address(
            "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew",
            "testnet",
        )
        .unwrap();
        let dest_addr = tx_builder::encode_ckb_address(&dest_script, "testnet").unwrap();
        let mock_rpc = MockSweepRpc {
            live_cell: chain::LiveInputCell {
                tx_hash: encode_0x(&[0xab; 32]),
                index: 0,
                capacity_shannons: 20_000_000_000,
                lock: RpcScript {
                    code_hash: dep.code_hash.clone(),
                    hash_type: dep.hash_type.clone(),
                    args: lock_args.clone(),
                },
                type_script_present: false,
                output_data: vec![],
            },
            fee_policy: chain::NodeFeePolicy {
                min_fee_rate_sh_per_kb: 1000,
                min_rbf_rate_sh_per_kb: 1000,
                low_sh_per_kb: 1000,
                normal_sh_per_kb: 1500,
                high_sh_per_kb: 2000,
                source: "mock".into(),
            },
            precheck_res: Mutex::new(Err("PoolRejectedTransactionByMinFeeRate".into())),
        };

        let snap = {
            let ks_g = state.keystore.lock().unwrap();
            let e = ks_g.as_ref().unwrap().get_entry_summary(VaultVariant::WotsC, 0).unwrap();
            VaultPublicSnapshot {
                variant: e.variant,
                lock_args_hex: e.lock_args_hex.clone(),
                pk_root_hex: e.pk_root_hex.clone(),
                pub_seed_hex: e.pub_seed_hex.clone(),
                randomizer_hex: e.randomizer_hex.clone(),
            }
        };
        let (built, _) = build_sweep_quote_from_rpc(
            &mock_rpc,
            &dep,
            &snap,
            &dest_addr,
            SighashModeArg::All,
            Some(1500),
            "testnet",
        )
        .unwrap();

        let (approve_sid, approve_code) = {
            let mut g = state.guard.lock().unwrap();
            let sess = g
                .build_approve_qr_session_with_persisted(
                    &state.device_state_path,
                    VaultVariant::WotsC,
                    0,
                    &lock_args,
                    &built.message_digest_hex,
                    SighashModeArg::All,
                    dest_addr.clone(),
                    built.output_shannons.to_string(),
                    built.fee_shannons.to_string(),
                    now,
                )
                .unwrap();
            let code = guard::compute_guard_code6(
                g.active_pairing_secret_hex.as_deref().unwrap(),
                "APPROVE",
                &g.device_id,
                &lock_args,
                &built.message_digest_hex,
            )
            .unwrap();
            (sess.session_id.unwrap(), code)
        };

        // 1. Precheck failure MUST preserve sk_seed on disk & RAM and leave approval session unconsumed!
        let err = sign_and_precheck_inner(
            &state,
            &mock_rpc,
            &dep,
            SignPrecheckArgs {
                variant: VaultVariant::WotsC,
                index: 0,
                destination: &dest_addr,
                sighash_mode: SighashModeArg::All,
                fee_rate_sh_per_kb: Some(1500),
                expected_message_digest_hex: &built.message_digest_hex,
                expected_output_shannons: &built.output_shannons.to_string(),
                expected_fee_shannons: built.fee_shannons,
                sponsor_signed_tx_bytes_hex: None,
                approval_session_id: Some(&approve_sid),
                guard_approval_code: Some(&approve_code),
                network: "testnet",
                script_id: None,
            },
        )
        .unwrap_err();
        assert!(err.contains("sk_seed preserved"), "got: {err}");
        assert_eq!(
            state
                .keystore
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .get_entry_summary(VaultVariant::WotsC, 0)
                .unwrap()
                .sk_seed_hex
                .as_deref(),
            Some(orig_sk.as_str())
        );
        let disk_ks = UnlockedKeystore::unlock(&ks_path, pass).unwrap();
        assert_eq!(
            disk_ks
                .get_entry_summary(VaultVariant::WotsC, 0)
                .unwrap()
                .sk_seed_hex
                .as_deref(),
            Some(orig_sk.as_str())
        );
        assert!(state.guard.lock().unwrap().pending_approval_session.is_some());

        // 2. Precheck success wipes sk_seed, commits signed_tx_bytes_hex + cycles atomically, and consumes session.
        *mock_rpc.precheck_res.lock().unwrap() = Ok(9_876_543);
        let ok_res = sign_and_precheck_inner(
            &state,
            &mock_rpc,
            &dep,
            SignPrecheckArgs {
                variant: VaultVariant::WotsC,
                index: 0,
                destination: &dest_addr,
                sighash_mode: SighashModeArg::All,
                fee_rate_sh_per_kb: Some(1500),
                expected_message_digest_hex: &built.message_digest_hex,
                expected_output_shannons: &built.output_shannons.to_string(),
                expected_fee_shannons: built.fee_shannons,
                sponsor_signed_tx_bytes_hex: None,
                approval_session_id: Some(&approve_sid),
                guard_approval_code: Some(&approve_code),
                network: "testnet",
                script_id: None,
            },
        )
        .unwrap();
        assert_eq!(ok_res.cycles, Some(9_876_543));
        assert!(ok_res.signed_tx_bytes_hex.is_some());
        assert_eq!(ok_res.burn_record.cycles, Some(9_876_543));
        assert_eq!(ok_res.burn_record.signed_tx_bytes_hex, ok_res.signed_tx_bytes_hex);
        assert!(state.guard.lock().unwrap().pending_approval_session.is_none());

        let disk_after = UnlockedKeystore::unlock(&ks_path, pass).unwrap();
        let burned = disk_after.get_entry_summary(VaultVariant::WotsC, 0).unwrap();
        assert!(burned.sk_seed_hex.is_none());
        assert_eq!(burned.burn_record.as_ref().unwrap().cycles, Some(9_876_543));
        assert_eq!(
            burned.burn_record.as_ref().unwrap().signed_tx_bytes_hex,
            ok_res.signed_tx_bytes_hex
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct DynamicSweepRpc {
        cells: Mutex<Vec<chain::LiveInputCell>>,
        fee_policy: Mutex<chain::NodeFeePolicy>,
        precheck_res: Mutex<Result<u64, String>>,
    }

    impl SweepRpcClient for DynamicSweepRpc {
        fn get_cells_by_lock(&self, _lock: &RpcScript) -> Result<Vec<chain::LiveInputCell>, String> {
            Ok(self.cells.lock().unwrap().clone())
        }
        fn get_live_cell_uncached(
            &self,
            tx_hash: &str,
            index: u32,
        ) -> Result<chain::LiveInputCell, String> {
            self.cells
                .lock()
                .unwrap()
                .iter()
                .find(|c| c.tx_hash.eq_ignore_ascii_case(tx_hash) && c.index == index)
                .cloned()
                .ok_or_else(|| format!("cell {tx_hash}:{index} not live"))
        }
        fn verify_cell_dep_live(&self, _tx_hash: &str, _index: u32) -> Result<(), String> {
            Ok(())
        }
        fn get_fee_policy(&self) -> Result<chain::NodeFeePolicy, String> {
            Ok(self.fee_policy.lock().unwrap().clone())
        }
        fn precheck_signed_transaction(
            &self,
            _tx: &ckb_types::packed::Transaction,
        ) -> Result<u64, String> {
            self.precheck_res.lock().unwrap().clone()
        }
    }

    fn setup_paired_app_state(tag: &str) -> (std::path::PathBuf, AppState, String, String) {
        let dir = std::env::temp_dir().join(format!(
            "woov_locked_intent_{tag}_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ks_path = dir.join("keystore.enc");
        let dev_path = dir.join("device.json");
        let pass = "StrongLocked!99".to_string();
        let now = now_unix();
        let mut ks = UnlockedKeystore::create_new_production(&ks_path, &pass, now).unwrap();
        let mut guard_st = DeviceGuardState::load_or_init(&dev_path, now).unwrap();
        let env = ks
            .read_or_seal_envelope(
                &ks_path,
                Some(guard_st.build_envelope_meta(ks.total_vault_count(), now)),
            )
            .unwrap();
        let pair_sess = guard_st.begin_pairing(&dev_path, &env, now).unwrap();
        let pp: guard::GuardPairPayload = guard::decode_guard_uri(&pair_sess.uri, "pair").unwrap();
        let pair_code = guard::compute_guard_code6(
            &pp.pairing_secret_hex,
            "PAIR",
            &pp.device_id,
            "pair",
            &pp.keystore_digest_hex,
        )
        .unwrap();
        guard_st
            .confirm_pairing(&dev_path, &pair_code, ks.kdf_salt_b64(), now)
            .unwrap();
        ks.set_guard_binding(true, guard_st.revision, Some(guard_st.device_id.clone()));
        ks.mark_all_backups_confirmed(
            &ks_path,
            Some(guard_st.build_envelope_meta(ks.total_vault_count(), now)),
        )
        .unwrap();
        let lock_args = ks.snapshot(VaultVariant::WotsC).vaults[0].lock_args_hex.clone();
        let lock_file = acquire_instance_lock(&ks_path).unwrap();
        let state = AppState {
            keystore: Mutex::new(Some(ks)),
            guard: Mutex::new(guard_st),
            keystore_path: ks_path,
            device_state_path: dev_path,
            _instance_lock: lock_file,
        };
        (dir, state, pass, lock_args)
    }

    #[test]
    fn test_locked_intent_monotonic_resume_survives_fee_and_utxo_drift_and_app_restart() {
        let (dir, state, pass, lock_args) = setup_paired_app_state("all_resume");
        let dep = find_deployment("testnet", VaultVariant::WotsC).unwrap();
        let dest1 = "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew";
        let dest2 = "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqvwg2cen8extgq8s5puft8vf40px3f599cytcyd8";

        // 1. APPROVE QR MUST be rejected before intent is durably locked.
        let before_err =
            build_approve_session_from_locked_intent(&state, VaultVariant::WotsC, 0, None, None)
                .unwrap_err();
        assert!(before_err.contains("Lock sweep intent first"), "got: {before_err}");

        let initial_cell = chain::LiveInputCell {
            tx_hash: encode_0x(&[0x11; 32]),
            index: 0,
            capacity_shannons: 20_000_000_000,
            lock: RpcScript {
                code_hash: dep.code_hash.clone(),
                hash_type: dep.hash_type.clone(),
                args: lock_args.clone(),
            },
            type_script_present: false,
            output_data: vec![],
        };
        let rpc = DynamicSweepRpc {
            cells: Mutex::new(vec![initial_cell.clone()]),
            fee_policy: Mutex::new(chain::NodeFeePolicy {
                min_fee_rate_sh_per_kb: 1000,
                min_rbf_rate_sh_per_kb: 1000,
                low_sh_per_kb: 1000,
                normal_sh_per_kb: 1500,
                high_sh_per_kb: 2000,
                source: "mock".into(),
            }),
            precheck_res: Mutex::new(Ok(9_500_000)),
        };

        let snap = {
            let ks_g = state.keystore.lock().unwrap();
            let e = ks_g.as_ref().unwrap().get_entry_summary(VaultVariant::WotsC, 0).unwrap();
            VaultPublicSnapshot {
                variant: e.variant,
                lock_args_hex: e.lock_args_hex.clone(),
                pk_root_hex: e.pk_root_hex.clone(),
                pub_seed_hex: e.pub_seed_hex.clone(),
                randomizer_hex: e.randomizer_hex.clone(),
            }
        };
        let (built1, _) = build_sweep_quote_from_rpc(
            &rpc,
            &dep,
            &snap,
            dest1,
            SighashModeArg::All,
            Some(1500),
            "testnet",
        )
        .unwrap();

        // 2. Lock intent D1 and compute phone's 6-digit APPROVE code.
        let lock_res = lock_vault_sweep_intent_inner(
            &state,
            &rpc,
            &dep,
            LockSweepIntentArgs {
                variant: VaultVariant::WotsC,
                index: 0,
                destination: dest1,
                sighash_mode: SighashModeArg::All,
                fee_rate_sh_per_kb: Some(1500),
                expected_message_digest_hex: &built1.message_digest_hex,
                expected_output_shannons: &built1.output_shannons.to_string(),
                expected_fee_shannons: built1.fee_shannons,
                quoted_sponsor_fee_shannons: None,
                locked_inputs: Some(&built1.partial_inputs),
                network: "testnet",
                script_id: None,
            },
        )
        .unwrap();
        assert_eq!(lock_res.locked_intent.message_digest_hex, built1.message_digest_hex);
        let phone_code6 = {
            let g = state.guard.lock().unwrap();
            guard::compute_guard_code6(
                g.active_pairing_secret_hex.as_deref().unwrap(),
                "APPROVE",
                &g.device_id,
                &lock_args,
                &built1.message_digest_hex,
            )
            .unwrap()
        };

        // 3. Monotonicity: trying to overwrite locked intent with dest2 (D2) MUST fail.
        let (built2, _) = build_sweep_quote_from_rpc(
            &rpc,
            &dep,
            &snap,
            dest2,
            SighashModeArg::All,
            Some(1500),
            "testnet",
        )
        .unwrap();
        let overwrite_err = lock_vault_sweep_intent_inner(
            &state,
            &rpc,
            &dep,
            LockSweepIntentArgs {
                variant: VaultVariant::WotsC,
                index: 0,
                destination: dest2,
                sighash_mode: SighashModeArg::All,
                fee_rate_sh_per_kb: Some(1500),
                expected_message_digest_hex: &built2.message_digest_hex,
                expected_output_shannons: &built2.output_shannons.to_string(),
                expected_fee_shannons: built2.fee_shannons,
                quoted_sponsor_fee_shannons: None,
                locked_inputs: Some(&built2.partial_inputs),
                network: "testnet",
                script_id: None,
            },
        )
        .unwrap_err();
        assert!(overwrite_err.contains("monotonic state machine forbids overwriting"));

        // 4. Simulate closing Desktop App, waiting 24h (original session expired), fee drift 1500->3000,
        //    AND a brand new deposit UTXO arriving at the vault address.
        let ks_path = state.keystore_path.clone();
        let dev_path = state.device_state_path.clone();
        {
            let mut g = state.guard.lock().unwrap();
            if let Some(sess) = g.pending_approval_session.as_mut() {
                sess.created_at_unix = 1;
                sess.expires_at_unix = 2; // expired long ago
            }
            g.save(&dev_path).unwrap();
        }
        drop(state);

        let extra_deposit = chain::LiveInputCell {
            tx_hash: encode_0x(&[0x22; 32]),
            index: 1,
            capacity_shannons: 50_000_000_000,
            lock: initial_cell.lock.clone(),
            type_script_present: false,
            output_data: vec![],
        };
        rpc.cells.lock().unwrap().push(extra_deposit);
        *rpc.fee_policy.lock().unwrap() = chain::NodeFeePolicy {
            min_fee_rate_sh_per_kb: 1000,
            min_rbf_rate_sh_per_kb: 1000,
            low_sh_per_kb: 2000,
            normal_sh_per_kb: 3000,
            high_sh_per_kb: 5000,
            source: "mock-drifted".into(),
        };

        // Reopen Desktop App from disk.
        let reopened_ks = UnlockedKeystore::unlock(&ks_path, &pass).unwrap();
        let reopened_g = DeviceGuardState::load_or_init(&dev_path, now_unix()).unwrap();
        let reopened_state = AppState {
            keystore: Mutex::new(Some(reopened_ks)),
            guard: Mutex::new(reopened_g),
            keystore_path: ks_path.clone(),
            device_state_path: dev_path.clone(),
            _instance_lock: acquire_instance_lock(&ks_path).unwrap(),
        };

        let resumed_intent = reopened_state
            .keystore
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .get_entry_summary(VaultVariant::WotsC, 0)
            .unwrap()
            .locked_intent
            .clone()
            .expect("locked_intent survived restart");
        assert_eq!(resumed_intent.message_digest_hex, built1.message_digest_hex);

        // Refresh APPROVE session offline from locked intent -> still exact D1.
        let resumed_sess = build_approve_session_from_locked_intent(
            &reopened_state,
            VaultVariant::WotsC,
            0,
            None,
            None,
        )
        .unwrap();
        assert_eq!(resumed_sess.digest_hex, built1.message_digest_hex);

        // Sign using the ORIGINAL phone_code6 from before restart!
        let sign_res = sign_and_precheck_inner(
            &reopened_state,
            &rpc,
            &dep,
            SignPrecheckArgs {
                variant: VaultVariant::WotsC,
                index: 0,
                destination: dest1,
                sighash_mode: SighashModeArg::All,
                fee_rate_sh_per_kb: Some(3000), // even if caller passes drifted rate
                expected_message_digest_hex: &resumed_intent.message_digest_hex,
                expected_output_shannons: &resumed_intent.output_shannons,
                expected_fee_shannons: resumed_intent.fee_shannons,
                sponsor_signed_tx_bytes_hex: None,
                approval_session_id: resumed_sess.session_id.as_deref(),
                guard_approval_code: Some(&phone_code6),
                network: "testnet",
                script_id: None,
            },
        )
        .unwrap();
        assert_eq!(sign_res.burn_record.message_digest_hex, built1.message_digest_hex);

        let disk_final = UnlockedKeystore::unlock(&ks_path, &pass).unwrap();
        let entry_final = disk_final.get_entry_summary(VaultVariant::WotsC, 0).unwrap();
        assert!(entry_final.sk_seed_hex.is_none());
        assert!(entry_final.locked_intent.is_none());
        assert!(entry_final.burn_record.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_partial_locked_intent_allows_sponsor_fee_adjustment_after_restart_with_same_code6() {
        use ckb_types::packed::{
            Byte, Byte32, BytesOpt, BytesVec, CellInput, CellInputVec, CellOutput, CellOutputVec,
            OutPoint, RawTransaction, Script, Transaction, Uint32, Uint64, WitnessArgs,
        };
        use ckb_types::prelude::Builder;

        let (dir, state, pass, lock_args) = setup_paired_app_state("partial_fee_adj");
        let dep = find_deployment("testnet", VaultVariant::WotsC).unwrap();
        let dest = "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew";
        let dest_script = parse_ckb_address(dest, "testnet").unwrap();

        let vault_cell = chain::LiveInputCell {
            tx_hash: encode_0x(&[0x33; 32]),
            index: 0,
            capacity_shannons: 20_000_000_000,
            lock: RpcScript {
                code_hash: dep.code_hash.clone(),
                hash_type: dep.hash_type.clone(),
                args: lock_args.clone(),
            },
            type_script_present: false,
            output_data: vec![],
        };
        let rpc = DynamicSweepRpc {
            cells: Mutex::new(vec![vault_cell.clone()]),
            fee_policy: Mutex::new(chain::NodeFeePolicy {
                min_fee_rate_sh_per_kb: 1000,
                min_rbf_rate_sh_per_kb: 1000,
                low_sh_per_kb: 1000,
                normal_sh_per_kb: 2000,
                high_sh_per_kb: 5000,
                source: "mock".into(),
            }),
            precheck_res: Mutex::new(Ok(11_200_000)),
        };

        let snap = {
            let ks_g = state.keystore.lock().unwrap();
            let e = ks_g.as_ref().unwrap().get_entry_summary(VaultVariant::WotsC, 0).unwrap();
            VaultPublicSnapshot {
                variant: e.variant,
                lock_args_hex: e.lock_args_hex.clone(),
                pk_root_hex: e.pk_root_hex.clone(),
                pub_seed_hex: e.pub_seed_hex.clone(),
                randomizer_hex: e.randomizer_hex.clone(),
            }
        };
        let (built, _) = build_sweep_quote_from_rpc(
            &rpc,
            &dep,
            &snap,
            dest,
            SighashModeArg::Partial,
            Some(1000),
            "testnet",
        )
        .unwrap();

        // Lock Partial intent with initial quoted sponsor fee "2000".
        lock_vault_sweep_intent_inner(
            &state,
            &rpc,
            &dep,
            LockSweepIntentArgs {
                variant: VaultVariant::WotsC,
                index: 0,
                destination: dest,
                sighash_mode: SighashModeArg::Partial,
                fee_rate_sh_per_kb: Some(1000),
                expected_message_digest_hex: &built.message_digest_hex,
                expected_output_shannons: &built.output_shannons.to_string(),
                expected_fee_shannons: 0,
                quoted_sponsor_fee_shannons: Some("2000"),
                locked_inputs: Some(&built.partial_inputs),
                network: "testnet",
                script_id: None,
            },
        )
        .unwrap();
        let phone_code6 = {
            let g = state.guard.lock().unwrap();
            guard::compute_guard_code6(
                g.active_pairing_secret_hex.as_deref().unwrap(),
                "APPROVE",
                &g.device_id,
                &lock_args,
                &built.message_digest_hex,
            )
            .unwrap()
        };

        // Simulate restart & sponsor fee bumped from 2000 -> 15000 shannons.
        let ks_path = state.keystore_path.clone();
        let dev_path = state.device_state_path.clone();
        drop(state);

        let reopened_state = AppState {
            keystore: Mutex::new(Some(UnlockedKeystore::unlock(&ks_path, &pass).unwrap())),
            guard: Mutex::new(DeviceGuardState::load_or_init(&dev_path, now_unix()).unwrap()),
            keystore_path: ks_path.clone(),
            device_state_path: dev_path.clone(),
            _instance_lock: acquire_instance_lock(&ks_path).unwrap(),
        };

        let new_sess = build_approve_session_from_locked_intent(
            &reopened_state,
            VaultVariant::WotsC,
            0,
            Some("2000".to_string()),
            None,
        )
        .unwrap();

        // Build sponsor-signed partial tx (placeholder witness + sponsor input/change output).
        let pack_u64 = |v: u64| Uint64::from_slice(&v.to_le_bytes()).unwrap();
        let pack_u32 = |v: u32| Uint32::from_slice(&v.to_le_bytes()).unwrap();
        let vault_op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&[0x33; 32]).unwrap())
            .index(pack_u32(0))
            .build();
        let sponsor_op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&[0x99; 32]).unwrap())
            .index(pack_u32(0))
            .build();
        let sponsor_lock = Script::new_builder()
            .code_hash(Byte32::from_slice(&[0x44; 32]).unwrap())
            .hash_type(Byte::new(1))
            .args(ckb_types::packed::Bytes::default())
            .build();
        let out0 = CellOutput::new_builder()
            .capacity(pack_u64(built.output_shannons))
            .lock(dest_script)
            .build();
        let out1 = CellOutput::new_builder()
            .capacity(pack_u64(10_000_000_000 - 15_000))
            .lock(sponsor_lock)
            .build();
        let raw = RawTransaction::new_builder()
            .version(pack_u32(0))
            .inputs(
                CellInputVec::new_builder()
                    .push(CellInput::new_builder().previous_output(vault_op).since(pack_u64(0)).build())
                    .push(CellInput::new_builder().previous_output(sponsor_op).since(pack_u64(0)).build())
                    .build(),
            )
            .outputs(CellOutputVec::new_builder().push(out0).push(out1).build())
            .outputs_data(
                BytesVec::new_builder()
                    .push(ckb_types::packed::Bytes::default())
                    .push(ckb_types::packed::Bytes::default())
                    .build(),
            )
            .build();
        let dummy_lock: Vec<u8> = std::iter::once(0x01u8).chain(std::iter::repeat_n(0u8, 292)).collect();
        let w0 = WitnessArgs::new_builder()
            .lock(
                BytesOpt::new_builder()
                    .set(Some(
                        ckb_types::packed::Bytes::new_builder()
                            .set(dummy_lock.into_iter().map(Byte::new).collect())
                            .build(),
                    ))
                    .build(),
            )
            .build();
        let w1_bytes = ckb_types::packed::Bytes::new_builder()
            .set(vec![Byte::new(0xaa); 65])
            .build();
        let sponsor_tx = Transaction::new_builder()
            .raw(raw)
            .witnesses(
                BytesVec::new_builder()
                    .push(
                        ckb_types::packed::Bytes::new_builder()
                            .set(w0.as_slice().iter().copied().map(Byte::new).collect())
                            .build(),
                    )
                    .push(w1_bytes)
                    .build(),
            )
            .build();
        let sponsor_hex = encode_0x(sponsor_tx.as_slice());

        // Sign with bumped sponsor fee (15000 != initial 2000) & SAME phone_code6!
        let sign_res = sign_and_precheck_inner(
            &reopened_state,
            &rpc,
            &dep,
            SignPrecheckArgs {
                variant: VaultVariant::WotsC,
                index: 0,
                destination: dest,
                sighash_mode: SighashModeArg::Partial,
                fee_rate_sh_per_kb: Some(5000),
                expected_message_digest_hex: &built.message_digest_hex,
                expected_output_shannons: &built.output_shannons.to_string(),
                expected_fee_shannons: 15_000,
                sponsor_signed_tx_bytes_hex: Some(&sponsor_hex),
                approval_session_id: new_sess.session_id.as_deref(),
                guard_approval_code: Some(&phone_code6),
                network: "testnet",
                script_id: None,
            },
        )
        .unwrap();
        assert_eq!(sign_res.burn_record.message_digest_hex, built.message_digest_hex);
        assert_eq!(sign_res.burn_record.sighash_mode, SighashModeArg::Partial);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
