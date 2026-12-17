pub mod keystore;
pub mod vault;

use keystore::{KeystoreStatus, UnlockedKeystore, disable_core_dumps};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::State;
use vault::{
    BurnReceiptUpdate, BurnRecord, ChainInspection, DualChainInspection, FrozenInputRef,
    SighashModeArg, SignRequest, SignVaultResult, VaultVariant, WalletSnapshot, decode_hex_32,
    inspect_message,
};

struct AppState {
    keystore: Mutex<Option<UnlockedKeystore>>,
    keystore_path: PathBuf,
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
    if let Ok(path) = find_deployment_scripts_json() {
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        return parse_deployments_from_str(&raw);
    }
    parse_deployments_from_str(EMBEDDED_SCRIPTS_JSON)
}

fn parse_variant_opt(variant: Option<String>) -> Result<VaultVariant, String> {
    match variant {
        Some(raw) => VaultVariant::parse(&raw),
        None => Ok(VaultVariant::WotsC),
    }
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
    let mut guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let store = UnlockedKeystore::create_new(&state.keystore_path, &passphrase, now_unix())?;
    *guard = Some(store);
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
    let mut guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let store = UnlockedKeystore::unlock(&state.keystore_path, &passphrase)?;
    *guard = Some(store);
    Ok(KeystoreStatus {
        initialized: true,
        unlocked: true,
        keystore_path: state.keystore_path.display().to_string(),
    })
}

#[tauri::command]
fn lock_keystore(state: State<'_, AppState>) -> Result<KeystoreStatus, String> {
    let mut guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    *guard = None;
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
    let mut guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let ks = guard.as_mut().ok_or("keystore is locked")?;
    ks.change_passphrase(&state.keystore_path, &current_passphrase, &new_passphrase)
}

#[tauri::command]
fn export_encrypted_backup(state: State<'_, AppState>) -> Result<String, String> {
    let guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let ks = guard.as_ref().ok_or("keystore is locked")?;
    ks.export_encrypted_backup(&state.keystore_path)
}

#[tauri::command]
fn import_encrypted_backup(
    state: State<'_, AppState>,
    backup_json: String,
    passphrase: String,
) -> Result<KeystoreStatus, String> {
    let mut guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let store = UnlockedKeystore::import_encrypted_backup(
        &state.keystore_path,
        &backup_json,
        &passphrase,
    )?;
    *guard = Some(store);
    Ok(KeystoreStatus {
        initialized: true,
        unlocked: true,
        keystore_path: state.keystore_path.display().to_string(),
    })
}

#[tauri::command]
fn load_wallet(
    state: State<'_, AppState>,
    variant: Option<String>,
) -> Result<WalletSnapshot, String> {
    let v = parse_variant_opt(variant)?;
    let guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let ks = guard.as_ref().ok_or("keystore is locked")?;
    Ok(ks.snapshot(v))
}

#[tauri::command]
fn create_next_vault(
    state: State<'_, AppState>,
    variant: Option<String>,
) -> Result<WalletSnapshot, String> {
    let v = parse_variant_opt(variant)?;
    let mut guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let ks = guard.as_mut().ok_or("keystore is locked")?;
    ks.create_next_vault(&state.keystore_path, v, now_unix())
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
    state: State<'_, AppState>,
    variant: Option<String>,
    sighash_mode: Option<String>,
    index: u32,
    message_digest_hex: String,
    tx_hash: String,
    destination: String,
    partial_inputs: Option<Vec<FrozenInputRef>>,
    partial_output_shannons: Option<String>,
    fee_shannons: Option<u64>,
) -> Result<SignVaultResult, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let parsed_mode = match sighash_mode {
        Some(raw) => SighashModeArg::parse(&raw)?,
        None => SighashModeArg::All,
    };
    let mut guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let ks = guard.as_mut().ok_or("keystore is locked")?;
    ks.sign_once_and_burn(
        &state.keystore_path,
        SignRequest {
            variant: parsed_variant,
            sighash_mode: parsed_mode,
            index,
            msg_hex: message_digest_hex,
            tx_hash,
            destination,
            partial_inputs: partial_inputs.unwrap_or_default(),
            partial_output_shannons,
            fee_shannons,
        },
        now_unix(),
    )
}

#[tauri::command]
fn update_burn_receipt(
    state: State<'_, AppState>,
    variant: Option<String>,
    index: u32,
    tx_hash: String,
    cycles: Option<u64>,
    fee_shannons: Option<u64>,
    increment_bump: Option<bool>,
) -> Result<BurnRecord, String> {
    let parsed_variant = parse_variant_opt(variant)?;
    let mut guard = state.keystore.lock().map_err(|_| "lock poisoned")?;
    let ks = guard.as_mut().ok_or("keystore is locked")?;
    ks.update_burn_receipt(
        &state.keystore_path,
        parsed_variant,
        index,
        BurnReceiptUpdate {
            tx_hash,
            cycles,
            fee_shannons,
            increment_bump: increment_bump.unwrap_or(false),
        },
    )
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
fn open_external_url(url: String) -> Result<(), String> {
    let validated = validate_external_url(&url)?;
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    disable_core_dumps();
    let keystore_path = resolve_keystore_path();

    tauri::Builder::default()
        .manage(AppState {
            keystore: Mutex::new(None),
            keystore_path,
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
            preview_message_chains,
            inspect_dual_chains,
            sign_vault_tx,
            update_burn_receipt,
            open_external_url,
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
}
