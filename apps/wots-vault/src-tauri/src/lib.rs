pub mod vault;

use serde::Serialize;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::State;
use vault::{
    BurnRecord, ChainInspection, SignVaultResult, WalletSnapshot, WalletState, decode_hex_32,
    inspect_message,
};

struct AppState {
    wallet: Mutex<WalletState>,
    state_path: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentConfig {
    pub network: String,
    pub rpc_url: String,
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
    // Compile-time manifest dir fallback (`apps/wots-vault/src-tauri`)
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
        .ok_or_else(|| "deployment/scripts.json not found — run `make deploy-devnet` first".into())
}

#[tauri::command]
fn get_deployment_config() -> Result<DeploymentConfig, String> {
    let path = find_deployment_scripts_json()?;
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let json: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid scripts.json: {e}"))?;

    let script = json
        .get("devnet")
        .and_then(|d| d.get("wots-plus-lock"))
        .ok_or_else(|| "devnet.wots-plus-lock missing in deployment/scripts.json".to_string())?;

    let cell_dep = script
        .get("cellDeps")
        .and_then(|arr| arr.get(0))
        .and_then(|item| item.get("cellDep"))
        .ok_or_else(|| "cellDeps missing for devnet.wots-plus-lock".to_string())?;

    let out_point = cell_dep
        .get("outPoint")
        .ok_or_else(|| "outPoint missing in cellDep".to_string())?;

    Ok(DeploymentConfig {
        network: "devnet".into(),
        rpc_url: std::env::var("CKB_RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:8114".into()),
        code_hash: script["codeHash"]
            .as_str()
            .ok_or("missing codeHash")?
            .to_string(),
        hash_type: script["hashType"]
            .as_str()
            .ok_or("missing hashType")?
            .to_string(),
        dep_tx_hash: out_point["txHash"]
            .as_str()
            .ok_or("missing dep txHash")?
            .to_string(),
        dep_index: out_point["index"].as_u64().ok_or("missing dep index")? as u32,
        dep_type: cell_dep["depType"]
            .as_str()
            .ok_or("missing depType")?
            .to_string(),
    })
}

#[tauri::command]
fn load_wallet(state: State<'_, AppState>) -> Result<WalletSnapshot, String> {
    let wallet = state.wallet.lock().map_err(|_| "lock poisoned")?;
    wallet.snapshot()
}

#[tauri::command]
fn create_next_vault(state: State<'_, AppState>) -> Result<WalletSnapshot, String> {
    let mut wallet = state.wallet.lock().map_err(|_| "lock poisoned")?;
    wallet.next_index += 1;
    wallet.save(&state.state_path)?;
    wallet.snapshot()
}

#[tauri::command]
fn import_master_seed(
    state: State<'_, AppState>,
    seed_hex: String,
) -> Result<WalletSnapshot, String> {
    let mut wallet = state.wallet.lock().map_err(|_| "lock poisoned")?;
    *wallet = WalletState::from_master_seed(&seed_hex)?;
    wallet.save(&state.state_path)?;
    wallet.snapshot()
}

#[tauri::command]
fn reset_new_wallet(state: State<'_, AppState>) -> Result<WalletSnapshot, String> {
    let mut wallet = state.wallet.lock().map_err(|_| "lock poisoned")?;
    *wallet = WalletState::new_random();
    wallet.save(&state.state_path)?;
    wallet.snapshot()
}

#[tauri::command]
fn preview_message_chains(message_digest_hex: String) -> Result<ChainInspection, String> {
    let msg = decode_hex_32(&message_digest_hex)?;
    Ok(inspect_message(&msg))
}

#[tauri::command]
fn sign_vault_tx(
    state: State<'_, AppState>,
    index: u32,
    message_digest_hex: String,
    tx_hash: String,
    destination: String,
) -> Result<SignVaultResult, String> {
    let mut wallet = state.wallet.lock().map_err(|_| "lock poisoned")?;
    wallet.sign_once_and_burn(
        &state.state_path,
        index,
        &message_digest_hex,
        tx_hash,
        destination,
        now_unix(),
    )
}

#[tauri::command]
fn update_burn_receipt(
    state: State<'_, AppState>,
    index: u32,
    tx_hash: String,
    cycles: Option<u64>,
) -> Result<BurnRecord, String> {
    let mut wallet = state.wallet.lock().map_err(|_| "lock poisoned")?;
    wallet.update_burn_receipt(&state.state_path, index, tx_hash, cycles)
}

fn resolve_state_path() -> PathBuf {
    if let Ok(custom) = std::env::var("WOTS_VAULT_STATE") {
        return PathBuf::from(custom);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home)
        .join(".ckb-wots-vault")
        .join("wallet-state.json")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state_path = resolve_state_path();
    let initial_wallet =
        WalletState::load_or_create(&state_path).expect("failed initializing wallet state");

    tauri::Builder::default()
        .manage(AppState {
            wallet: Mutex::new(initial_wallet),
            state_path,
        })
        .invoke_handler(tauri::generate_handler![
            get_deployment_config,
            load_wallet,
            create_next_vault,
            import_master_seed,
            reset_new_wallet,
            preview_message_chains,
            sign_vault_tx,
            update_burn_receipt,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
