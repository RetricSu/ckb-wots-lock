//! Uncached CKB chain status queries and pure BurnRecord lifecycle transitions.
//!
//! Confirmation policy for destructive BURN cleanup:
//! `get_transaction` must return `committed` directly from node RPC (never CCC's
//! in-memory cache fallback), and `tip_block_number - commit_block_number + 1 >= 6`.
//! Six blocks gives a PoW reorg safety margin before we irreversibly delete the PC
//! frozen transaction payload and the phone's last incremental secret patch. The
//! check runs fresh immediately before generating a BURN QR and again immediately
//! before confirming BURN sync.

use crate::vault::{BurnLifecycle, BurnRecord};
use ckb_types::packed::Transaction;
use ckb_types::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::time::Duration;

pub const BURN_MIN_CONFIRMATIONS: u64 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncachedTxObservation {
    /// `pending`, `proposed`, `committed`, `rejected`, or `unknown` (not found in node mempool/chain).
    pub status: String,
    pub confirmations: Option<u64>,
    pub block_number: Option<u64>,
}

pub trait TxRpcQuerier {
    fn get_transaction(&self, tx_hash: &str) -> Result<Option<(String, Option<u64>)>, String>;
    fn get_tip_block_number(&self) -> Result<u64, String>;
}

/// Query node RPC directly (no cache layer) and compute confirmation depth.
pub fn query_uncached_tx(
    querier: &dyn TxRpcQuerier,
    tx_hash: &str,
) -> Result<UncachedTxObservation, String> {
    let Some((status, block_number)) = querier.get_transaction(tx_hash)? else {
        return Ok(UncachedTxObservation {
            status: "unknown".into(),
            confirmations: None,
            block_number: None,
        });
    };
    if status != "committed" {
        return Ok(UncachedTxObservation {
            status,
            confirmations: None,
            block_number,
        });
    }
    let block = block_number.ok_or_else(|| {
        "uncached get_transaction reported committed without blockNumber".to_string()
    })?;
    let tip = querier.get_tip_block_number()?;
    let confirmations = if tip < block { 0 } else { tip - block + 1 };
    Ok(UncachedTxObservation {
        status: "committed".into(),
        confirmations: Some(confirmations),
        block_number: Some(block),
    })
}

/// Pure state transition. Never deletes recovery material itself; only moves
/// `lifecycle` forward to `ConfirmedOnChain` when uncached confirmations suffice.
/// Transport errors (`rpc_error`), `unknown`, `dropped`, `rejected`, and pending
/// timeouts all remain fail-closed in a retryable, unconfirmed lifecycle.
pub fn apply_tx_observation(
    record: &mut BurnRecord,
    observation: &str,
    confirmations: Option<u64>,
    now_unix: u64,
) {
    // Only guard_burn_archived is terminal (recovery material cleanup already completed).
    // `confirmed_on_chain` is NEVER sticky: a fresh uncached observation showing mempool
    // pending, dropped/unknown (not found), rejected, or fewer than 6 confirmations (reorg)
    // must immediately leave ConfirmedOnChain so stale state can never pass the BURN gate.
    if record.lifecycle == BurnLifecycle::GuardBurnArchived {
        return;
    }

    match observation {
        "rpc_accepted" => {
            if record.lifecycle != BurnLifecycle::ConfirmedOnChain {
                record.lifecycle = BurnLifecycle::RpcAcceptedPending;
                record.confirmed_at_unix = None;
            }
            record.last_observed_status = Some("rpc_accepted".into());
            record.broadcast_completed = false;
        }
        "committed" => {
            let confs = confirmations.unwrap_or(0);
            record.last_observed_status = Some("committed".into());
            record.confirmations = confirmations;
            if confs >= BURN_MIN_CONFIRMATIONS {
                if record.lifecycle != BurnLifecycle::ConfirmedOnChain {
                    record.confirmed_at_unix = Some(now_unix);
                }
                record.lifecycle = BurnLifecycle::ConfirmedOnChain;
                record.broadcast_completed = true;
                return;
            }
            // Committed but below confirmation threshold (or reorged from >=6 to <6).
            record.lifecycle = BurnLifecycle::RpcAcceptedPending;
            record.confirmed_at_unix = None;
            record.broadcast_completed = false;
        }
        "pending" | "proposed" => {
            record.last_observed_status = Some(observation.into());
            record.confirmations = None;
            record.confirmed_at_unix = None;
            record.lifecycle = BurnLifecycle::RpcAcceptedPending;
            record.broadcast_completed = false;
        }
        "rejected" | "dropped" | "unknown" => {
            record.last_observed_status = Some(observation.into());
            record.confirmations = None;
            record.confirmed_at_unix = None;
            if record.lifecycle != BurnLifecycle::SignedFrozen {
                record.lifecycle = BurnLifecycle::RpcAcceptedPending;
            }
            record.broadcast_completed = false;
        }
        "rpc_error" => {
            // Transport failure does not prove un-confirmation of a previously confirmed
            // tx for display purposes, but `refresh_burn_from_uncached_rpc` gates BURN
            // directly on the fresh RPC query result (never reaches here on Err), so
            // rpc_error can never satisfy a BURN cleanup check.
            record.last_observed_status = Some("rpc_error".into());
            if record.lifecycle != BurnLifecycle::ConfirmedOnChain {
                record.broadcast_completed = false;
            }
        }
        other => {
            record.last_observed_status = Some(format!("unknown:{other}"));
            record.confirmations = None;
            record.confirmed_at_unix = None;
            if record.lifecycle != BurnLifecycle::SignedFrozen {
                record.lifecycle = BurnLifecycle::RpcAcceptedPending;
            }
            record.broadcast_completed = false;
        }
    }
}

pub fn apply_broadcast_outcome(
    record: &mut BurnRecord,
    outcome: &str,
    now_unix: u64,
) -> Result<(), String> {
    if outcome.trim() == "pending_timeout" {
        // Timeout after/around sendTransaction: do not assume RPC acceptance, but record
        // pending-timeout observation and keep lifecycle unchanged (SignedFrozen or RpcAcceptedPending).
        if record.lifecycle != BurnLifecycle::GuardBurnArchived {
            record.last_observed_status = Some("pending".into());
            if record.lifecycle != BurnLifecycle::ConfirmedOnChain {
                record.broadcast_completed = false;
            }
        }
        return Ok(());
    }
    let normalized = match outcome.trim() {
        "rpc_accepted" => "rpc_accepted",
        "pending" | "proposed" => "pending",
        "dropped" => "dropped",
        "unknown" => "unknown",
        "rejected" => "rejected",
        "rpc_error" | "send_failed" => "rpc_error",
        other => return Err(format!("unsupported broadcast outcome: {other}")),
    };
    apply_tx_observation(record, normalized, None, now_unix);
    Ok(())
}

pub struct CkbRpcClient {
    agent: ureq::Agent,
    url: String,
}

impl CkbRpcClient {
    pub fn new(url: &str) -> Result<Self, String> {
        let url = url.trim();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err("rpc_url must be an http:// or https:// URL".into());
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(8))
            .build();
        Ok(Self {
            agent,
            url: url.to_string(),
        })
    }

    pub fn call_rpc_raw(&self, method: &str, params: Value) -> Result<Value, String> {
        self.call(method, params)
    }

    pub fn call_with_code(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, (Option<i64>, String)> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .agent
            .post(&self.url)
            .set("Content-Type", "application/json")
            .send_json(body)
            .map_err(|e| (None, format!("CKB RPC {method} transport error: {e}")))?;
        let value: Value = resp
            .into_json()
            .map_err(|e| (None, format!("CKB RPC {method} invalid JSON: {e}")))?;
        if let Some(err) = value.get("error").filter(|v| !v.is_null()) {
            let code = err.get("code").and_then(Value::as_i64);
            return Err((code, format!("CKB RPC {method} error: {err}")));
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| (None, format!("CKB RPC {method} response missing result")))
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.call_with_code(method, params).map_err(|(_, msg)| msg)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RpcScript {
    pub code_hash: String,
    pub hash_type: String,
    pub args: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveInputCell {
    pub tx_hash: String,
    pub index: u32,
    pub capacity_shannons: u64,
    pub lock: RpcScript,
    pub type_script_present: bool,
    pub output_data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeFeePolicy {
    pub min_fee_rate_sh_per_kb: u64,
    pub min_rbf_rate_sh_per_kb: u64,
    pub low_sh_per_kb: u64,
    pub normal_sh_per_kb: u64,
    pub high_sh_per_kb: u64,
    pub source: String,
}

pub trait SweepRpcClient {
    fn get_cells_by_lock(&self, lock: &RpcScript) -> Result<Vec<LiveInputCell>, String>;
    fn get_live_cell_uncached(&self, tx_hash: &str, index: u32) -> Result<LiveInputCell, String>;
    fn verify_cell_dep_live(&self, tx_hash: &str, index: u32) -> Result<(), String>;
    fn get_fee_policy(&self) -> Result<NodeFeePolicy, String>;
    fn precheck_signed_transaction(&self, tx: &Transaction) -> Result<u64, String>;
}

fn parse_hex_u64(value: &Value) -> Result<u64, String> {
    if let Some(n) = value.as_u64() {
        return Ok(n);
    }
    let s = value
        .as_str()
        .ok_or_else(|| format!("expected hex quantity, got {value}"))?;
    let clean = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    u64::from_str_radix(clean, 16).map_err(|e| format!("invalid hex quantity {s}: {e}"))
}

fn parse_hex_u32(value: &Value) -> Result<u32, String> {
    let v = parse_hex_u64(value)?;
    u32::try_from(v).map_err(|_| format!("hex quantity exceeds u32: {v}"))
}

fn parse_hex_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("expected hex bytes string, got {value}"))?;
    let clean = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(clean).map_err(|e| format!("invalid hex bytes {s}: {e}"))
}

fn parse_rpc_script(value: &Value) -> Result<RpcScript, String> {
    let code_hash = value
        .get("code_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("script missing code_hash: {value}"))?
        .to_ascii_lowercase();
    let hash_type = value
        .get("hash_type")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("script missing hash_type: {value}"))?
        .to_ascii_lowercase();
    let args = value
        .get("args")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("script missing args: {value}"))?
        .to_ascii_lowercase();
    Ok(RpcScript {
        code_hash,
        hash_type,
        args,
    })
}

fn packed_hash_type_to_str(b: u8) -> Result<&'static str, String> {
    match b {
        0 => Ok("data"),
        1 => Ok("type"),
        2 => Ok("data1"),
        4 => Ok("data2"),
        other => Err(format!("unsupported packed hash_type byte: 0x{other:02x}")),
    }
}

fn packed_script_to_rpc_json(script: &ckb_types::packed::Script) -> Value {
    let ht_byte = script.hash_type().as_slice().first().copied().unwrap_or(255);
    let ht_str = packed_hash_type_to_str(ht_byte).unwrap_or("data");
    json!({
        "code_hash": format!("0x{}", hex::encode(script.code_hash().as_slice())),
        "hash_type": ht_str,
        "args": format!("0x{}", hex::encode(script.args().raw_data().as_ref())),
    })
}

fn read_le_u32(slice: &[u8]) -> u32 {
    let mut buf = [0u8; 4];
    let n = slice.len().min(4);
    buf[..n].copy_from_slice(&slice[..n]);
    u32::from_le_bytes(buf)
}

fn read_le_u64(slice: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = slice.len().min(8);
    buf[..n].copy_from_slice(&slice[..n]);
    u64::from_le_bytes(buf)
}

/// Converts a Molecule-packed CKB `Transaction` into CKB JSON-RPC `Transaction` JSON.
pub fn packed_tx_to_rpc_json(tx: &Transaction) -> Value {
    let raw = tx.raw();
    let version = read_le_u32(raw.version().as_slice());

    let cell_deps: Vec<Value> = raw
        .cell_deps()
        .into_iter()
        .map(|dep| {
            let op = dep.out_point();
            let dep_type = match dep.dep_type().as_slice().first().copied() {
                Some(1) => "dep_group",
                _ => "code",
            };
            json!({
                "out_point": {
                    "tx_hash": format!("0x{}", hex::encode(op.tx_hash().as_slice())),
                    "index": format!("0x{:x}", read_le_u32(op.index().as_slice())),
                },
                "dep_type": dep_type,
            })
        })
        .collect();

    let header_deps: Vec<String> = raw
        .header_deps()
        .into_iter()
        .map(|h| format!("0x{}", hex::encode(h.as_slice())))
        .collect();

    let inputs: Vec<Value> = raw
        .inputs()
        .into_iter()
        .map(|inp| {
            let op = inp.previous_output();
            json!({
                "previous_output": {
                    "tx_hash": format!("0x{}", hex::encode(op.tx_hash().as_slice())),
                    "index": format!("0x{:x}", read_le_u32(op.index().as_slice())),
                },
                "since": format!("0x{:x}", read_le_u64(inp.since().as_slice())),
            })
        })
        .collect();

    let outputs: Vec<Value> = raw
        .outputs()
        .into_iter()
        .map(|out| {
            let type_json = match out.type_().to_opt() {
                Some(ts) => packed_script_to_rpc_json(&ts),
                None => Value::Null,
            };
            json!({
                "capacity": format!("0x{:x}", read_le_u64(out.capacity().as_slice())),
                "lock": packed_script_to_rpc_json(&out.lock()),
                "type": type_json,
            })
        })
        .collect();

    let outputs_data: Vec<String> = raw
        .outputs_data()
        .into_iter()
        .map(|d| format!("0x{}", hex::encode(d.raw_data().as_ref())))
        .collect();

    let witnesses: Vec<String> = tx
        .witnesses()
        .into_iter()
        .map(|w| format!("0x{}", hex::encode(w.raw_data().as_ref())))
        .collect();

    json!({
        "version": format!("0x{:x}", version),
        "cell_deps": cell_deps,
        "header_deps": header_deps,
        "inputs": inputs,
        "outputs": outputs,
        "outputs_data": outputs_data,
        "witnesses": witnesses,
    })
}

fn parse_fee_stats_median(result: &Value) -> Option<u64> {
    let obj = result.as_object()?;
    if let Some(m) = obj.get("median").filter(|v| !v.is_null())
        && let Ok(val) = parse_hex_u64(m)
    {
        return Some(val);
    }
    if let Some(m) = obj.get("mean").filter(|v| !v.is_null())
        && let Ok(val) = parse_hex_u64(m)
    {
        return Some(val);
    }
    None
}

impl SweepRpcClient for CkbRpcClient {
    fn get_cells_by_lock(&self, lock: &RpcScript) -> Result<Vec<LiveInputCell>, String> {
        let search_key = json!({
            "script": {
                "code_hash": lock.code_hash,
                "hash_type": lock.hash_type,
                "args": lock.args,
            },
            "script_type": "lock",
            "script_search_mode": "exact",
            "with_data": true,
        });

        let mut seen = HashSet::<(String, u32)>::new();
        let mut cells = Vec::new();
        let mut cursor: Option<String> = None;

        for _page in 0..1000 {
            let params = match &cursor {
                Some(c) => json!([search_key, "asc", "0x64", c]),
                None => json!([search_key, "asc", "0x64"]),
            };
            let result = self.call("get_cells", params)?;
            let objects = result
                .get("objects")
                .and_then(Value::as_array)
                .ok_or_else(|| "get_cells result missing objects array".to_string())?;
            if objects.is_empty() {
                break;
            }
            for obj in objects {
                let op = obj
                    .get("out_point")
                    .ok_or_else(|| format!("get_cells object missing out_point: {obj}"))?;
                let tx_hash = op
                    .get("tx_hash")
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("get_cells out_point missing tx_hash: {op}"))?
                    .to_ascii_lowercase();
                let index = op
                    .get("index")
                    .ok_or_else(|| format!("get_cells out_point missing index: {op}"))
                    .and_then(parse_hex_u32)?;
                if !seen.insert((tx_hash.clone(), index)) {
                    continue;
                }
                let output = obj
                    .get("output")
                    .ok_or_else(|| format!("get_cells object missing output: {obj}"))?;
                let capacity_shannons = output
                    .get("capacity")
                    .ok_or_else(|| format!("get_cells output missing capacity: {output}"))
                    .and_then(parse_hex_u64)?;
                let cell_lock = output
                    .get("lock")
                    .ok_or_else(|| format!("get_cells output missing lock: {output}"))
                    .and_then(parse_rpc_script)?;
                let type_script_present = output
                    .get("type")
                    .map(|v| !v.is_null())
                    .unwrap_or(false);
                let output_data = match obj.get("output_data").filter(|v| !v.is_null()) {
                    Some(v) => parse_hex_bytes(v)?,
                    None => Vec::new(),
                };
                cells.push(LiveInputCell {
                    tx_hash,
                    index,
                    capacity_shannons,
                    lock: cell_lock,
                    type_script_present,
                    output_data,
                });
            }

            let next_cursor = result
                .get("last_cursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && *s != "0x")
                .map(|s| s.to_string());
            match next_cursor {
                Some(nc) if cursor.as_deref() != Some(nc.as_str()) => cursor = Some(nc),
                _ => break,
            }
        }

        Ok(cells)
    }

    fn get_live_cell_uncached(&self, tx_hash: &str, index: u32) -> Result<LiveInputCell, String> {
        let out_point = json!({
            "tx_hash": tx_hash,
            "index": format!("0x{index:x}"),
        });
        let result = self.call("get_live_cell", json!([out_point, true]))?;
        let status = result
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("get_live_cell missing status for {tx_hash}:{index}"))?;
        if status != "live" {
            return Err(format!(
                "cell {tx_hash}:{index} is not live (status: {status})"
            ));
        }
        let cell = result
            .get("cell")
            .ok_or_else(|| format!("get_live_cell missing cell for {tx_hash}:{index}"))?;
        let output = cell
            .get("output")
            .ok_or_else(|| format!("get_live_cell missing cell.output for {tx_hash}:{index}"))?;
        let capacity_shannons = output
            .get("capacity")
            .ok_or_else(|| format!("get_live_cell missing capacity for {tx_hash}:{index}"))
            .and_then(parse_hex_u64)?;
        let lock = output
            .get("lock")
            .ok_or_else(|| format!("get_live_cell missing lock for {tx_hash}:{index}"))
            .and_then(parse_rpc_script)?;
        let type_script_present = output
            .get("type")
            .map(|v| !v.is_null())
            .unwrap_or(false);
        let output_data = cell
            .get("data")
            .and_then(|d| d.get("content"))
            .filter(|v| !v.is_null())
            .map(parse_hex_bytes)
            .transpose()?
            .unwrap_or_default();

        Ok(LiveInputCell {
            tx_hash: tx_hash.to_ascii_lowercase(),
            index,
            capacity_shannons,
            lock,
            type_script_present,
            output_data,
        })
    }

    fn verify_cell_dep_live(&self, tx_hash: &str, index: u32) -> Result<(), String> {
        let out_point = json!({
            "tx_hash": tx_hash,
            "index": format!("0x{index:x}"),
        });
        let result = self.call("get_live_cell", json!([out_point, false]))?;
        let status = result
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("get_live_cell missing status for cell_dep {tx_hash}:{index}"))?;
        if status != "live" {
            return Err(format!(
                "cell_dep {tx_hash}:{index} is not live (status: {status})"
            ));
        }
        Ok(())
    }

    fn get_fee_policy(&self) -> Result<NodeFeePolicy, String> {
        let pool_info = self.call("tx_pool_info", json!([]))?;
        let node_min = pool_info
            .get("min_fee_rate")
            .ok_or_else(|| "tx_pool_info missing min_fee_rate".to_string())
            .and_then(parse_hex_u64)?;
        let min_rbf_rate_sh_per_kb = pool_info
            .get("min_rbf_rate")
            .filter(|v| !v.is_null())
            .map(parse_hex_u64)
            .transpose()?
            .unwrap_or(node_min);

        let stats_median = match self.call_with_code("get_fee_rate_statics", json!([])) {
            Ok(val) => parse_fee_stats_median(&val),
            Err((Some(-32601), _)) => match self.call_with_code("get_fee_rate_statistics", json!([]))
            {
                Ok(val) => parse_fee_stats_median(&val),
                Err((Some(-32601), _)) => None,
                Err((_, msg)) => return Err(msg),
            },
            Err((_, msg)) => return Err(msg),
        };

        let median = stats_median.unwrap_or(0);
        let source = if stats_median.is_some() {
            "tx_pool_info+stats".to_string()
        } else {
            "tx_pool_info".to_string()
        };

        let min_fee_rate_sh_per_kb = node_min.max(1_000);
        let low_sh_per_kb = min_fee_rate_sh_per_kb.max(1_100);
        let normal_sh_per_kb = (min_fee_rate_sh_per_kb.saturating_mul(2)).max(median.max(2_000));
        let high_sh_per_kb =
            (min_fee_rate_sh_per_kb.saturating_mul(5)).max(median.saturating_mul(2).max(5_000));

        Ok(NodeFeePolicy {
            min_fee_rate_sh_per_kb,
            min_rbf_rate_sh_per_kb,
            low_sh_per_kb,
            normal_sh_per_kb,
            high_sh_per_kb,
            source,
        })
    }

    fn precheck_signed_transaction(&self, tx: &Transaction) -> Result<u64, String> {
        let rpc_tx = packed_tx_to_rpc_json(tx);
        let est = self.call("estimate_cycles", json!([rpc_tx.clone()]))?;
        let cycles = est
            .get("cycles")
            .ok_or_else(|| "estimate_cycles result missing cycles".to_string())
            .and_then(parse_hex_u64)?;

        match self.call_with_code("test_tx_pool_accept", json!([rpc_tx, "passthrough"])) {
            Ok(_) => Ok(cycles),
            Err((Some(-32601), _)) => Ok(cycles),
            Err((_, msg)) => Err(msg),
        }
    }
}

impl TxRpcQuerier for CkbRpcClient {
    fn get_transaction(&self, tx_hash: &str) -> Result<Option<(String, Option<u64>)>, String> {
        let result = self.call("get_transaction", json!([tx_hash]))?;
        if result.is_null() {
            return Ok(None);
        }
        let status = result
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| "get_transaction result missing status".to_string())?
            .to_string();
        let block_number = result
            .get("blockNumber")
            .filter(|v| !v.is_null())
            .map(parse_hex_u64)
            .transpose()?;
        Ok(Some((status, block_number)))
    }

    fn get_tip_block_number(&self) -> Result<u64, String> {
        let result = self.call("get_tip_block_number", json!([]))?;
        parse_hex_u64(&result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{SighashModeArg, VaultVariant};
    use std::io::{BufRead, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    fn sample_record() -> BurnRecord {
        BurnRecord {
            index: 0,
            message_digest_hex: format!("0x{}", "11".repeat(32)),
            tx_hash: format!("0x{}", "22".repeat(32)),
            destination: "ckt1dest".into(),
            cycles: None,
            witness_bytes: 292,
            signed_at_unix: 100,
            variant: VaultVariant::WotsC,
            sighash_mode: SighashModeArg::All,
            witness_lock_hex: Some("0xabcd".into()),
            ctr: Some(1),
            bump_count: 0,
            last_fee_shannons: Some(1200),
            partial_inputs: vec![],
            partial_output_shannons: None,
            burn_synced_to_guard: false,
            prepared_tx_json: Some("{\"unsignedTxBytesHex\":\"0x0102\"}".into()),
            signed_tx_bytes_hex: Some("0x0102abcd".into()),
            lifecycle: BurnLifecycle::SignedFrozen,
            last_observed_status: None,
            confirmations: None,
            confirmed_at_unix: None,
            broadcast_completed: false,
        }
    }

    struct MockQuerier {
        tx: Result<Option<(String, Option<u64>)>, String>,
        tip: Result<u64, String>,
    }

    impl TxRpcQuerier for MockQuerier {
        fn get_transaction(&self, _: &str) -> Result<Option<(String, Option<u64>)>, String> {
            self.tx.clone()
        }
        fn get_tip_block_number(&self) -> Result<u64, String> {
            self.tip.clone()
        }
    }

    #[test]
    fn pending_timeout_and_insufficient_confirmations_stay_unconfirmed() {
        let mut rec = sample_record();
        apply_broadcast_outcome(&mut rec, "rpc_accepted", 101).unwrap();
        assert_eq!(rec.lifecycle, BurnLifecycle::RpcAcceptedPending);
        for status in ["pending", "unknown", "dropped", "rejected", "rpc_error"] {
            apply_tx_observation(&mut rec, status, None, 200);
            assert!(!rec.lifecycle.is_confirmed_or_archived());
            assert!(rec.prepared_tx_json.is_some());
            assert!(rec.signed_tx_bytes_hex.is_some());
            assert!(!rec.broadcast_completed);
        }
        let q = MockQuerier {
            tx: Ok(Some(("committed".into(), Some(10)))),
            tip: Ok(14), // 5 confirmations < 6
        };
        let obs = query_uncached_tx(&q, &rec.tx_hash).unwrap();
        assert_eq!(obs.confirmations, Some(5));
        apply_tx_observation(&mut rec, &obs.status, obs.confirmations, 300);
        assert_eq!(rec.lifecycle, BurnLifecycle::RpcAcceptedPending);
        assert_eq!(rec.last_observed_status.as_deref(), Some("committed"));
        assert!(!rec.broadcast_completed);
    }

    #[test]
    fn committed_with_six_confirmations_reaches_confirmed_state() {
        let q = MockQuerier {
            tx: Ok(Some(("committed".into(), Some(10)))),
            tip: Ok(15), // 15 - 10 + 1 = 6
        };
        let obs = query_uncached_tx(&q, "0x22").unwrap();
        assert_eq!(obs.confirmations, Some(6));
        let mut rec = sample_record();
        apply_tx_observation(&mut rec, &obs.status, obs.confirmations, 400);
        assert_eq!(rec.lifecycle, BurnLifecycle::ConfirmedOnChain);
        assert!(rec.broadcast_completed);
        assert_eq!(rec.confirmed_at_unix, Some(400));
        // Still retained until Guard BURN archive confirmation.
        assert!(rec.prepared_tx_json.is_some());
        assert!(rec.signed_tx_bytes_hex.is_some());
    }

    #[test]
    fn rpc_errors_and_missing_tx_fail_closed() {
        let q_err = MockQuerier {
            tx: Err("injected RPC outage".into()),
            tip: Ok(100),
        };
        assert!(query_uncached_tx(&q_err, "0x22").is_err());
        let q_missing = MockQuerier {
            tx: Ok(None),
            tip: Ok(100),
        };
        let obs = query_uncached_tx(&q_missing, "0x22").unwrap();
        assert_eq!(obs.status, "unknown");
        let mut rec = sample_record();
        apply_tx_observation(&mut rec, "unknown", None, 101);
        assert_eq!(rec.lifecycle, BurnLifecycle::SignedFrozen);
        apply_tx_observation(&mut rec, "rpc_error", None, 102);
        assert_eq!(rec.last_observed_status.as_deref(), Some("rpc_error"));
        assert!(!rec.broadcast_completed);
        assert!(rec.prepared_tx_json.is_some());
    }

    #[test]
    fn confirmed_state_downgrades_on_fresh_reorg_unknown_or_fewer_confirmations() {
        let mut rec = sample_record();
        apply_tx_observation(&mut rec, "committed", Some(6), 100);
        assert_eq!(rec.lifecycle, BurnLifecycle::ConfirmedOnChain);

        // Reorg reduces depth below 6 -> must exit ConfirmedOnChain immediately.
        apply_tx_observation(&mut rec, "committed", Some(5), 110);
        assert_eq!(rec.lifecycle, BurnLifecycle::RpcAcceptedPending);
        assert!(!rec.broadcast_completed);
        assert_eq!(rec.confirmed_at_unix, None);

        apply_tx_observation(&mut rec, "committed", Some(7), 120);
        assert_eq!(rec.lifecycle, BurnLifecycle::ConfirmedOnChain);
        // Fresh uncached query returns null (unknown/dropped from node view) -> must exit.
        apply_tx_observation(&mut rec, "unknown", None, 130);
        assert_eq!(rec.lifecycle, BurnLifecycle::RpcAcceptedPending);
        assert!(!rec.broadcast_completed);
        assert_eq!(rec.confirmations, None);

        apply_tx_observation(&mut rec, "committed", Some(8), 140);
        assert_eq!(rec.lifecycle, BurnLifecycle::ConfirmedOnChain);
        // Back in mempool pending -> exits.
        apply_tx_observation(&mut rec, "pending", None, 150);
        assert_eq!(rec.lifecycle, BurnLifecycle::RpcAcceptedPending);
        assert!(!rec.broadcast_completed);

        // SignedFrozen receiving unknown stays SignedFrozen and retryable.
        let mut fresh = sample_record();
        apply_tx_observation(&mut fresh, "unknown", None, 160);
        assert_eq!(fresh.lifecycle, BurnLifecycle::SignedFrozen);
        assert!(!fresh.broadcast_completed);
    }

    #[test]
    fn http_rpc_client_queries_directly_and_surfaces_rpc_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_cl = Arc::clone(&seen);
        let handle = std::thread::spawn(move || {
            for body_idx in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("content-length:") {
                        content_len = line.split(':').nth(1).unwrap().trim().parse().unwrap();
                    }
                }
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                seen_cl
                    .lock()
                    .unwrap()
                    .push(parsed["method"].as_str().unwrap().to_string());
                let resp_body = match body_idx {
                    0 => r#"{"jsonrpc":"2.0","id":1,"result":{"status":"committed","blockNumber":"0xa"}}"#.to_string(),
                    1 => r#"{"jsonrpc":"2.0","id":1,"result":"0xf"}"#.to_string(),
                    _ => r#"{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"injected"}}"#.to_string(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });
        let client = CkbRpcClient::new(&format!("http://{addr}/rpc")).unwrap();
        let obs = query_uncached_tx(&client, "0xabc").unwrap();
        assert_eq!(obs.status, "committed");
        assert_eq!(obs.confirmations, Some(6)); // 0xf - 0xa + 1
        assert!(client.get_transaction("0xdef").is_err());
        handle.join().unwrap();
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            ["get_transaction", "get_tip_block_number", "get_transaction"]
        );
    }

    fn spawn_rpc_mock<F>(responses: usize, handler: F) -> (String, std::thread::JoinHandle<Vec<(String, Value)>>)
    where
        F: Fn(usize, &str, &Value) -> Value + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for idx in 0..responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("content-length:") {
                        content_len = line.split(':').nth(1).unwrap().trim().parse().unwrap();
                    }
                }
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                let method = parsed["method"].as_str().unwrap().to_string();
                let params = parsed["params"].clone();
                let resp_obj = handler(idx, &method, &params);
                seen.push((method, params));
                let resp_body = serde_json::to_string(&resp_obj).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
            seen
        });
        (format!("http://{addr}/rpc"), handle)
    }

    fn sample_rpc_lock() -> RpcScript {
        RpcScript {
            code_hash: format!("0x{}", "aa".repeat(32)),
            hash_type: "data2".into(),
            args: format!("0x{}", "bb".repeat(32)),
        }
    }

    fn sample_minimal_tx() -> Transaction {
        let u32_zero = ckb_types::packed::Uint32::from_slice(&0u32.to_le_bytes()).unwrap();
        let u64_zero = ckb_types::packed::Uint64::from_slice(&0u64.to_le_bytes()).unwrap();
        let u64_cap =
            ckb_types::packed::Uint64::from_slice(&100_0000_0000u64.to_le_bytes()).unwrap();
        let out_point = ckb_types::packed::OutPoint::new_builder()
            .tx_hash(ckb_types::packed::Byte32::from_slice(&[0x11; 32]).unwrap())
            .index(u32_zero.clone())
            .build();
        let dep = ckb_types::packed::CellDep::new_builder()
            .out_point(out_point.clone())
            .dep_type(ckb_types::packed::Byte::new(0))
            .build();
        let input = ckb_types::packed::CellInput::new_builder()
            .previous_output(out_point)
            .since(u64_zero)
            .build();
        let lock = ckb_types::packed::Script::new_builder()
            .code_hash(ckb_types::packed::Byte32::from_slice(&[0xaa; 32]).unwrap())
            .hash_type(ckb_types::packed::Byte::new(1))
            .args(
                ckb_types::packed::Bytes::new_builder()
                    .set(vec![ckb_types::packed::Byte::new(0xcc); 20])
                    .build(),
            )
            .build();
        let output = ckb_types::packed::CellOutput::new_builder()
            .capacity(u64_cap)
            .lock(lock)
            .build();
        let raw = ckb_types::packed::RawTransaction::new_builder()
            .version(u32_zero)
            .cell_deps(ckb_types::packed::CellDepVec::new_builder().push(dep).build())
            .inputs(
                ckb_types::packed::CellInputVec::new_builder()
                    .push(input)
                    .build(),
            )
            .outputs(
                ckb_types::packed::CellOutputVec::new_builder()
                    .push(output)
                    .build(),
            )
            .outputs_data(
                ckb_types::packed::BytesVec::new_builder()
                    .push(ckb_types::packed::Bytes::default())
                    .build(),
            )
            .build();
        Transaction::new_builder()
            .raw(raw)
            .witnesses(
                ckb_types::packed::BytesVec::new_builder()
                    .push(ckb_types::packed::Bytes::default())
                    .build(),
            )
            .build()
    }

    #[test]
    fn get_cells_by_lock_paginates_and_deduplicates() {
        let tx_a = format!("0x{}", "01".repeat(32));
        let tx_b = format!("0x{}", "02".repeat(32));
        let tx_a_upper = format!("0x{}", "01".repeat(32)).to_ascii_uppercase();
        let lock_json = json!({
            "code_hash": format!("0x{}", "aa".repeat(32)),
            "hash_type": "data2",
            "args": format!("0x{}", "bb".repeat(32)),
        });
        let (url, handle) = spawn_rpc_mock(2, move |idx, method, params| {
            assert_eq!(method, "get_cells");
            if idx == 0 {
                assert_eq!(params.as_array().unwrap().len(), 3);
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": {
                        "objects": [
                            {
                                "out_point": { "tx_hash": tx_a, "index": "0x0" },
                                "output": { "capacity": "0x2540be400", "lock": lock_json, "type": null },
                                "output_data": "0x"
                            }
                        ],
                        "last_cursor": "0xcursor1"
                    }
                })
            } else {
                assert_eq!(params[3].as_str(), Some("0xcursor1"));
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": {
                        "objects": [
                            {
                                "out_point": { "tx_hash": tx_a_upper, "index": "0x0" },
                                "output": { "capacity": "0x2540be400", "lock": lock_json, "type": null },
                                "output_data": "0x"
                            },
                            {
                                "out_point": { "tx_hash": tx_b, "index": "0x1" },
                                "output": { "capacity": "0x3b9aca00", "lock": lock_json, "type": {"code_hash":"0x01","hash_type":"type","args":"0x"} },
                                "output_data": "0xdeadbeef"
                            }
                        ],
                        "last_cursor": "0xcursor1"
                    }
                })
            }
        });
        let client = CkbRpcClient::new(&url).unwrap();
        let cells = client.get_cells_by_lock(&sample_rpc_lock()).unwrap();
        assert_eq!(cells.len(), 2);
        assert_eq!(cells[0].capacity_shannons, 10_000_000_000);
        assert!(!cells[0].type_script_present);
        assert_eq!(cells[1].index, 1);
        assert!(cells[1].type_script_present);
        assert_eq!(cells[1].output_data, vec![0xde, 0xad, 0xbe, 0xef]);
        handle.join().unwrap();
    }

    #[test]
    fn get_live_cell_uncached_and_verify_cell_dep_live() {
        let tx_h = format!("0x{}", "44".repeat(32));
        let (url, handle) = spawn_rpc_mock(3, move |idx, method, params| {
            assert_eq!(method, "get_live_cell");
            match idx {
                0 => {
                    assert_eq!(params[1], Value::Bool(true));
                    json!({
                        "jsonrpc": "2.0", "id": 1,
                        "result": {
                            "status": "live",
                            "cell": {
                                "output": {
                                    "capacity": "0x174876e800",
                                    "lock": {
                                        "code_hash": format!("0x{}", "AA".repeat(32)),
                                        "hash_type": "data2",
                                        "args": format!("0x{}", "BB".repeat(32)),
                                    },
                                    "type": null
                                },
                                "data": { "content": "0x0102" }
                            }
                        }
                    })
                }
                1 => {
                    assert_eq!(params[1], Value::Bool(false));
                    json!({"jsonrpc":"2.0","id":1,"result":{"status":"live"}})
                }
                _ => json!({"jsonrpc":"2.0","id":1,"result":{"status":"unknown"}}),
            }
        });
        let client = CkbRpcClient::new(&url).unwrap();
        let cell = client.get_live_cell_uncached(&tx_h, 2).unwrap();
        assert_eq!(cell.capacity_shannons, 100_000_000_000);
        assert_eq!(cell.output_data, vec![0x01, 0x02]);
        assert_eq!(cell.lock.code_hash, format!("0x{}", "aa".repeat(32)));
        assert!(client.verify_cell_dep_live(&tx_h, 0).is_ok());
        assert!(client.verify_cell_dep_live(&tx_h, 1).is_err());
        handle.join().unwrap();
    }

    #[test]
    fn get_fee_policy_handles_stats_and_method_not_found_fallback() {
        // Case 1: get_fee_rate_statics succeeds
        let (url1, h1) = spawn_rpc_mock(2, |idx, method, _| {
            if idx == 0 {
                assert_eq!(method, "tx_pool_info");
                json!({"jsonrpc":"2.0","id":1,"result":{"min_fee_rate":"0x5dc","min_rbf_rate":"0x7d0"}})
            } else {
                assert_eq!(method, "get_fee_rate_statics");
                json!({"jsonrpc":"2.0","id":1,"result":{"mean":"0xbb8","median":"0xfa0"}})
            }
        });
        let p1 = CkbRpcClient::new(&url1).unwrap().get_fee_policy().unwrap();
        assert_eq!(p1.min_fee_rate_sh_per_kb, 1500);
        assert_eq!(p1.min_rbf_rate_sh_per_kb, 2000);
        assert_eq!(p1.low_sh_per_kb, 1500);
        assert_eq!(p1.normal_sh_per_kb, 4000); // max(1500*2=3000, max(4000, 2000))
        assert_eq!(p1.high_sh_per_kb, 8000); // max(1500*5=7500, max(4000*2=8000, 5000))
        assert_eq!(p1.source, "tx_pool_info+stats");
        h1.join().unwrap();

        // Case 2: both stats methods return -32601 -> falls back cleanly to tx_pool_info
        let (url2, h2) = spawn_rpc_mock(3, |idx, method, _| match idx {
            0 => {
                assert_eq!(method, "tx_pool_info");
                json!({"jsonrpc":"2.0","id":1,"result":{"min_fee_rate":"0x1f4","min_rbf_rate":"0x3e8"}})
            }
            1 => {
                assert_eq!(method, "get_fee_rate_statics");
                json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}})
            }
            _ => {
                assert_eq!(method, "get_fee_rate_statistics");
                json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}})
            }
        });
        let p2 = CkbRpcClient::new(&url2).unwrap().get_fee_policy().unwrap();
        assert_eq!(p2.min_fee_rate_sh_per_kb, 1000); // floor 1000
        assert_eq!(p2.low_sh_per_kb, 1100);
        assert_eq!(p2.normal_sh_per_kb, 2000);
        assert_eq!(p2.high_sh_per_kb, 5000);
        assert_eq!(p2.source, "tx_pool_info");
        h2.join().unwrap();
    }

    #[test]
    fn precheck_signed_transaction_enforces_cycles_and_pool_accept() {
        let tx = sample_minimal_tx();

        // 1. Both succeed
        let (url1, h1) = spawn_rpc_mock(2, |idx, method, _| {
            if idx == 0 {
                assert_eq!(method, "estimate_cycles");
                json!({"jsonrpc":"2.0","id":1,"result":{"cycles":"0x1a2b"}})
            } else {
                assert_eq!(method, "test_tx_pool_accept");
                json!({"jsonrpc":"2.0","id":1,"result":{"cycles":"0x1a2b","fee":"0x500"}})
            }
        });
        assert_eq!(
            CkbRpcClient::new(&url1)
                .unwrap()
                .precheck_signed_transaction(&tx)
                .unwrap(),
            0x1a2b
        );
        h1.join().unwrap();

        // 2. estimate_cycles script error fails closed
        let (url2, h2) = spawn_rpc_mock(1, |_, method, _| {
            assert_eq!(method, "estimate_cycles");
            json!({"jsonrpc":"2.0","id":1,"error":{"code":-302,"message":"Script error 13"}})
        });
        assert!(
            CkbRpcClient::new(&url2)
                .unwrap()
                .precheck_signed_transaction(&tx)
                .is_err()
        );
        h2.join().unwrap();

        // 3. test_tx_pool_accept MinFeeRate rejection fails closed
        let (url3, h3) = spawn_rpc_mock(2, |idx, method, _| {
            if idx == 0 {
                assert_eq!(method, "estimate_cycles");
                json!({"jsonrpc":"2.0","id":1,"result":{"cycles":"0x100"}})
            } else {
                assert_eq!(method, "test_tx_pool_accept");
                json!({"jsonrpc":"2.0","id":1,"error":{"code":-1106,"message":"PoolRejectedTransactionByMinFeeRate"}})
            }
        });
        let err = CkbRpcClient::new(&url3)
            .unwrap()
            .precheck_signed_transaction(&tx)
            .unwrap_err();
        assert!(err.contains("MinFeeRate"));
        h3.join().unwrap();

        // 4. test_tx_pool_accept -32601 fallback accepts cycles when estimate_cycles succeeded
        let (url4, h4) = spawn_rpc_mock(2, |idx, method, _| {
            if idx == 0 {
                assert_eq!(method, "estimate_cycles");
                json!({"jsonrpc":"2.0","id":1,"result":{"cycles":"0x999"}})
            } else {
                assert_eq!(method, "test_tx_pool_accept");
                json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}})
            }
        });
        assert_eq!(
            CkbRpcClient::new(&url4)
                .unwrap()
                .precheck_signed_transaction(&tx)
                .unwrap(),
            0x999
        );
        h4.join().unwrap();
    }
}
