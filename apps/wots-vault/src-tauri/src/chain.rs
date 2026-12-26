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
use serde_json::{Value, json};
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

    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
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
            .map_err(|e| format!("CKB RPC {method} transport error: {e}"))?;
        let value: Value = resp
            .into_json()
            .map_err(|e| format!("CKB RPC {method} invalid JSON: {e}"))?;
        if let Some(err) = value.get("error").filter(|v| !v.is_null()) {
            return Err(format!("CKB RPC {method} error: {err}"));
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| format!("CKB RPC {method} response missing result"))
    }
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
}
