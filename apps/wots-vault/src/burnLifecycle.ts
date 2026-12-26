import type { BurnLifecycle, BurnRecord, TxOnChainStatus } from "./types";

/**
 * Pure client-side mirror of Rust `BurnLifecycle` helpers. UI uses these ONLY for
 * rendering/visibility; Rust backend independently re-verifies uncached node RPC
 * (`committed` + >= 6 confirmations) before generating or confirming BURN sync.
 */
export function getBurnLifecycle(
  record: Pick<BurnRecord, "lifecycle" | "broadcastCompleted">,
): BurnLifecycle {
  if (record.lifecycle) return record.lifecycle;
  // Legacy `broadcastCompleted: true` was ambiguous (often pending timeout), so never
  // migrate it straight to confirmed_on_chain.
  return record.broadcastCompleted === false ? "signed_frozen" : "rpc_accepted_pending";
}

export function isBurnConfirmedOnChain(
  record: Pick<BurnRecord, "lifecycle" | "broadcastCompleted">,
): boolean {
  const lc = getBurnLifecycle(record);
  return lc === "confirmed_on_chain" || lc === "guard_burn_archived";
}

export function canSyncBurnToGuard(
  record: Pick<BurnRecord, "lifecycle" | "broadcastCompleted" | "burnSyncedToGuard">,
): boolean {
  return getBurnLifecycle(record) === "confirmed_on_chain" && !record.burnSyncedToGuard;
}

export function canRetryFrozenBurn(
  record: Pick<BurnRecord, "lifecycle" | "broadcastCompleted">,
): boolean {
  const lc = getBurnLifecycle(record);
  return lc === "signed_frozen" || lc === "rpc_accepted_pending";
}

export function uiTxStatusForBurn(record: BurnRecord): TxOnChainStatus {
  const obs = record.lastObservedStatus;
  if (obs === "pending" || obs === "proposed") return obs;
  if (obs === "committed") return "committed";
  if (obs === "rejected") return "rejected";
  if (obs === "dropped") return "dropped";
  if (obs === "unknown" || obs === "rpc_error") return "unknown";
  return isBurnConfirmedOnChain(record) ? "committed" : "pending";
}

/** Human-readable, non-misleading state summary (never calls pending "confirmed"). */
export function describeBurnLifecycle(record: BurnRecord): string {
  const lc = getBurnLifecycle(record);
  const obs = record.lastObservedStatus;
  if (lc === "guard_burn_archived") return "guard_burn_archived (confirmed & archived)";
  if (lc === "confirmed_on_chain") {
    return `confirmed_on_chain (${record.confirmations ?? 6}+ confirmations)`;
  }
  if (lc === "rpc_accepted_pending") {
    if (obs === "dropped" || obs === "unknown") {
      return `rpc_accepted_pending (${obs}: not in node mempool — retry frozen tx)`;
    }
    if (obs === "rpc_error") return "rpc_accepted_pending (RPC error — unconfirmed)";
    if (obs === "rejected") return "rpc_accepted_pending (rejected — unconfirmed)";
    return `rpc_accepted_pending (${obs ?? "pending / unconfirmed"})`;
  }
  return obs ? `signed_frozen (${obs})` : "signed_frozen (not broadcast / unconfirmed)";
}
