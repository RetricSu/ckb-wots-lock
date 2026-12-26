#!/usr/bin/env node
/**
 * Unit + fault-injection tests for broadcast lifecycle, uncached tx status,
 * exact frozen-transaction Retry/HEX fallback, and the BURN 0x08 phone gate.
 */
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (err) {
      if (specifier.startsWith(".") && !specifier.endsWith(".ts")) {
        return nextResolve(`${specifier}.ts`, context);
      }
      throw err;
    }
  },
});

const { ccc } = await import("@ckb-ccc/core");
const {
  buildSignedAllTxBytesHex,
  broadcastFrozenSignedTxHex,
  getTxStatus,
  resolveFrozenSignedTxHex,
  waitForTxCommitted,
} = await import("../src/ckb.ts");
const {
  canRetryFrozenBurn,
  canSyncBurnToGuard,
  getBurnLifecycle,
  isBurnConfirmedOnChain,
} = await import("../src/burnLifecycle.ts");
const proto = await import("../src/mobileGuardProtocol.ts");

const HASH = `0x${"ab".repeat(32)}`;

test("getTxStatus never reads CCC cached 'sent' status", async () => {
  let cachedCalls = 0;
  let noCacheCalls = 0;
  const client = {
    async getTransaction() {
      cachedCalls++;
      return { status: "sent" }; // CCC optimistic memory cache entry
    },
    async getTransactionNoCache() {
      noCacheCalls++;
      return undefined; // node mempool no longer has the tx (dropped/evicted)
    },
  };
  const st = await getTxStatus(client, HASH);
  assert.equal(st, "unknown");
  assert.equal(cachedCalls, 0);
  assert.equal(noCacheCalls, 1);

  client.getTransactionNoCache = async () => ({ status: "pending" });
  assert.equal(await getTxStatus(client, HASH), "pending");
});

test("waitForTxCommitted fault injection: pending timeout, dropped/unknown, RPC error, rejected", async () => {
  const clientFor = (fn) => ({ getTransactionNoCache: fn });
  assert.equal(await waitForTxCommitted(clientFor(async () => ({ status: "pending" })), HASH, 30), "pending");
  assert.equal(await waitForTxCommitted(clientFor(async () => undefined), HASH, 30), "unknown");
  assert.equal(await waitForTxCommitted(clientFor(async () => { throw new Error("RPC down"); }), HASH, 30), "unknown");
  assert.equal(await waitForTxCommitted(clientFor(async () => ({ status: "rejected", reason: "fee" })), HASH, 30), "rejected");
  assert.equal(await waitForTxCommitted(clientFor(async () => ({ status: "committed" })), HASH, 30), "committed");
});

function sampleBurnRecord(extra = {}) {
  return {
    index: 0,
    messageDigestHex: `0x${"11".repeat(32)}`,
    txHash: HASH,
    destination: "ckt1dest",
    cycles: null,
    witnessBytes: 292,
    signedAtUnix: 1700000000,
    variant: "wots-c",
    sighashMode: "all",
    witnessLockHex: `0x${"cd".repeat(292)}`,
    ctr: 1,
    bumpCount: 0,
    lastFeeShannons: 1200,
    partialInputs: [],
    partialOutputShannons: null,
    burnSyncedToGuard: false,
    lifecycle: "signed_frozen",
    broadcastCompleted: false,
    ...extra,
  };
}

test("exact Retry re-sends identical frozen bytes and never re-signs", async () => {
  const tx = ccc.Transaction.from({
    inputs: [{ previousOutput: { txHash: `0x${"22".repeat(32)}`, index: 0 } }],
    outputs: [{ lock: ccc.Script.from({ codeHash: `0x${"33".repeat(32)}`, hashType: "type", args: "0x01" }), capacity: 1000n }],
    outputsData: ["0x"],
    witnesses: ["0x"],
  });
  const unsignedHex = ccc.hexFrom(tx.toBytes());
  const witnessLock = `0x${"cd".repeat(292)}`;
  const expectedSignedHex = buildSignedAllTxBytesHex(unsignedHex, witnessLock);
  const burn = sampleBurnRecord({ preparedTxJson: JSON.stringify({ unsignedTxBytesHex: unsignedHex }) });
  assert.equal(resolveFrozenSignedTxHex(burn), expectedSignedHex);

  // Legacy reconstruction matches stored signedTxBytesHex and sends exact bytes via sendTransactionNoCache.
  let sentHex = null;
  let cacheSendCalls = 0;
  const client = {
    async estimateCycles() { throw new Error("estimate unavailable"); },
    async sendTransaction() { cacheSendCalls++; throw new Error("must not use cached send"); },
    async sendTransactionNoCache(t) { sentHex = ccc.hexFrom(t.toBytes()); return HASH; },
    async getTransactionNoCache() { return { status: "pending" }; },
  };
  const res = await broadcastFrozenSignedTxHex(client, resolveFrozenSignedTxHex(burn), true, 25);
  assert.equal(sentHex, expectedSignedHex);
  assert.equal(res.txHash, HASH);
  assert.equal(res.status, "pending");
  assert.equal(cacheSendCalls, 0);

  // Fault injection: RPC send fails -> rejects (caller records rpc_error and retains materials).
  await assert.rejects(
    broadcastFrozenSignedTxHex({ ...client, sendTransactionNoCache: async () => { throw new Error("injected RPC send failure"); } }, expectedSignedHex, false),
    /injected RPC send failure/,
  );
  assert.equal(resolveFrozenSignedTxHex({ ...burn, signedTxBytesHex: expectedSignedHex }), expectedSignedHex);
});

test("BurnLifecycle helpers never treat legacy broadcastCompleted=true as confirmed", () => {
  const legacyTrue = sampleBurnRecord({ lifecycle: undefined, broadcastCompleted: true });
  assert.equal(getBurnLifecycle(legacyTrue), "rpc_accepted_pending");
  assert.equal(isBurnConfirmedOnChain(legacyTrue), false);
  assert.equal(canRetryFrozenBurn(legacyTrue), true);
  assert.equal(canSyncBurnToGuard(legacyTrue), false);

  for (const lastObservedStatus of ["pending", "unknown", "dropped", "rejected", "rpc_error"]) {
    const b = sampleBurnRecord({ lifecycle: "rpc_accepted_pending", lastObservedStatus, broadcastCompleted: false });
    assert.equal(canRetryFrozenBurn(b), true);
    assert.equal(canSyncBurnToGuard(b), false);
  }
  const confirmed = sampleBurnRecord({ lifecycle: "confirmed_on_chain", broadcastCompleted: true, confirmations: 6 });
  assert.equal(isBurnConfirmedOnChain(confirmed), true);
  assert.equal(canSyncBurnToGuard(confirmed), true);
  assert.equal(canRetryFrozenBurn(confirmed), false);
  const archived = sampleBurnRecord({ lifecycle: "guard_burn_archived", broadcastCompleted: true, burnSyncedToGuard: true });
  assert.equal(canSyncBurnToGuard(archived), false);
  assert.equal(canRetryFrozenBurn(archived), false);
});

test("BURN 0x08 flag is HMAC-bound and phone gate rejects legacy/v1 receipts", async () => {
  const secret = `0x${"44".repeat(32)}`;
  const base = {
    v: proto.GUARD_PROTOCOL_VERSION,
    deviceId: "dev_00112233445566778899aabbccddeeff",
    rev: 5,
    variant: "wots-c",
    index: 0,
    lockArgsHex: `0x${"55".repeat(32)}`,
    createdAtUnix: 1700000000,
    tombstoneNonceB64: "8PHy8/T19vf4+fr7",
    tombstoneCipherB64: "AAMGCQwPEhUYGx4hJCcqLTAzNjk8",
    confirmedOnChain: true,
    burnRecord: sampleBurnRecord({ lifecycle: "confirmed_on_chain", broadcastCompleted: true }),
    authTagHex: "",
  };
  base.authTagHex = await proto.computeQrAuthTagHex(secret, proto.buildBurnQrAuthMessage(base));
  const parsed = await proto.parseGuardUri(proto.encodeGuardUri("burn", base));
  assert.equal(parsed.payload.confirmedOnChain, true);
  assert.equal(proto.isBurnReceiptConfirmedOnChain(parsed.payload), true);
  assert.equal(await proto.verifyQrAuthTagHex(secret, proto.buildBurnQrAuthMessage(parsed.payload), parsed.payload.authTagHex), true);

  const legacy = { ...base, confirmedOnChain: false, burnRecord: { ...base.burnRecord, lifecycle: "rpc_accepted_pending" }, authTagHex: "" };
  legacy.authTagHex = await proto.computeQrAuthTagHex(secret, proto.buildBurnQrAuthMessage(legacy));
  const legacyParsed = await proto.parseGuardUri(proto.encodeGuardUri("burn", legacy));
  assert.equal(legacyParsed.payload.burnRecord.broadcastCompleted, true);
  assert.equal(await proto.verifyQrAuthTagHex(secret, proto.buildBurnQrAuthMessage(legacyParsed.payload), legacyParsed.payload.authTagHex), true);
  assert.equal(proto.isBurnReceiptConfirmedOnChain(legacyParsed.payload), false);
  assert.equal(proto.isBurnReceiptConfirmedOnChain({ v: 1, burnRecord: { broadcastCompleted: true } }), false);
});
