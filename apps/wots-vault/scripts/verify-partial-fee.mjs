import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(__dirname, "..");
const tmpDir = fs.mkdtempSync(path.join(appRoot, ".partial-fee-test-"));

after(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

// Bundle pure TS modules to CJS with the esbuild binary already present in pnpm's store (vite dependency).
const pnpmDir = path.join(appRoot, "node_modules", ".pnpm");
const esbuildPkgDir = fs
  .readdirSync(pnpmDir)
  .find((entry) => /^esbuild@\d/.test(entry));
if (!esbuildPkgDir) throw new Error("esbuild package not found in node_modules/.pnpm");
const esbuildBin = path.join(
  pnpmDir,
  esbuildPkgDir,
  "node_modules",
  "esbuild",
  "bin",
  "esbuild",
);
execFileSync(
  esbuildBin,
  [
    "src/ckb.ts",
    "src/rfc446.ts",
    "--bundle",
    "--platform=node",
    "--format=cjs",
    "--external:@ckb-ccc/core",
    "--external:@ckb-ccc/core/*",
    `--outdir=${tmpDir}`,
  ],
  { cwd: appRoot, stdio: "inherit" },
);
fs.writeFileSync(path.join(tmpDir, "package.json"), JSON.stringify({ type: "commonjs" }));

const require = createRequire(import.meta.url);
const ckbMod = require(path.join(tmpDir, "ckb.js"));
const rfcMod = require(path.join(tmpDir, "rfc446.js"));
const { ccc } = require("@ckb-ccc/core");

const baseClient = new ccc.ClientPublicTestnet({ url: "http://127.0.0.1:9" });
const SPONSOR_PRIVKEY = "0x" + "11".repeat(32);
const SPONSOR_SIGNER = new ccc.SignerCkbPrivateKey(baseClient, SPONSOR_PRIVKEY);
const SPONSOR_LOCK = (await SPONSOR_SIGNER.getAddressObjSecp256k1()).script;

let counter = 1;
function nextHash() {
  const hex = (counter++).toString(16).padStart(64, "0");
  return `0x${hex}`;
}

function makeCell(capShannons, lockScript, txHash = nextHash(), index = 0) {
  // Direct constructor avoids Cell.from() auto-clamping capacity to occupiedSize*1e8 in tiny-UTXO fixtures.
  return new ccc.Cell(
    ccc.OutPoint.from({ txHash, index }),
    ccc.CellOutput.from({ capacity: capShannons, lock: lockScript }),
    "0x",
  );
}

function partialInputsFromCells(cells) {
  return cells.map((c) => ({
    txHash: c.outPoint.txHash,
    index: Number(c.outPoint.index),
    capacityShannons: c.cellOutput.capacity.toString(),
    outputDataHex: c.outputData,
  }));
}

/**
 * Offline mock client supporting real CCC secp256k1 signing locally while recording
 * whether any cached cell/status API was called.
 */
function createMockClient({
  sponsorCells = [],
  extraCells = [],
  cachedCells = [],
  originStatuses = {},
  liveOverrides = {},
  conflictTxs = {},
  poolInfo = { min_fee_rate: "0x3e8", min_rbf_rate: "0x5dc" },
  sendDryError = null,
  sendError = null,
} = {}) {
  const allCells = new Map();
  const registerCell = (cell) => {
    allCells.set(`${cell.outPoint.txHash.toLowerCase()}:${Number(cell.outPoint.index)}`, cell);
  };
  [...sponsorCells, ...extraCells].forEach(registerCell);

  const calls = { cachedFind: 0, cachedGetTx: 0, noCacheFind: 0, sendNoCache: 0, dry: 0 };

  const mock = Object.create(baseClient);
  mock.buildSender = (method) => {
    if (method === "tx_pool_info") {
      return async (...params) => {
        assert.equal(params.length, 0, "tx_pool_info RPC must be invoked with zero arguments");
        return poolInfo;
      };
    }
    throw new Error(`Unexpected buildSender RPC in unit test: ${method}`);
  };
  mock.findCellsPagedNoCache = async (_key, _order, limit, cursor) => {
    calls.noCacheFind++;
    const offset = cursor ? Number(cursor) : 0;
    const slice = sponsorCells.slice(offset, offset + Number(limit));
    return { cells: slice, lastCursor: String(offset + slice.length) };
  };
  // Cached-path APIs must never be used by sponsor selection or fee estimation.
  mock.findCellsByLock = async function* () {
    calls.cachedFind++;
    for (const cell of cachedCells) yield cell;
  };
  mock.findCells = async function* () {
    calls.cachedFind++;
    for (const cell of cachedCells) yield cell;
  };
  mock.getTransaction = async () => {
    calls.cachedGetTx++;
    throw new Error("Cached getTransaction must not be called");
  };
  mock.getTransactionNoCache = async (txHash) => {
    const h = String(txHash).toLowerCase();
    if (h in originStatuses) {
      const entry = originStatuses[h];
      if (entry instanceof Error) throw entry;
      if (entry === undefined || entry === null) return undefined;
      if (typeof entry === "string") {
        return { transaction: ccc.Transaction.from({ outputs: [] }), status: entry };
      }
      return entry;
    }
    if (conflictTxs[h]) return conflictTxs[h];
    // Default mock behavior: chain-indexed cells come from a committed funding tx.
    for (const cell of allCells.values()) {
      if (cell.outPoint.txHash.toLowerCase() === h) {
        return {
          status: "committed",
          transaction: ccc.Transaction.from({
            outputs: [{ lock: cell.cellOutput.lock, capacity: cell.cellOutput.capacity }],
          }),
        };
      }
    }
    return undefined;
  };
  mock.getCellLiveNoCache = async (outPoint, _withData, includeTxPool) => {
    const key = `${String(outPoint.txHash).toLowerCase()}:${Number(outPoint.index)}`;
    if (key in liveOverrides) {
      const v = liveOverrides[key];
      if (typeof v === "function") return v(includeTxPool);
      return v === false ? undefined : v;
    }
    return allCells.get(key);
  };
  mock.getCell = async (outPoint) => {
    const key = `${String(outPoint.txHash).toLowerCase()}:${Number(outPoint.index)}`;
    return allCells.get(key);
  };
  mock.estimateCycles = async () => 12_345_678;
  mock.sendTransactionDry = async () => {
    calls.dry++;
    if (sendDryError) throw sendDryError;
    return 12_345_678;
  };
  mock.sendTransactionNoCache = async () => {
    calls.sendNoCache++;
    if (sendError) throw sendError;
    return `0x${"ef".repeat(32)}`;
  };
  mock.sendTransaction = async () => {
    throw new Error("Cached sendTransaction must not be used");
  };
  return { mock, calls };
}

function makeVaultCells(count) {
  const wotsLock = ccc.Script.from({
    codeHash: `0x${"ab".repeat(32)}`,
    hashType: "type",
    args: `0x${"cd".repeat(32)}`,
  });
  const cells = Array.from({ length: count }, () => makeCell(100n * 100_000_000n, wotsLock));
  return cells;
}

function makeDeployment(variant) {
  return {
    network: "devnet",
    variant,
    rpcUrl: "http://127.0.0.1:9",
    codeHash: `0x${"11".repeat(32)}`,
    hashType: "type",
    depTxHash: nextHash(),
    depIndex: 0,
    depType: "code",
  };
}

function makeDest() {
  const script = ccc.Script.from({
    codeHash: `0x${"9b".repeat(32)}`,
    hashType: "type",
    args: `0x${"77".repeat(20)}`,
  });
  const address = ccc.Address.from({ prefix: "ckt", script }).toString();
  return { script, address };
}

function baseRequest(partialCells, variant, sponsorKey = SPONSOR_PRIVKEY) {
  const dest = makeDest();
  const bodyBytes = variant === "wots-c" ? 292 : 2176;
  const totalVaultCap = partialCells.reduce((s, c) => s + c.cellOutput.capacity, 0n);
  return {
    request: {
      deployment: makeDeployment(variant),
      partialInputs: partialInputsFromCells(partialCells),
      destinationAddress: dest.address,
      outputShannons: totalVaultCap,
      frozenWitnessLockHex: `0x01${"ab".repeat(bodyBytes)}`,
      sponsorPrivKeyHex: sponsorKey,
    },
    destScript: dest.script,
  };
}

const keyOf = (outPoint) => `${outPoint.txHash.toLowerCase()}:${Number(outPoint.index)}`;

test("v1 Partial 默认费率计算手续费 >= 1000 sh/KB 且高于旧的 2000 sh 固定值", async () => {
  const vaultCells = makeVaultCells(1);
  const sponsorCells = [makeCell(500n * 100_000_000n, SPONSOR_LOCK)];
  const { mock } = createMockClient({ sponsorCells });
  const { request, destScript } = baseRequest(vaultCells, "wots-plus");
  const plan = await ckbMod.planSponsoredPartialTx(mock, request);

  assert.ok(plan.feeShannons > 2_000n, `fee ${plan.feeShannons} should exceed 2000 sh`);
  assert.ok(plan.sizeBytes > 2_000, `v1 size should exceed 2000 B, got ${plan.sizeBytes}`);
  assert.ok(plan.feeShannons >= (BigInt(plan.sizeBytes) * 1_000n + 999n) / 1_000n);
  assert.ok(plan.effectiveFeeRateShannonsPerKb >= 1_000n);
  assert.equal(plan.tx.outputs[0].capacity, request.outputShannons);
  ckbMod.assertFrozenPartialInvariants(plan.tx, {
    partialInputs: request.partialInputs,
    destinationScript: destScript,
    outputShannons: request.outputShannons,
    frozenWitnessLockHex: request.frozenWitnessLockHex,
    sponsorInputCount: plan.sponsorCells.length,
  });
});

test("默认费率拒绝低于 1000 sh/KB 的用户输入", async () => {
  const vaultCells = makeVaultCells(1);
  const sponsorCells = [makeCell(200n * 100_000_000n, SPONSOR_LOCK)];
  const { mock } = createMockClient({ sponsorCells });
  const { request } = baseRequest(vaultCells, "wots-c");
  await assert.rejects(
    ckbMod.planSponsoredPartialTx(mock, { ...request, fee: { feeRateShannonsPerKb: 999n } }),
    /at least 1,000 shannons\/KB/,
  );
});

test("30 输入 v2 Partial 覆盖多输入且默认费用 >= 1,000 sh/KB", async () => {
  const vaultCells = makeVaultCells(30);
  const sponsorCells = [makeCell(300n * 100_000_000n, SPONSOR_LOCK)];
  const { mock } = createMockClient({ sponsorCells });
  const { request, destScript } = baseRequest(vaultCells, "wots-c");
  const plan = await ckbMod.planSponsoredPartialTx(mock, request);
  assert.equal(plan.tx.inputs.length, 31);
  assert.ok(plan.sizeBytes > 2_000, `30-input v2 should exceed 2,000 B, got ${plan.sizeBytes}`);
  assert.ok(plan.feeShannons >= (BigInt(plan.sizeBytes) * 1_000n + 999n) / 1_000n);
  assert.ok(plan.effectiveFeeRateShannonsPerKb >= 1_000n);

  const highRate = await ckbMod.planSponsoredPartialTx(mock, {
    ...request,
    fee: { feeRateShannonsPerKb: 2_500n },
  });
  assert.ok(highRate.feeShannons >= (BigInt(highRate.sizeBytes) * 2_500n) / 1_000n);
  ckbMod.assertFrozenPartialInvariants(plan.tx, {
    partialInputs: request.partialInputs,
    destinationScript: destScript,
    outputShannons: request.outputShannons,
    frozenWitnessLockHex: request.frozenWitnessLockHex,
    sponsorInputCount: 1,
  });
});

test("多个小 Sponsor UTXO 总额足够时自动合并多输入且可正常签名", async () => {
  const vaultCells = makeVaultCells(1);
  // 5 × 20 CKB = 100 CKB; at least 4 inputs needed to leave >= 61 CKB change + fee.
  const smallSponsorCells = Array.from({ length: 5 }, () =>
    makeCell(20n * 100_000_000n, SPONSOR_LOCK),
  );
  const { mock } = createMockClient({ sponsorCells: smallSponsorCells, extraCells: vaultCells });
  const { request } = baseRequest(vaultCells, "wots-c");

  const res = await ckbMod.broadcastSponsoredPartialTx(mock, request);
  assert.ok(res.sponsorInputCount >= 4, `expected merged inputs, got ${res.sponsorInputCount}`);
  assert.ok(res.feeShannons > 0n);
  assert.ok(res.feeRateShannonsPerKb >= 1_000n);
  assert.ok(res.txHash.startsWith("0x"));
});

test("多 Sponsor 输入合并后 Partial 签名摘要与 Output[0] 完全不变", async () => {
  const vaultCells = makeVaultCells(2);
  const dep = makeDeployment("wots-c");
  const dest = makeDest();
  const prepared = await ckbMod.prepareSweepTx(baseClient, dep, vaultCells, dest.address, "partial");

  // 20+22+23 = 65 CKB: any 2 inputs sum <= 45 CKB (< 61 CKB change), all 3 required.
  const sponsorCells = [20, 22, 23].map((ckb) => makeCell(BigInt(ckb) * 100_000_000n, SPONSOR_LOCK));
  const { mock } = createMockClient({ sponsorCells });
  const witnessLock = `0x01${"ab".repeat(292)}`;
  const plan = await ckbMod.planSponsoredPartialTx(mock, {
    deployment: dep,
    partialInputs: prepared.partialInputs,
    destinationAddress: dest.address,
    outputShannons: prepared.outputShannons,
    frozenWitnessLockHex: witnessLock,
    sponsorPrivKeyHex: SPONSOR_PRIVKEY,
  });

  const inputCells = vaultCells.map((c) => ({ cellOutput: c.cellOutput, outputData: c.outputData }));
  const groupIndices = vaultCells.map((_, i) => i);
  const digestAfter = await rfcMod.computeCkbTxPartialMessage(plan.tx, inputCells, groupIndices);
  assert.equal(digestAfter, prepared.messageDigestHex);
  assert.equal(plan.sponsorCells.length, 3);
  assert.equal(plan.tx.outputs[0].capacity, prepared.outputShannons);
});

test("txA 未确认找零与 unknown/pending 来源输出被排除，绝不读取缓存选币", async () => {
  const vaultCells = makeVaultCells(1);

  const txAHash = nextHash();
  const txAChange = makeCell(400n * 100_000_000n, SPONSOR_LOCK, txAHash, 1);
  const unconfirmedOther = makeCell(300n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);
  const unknownOrigin = makeCell(250n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);
  const spentInPool = makeCell(200n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);
  const safeCell = makeCell(120n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);

  const originStatuses = {
    [txAHash.toLowerCase()]: "pending",
    [unconfirmedOther.outPoint.txHash.toLowerCase()]: "proposed",
    [unknownOrigin.outPoint.txHash.toLowerCase()]: undefined,
  };
  const liveOverrides = { [keyOf(spentInPool.outPoint)]: false };

  const chainCells = [txAChange, unconfirmedOther, unknownOrigin, spentInPool, safeCell];
  const { mock, calls } = createMockClient({
    sponsorCells: chainCells,
    cachedCells: [txAChange],
    originStatuses,
    liveOverrides,
  });

  const { request } = baseRequest(vaultCells, "wots-c");
  // Do NOT exclude txAHash by hash here: exclusion must come from uncached RPC status alone.
  const plan = await ckbMod.planSponsoredPartialTx(mock, { ...request, fee: {} });

  assert.deepEqual(plan.sponsorCells.map((c) => c.outPoint.txHash), [safeCell.outPoint.txHash]);
  assert.ok(!plan.tx.inputs.some((inp) => inp.previousOutput.txHash === txAHash));
  assert.equal(plan.selection.excludedUnconfirmedOrigin, 2);
  assert.equal(plan.selection.excludedUnknownOrigin, 1);
  assert.equal(plan.selection.excludedSpentOrNotLive, 1);
  assert.equal(calls.cachedFind, 0);
  assert.equal(calls.cachedGetTx, 0);
  assert.ok(calls.noCacheFind > 0);
});

test("显式 excludeTxHashes 在 tx 状态异常时仍排除冲突族输出", async () => {
  const vaultCells = makeVaultCells(1);
  const familyTx = nextHash();
  const familyOut = makeCell(200n * 100_000_000n, SPONSOR_LOCK, familyTx, 0);
  const safe = makeCell(100n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);
  const { mock } = createMockClient({
    sponsorCells: [familyOut, safe],
    originStatuses: { [familyTx.toLowerCase()]: "committed" },
  });
  const { request } = baseRequest(vaultCells, "wots-c");
  const plan = await ckbMod.planSponsoredPartialTx(mock, {
    ...request,
    fee: { excludeTxHashes: [familyTx] },
  });
  assert.equal(plan.sponsorCells.length, 1);
  assert.equal(plan.sponsorCells[0].outPoint.txHash, safe.outPoint.txHash);
  assert.equal(plan.selection.excludedConflictFamily, 1);
});

test("RBF 最低替换费用与 min_rbf_rate 策略检查：费用不足清晰失败且不改价", async () => {
  const vaultCells = makeVaultCells(1);
  const txAHash = nextHash();

  // Build a realistic txA spending vaultCells[0] + one old sponsor input and paying 20,000 sh fee.
  const oldSponsorInput = makeCell(100n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);
  const totalIn = vaultCells[0].cellOutput.capacity + oldSponsorInput.cellOutput.capacity;
  const txATx = ccc.Transaction.from({
    inputs: [
      { previousOutput: vaultCells[0].outPoint },
      { previousOutput: oldSponsorInput.outPoint },
    ],
    outputs: [{ lock: SPONSOR_LOCK, capacity: totalIn - 20_000n }],
    outputsData: ["0x"],
    witnesses: ["0x", "0x"],
  });
  const txA = { transaction: txATx, status: "pending" };

  const bumpSponsorCell = makeCell(200n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);
  const originStatuses = {
    [txAHash.toLowerCase()]: txA,
  };
  const liveOverrides = {
    [keyOf(vaultCells[0].outPoint)]: vaultCells[0],
  };
  const mockArgs = {
    sponsorCells: [bumpSponsorCell],
    extraCells: [oldSponsorInput, vaultCells[0]],
    originStatuses,
    conflictTxs: { [txAHash.toLowerCase()]: txA },
    liveOverrides,
  };

  const { request } = baseRequest(vaultCells, "wots-c");

  // Probe the RBF minimum at a high valid target so we learn exact minRequiredFeeShannons.
  const probeMock = createMockClient(mockArgs);
  const probe = await ckbMod.planSponsoredPartialTx(probeMock.mock, {
    ...request,
    fee: { targetFeeShannons: 1_000_000n, replaceTxHash: txAHash },
  });
  assert.equal(probe.rbfMode, "replace-pending");
  assert.ok(probe.conflictFeeShannons >= 20_000n - 1n);
  const rbfRateFloor = (BigInt(probe.sizeBytes) * 1_500n) / 1_000n;
  assert.ok(probe.minRequiredFeeShannons >= probe.conflictFeeShannons + rbfRateFloor - 1n);

  await assert.rejects(
    ckbMod.planSponsoredPartialTx(createMockClient(mockArgs).mock, {
      ...request,
      fee: { targetFeeShannons: probe.minRequiredFeeShannons - 1n, replaceTxHash: txAHash },
    }),
    /Fee too low for node RBF policy/,
  );

  // Node rejects precheck: sendTransactionDry must surface clear error and never broadcast.
  const rejecting = createMockClient({
    ...mockArgs,
    sendDryError: new Error("PoolRejectedTransactionByMinFeeRate (-1104): min fee rate is 1000"),
  });
  await assert.rejects(
    ckbMod.broadcastSponsoredPartialTx(rejecting.mock, {
      ...request,
      fee: { targetFeeShannons: probe.minRequiredFeeShannons + 1_000n, replaceTxHash: txAHash },
    }),
    /precheck rejected|precheck failed/i,
  );
  assert.equal(rejecting.calls.sendNoCache, 0);

  // Also when a local target exceeds the txA-only lower bound, an authoritative node RBF reject
  // (e.g. higher descendant / unrelated conflict fees or Rule #5 limits) still blocks broadcast.
  const descendantReject = createMockClient({
    ...mockArgs,
    sendDryError: new Error('PoolRejectedTransactionByRBF: RBFRejected("conflict descendant fee not covered")'),
  });
  await assert.rejects(
    ckbMod.broadcastSponsoredPartialTx(descendantReject.mock, {
      ...request,
      fee: { targetFeeShannons: probe.minRequiredFeeShannons + 50_000n, replaceTxHash: txAHash },
    }),
    /precheck rejected|precheck failed/i,
  );
  assert.equal(descendantReject.calls.sendNoCache, 0);

  // sendTransaction rejection is also wrapped clearly.
  const sendReject = createMockClient({
    ...mockArgs,
    sendError: new Error('RBFRejected("Tx conflict with too many txs")'),
  });
  await assert.rejects(
    ckbMod.broadcastSponsoredPartialTx(sendReject.mock, {
      ...request,
      fee: { targetFeeShannons: probe.minRequiredFeeShannons + 1_000n, replaceTxHash: txAHash },
    }),
    /Node rejected Partial transaction broadcast: .*RBFRejected/,
  );
  assert.equal(sendReject.calls.sendNoCache, 1);
});

test("节点未开启 RBF (min_rbf_rate <= min_fee_rate) 时拒绝承诺替换", async () => {
  const vaultCells = makeVaultCells(1);
  const txAHash = nextHash();
  const txATx = ccc.Transaction.from({
    inputs: [{ previousOutput: vaultCells[0].outPoint }],
    outputs: [{ lock: vaultCells[0].cellOutput.lock, capacity: 1_000n }],
    outputsData: ["0x"],
  });
  const { mock } = createMockClient({
    sponsorCells: [makeCell(100n * 100_000_000n, SPONSOR_LOCK)],
    originStatuses: { [txAHash.toLowerCase()]: { transaction: txATx, status: "pending" } },
    poolInfo: { min_fee_rate: "0x3e8", min_rbf_rate: "0x3e8" },
  });
  const { request } = baseRequest(vaultCells, "wots-c");
  await assert.rejects(
    ckbMod.planSponsoredPartialTx(mock, {
      ...request,
      fee: { targetFeeShannons: 50_000n, replaceTxHash: txAHash },
    }),
    /Node RBF policy is disabled/,
  );
});

test("上一笔 txA 状态为 unknown/committed/RPC-异常 时明确分支处理", async () => {
  const vaultCells = makeVaultCells(1);
  const txAHash = nextHash();
  const sponsorCells = [makeCell(100n * 100_000_000n, SPONSOR_LOCK)];
  const { request } = baseRequest(vaultCells, "wots-c");

  // 1. unknown / undefined -> no-pool-conflict (never claims RBF replaced)
  const unknownMock = createMockClient({
    sponsorCells,
    extraCells: vaultCells,
    originStatuses: { [txAHash.toLowerCase()]: undefined },
  });
  const plan = await ckbMod.planSponsoredPartialTx(unknownMock.mock, {
    ...request,
    fee: { targetFeeShannons: 50_000n, replaceTxHash: txAHash },
  });
  assert.equal(plan.rbfMode, "no-pool-conflict");

  // 2. committed -> refuse RBF clearly
  const committedMock = createMockClient({
    sponsorCells,
    originStatuses: { [txAHash.toLowerCase()]: "committed" },
  });
  await assert.rejects(
    ckbMod.planSponsoredPartialTx(committedMock.mock, {
      ...request,
      fee: { targetFeeShannons: 50_000n, replaceTxHash: txAHash },
    }),
    /already committed on-chain/,
  );

  // 3. RPC error -> clear error, no cached fallback
  const rpcErrMock = createMockClient({
    sponsorCells,
    originStatuses: { [txAHash.toLowerCase()]: new Error("connection reset") },
  });
  await assert.rejects(
    ckbMod.planSponsoredPartialTx(rpcErrMock.mock, {
      ...request,
      fee: { targetFeeShannons: 50_000n, replaceTxHash: txAHash },
    }),
    /Previous tx status RPC failed without cache/,
  );
});

test("Sponsor 安全可用余额不足时清晰失败（多张小 UTXO 也不够 61 CKB 找零）", async () => {
  const vaultCells = makeVaultCells(1);
  const tiny = [makeCell(5n * 100_000_000n, SPONSOR_LOCK), makeCell(6n * 100_000_000n, SPONSOR_LOCK)];
  const { mock } = createMockClient({ sponsorCells: tiny, extraCells: vaultCells });
  const { request } = baseRequest(vaultCells, "wots-c");
  await assert.rejects(
    ckbMod.planSponsoredPartialTx(mock, request),
    /Sponsor has insufficient safe confirmed balance/,
  );
});

test("手动 targetFee 在 dust 无找零分支绝不改价：仅允许 surplus=0", async () => {
  const vaultCells = makeVaultCells(1);
  const exactCell = makeCell(61n * 100_000_000n, SPONSOR_LOCK);
  const { mock } = createMockClient({ sponsorCells: [exactCell], extraCells: vaultCells });
  const { request } = baseRequest(vaultCells, "wots-c");

  // Exact match (surplus = 0): no change output needed, fee equals target bit-for-bit.
  const exact = await ckbMod.planSponsoredPartialTx(mock, {
    ...request,
    fee: { targetFeeShannons: 6_100_000_000n },
  });
  assert.equal(exact.feeShannons, 6_100_000_000n);
  assert.equal(exact.tx.outputs.length, 1);

  // Positive dust surplus (5,000 sh <= 10,000) must NOT be folded into manual fee; fails clearly.
  await assert.rejects(
    ckbMod.planSponsoredPartialTx(mock, {
      ...request,
      fee: { targetFeeShannons: 6_099_995_000n },
    }),
    /Sponsor has insufficient safe confirmed balance/,
  );

  // Standard change path also charges exact manual fee.
  const big = createMockClient({
    sponsorCells: [makeCell(200n * 100_000_000n, SPONSOR_LOCK)],
    extraCells: vaultCells,
  });
  const standard = await ckbMod.planSponsoredPartialTx(big.mock, {
    ...request,
    fee: { targetFeeShannons: 5_000n },
  });
  assert.equal(standard.feeShannons, 5_000n);
  assert.equal(standard.tx.outputs.length, 2);

  await assert.rejects(
    ckbMod.planSponsoredPartialTx(mock, { ...request, fee: { targetFeeShannons: 0n } }),
    /Manual target fee must be positive/,
  );
});

test("批准报价变化断言：签名前费用不一致即中止，相等才放行", () => {
  ckbMod.assertApprovedPartialFeeUnchanged(2_750n, 2_750n);
  assert.throws(
    () => ckbMod.assertApprovedPartialFeeUnchanged(2_750n, 2_760n),
    /Approved Partial fee 2750 changed to 2760; re-review required before signing/,
  );
});

test("Sponsor 无缓存分页 cursor 翻页与跨页 outPoint 去重", async () => {
  const sponsorCells = Array.from({ length: 105 }, (_, i) =>
    makeCell(100n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0),
  );
  // Inject a duplicate of cell 0 at the end of page 2 (different position, same outPoint).
  const page2WithDup = [...sponsorCells, sponsorCells[0]];
  const { mock, calls } = createMockClient({ sponsorCells: page2WithDup });
  const baseLock = SPONSOR_LOCK;
  const res = await ckbMod.collectSafeSponsorCells(mock, baseLock);
  assert.equal(calls.noCacheFind, 2, `expected 2 uncached pages, got ${calls.noCacheFind}`);
  assert.equal(res.cells.length, 105, `expected deduped 105 cells, got ${res.cells.length}`);
  assert.equal(res.report.safeCellCount, 105);
});

test("txA 已确认输入可复用（includeTxPool=false 查链上存活），其他被内存池花费 cell 排除", async () => {
  const conflictIn = makeCell(80n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);
  const unrelatedSpent = makeCell(90n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);
  const freshCell = makeCell(95n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);
  const rejectedOrigin = makeCell(99n * 100_000_000n, SPONSOR_LOCK, nextHash(), 0);
  const includeTxPoolSeen = new Map();

  const base = createMockClient({
    sponsorCells: [conflictIn, unrelatedSpent, freshCell, rejectedOrigin],
    originStatuses: { [rejectedOrigin.outPoint.txHash.toLowerCase()]: "rejected" },
  });
  base.mock.getCellLiveNoCache = async (outPoint, _withData, includeTxPool) => {
    const key = `${String(outPoint.txHash).toLowerCase()}:${Number(outPoint.index)}`;
    includeTxPoolSeen.set(key, includeTxPool);
    const cell = [conflictIn, unrelatedSpent, freshCell, rejectedOrigin].find(
      (c) => `${c.outPoint.txHash.toLowerCase()}:${Number(c.outPoint.index)}` === key,
    );
    if (key === `${conflictIn.outPoint.txHash.toLowerCase()}:0` || key === `${unrelatedSpent.outPoint.txHash.toLowerCase()}:0`) {
      // Spent by txA (or unrelated pool tx): invisible when includeTxPool=true, chain-live when false.
      return includeTxPool ? undefined : cell;
    }
    return cell;
  };

  const conflictInputs = new Set([keyOf(conflictIn.outPoint)]);
  const res = await ckbMod.collectSafeSponsorCells(base.mock, SPONSOR_LOCK, {
    conflictInputOutPoints: conflictInputs,
  });
  const selectedHashes = res.cells.map((c) => c.outPoint.txHash);
  assert.ok(selectedHashes.includes(conflictIn.outPoint.txHash), "txA confirmed input must be reusable");
  assert.ok(selectedHashes.includes(freshCell.outPoint.txHash));
  assert.ok(!selectedHashes.includes(unrelatedSpent.outPoint.txHash), "unrelated pool-spent cell excluded");
  assert.ok(!selectedHashes.includes(rejectedOrigin.outPoint.txHash), "rejected origin excluded");
  assert.equal(includeTxPoolSeen.get(keyOf(conflictIn.outPoint)), false);
  assert.equal(includeTxPoolSeen.get(keyOf(unrelatedSpent.outPoint)), true);
  assert.equal(res.report.excludedSpentOrNotLive, 1);
  assert.equal(res.report.excludedUnknownOrigin, 1);
});

test("完整广播路径验证冻结约束与 tx-pool 预检顺序", async () => {
  const vaultCells = makeVaultCells(3);
  const sponsorCells = [makeCell(200n * 100_000_000n, SPONSOR_LOCK)];
  const { mock, calls } = createMockClient({ sponsorCells, extraCells: vaultCells });
  const { request, destScript } = baseRequest(vaultCells, "wots-plus");

  const res = await ckbMod.broadcastSponsoredPartialTx(mock, request);
  assert.equal(res.rbfMode, "initial");
  assert.ok(res.feeRateShannonsPerKb >= 1_000n);
  assert.ok(res.feeShannons * 1_000n >= BigInt(res.sizeBytes) * 1_000n);
  assert.equal(calls.dry, 1);
  assert.equal(calls.sendNoCache, 1);

  // Assert plan invariants separately on pure builder.
  const plan = await ckbMod.planSponsoredPartialTx(mock, request);
  ckbMod.assertFrozenPartialInvariants(plan.tx, {
    partialInputs: request.partialInputs,
    destinationScript: destScript,
    outputShannons: request.outputShannons,
    frozenWitnessLockHex: request.frozenWitnessLockHex,
    sponsorInputCount: plan.sponsorCells.length,
  });
  assert.throws(
    () =>
      ckbMod.assertFrozenPartialInvariants(plan.tx, {
        partialInputs: request.partialInputs,
        destinationScript: destScript,
        outputShannons: request.outputShannons + 1n,
        frozenWitnessLockHex: request.frozenWitnessLockHex,
        sponsorInputCount: plan.sponsorCells.length,
      }),
    /Output\[0\] principal\/recipient/,
  );
  assert.throws(
    () =>
      ckbMod.assertFrozenPartialInvariants(plan.tx, {
        partialInputs: request.partialInputs,
        destinationScript: destScript,
        outputShannons: request.outputShannons,
        frozenWitnessLockHex: "0x01" + "cd".repeat(292),
        sponsorInputCount: plan.sponsorCells.length,
      }),
    /frozen WOTS witness\[0\] changed/,
  );
  const tamperedWitnessArr = plan.tx.clone();
  tamperedWitnessArr.witnesses[1] = "0x00";
  assert.throws(
    () =>
      ckbMod.assertFrozenPartialInvariants(tamperedWitnessArr, {
        partialInputs: request.partialInputs,
        destinationScript: destScript,
        outputShannons: request.outputShannons,
        frozenWitnessLockHex: request.frozenWitnessLockHex,
        sponsorInputCount: plan.sponsorCells.length,
      }),
    /group witness\[1\] must stay/,
  );
});
