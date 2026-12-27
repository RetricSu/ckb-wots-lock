import { ccc } from "@ckb-ccc/core";
import { TESTNET_SCRIPTS } from "@ckb-ccc/core/advanced";
import { computeCkbTxMessageAll, computeCkbTxPartialMessage } from "./rfc446";
import type {
  BurnRecord,
  DeploymentConfig,
  FrozenInputRef,
  SighashMode,
  TxOnChainStatus,
  VaultChainObservation,
  VaultChainStatus,
  VaultVariant,
} from "./types";

export const WITNESS_LOCK_BYTES = 2176;
export const WOTS_C_WITNESS_LOCK_BYTES = 292;
export const MIN_SECP_CHANGE_SHANNONS = 61n * 100_000_000n;
export const MIN_PARTIAL_FEE_RATE_SH_PER_KB = 1_000n;
export const DEFAULT_PARTIAL_FEE_RATE_SH_PER_KB = 1_000n;
/** Tiny change (< 61 CKB cell minimum) may only be folded into fee up to this dust bound. */
export const MAX_NO_CHANGE_SURPLUS_SHANNONS = 10_000n;
const SECP_DUMMY_SIG_HEX = `0x${"00".repeat(65)}` as ccc.Hex;

function ceilDiv(n: bigint, d: bigint): bigint {
  return (n + d - 1n) / d;
}

/** Local `offckb` Devnet CLI E2E script faucet key only (never exposed in the desktop UI). */
export const DEVNET_FAUCET_PRIVKEY =
  "0x6109170b275a09ad54877b82f7d9930f88cab5717d484fb4741ae9d1dd078cd6";
export const DEVNET_ACCOUNT_1_ADDRESS =
  "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew";

const SECP_CODE_HASH =
  "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8";

export function getWitnessLockBytes(
  variant: VaultVariant = "wots-c",
  mode: SighashMode = "all",
): number {
  const base = variant === "wots-c" ? WOTS_C_WITNESS_LOCK_BYTES : WITNESS_LOCK_BYTES;
  return mode === "partial" ? base + 1 : base;
}

export async function createDevnetClient(rpcUrl: string): Promise<ccc.ClientPublicTestnet> {
  const probe = new ccc.ClientPublicTestnet({ url: rpcUrl });
  const genesis = await probe.getBlockByNumber(0);
  const depGroupTxHash = genesis?.transactions[1]?.hash();
  if (!depGroupTxHash) {
    throw new Error(`Could not resolve genesis secp256k1 depGroup on ${rpcUrl}`);
  }

  return new ccc.ClientPublicTestnet({
    url: rpcUrl,
    scripts: {
      ...TESTNET_SCRIPTS,
      [ccc.KnownScript.Secp256k1Blake160]: {
        codeHash: SECP_CODE_HASH,
        hashType: "type",
        cellDeps: [
          {
            cellDep: {
              outPoint: {
                txHash: depGroupTxHash,
                index: 0,
              },
              depType: "depGroup",
            },
          },
        ],
      },
    },
  });
}

export async function createNetworkClient(
  dep: DeploymentConfig,
): Promise<ccc.ClientPublicTestnet> {
  if (dep.network === "testnet") {
    return new ccc.ClientPublicTestnet(dep.rpcUrl ? { url: dep.rpcUrl } : undefined);
  }
  return createDevnetClient(dep.rpcUrl);
}

export function buildVaultLockScript(
  lockArgsHex: string,
  deployment: DeploymentConfig,
): ccc.Script {
  return ccc.Script.from({
    codeHash: deployment.codeHash,
    hashType: deployment.hashType,
    args: lockArgsHex,
  });
}

export function vaultLockToAddress(
  lockScript: ccc.Script,
  client: ccc.Client,
): string {
  return ccc.Address.fromScript(lockScript, client).toString();
}

export async function fetchVaultChainStatus(
  client: ccc.Client,
  lockScript: ccc.Script,
  burnRecord: BurnRecord | null,
): Promise<{ status: VaultChainStatus; liveCells: ccc.Cell[] }> {
  const liveCells: ccc.Cell[] = [];
  let balanceShannons = 0n;

  for await (const cell of client.findCellsByLock(lockScript, null, true)) {
    liveCells.push(cell);
    balanceShannons += cell.cellOutput.capacity;
  }

  const historyTxHashes: string[] = [];
  for await (const txRec of client.findTransactionsByLock(
    lockScript,
    null,
    true,
    "desc",
    10,
  )) {
    historyTxHashes.push(txRec.txHash);
  }

  let lifecycle: VaultChainStatus["lifecycle"] = "UNUSED";
  if (burnRecord !== null) {
    lifecycle = "BURNED";
  } else if (liveCells.length > 0) {
    lifecycle = "FUNDED";
  } else if (historyTxHashes.length > 0) {
    lifecycle = "BURNED";
  }

  return {
    status: {
      lifecycle,
      balanceShannons,
      liveCellCount: liveCells.length,
      historyTxHashes,
    },
    liveCells,
  };
}

export async function fetchVaultChainSafetyObservation(
  client: ccc.Client,
  lockScript: ccc.Script,
  lockArgsHex: string,
  scriptId: string,
): Promise<VaultChainObservation> {
  let historyTxCount = 0;
  let spendTxCount = 0;
  let firstSpendTxHash: string | null = null;
  for await (const txRec of client.findTransactionsByLock(
    lockScript,
    null,
    true,
    "desc",
    50,
  )) {
    historyTxCount++;
    const cells = (txRec as { cells?: { isInput: boolean }[] }).cells;
    const validHash = /^0x[0-9a-fA-F]{64}$/.test(String(txRec.txHash));
    const spentByLock =
      validHash && Array.isArray(cells) && cells.some((c) => Boolean(c.isInput));
    if (spentByLock) {
      spendTxCount++;
      if (!firstSpendTxHash) firstSpendTxHash = String(txRec.txHash);
    }
  }

  // Query live cells after history; positive spend input proof (not absence of live cells)
  // is the ONLY trigger for secret erasure in keystore, so read-order races cannot wipe keys.
  let liveCellCount = 0;
  for await (const _cell of client.findCellsByLock(lockScript, null, true)) {
    liveCellCount++;
  }

  return {
    lockArgsHex,
    scriptId,
    chainChecked: true,
    liveCellCount,
    historyTxCount,
    spendTxCount,
    firstSpendTxHash,
  };
}

export async function getTxStatus(
  client: ccc.Client,
  txHash: string,
): Promise<TxOnChainStatus> {
  const res = await client.getTransactionNoCache(txHash);
  if (!res) return "unknown";
  if (
    res.status === "pending" ||
    res.status === "proposed" ||
    res.status === "committed" ||
    res.status === "rejected"
  ) {
    return res.status;
  }
  return "unknown";
}

export async function getSponsorBalance(
  client: ccc.Client,
  sponsorPrivKeyHex: string,
): Promise<{ address: string; balanceShannons: bigint }> {
  const signer = new ccc.SignerCkbPrivateKey(client, sponsorPrivKeyHex);
  const address = await signer.getRecommendedAddress();
  const script = (await ccc.Address.fromString(address, client)).script;
  const balanceShannons = await client.getBalance([script]);
  return { address, balanceShannons };
}

export async function fundVaultFromSponsor(
  client: ccc.Client,
  sponsorPrivKeyHex: string,
  destinationAddress: string,
  amountCkb: number,
  waitCommit = true,
  commitTimeoutMs = 180_000,
): Promise<{ txHash: string; status: TxOnChainStatus }> {
  const signer = new ccc.SignerCkbPrivateKey(client, sponsorPrivKeyHex);
  const toAddr = await ccc.Address.fromString(destinationAddress, client);
  const amountShannons = ccc.fixedPointFrom(amountCkb.toString());

  const tx = ccc.Transaction.from({
    outputs: [{ lock: toAddr.script, capacity: amountShannons }],
  });
  await tx.completeInputsByCapacity(signer);
  await tx.completeFeeBy(signer, 2000);
  const txHash = await signer.sendTransaction(tx);
  const status = waitCommit ? await waitForTxCommitted(client, txHash, commitTimeoutMs) : "pending";
  return { txHash, status };
}

export async function fundVaultFromDevnetFaucet(
  client: ccc.Client,
  destinationAddress: string,
  amountCkb: number,
): Promise<string> {
  const { txHash } = await fundVaultFromSponsor(
    client,
    DEVNET_FAUCET_PRIVKEY,
    destinationAddress,
    amountCkb,
    true,
    30_000,
  );
  return txHash;
}

export interface PreparedSweepTx {
  tx: ccc.Transaction;
  txHash: string;
  messageDigestHex: string;
  sighashMode: SighashMode;
  feeShannons: bigint;
  outputShannons: bigint;
  groupIndices: number[];
  partialInputs: FrozenInputRef[];
}

export async function prepareSweepTx(
  client: ccc.Client,
  deployment: DeploymentConfig,
  liveCells: ccc.Cell[],
  destinationAddress: string,
  sighashMode: SighashMode = "all",
): Promise<PreparedSweepTx> {
  if (liveCells.length === 0) {
    throw new Error("Vault has no live cells to sweep");
  }

  const variant: VaultVariant = deployment.variant ?? "wots-c";
  const baseBodyBytes = variant === "wots-c" ? WOTS_C_WITNESS_LOCK_BYTES : WITNESS_LOCK_BYTES;
  const zeroBody = "00".repeat(baseBodyBytes);
  const placeholderLock = (sighashMode === "partial" ? `0x01${zeroBody}` : `0x${zeroBody}`) as ccc.Hex;

  const destAddr = await ccc.Address.fromString(destinationAddress.trim(), client);
  const totalInput = liveCells.reduce((sum, cell) => sum + cell.cellOutput.capacity, 0n);

  const placeholderWitness = ccc.WitnessArgs.from({ lock: placeholderLock }).toBytes();
  const groupIndices = liveCells.map((_, i) => i);
  const witnesses: ccc.Hex[] = [
    ccc.hexFrom(placeholderWitness),
    ...liveCells.slice(1).map(() => "0x" as ccc.Hex),
  ];

  const tx = ccc.Transaction.from({
    cellDeps: [
      {
        outPoint: {
          txHash: deployment.depTxHash,
          index: deployment.depIndex,
        },
        depType: deployment.depType,
      },
    ],
    inputs: liveCells.map((cell) => ({
      previousOutput: cell.outPoint,
    })),
    outputs: [
      {
        lock: destAddr.script,
        capacity: totalInput,
      },
    ],
    outputsData: ["0x"],
    witnesses,
  });

  const inputCells = liveCells.map((cell) => ({
    cellOutput: cell.cellOutput,
    outputData: cell.outputData,
  }));

  if (sighashMode === "partial") {
    const minCapacity = BigInt(tx.outputs[0].occupiedSize) * 100_000_000n;
    if (totalInput < minCapacity) {
      throw new Error(
        `Vault balance (${ccc.fixedPointToString(totalInput)} CKB) < min output capacity (${ccc.fixedPointToString(minCapacity)} CKB)`,
      );
    }
    const messageDigestHex = await computeCkbTxPartialMessage(tx, inputCells, groupIndices);
    const partialInputs: FrozenInputRef[] = liveCells.map((cell) => ({
      txHash: cell.outPoint.txHash,
      index: Number(cell.outPoint.index),
      capacityShannons: cell.cellOutput.capacity.toString(),
      outputDataHex: cell.outputData,
    }));
    return {
      tx,
      txHash: tx.hash(),
      messageDigestHex,
      sighashMode,
      feeShannons: 0n,
      outputShannons: totalInput,
      groupIndices,
      partialInputs,
    };
  }

  // Full TX `All` mode: Vault deducts fee from Output[0]
  const txBytesLen = BigInt(tx.toBytes().length + 4);
  const feeShannons = (txBytesLen * 2000n + 999n) / 1000n;
  const outputShannons = totalInput - feeShannons;
  const minCapacity = BigInt(tx.outputs[0].occupiedSize) * 100_000_000n;
  if (outputShannons < minCapacity) {
    throw new Error(
      `Insufficient Vault balance after fee (${ccc.fixedPointToString(outputShannons)} CKB < min ${ccc.fixedPointToString(minCapacity)} CKB)`,
    );
  }
  tx.outputs[0].capacity = outputShannons;

  const messageDigestHex = await computeCkbTxMessageAll(tx, inputCells, groupIndices);
  return {
    tx,
    txHash: tx.hash(),
    messageDigestHex,
    sighashMode,
    feeShannons,
    outputShannons,
    groupIndices,
    partialInputs: [],
  };
}

export interface FrozenBroadcastHooks {
  /** Called with complete signed tx bytes BEFORE any RPC broadcast. */
  beforeSend?: (signedTxBytesHex: string) => Promise<void>;
}

export function buildSignedAllTxBytesHex(
  unsignedTxBytesHex: string,
  witnessLockHex: string,
): string {
  const tx = ccc.Transaction.fromBytes(ccc.bytesFrom(unsignedTxBytesHex));
  const signedWitness = ccc.WitnessArgs.from({
    lock: witnessLockHex as ccc.Hex,
  }).toBytes();
  tx.witnesses[0] = ccc.hexFrom(signedWitness);
  return ccc.hexFrom(tx.toBytes());
}

/** Reconstruct exact frozen signed tx HEX from durable record fields (zero signing). */
export function resolveFrozenSignedTxHex(burn: BurnRecord): string | null {
  if (burn.signedTxBytesHex && burn.signedTxBytesHex.startsWith("0x")) {
    return burn.signedTxBytesHex;
  }
  if (burn.sighashMode === "all" && burn.witnessLockHex && burn.preparedTxJson) {
    try {
      const parsed = JSON.parse(burn.preparedTxJson) as { unsignedTxBytesHex?: string };
      if (parsed.unsignedTxBytesHex) {
        return buildSignedAllTxBytesHex(parsed.unsignedTxBytesHex, burn.witnessLockHex);
      }
    } catch {
      return null;
    }
  }
  return null;
}

/** Exact rebroadcast of already-signed bytes — never invokes any WOTS or sponsor signer. */
export async function broadcastFrozenSignedTxHex(
  client: ccc.Client,
  signedTxBytesHex: string,
  waitCommit = true,
  commitTimeoutMs = 30_000,
): Promise<{ txHash: string; cycles: number | null; status: TxOnChainStatus; signedTxBytesHex: string }> {
  const tx = ccc.Transaction.fromBytes(ccc.bytesFrom(signedTxBytesHex));
  let cycles: number | null = null;
  try {
    const est = await client.estimateCycles(tx);
    cycles = Number(est);
  } catch {
    // Keep retry available even when cycle estimation RPC is unavailable; BURN stays gated by chain status.
  }
  // sendTransactionNoCache avoids populating CCC's optimistic `status: "sent"` cache.
  const txHash = await client.sendTransactionNoCache(tx);
  const status = waitCommit ? await waitForTxCommitted(client, txHash, commitTimeoutMs) : "pending";
  return { txHash, cycles, status, signedTxBytesHex };
}

export async function finalizeAndBroadcastSweep(
  client: ccc.Client,
  prepared: PreparedSweepTx,
  witnessLockHex: string,
  waitCommit = true,
  commitTimeoutMs = 30_000,
  hooks?: FrozenBroadcastHooks,
): Promise<{ txHash: string; cycles: number | null; status: TxOnChainStatus; signedTxBytesHex: string }> {
  const signedTxBytesHex = buildSignedAllTxBytesHex(
    ccc.hexFrom(prepared.tx.toBytes()),
    witnessLockHex,
  );
  await hooks?.beforeSend?.(signedTxBytesHex);

  const tx = ccc.Transaction.fromBytes(ccc.bytesFrom(signedTxBytesHex));
  let cycles: number | null = null;
  try {
    const est = await client.estimateCycles(tx);
    cycles = Number(est);
  } catch {
    // Fallback if node RPC rejects cycle estimation; tx lifecycle still fail-closed.
  }

  const txHash = await client.sendTransactionNoCache(tx);
  const status = waitCommit ? await waitForTxCommitted(client, txHash, commitTimeoutMs) : "pending";
  return { txHash, cycles, status, signedTxBytesHex };
}

export function serializePreparedAllTx(prepared: PreparedSweepTx): string {
  return JSON.stringify({
    mode: "all",
    unsignedTxBytesHex: ccc.hexFrom(prepared.tx.toBytes()),
    feeShannons: prepared.feeShannons.toString(),
    outputShannons: prepared.outputShannons.toString(),
  });
}

export async function retryBroadcastFrozenAllTx(
  client: ccc.Client,
  unsignedTxBytesHex: string,
  witnessLockHex: string,
  waitCommit = true,
  commitTimeoutMs = 30_000,
): Promise<{ txHash: string; cycles: number | null; status: TxOnChainStatus; signedTxBytesHex: string }> {
  const signedTxBytesHex = buildSignedAllTxBytesHex(unsignedTxBytesHex, witnessLockHex);
  return broadcastFrozenSignedTxHex(client, signedTxBytesHex, waitCommit, commitTimeoutMs);
}

export interface PartialPoolPolicy {
  /** Node tx_pool min_fee_rate in shannons/KB. */
  minFeeRate: bigint;
  /** Node tx_pool min_rbf_rate in shannons/KB. RBF enabled iff minRbfRate > minFeeRate. */
  minRbfRate: bigint;
  rbfEnabled: boolean;
}

export interface SponsoredPartialFeeParams {
  /** User target fee rate (sh/KB); default 1,000 and never below 1,000 or node min_fee_rate. */
  feeRateShannonsPerKb?: bigint;
  /** Exact absolute fee target (manual Bump Fee). Strictly checked, never silently raised. */
  targetFeeShannons?: bigint;
  /** Minimum absolute fee floor (e.g. retry of a previously attempted fee). */
  minFeeShannons?: bigint;
  /** Pending transaction hash this broadcast expects to replace via node RBF policy. */
  replaceTxHash?: string;
  /** Additional tx hashes whose outputs must never be used as Sponsor inputs. */
  excludeTxHashes?: string[];
}

export interface SponsorSelectionReport {
  safeCellCount: number;
  excludedUnconfirmedOrigin: number;
  excludedUnknownOrigin: number;
  excludedConflictFamily: number;
  excludedSpentOrNotLive: number;
  excludedNonStandardCell: number;
}

export interface SponsoredPartialPlan {
  tx: ccc.Transaction;
  feeShannons: bigint;
  sizeBytes: number;
  effectiveFeeRateShannonsPerKb: bigint;
  targetFeeRateShannonsPerKb: bigint;
  changeShannons: bigint;
  sponsorCells: ccc.Cell[];
  rbfMode: "initial" | "replace-pending" | "no-pool-conflict";
  conflictFeeShannons: bigint | null;
  minRequiredFeeShannons: bigint; // local lower bound; node test_tx_pool_accept precheck is authoritative
  selection: SponsorSelectionReport;
  poolPolicy: PartialPoolPolicy;
}

export interface SponsoredPartialRequest {
  deployment: DeploymentConfig;
  partialInputs: FrozenInputRef[];
  destinationAddress: string;
  outputShannons: bigint;
  frozenWitnessLockHex: string;
  sponsorPrivKeyHex: string;
  fee?: SponsoredPartialFeeParams;
  /** Deterministic policy injection for tests; production reads node tx_pool_info. */
  poolPolicyOverride?: PartialPoolPolicy;
}

export interface SponsoredPartialBroadcastResult {
  txHash: string;
  cycles: number | null;
  feeShannons: bigint;
  feeRateShannonsPerKb: bigint;
  sizeBytes: number;
  sponsorInputCount: number;
  rbfMode: SponsoredPartialPlan["rbfMode"];
  signedTxBytesHex: string;
}

function outPointKey(outPoint: { txHash: ccc.HexLike | string; index: ccc.NumLike }): string {
  return `${String(outPoint.txHash).toLowerCase()}:${Number(outPoint.index)}`;
}

function parseRpcQuantity(raw: unknown, fieldName: string): bigint {
  if (typeof raw === "bigint") return raw;
  if (typeof raw === "number" && Number.isInteger(raw) && raw >= 0) return BigInt(raw);
  if (typeof raw === "string" && (raw.startsWith("0x") || /^\d+$/.test(raw))) {
    return BigInt(raw);
  }
  throw new Error(`Invalid tx_pool_info ${fieldName} value: ${String(raw)}`);
}

export async function getPartialPoolPolicy(client: ccc.Client): Promise<PartialPoolPolicy> {
  const jsonRpc = client as unknown as {
    buildSender?: (method: string) => (...params: unknown[]) => Promise<unknown>;
  };
  if (typeof jsonRpc.buildSender !== "function") {
    throw new Error("Client does not support uncached tx_pool_info RPC queries");
  }
  let raw: unknown;
  try {
    raw = await jsonRpc.buildSender("tx_pool_info")();
  } catch (err) {
    throw new Error(`Failed to query node tx_pool_info policy: ${String(err)}`);
  }
  if (!raw || typeof raw !== "object") {
    throw new Error(`Invalid tx_pool_info response: ${String(raw)}`);
  }
  const record = raw as Record<string, unknown>;
  const minFeeRate = parseRpcQuantity(record.min_fee_rate ?? record.minFeeRate, "min_fee_rate");
  const minRbfRate = parseRpcQuantity(record.min_rbf_rate ?? record.minRbfRate, "min_rbf_rate");
  return {
    minFeeRate,
    minRbfRate,
    rbfEnabled: minRbfRate > minFeeRate,
  };
}

export function normalizePartialFeeRate(rate: bigint): bigint {
  if (rate < MIN_PARTIAL_FEE_RATE_SH_PER_KB) {
    throw new Error(
      `Partial fee rate must be at least ${MIN_PARTIAL_FEE_RATE_SH_PER_KB.toLocaleString()} shannons/KB (got ${rate.toString()})`,
    );
  }
  return rate;
}

export function calculateFeeForRate(sizeBytes: number, feeRateShannonsPerKb: bigint): bigint {
  if (sizeBytes <= 0) throw new Error(`Invalid transaction size: ${sizeBytes}`);
  return ceilDiv(BigInt(sizeBytes) * feeRateShannonsPerKb, 1_000n);
}

/** Serialized byte length CCC/node uses for fee-rate accounting (molecule bytes + 4). */
export function partialTxFeeSizeBytes(tx: ccc.Transaction): number {
  return tx.toBytes().length + 4;
}

export function computeEffectiveFeeRateShannonsPerKb(
  feeShannons: bigint,
  sizeBytes: number,
): bigint {
  if (sizeBytes <= 0) return 0n;
  return (feeShannons * 1_000n) / BigInt(sizeBytes);
}

export function buildSponsoredPartialTx(params: {
  cellDeps: ccc.CellDepLike[];
  partialInputs: FrozenInputRef[];
  destinationScript: ccc.Script;
  outputShannons: bigint;
  frozenWitnessLockHex: string;
  sponsorScript: ccc.Script;
  sponsorCells: readonly ccc.Cell[];
  changeShannons: bigint | null;
}): ccc.Transaction {
  const frozenWitness = ccc.hexFrom(
    ccc.WitnessArgs.from({ lock: params.frozenWitnessLockHex as ccc.Hex }).toBytes(),
  );
  const dummySecpWitness = ccc.hexFrom(
    ccc.WitnessArgs.from({ lock: SECP_DUMMY_SIG_HEX }).toBytes(),
  );
  const sponsorOutputs =
    params.changeShannons !== null && params.changeShannons > 0n
      ? [
          {
            lock: params.sponsorScript,
            capacity: params.changeShannons,
          },
        ]
      : [];

  return ccc.Transaction.from({
    cellDeps: params.cellDeps.map((d) => ({
      outPoint: {
        txHash: d.outPoint.txHash,
        index: Number(d.outPoint.index),
      },
      depType: d.depType,
    })),
    inputs: [
      ...params.partialInputs.map((inp) => ({
        previousOutput: { txHash: inp.txHash, index: inp.index },
      })),
      ...params.sponsorCells.map((cell) => ({ previousOutput: cell.outPoint })),
    ],
    outputs: [
      { lock: params.destinationScript, capacity: params.outputShannons },
      ...sponsorOutputs,
    ],
    outputsData: ["0x", ...sponsorOutputs.map(() => "0x")],
    witnesses: [
      frozenWitness,
      ...params.partialInputs.slice(1).map(() => "0x" as ccc.Hex),
      ...params.sponsorCells.map((_, i) => (i === 0 ? dummySecpWitness : ("0x" as ccc.Hex))),
    ],
  });
}

export function assertFrozenPartialInvariants(
  tx: ccc.Transaction,
  expected: {
    partialInputs: readonly FrozenInputRef[];
    destinationScript: ccc.Script;
    outputShannons: bigint;
    frozenWitnessLockHex: string;
    sponsorInputCount: number;
  },
): void {
  if (tx.inputs.length !== expected.partialInputs.length + expected.sponsorInputCount) {
    throw new Error(
      `Partial invariant violated: input count ${tx.inputs.length} != ${expected.partialInputs.length + expected.sponsorInputCount}`,
    );
  }
  expected.partialInputs.forEach((inp, i) => {
    if (
      tx.inputs[i].previousOutput.txHash.toLowerCase() !== inp.txHash.toLowerCase() ||
      Number(tx.inputs[i].previousOutput.index) !== inp.index ||
      Number(tx.inputs[i].since) !== 0
    ) {
      throw new Error(`Partial invariant violated: vault Input[${i}] outPoint/since changed`);
    }
    if (i > 0 && tx.witnesses[i] !== "0x") {
      throw new Error(`Partial invariant violated: group witness[${i}] must stay "0x"`);
    }
  });
  if (
    tx.outputs.length < 1 ||
    tx.outputs[0].capacity !== expected.outputShannons ||
    !tx.outputs[0].lock.eq(expected.destinationScript) ||
    tx.outputs[0].type ||
    (tx.outputsData[0] ?? "0x") !== "0x"
  ) {
    throw new Error("Partial invariant violated: signed Output[0] principal/recipient/type/data changed");
  }
  const expectedWitness = ccc.hexFrom(
    ccc.WitnessArgs.from({ lock: expected.frozenWitnessLockHex as ccc.Hex }).toBytes(),
  );
  if (tx.witnesses[0] !== expectedWitness) {
    throw new Error("Partial invariant violated: frozen WOTS witness[0] changed");
  }
}

interface SafeSponsorCellsResult {
  cells: ccc.Cell[];
  report: SponsorSelectionReport;
}

/**
 * Queries Sponsor cells exclusively via uncached indexer RPC (never CCC cache),
 * then verifies committed origin tx status and chain/pool liveness without cache.
 * Unconfirmed txA change (pending/proposed/sent) and unknown-status origins are never selected.
 */
export async function collectSafeSponsorCells(
  client: ccc.Client,
  sponsorScript: ccc.Script,
  options?: {
    excludeTxHashes?: Iterable<string>;
    conflictInputOutPoints?: ReadonlySet<string>;
    partialOutPoints?: ReadonlySet<string>;
  },
): Promise<SafeSponsorCellsResult> {
  const excludeTxHashes = new Set(
    Array.from(options?.excludeTxHashes ?? [], (h) => h.toLowerCase()),
  );
  const conflictInputs = options?.conflictInputOutPoints ?? new Set<string>();
  const partialOutPoints = options?.partialOutPoints ?? new Set<string>();

  const report: SponsorSelectionReport = {
    safeCellCount: 0,
    excludedUnconfirmedOrigin: 0,
    excludedUnknownOrigin: 0,
    excludedConflictFamily: 0,
    excludedSpentOrNotLive: 0,
    excludedNonStandardCell: 0,
  };

  const rawCells: ccc.Cell[] = [];
  const seenOutPoints = new Set<string>();
  const searchKey = {
    script: sponsorScript,
    scriptType: "lock" as const,
    scriptSearchMode: "exact" as const,
    withData: true,
  };
  const pageSize = 100;
  let cursor: string | undefined;
  while (true) {
    let page: ccc.ClientFindCellsResponse;
    try {
      page = await client.findCellsPagedNoCache(searchKey, "desc", pageSize, cursor);
    } catch (err) {
      throw new Error(`Sponsor uncached get_cells RPC failed: ${String(err)}`);
    }
    for (const cell of page.cells) {
      const key = outPointKey(cell.outPoint);
      if (!seenOutPoints.has(key)) {
        seenOutPoints.add(key);
        rawCells.push(cell);
      }
    }
    if (page.cells.length < pageSize || !page.lastCursor || page.lastCursor === cursor) {
      break;
    }
    cursor = page.lastCursor;
  }

  const safeCells: ccc.Cell[] = [];
  for (const cell of rawCells) {
    const key = outPointKey(cell.outPoint);
    const dataHex = ccc.hexFrom(cell.outputData);
    if (
      cell.cellOutput.type ||
      (dataHex !== "0x" && dataHex.length > 2) ||
      partialOutPoints.has(key)
    ) {
      report.excludedNonStandardCell++;
      continue;
    }
    if (excludeTxHashes.has(cell.outPoint.txHash.toLowerCase())) {
      report.excludedConflictFamily++;
      continue;
    }

    let origin: Awaited<ReturnType<ccc.Client["getTransactionNoCache"]>>;
    try {
      origin = await client.getTransactionNoCache(cell.outPoint.txHash);
    } catch (err) {
      throw new Error(
        `Sponsor origin tx status RPC failed for ${cell.outPoint.txHash} (refusing cache fallback): ${String(err)}`,
      );
    }
    const status = origin?.status ?? "unknown";
    if (status !== "committed") {
      if (status === "pending" || status === "proposed" || status === "sent") {
        report.excludedUnconfirmedOrigin++;
      } else {
        report.excludedUnknownOrigin++;
      }
      continue;
    }

    const isConflictInput = conflictInputs.has(key);
    let live: ccc.Cell | undefined;
    try {
      // For inputs already spent by the replaced txA itself, check chain-only liveness;
      // for all other cells require liveness even accounting for mempool spends.
      live = await client.getCellLiveNoCache(cell.outPoint, true, !isConflictInput);
    } catch (err) {
      throw new Error(
        `Sponsor live-cell RPC failed for ${cell.outPoint.txHash}:${Number(cell.outPoint.index)}: ${String(err)}`,
      );
    }
    if (!live || live.cellOutput.capacity !== cell.cellOutput.capacity) {
      report.excludedSpentOrNotLive++;
      continue;
    }
    safeCells.push(cell);
  }
  report.safeCellCount = safeCells.length;
  return { cells: safeCells, report };
}

async function resolveChainCellCapacityNoCache(
  client: ccc.Client,
  outPoint: { txHash: string; index: number | bigint | ccc.Num },
): Promise<bigint> {
  const live = await client.getCellLiveNoCache(
    { txHash: outPoint.txHash, index: Number(outPoint.index) },
    true,
    false,
  );
  if (live) return live.cellOutput.capacity;
  const txRes = await client.getTransactionNoCache(outPoint.txHash);
  const output = txRes?.transaction.outputs[Number(outPoint.index)];
  if (!output) {
    throw new Error(
      `Cannot resolve input capacity without cache for ${outPoint.txHash}:${Number(outPoint.index)}`,
    );
  }
  return output.capacity;
}

async function computeTxFeeNoCache(client: ccc.Client, tx: ccc.Transaction): Promise<bigint> {
  let inputCap = 0n;
  for (const input of tx.inputs) {
    inputCap += await resolveChainCellCapacityNoCache(client, {
      txHash: input.previousOutput.txHash,
      index: input.previousOutput.index,
    });
  }
  return inputCap - tx.getOutputsCapacity();
}

function minRbfExtraFee(sizeBytes: number, minRbfRate: bigint): bigint {
  // Small conservative margin absorbs any node size/rounding convention difference.
  return calculateFeeForRate(sizeBytes + 16, minRbfRate);
}

function sortSponsorCells(cells: readonly ccc.Cell[]): ccc.Cell[] {
  return [...cells].sort((a, b) => {
    if (a.cellOutput.capacity !== b.cellOutput.capacity) {
      return a.cellOutput.capacity > b.cellOutput.capacity ? -1 : 1;
    }
    const ah = `${a.outPoint.txHash.toLowerCase()}:${Number(a.outPoint.index)}`;
    const bh = `${b.outPoint.txHash.toLowerCase()}:${Number(b.outPoint.index)}`;
    return ah.localeCompare(bh);
  });
}

/**
 * Selects safe uncached Sponsor cells (merging multiple small UTXOs when needed),
 * solves exact serialized size and fee, and applies node RBF policy without re-signing WOTS.
 */
export async function planSponsoredPartialTx(
  client: ccc.Client,
  request: SponsoredPartialRequest,
): Promise<SponsoredPartialPlan> {
  const {
    deployment,
    partialInputs,
    destinationAddress,
    outputShannons,
    frozenWitnessLockHex,
    sponsorPrivKeyHex,
  } = request;
  const feeParams = request.fee ?? {};
  if (partialInputs.length === 0) {
    throw new Error("Missing frozen Partial Sighash input references");
  }
  if (!frozenWitnessLockHex) {
    throw new Error("Missing frozen WOTS witness lock");
  }

  const targetFeeRate = normalizePartialFeeRate(
    feeParams.feeRateShannonsPerKb ?? DEFAULT_PARTIAL_FEE_RATE_SH_PER_KB,
  );
  const poolPolicy = request.poolPolicyOverride ?? (await getPartialPoolPolicy(client));
  const effectiveTargetFeeRate = poolPolicy.minFeeRate > targetFeeRate
    ? poolPolicy.minFeeRate
    : targetFeeRate;

  const destAddr = await ccc.Address.fromString(destinationAddress.trim(), client);
  const sponsorSigner = new ccc.SignerCkbPrivateKey(client, sponsorPrivKeyHex);
  const sponsorAddrStr = await sponsorSigner.getRecommendedAddress();
  const sponsorScript = (await ccc.Address.fromString(sponsorAddrStr, client)).script;

  let rbfMode: SponsoredPartialPlan["rbfMode"] = "initial";
  let conflictFeeShannons: bigint | null = null;
  const conflictInputOutPoints = new Set<string>();
  const excludeTxHashes = new Set(
    (feeParams.excludeTxHashes ?? []).map((h) => h.trim().toLowerCase()),
  );

  const replaceTxHash = feeParams.replaceTxHash?.trim();
  if (replaceTxHash) {
    let replaceRes: Awaited<ReturnType<ccc.Client["getTransactionNoCache"]>>;
    try {
      replaceRes = await client.getTransactionNoCache(replaceTxHash);
    } catch (err) {
      throw new Error(
        `Previous tx status RPC failed without cache for ${replaceTxHash}: ${String(err)}`,
      );
    }
    const status = replaceRes?.status ?? "unknown";
    if (status === "committed") {
      throw new Error(
        `Previous transaction ${replaceTxHash} is already committed on-chain; RBF replacement is no longer possible.`,
      );
    }
    if (status === "pending" || status === "proposed") {
      if (!poolPolicy.rbfEnabled) {
        throw new Error(
          `Node RBF policy is disabled (min_rbf_rate ${poolPolicy.minRbfRate} <= min_fee_rate ${poolPolicy.minFeeRate} sh/KB); cannot replace pending tx ${replaceTxHash}.`,
        );
      }
      rbfMode = "replace-pending";
      excludeTxHashes.add(replaceTxHash.toLowerCase());
      for (const input of replaceRes!.transaction.inputs) {
        conflictInputOutPoints.add(outPointKey(input.previousOutput));
      }
      conflictFeeShannons = await computeTxFeeNoCache(client, replaceRes!.transaction);
    } else {
      // rejected / unknown / missing from this node's mempool: do NOT claim an RBF guarantee.
      rbfMode = "no-pool-conflict";
      excludeTxHashes.add(replaceTxHash.toLowerCase());
      const firstVaultInputLive = await client.getCellLiveNoCache(
        { txHash: partialInputs[0].txHash, index: partialInputs[0].index },
        true,
        false,
      );
      if (!firstVaultInputLive) {
        throw new Error(
          `Previous tx ${replaceTxHash} is ${status} and vault input ${partialInputs[0].txHash}:${partialInputs[0].index} is not live on-chain; refusing blind rebroadcast.`,
        );
      }
    }
  }

  const partialOutPoints = new Set(partialInputs.map((p) => outPointKey({ txHash: p.txHash, index: p.index })));
  const { cells: safeCandidates, report } = await collectSafeSponsorCells(
    client,
    sponsorScript,
    { excludeTxHashes, conflictInputOutPoints, partialOutPoints },
  );

  // Template tx to resolve exact cellDeps (deployment + secp256k1) before sizing.
  const templateTx = buildSponsoredPartialTx({
    cellDeps: [
      {
        outPoint: { txHash: deployment.depTxHash, index: deployment.depIndex },
        depType: deployment.depType,
      },
    ],
    partialInputs,
    destinationScript: destAddr.script,
    outputShannons,
    frozenWitnessLockHex,
    sponsorScript,
    sponsorCells: [],
    changeShannons: null,
  });
  await templateTx.addCellDepsOfKnownScripts(client, ccc.KnownScript.Secp256k1Blake160);
  const cellDeps = templateTx.cellDeps;

  const buildTx = (selected: readonly ccc.Cell[], change: bigint | null) =>
    buildSponsoredPartialTx({
      cellDeps,
      partialInputs,
      destinationScript: destAddr.script,
      outputShannons,
      frozenWitnessLockHex,
      sponsorScript,
      sponsorCells: selected,
      changeShannons: change,
    });

  const minRbfRequiredForSize = (sizeBytes: number): bigint => {
    if (rbfMode !== "replace-pending" || conflictFeeShannons === null) return 0n;
    return conflictFeeShannons + minRbfExtraFee(sizeBytes, poolPolicy.minRbfRate);
  };

  const manualTarget =
    feeParams.targetFeeShannons !== undefined ? BigInt(feeParams.targetFeeShannons) : undefined;
  if (manualTarget !== undefined && manualTarget <= 0n) {
    throw new Error(`Manual target fee must be positive (got ${manualTarget})`);
  }
  const minFloor = BigInt(feeParams.minFeeShannons ?? 0n);
  const requiredFeeForSize = (sizeBytes: number): bigint => {
    const nodeMin = calculateFeeForRate(sizeBytes, poolPolicy.minFeeRate);
    if (manualTarget !== undefined) {
      return manualTarget;
    }
    return [
      calculateFeeForRate(sizeBytes, effectiveTargetFeeRate),
      nodeMin,
      minFloor,
      minRbfRequiredForSize(sizeBytes),
    ].reduce((a, b) => (a > b ? a : b));
  };

  const partialInputTotal = partialInputs.reduce((s, p) => s + BigInt(p.capacityShannons), 0n);
  const sorted = sortSponsorCells(safeCandidates);
  let chosenTx: ccc.Transaction | null = null;
  let chosenCells: ccc.Cell[] = [];
  let chosenChange = 0n;
  let chosenFee = 0n;
  let chosenSize = 0;

  for (let count = 0; count <= sorted.length; count++) {
    const selected = sorted.slice(0, count);
    const sumCap = selected.reduce((s, c) => s + c.cellOutput.capacity, 0n);

    // Preferred: standard change output >= 61 CKB occupied minimum.
    const sizeWithChange = partialTxFeeSizeBytes(buildTx(selected, MIN_SECP_CHANGE_SHANNONS));
    const feeWithChange = requiredFeeForSize(sizeWithChange);
    const changeWithChange = sumCap - feeWithChange;
    if (changeWithChange >= MIN_SECP_CHANGE_SHANNONS) {
      chosenTx = buildTx(selected, changeWithChange);
      chosenCells = selected;
      chosenChange = changeWithChange;
      chosenFee = partialInputTotal + sumCap - outputShannons - changeWithChange;
      chosenSize = partialTxFeeSizeBytes(chosenTx);
      break;
    }

    // Fallback: omit dust change only when bounded and non-negative.
    // For an exact manual fee target, never fold positive surplus into fee (surplus must be 0).
    const sizeNoChange = partialTxFeeSizeBytes(buildTx(selected, null));
    const feeNoChange = requiredFeeForSize(sizeNoChange);
    const surplusNoChange = sumCap - feeNoChange;
    const canOmitChange =
      manualTarget !== undefined
        ? surplusNoChange === 0n
        : surplusNoChange >= 0n && surplusNoChange <= MAX_NO_CHANGE_SURPLUS_SHANNONS;
    if (canOmitChange) {
      chosenTx = buildTx(selected, null);
      chosenCells = selected;
      chosenChange = 0n;
      chosenFee = partialInputTotal + sumCap - outputShannons;
      chosenSize = partialTxFeeSizeBytes(chosenTx);
      break;
    }
  }

  if (!chosenTx) {
    const available = sorted.reduce((s, c) => s + c.cellOutput.capacity, 0n);
    const estBaseSize = partialTxFeeSizeBytes(buildTx([], MIN_SECP_CHANGE_SHANNONS));
    const estMinFee = requiredFeeForSize(estBaseSize);
    throw new Error(
      `Sponsor has insufficient safe confirmed balance after exclusions: available ${ccc.fixedPointToString(available)} CKB, need fee (${estMinFee} sh) + change >= ${ccc.fixedPointToString(MIN_SECP_CHANGE_SHANNONS)} CKB (or exact fee match when target fee is fixed). Excluded: unconfirmed=${report.excludedUnconfirmedOrigin}, unknown=${report.excludedUnknownOrigin}, conflictFamily=${report.excludedConflictFamily}, spentInPool=${report.excludedSpentOrNotLive}.`,
    );
  }

  if (manualTarget !== undefined && chosenFee !== manualTarget) {
    throw new Error(
      `Internal fee invariant violated: manual target ${manualTarget} != planned fee ${chosenFee}`,
    );
  }

  const sizeBytes = chosenSize;
  // Local lower bound only: excludes untracked descendant/other-conflict fees and Rule #5 graph limits;
  // authoritative CKB mempool policy (including those rules) is enforced by test_tx_pool_accept below.
  const minRequiredFeeShannons =
    manualTarget !== undefined
      ? [
          calculateFeeForRate(sizeBytes, poolPolicy.minFeeRate),
          minRbfRequiredForSize(sizeBytes),
        ].reduce((a, b) => (a > b ? a : b))
      : requiredFeeForSize(sizeBytes);

  if (chosenFee < minRequiredFeeShannons) {
    const effRate = computeEffectiveFeeRateShannonsPerKb(chosenFee, sizeBytes);
    throw new Error(
      `Fee too low for ${rbfMode === "replace-pending" ? "node RBF policy" : "node min_fee_rate"}: requested ${chosenFee} sh (${effRate} sh/KB) for ${sizeBytes} B, minimum required ${minRequiredFeeShannons} sh` +
        (conflictFeeShannons !== null ? ` (replaced tx fee ${conflictFeeShannons} sh + min_rbf_rate ${poolPolicy.minRbfRate} sh/KB)` : ` (min_fee_rate ${poolPolicy.minFeeRate} sh/KB)`),
    );
  }

  assertFrozenPartialInvariants(chosenTx, {
    partialInputs,
    destinationScript: destAddr.script,
    outputShannons,
    frozenWitnessLockHex,
    sponsorInputCount: chosenCells.length,
  });

  return {
    tx: chosenTx,
    feeShannons: chosenFee,
    sizeBytes,
    effectiveFeeRateShannonsPerKb: computeEffectiveFeeRateShannonsPerKb(chosenFee, sizeBytes),
    targetFeeRateShannonsPerKb: effectiveTargetFeeRate,
    changeShannons: chosenChange,
    sponsorCells: chosenCells,
    rbfMode,
    conflictFeeShannons,
    minRequiredFeeShannons,
    selection: report,
    poolPolicy,
  };
}

/** Guard/UI-approved fee must still equal fresh pre-sign plan before burning WOTS key. */
export function assertApprovedPartialFeeUnchanged(
  approvedFeeShannons: bigint,
  freshPlanFeeShannons: bigint,
): void {
  if (approvedFeeShannons !== freshPlanFeeShannons) {
    throw new Error(
      `Approved Partial fee ${approvedFeeShannons} changed to ${freshPlanFeeShannons}; re-review required before signing`,
    );
  }
}

export interface SponsoredPartialDummySignResult {
  signedTxBytesHex: string;
  plan: SponsoredPartialPlan;
  signedSize: number;
  postSignRate: bigint;
}

/**
 * Builds and Sponsor-signs a Partial Sighash tx while leaving `witnesses[0]` as a zero
 * placeholder of exact final byte length. Rust `sign_and_precheck_vault_tx` verifies all
 * invariants, injects the real WOTS witness in RAM, runs `estimate_cycles` +
 * `test_tx_pool_accept` BEFORE wiping `sk_seed`, and atomically persists the final bytes.
 */
export async function signSponsoredPartialWithDummyWitness(
  client: ccc.Client,
  request: SponsoredPartialRequest,
): Promise<SponsoredPartialDummySignResult> {
  const plan = await planSponsoredPartialTx(client, request);
  const destAddr = await ccc.Address.fromString(request.destinationAddress.trim(), client);
  const sponsorSigner = new ccc.SignerCkbPrivateKey(client, request.sponsorPrivKeyHex);

  const signedTx = await sponsorSigner.signTransaction(plan.tx);
  assertFrozenPartialInvariants(signedTx, {
    partialInputs: request.partialInputs,
    destinationScript: destAddr.script,
    outputShannons: request.outputShannons,
    frozenWitnessLockHex: request.frozenWitnessLockHex,
    sponsorInputCount: plan.sponsorCells.length,
  });

  const signedSize = partialTxFeeSizeBytes(signedTx);
  if (signedSize !== plan.sizeBytes) {
    throw new Error(
      `Signed Partial tx size (${signedSize} B) differs from planned size (${plan.sizeBytes} B); refusing unverified fee assumptions`,
    );
  }
  const postSignRate = computeEffectiveFeeRateShannonsPerKb(plan.feeShannons, signedSize);
  if (postSignRate < plan.poolPolicy.minFeeRate || plan.feeShannons < plan.minRequiredFeeShannons) {
    throw new Error(
      `Post-sign fee check failed: ${plan.feeShannons} sh (${postSignRate} sh/KB) < required ${plan.minRequiredFeeShannons} sh / min_fee_rate ${plan.poolPolicy.minFeeRate} sh/KB for ${signedSize} B`,
    );
  }

  return {
    signedTxBytesHex: ccc.hexFrom(signedTx.toBytes()),
    plan,
    signedSize,
    postSignRate,
  };
}

export async function broadcastSponsoredPartialTx(
  client: ccc.Client,
  request: SponsoredPartialRequest,
  hooks?: FrozenBroadcastHooks,
): Promise<SponsoredPartialBroadcastResult> {
  const plan = await planSponsoredPartialTx(client, request);
  const destAddr = await ccc.Address.fromString(request.destinationAddress.trim(), client);
  const sponsorSigner = new ccc.SignerCkbPrivateKey(client, request.sponsorPrivKeyHex);

  const signedTx = await sponsorSigner.signTransaction(plan.tx);
  assertFrozenPartialInvariants(signedTx, {
    partialInputs: request.partialInputs,
    destinationScript: destAddr.script,
    outputShannons: request.outputShannons,
    frozenWitnessLockHex: request.frozenWitnessLockHex,
    sponsorInputCount: plan.sponsorCells.length,
  });

  // Exact post-sign serialized size check (secp signature length is fixed 65 B).
  const signedSize = partialTxFeeSizeBytes(signedTx);
  if (signedSize !== plan.sizeBytes) {
    throw new Error(
      `Signed Partial tx size (${signedSize} B) differs from planned size (${plan.sizeBytes} B); refusing unverified fee assumptions`,
    );
  }
  const postSignRate = computeEffectiveFeeRateShannonsPerKb(plan.feeShannons, signedSize);
  if (postSignRate < plan.poolPolicy.minFeeRate || plan.feeShannons < plan.minRequiredFeeShannons) {
    throw new Error(
      `Post-sign fee check failed: ${plan.feeShannons} sh (${postSignRate} sh/KB) < required ${plan.minRequiredFeeShannons} sh / min_fee_rate ${plan.poolPolicy.minFeeRate} sh/KB for ${signedSize} B`,
    );
  }

  let cycles: number | null = null;
  try {
    if (typeof client.sendTransactionDry === "function") {
      try {
        cycles = Number(await client.sendTransactionDry(signedTx, "passthrough"));
      } catch (err) {
        const msg = String(err);
        // If RPC method is unsupported on the endpoint, fall back to script-only cycle estimation.
        if (msg.includes("-32601") || msg.toLowerCase().includes("method not found")) {
          cycles = Number(await client.estimateCycles(signedTx));
        } else {
          throw new Error(`Node tx-pool precheck rejected Partial transaction: ${msg}`);
        }
      }
    } else {
      cycles = Number(await client.estimateCycles(signedTx));
    }
  } catch (err) {
    throw new Error(`Partial precheck failed (fee/RBF/script policy): ${String(err)}`);
  }

  const signedTxBytesHex = ccc.hexFrom(signedTx.toBytes());
  // Persist the exact prechecked signed bytes durably BEFORE RPC broadcast.
  await hooks?.beforeSend?.(signedTxBytesHex);

  let txHash: string;
  try {
    // sendTransactionNoCache avoids polluting CCC's cache with unconfirmed Sponsor change.
    txHash = await client.sendTransactionNoCache(signedTx);
  } catch (err) {
    throw new Error(`Node rejected Partial transaction broadcast: ${String(err)}`);
  }

  return {
    txHash,
    cycles,
    feeShannons: plan.feeShannons,
    feeRateShannonsPerKb: postSignRate,
    sizeBytes: signedSize,
    sponsorInputCount: plan.sponsorCells.length,
    rbfMode: plan.rbfMode,
    signedTxBytesHex,
  };
}

export async function waitForTxCommitted(
  client: ccc.Client,
  txHash: string,
  timeoutMs = 30_000,
): Promise<TxOnChainStatus> {
  const start = Date.now();
  let lastObserved: TxOnChainStatus = "pending";
  while (Date.now() - start < timeoutMs) {
    try {
      const st = await getTxStatus(client, txHash);
      if (st === "committed") return "committed";
      if (st === "rejected") return "rejected";
      lastObserved = st === "pending" || st === "proposed" ? st : "unknown";
    } catch {
      lastObserved = "unknown";
    }
    const remaining = timeoutMs - (Date.now() - start);
    if (remaining <= 0) break;
    await new Promise((r) => setTimeout(r, Math.min(1200, remaining)));
  }
  return lastObserved === "proposed" ? "pending" : lastObserved;
}

/** Pure serialized-size estimate for displaying a fee rate before/around broadcast. */
export function estimatePartialSponsoredTxSizeBytes(params: {
  partialInputCount: number;
  variant?: VaultVariant;
  sponsorInputCount?: number;
  hasChange?: boolean;
}): number {
  const n = Math.max(1, params.partialInputCount);
  const sponsorCount = Math.max(1, params.sponsorInputCount ?? 1);
  const codeHash = `0x${"11".repeat(32)}` as ccc.Hex;
  const secpScript = ccc.Script.from({ codeHash, hashType: "type", args: `0x${"33".repeat(20)}` });
  const dummyWitnessLock = `0x${"00".repeat(getWitnessLockBytes(params.variant ?? "wots-c", "partial"))}` as ccc.Hex;
  const dummyCells = Array.from({ length: sponsorCount }, (_, i) =>
    ccc.Cell.from({
      cellOutput: { capacity: 100n * 100_000_000n, lock: secpScript },
      outPoint: { txHash: `0x${"44".repeat(32)}`, index: i },
      outputData: "0x",
    }),
  );
  const tx = buildSponsoredPartialTx({
    cellDeps: [{ outPoint: { txHash: `0x${"55".repeat(32)}`, index: 0 }, depType: "code" }],
    partialInputs: Array.from({ length: n }, (_, i) => ({
      txHash: `0x${"66".repeat(32)}`,
      index: i,
      capacityShannons: "100000000000",
      outputDataHex: "0x",
    })),
    destinationScript: secpScript,
    outputShannons: BigInt(n) * 100_000_000_000n,
    frozenWitnessLockHex: dummyWitnessLock,
    sponsorScript: secpScript,
    sponsorCells: dummyCells,
    changeShannons: params.hasChange === false ? null : MIN_SECP_CHANGE_SHANNONS,
  });
  return partialTxFeeSizeBytes(tx);
}

export function formatCkb(shannons: bigint): string {
  return ccc.fixedPointToString(shannons);
}
