import { ccc } from "@ckb-ccc/core";
import { TESTNET_SCRIPTS } from "@ckb-ccc/core/advanced";
import { computeCkbTxMessageAll, computeCkbTxPartialMessage } from "./rfc446";
import type {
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
const MIN_SECP_CHANGE_SHANNONS = 61n * 100_000_000n;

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
  hasLocalBurnRecord: boolean,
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
  if (hasLocalBurnRecord) {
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
  const res = await client.getTransaction(txHash);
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

export async function finalizeAndBroadcastSweep(
  client: ccc.Client,
  prepared: PreparedSweepTx,
  witnessLockHex: string,
  waitCommit = true,
  commitTimeoutMs = 30_000,
): Promise<{ txHash: string; cycles: number | null; status: TxOnChainStatus }> {
  const signedWitness = ccc.WitnessArgs.from({
    lock: witnessLockHex as ccc.Hex,
  }).toBytes();
  prepared.tx.witnesses[0] = ccc.hexFrom(signedWitness);

  let cycles: number | null = null;
  try {
    const est = await client.estimateCycles(prepared.tx);
    cycles = Number(est);
  } catch {
    // Fallback if node RPC rejects cycle estimation
  }

  const txHash = await client.sendTransaction(prepared.tx);
  const status = waitCommit ? await waitForTxCommitted(client, txHash, commitTimeoutMs) : "pending";
  return { txHash, cycles, status };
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
): Promise<{ txHash: string; cycles: number | null; status: TxOnChainStatus }> {
  const tx = ccc.Transaction.fromBytes(ccc.bytesFrom(unsignedTxBytesHex));
  const signedWitness = ccc.WitnessArgs.from({
    lock: witnessLockHex as ccc.Hex,
  }).toBytes();
  tx.witnesses[0] = ccc.hexFrom(signedWitness);

  let cycles: number | null = null;
  try {
    const est = await client.estimateCycles(tx);
    cycles = Number(est);
  } catch {
    // Fallback if node RPC rejects cycle estimation
  }

  const txHash = await client.sendTransaction(tx);
  const status = waitCommit ? await waitForTxCommitted(client, txHash, commitTimeoutMs) : "pending";
  return { txHash, cycles, status };
}

export async function broadcastSponsoredPartialTx(
  client: ccc.Client,
  deployment: DeploymentConfig,
  partialInputs: FrozenInputRef[],
  destinationAddress: string,
  outputShannons: bigint,
  frozenWitnessLockHex: string,
  sponsorPrivKeyHex: string,
  feeShannons: bigint,
): Promise<{ txHash: string; cycles: number | null; feeShannons: bigint }> {
  if (partialInputs.length === 0) {
    throw new Error("Missing frozen Partial Sighash input references");
  }
  if (feeShannons < 1_000n) {
    throw new Error("Fee must be at least 1,000 shannons");
  }

  const destAddr = await ccc.Address.fromString(destinationAddress.trim(), client);
  const sponsorSigner = new ccc.SignerCkbPrivateKey(client, sponsorPrivKeyHex);
  const sponsorAddrStr = await sponsorSigner.getRecommendedAddress();
  const sponsorScript = (await ccc.Address.fromString(sponsorAddrStr, client)).script;

  const minNeeded = feeShannons + MIN_SECP_CHANGE_SHANNONS;
  let chosenCell: ccc.Cell | null = null;
  for await (const cell of client.findCellsByLock(sponsorScript, null, true)) {
    if (!cell.cellOutput.type && cell.cellOutput.capacity >= minNeeded) {
      chosenCell = cell;
      break;
    }
  }
  if (!chosenCell) {
    throw new Error(
      `Sponsor (${sponsorAddrStr}) has no live cell with >= ${ccc.fixedPointToString(minNeeded)} CKB`,
    );
  }

  const frozenWitness = ccc.hexFrom(
    ccc.WitnessArgs.from({ lock: frozenWitnessLockHex as ccc.Hex }).toBytes(),
  );
  const witnesses: ccc.Hex[] = [
    frozenWitness,
    ...partialInputs.slice(1).map(() => "0x" as ccc.Hex),
    "0x" as ccc.Hex,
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
    inputs: [
      ...partialInputs.map((inp) => ({
        previousOutput: { txHash: inp.txHash, index: inp.index },
      })),
      { previousOutput: chosenCell.outPoint },
    ],
    outputs: [
      { lock: destAddr.script, capacity: outputShannons },
      {
        lock: sponsorScript,
        capacity: chosenCell.cellOutput.capacity - feeShannons,
      },
    ],
    outputsData: ["0x", "0x"],
    witnesses,
  });

  await tx.addCellDepsOfKnownScripts(client, ccc.KnownScript.Secp256k1Blake160);
  const signedTx = await sponsorSigner.signTransaction(tx);

  let cycles: number | null = null;
  try {
    const est = await client.estimateCycles(signedTx);
    cycles = Number(est);
  } catch (err) {
    throw new Error(`Script verification rejected transaction: ${String(err)}`);
  }

  const txHash = await client.sendTransaction(signedTx);
  return { txHash, cycles, feeShannons };
}

export async function waitForTxCommitted(
  client: ccc.Client,
  txHash: string,
  timeoutMs = 30_000,
): Promise<"committed" | "pending"> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await client.getTransaction(txHash);
    if (res?.status === "committed") {
      return "committed";
    }
    if (res?.status === "rejected") {
      throw new Error(`Transaction ${txHash} rejected: ${res.reason ?? "unknown"}`);
    }
    await new Promise((r) => setTimeout(r, 1200));
  }
  return "pending";
}

export function formatCkb(shannons: bigint): string {
  return ccc.fixedPointToString(shannons);
}
