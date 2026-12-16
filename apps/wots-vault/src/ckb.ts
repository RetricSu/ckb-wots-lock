import { ccc } from "@ckb-ccc/core";
import { TESTNET_SCRIPTS } from "@ckb-ccc/core/advanced";
import { computeCkbTxMessageAll } from "./rfc446";
import type { DeploymentConfig, VaultChainStatus } from "./types";

export const WITNESS_LOCK_BYTES = 2176;

/** Built-in `offckb` devnet Account #0 (test-only genesis account). */
export const DEVNET_FAUCET_PRIVKEY =
  "0x6109170b275a09ad54877b82f7d9930f88cab5717d484fb4741ae9d1dd078cd6";
export const DEVNET_ACCOUNT_1_ADDRESS =
  "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew";

const SECP_CODE_HASH =
  "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8";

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

export async function fundVaultFromDevnetFaucet(
  client: ccc.Client,
  destinationAddress: string,
  amountCkb: number,
): Promise<string> {
  const signer = new ccc.SignerCkbPrivateKey(client, DEVNET_FAUCET_PRIVKEY);
  const toAddr = await ccc.Address.fromString(destinationAddress, client);
  const amountShannons = ccc.fixedPointFrom(amountCkb.toString());

  const tx = ccc.Transaction.from({
    outputs: [{ lock: toAddr.script, capacity: amountShannons }],
  });
  await tx.completeInputsByCapacity(signer);
  await tx.completeFeeBy(signer, 2000);
  const txHash = await signer.sendTransaction(tx);
  await waitForTxCommitted(client, txHash);
  return txHash;
}

export interface PreparedSweepTx {
  tx: ccc.Transaction;
  txHash: string;
  messageDigestHex: string;
  feeShannons: bigint;
  outputShannons: bigint;
  groupIndices: number[];
}

export async function prepareSweepTx(
  client: ccc.Client,
  deployment: DeploymentConfig,
  liveCells: ccc.Cell[],
  destinationAddress: string,
): Promise<PreparedSweepTx> {
  if (liveCells.length === 0) {
    throw new Error("Vault has no live cells to sweep");
  }

  const destAddr = await ccc.Address.fromString(destinationAddress.trim(), client);
  const totalInput = liveCells.reduce(
    (sum, cell) => sum + cell.cellOutput.capacity,
    0n,
  );

  const placeholderWitness = ccc.WitnessArgs.from({
    lock: `0x${"00".repeat(WITNESS_LOCK_BYTES)}`,
  }).toBytes();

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
    witnesses: [ccc.hexFrom(placeholderWitness)],
  });

  // Compute fee at 2,000 shannons / KB including the 2,176-byte WOTS+ witness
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

  const groupIndices = liveCells.map((_, i) => i);
  const inputCells = liveCells.map((cell) => ({
    cellOutput: cell.cellOutput,
    outputData: cell.outputData,
  }));
  const messageDigestHex = await computeCkbTxMessageAll(tx, inputCells, groupIndices);

  return {
    tx,
    txHash: tx.hash(),
    messageDigestHex,
    feeShannons,
    outputShannons,
    groupIndices,
  };
}

export async function finalizeAndBroadcastSweep(
  client: ccc.Client,
  prepared: PreparedSweepTx,
  witnessLockHex: string,
): Promise<{ txHash: string; cycles: number | null }> {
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
  await waitForTxCommitted(client, txHash);
  return { txHash, cycles };
}

export async function waitForTxCommitted(
  client: ccc.Client,
  txHash: string,
  timeoutMs = 30_000,
): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await client.getTransaction(txHash);
    if (res?.status === "committed") {
      return;
    }
    await new Promise((r) => setTimeout(r, 800));
  }
}

export function formatCkb(shannons: bigint): string {
  return ccc.fixedPointToString(shannons);
}
