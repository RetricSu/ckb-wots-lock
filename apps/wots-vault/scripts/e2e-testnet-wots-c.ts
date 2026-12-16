import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ccc } from "@ckb-ccc/core";
import {
  buildVaultLockScript,
  vaultLockToAddress,
} from "../src/ckb";
import {
  computeCkbTxMessageAll,
  computeCkbTxPartialMessage,
} from "../src/rfc446";
import type { DeploymentConfig } from "../src/types";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(appRoot, "../..");
const scriptsJsonPath = path.join(repoRoot, "deployment", "scripts.json");
const wotsCliBin = path.join(appRoot, "src-tauri", "target", "debug", "wots_cli");

const ACCOUNT_0_PRIVKEY =
  "0x6109170b275a09ad54877b82f7d9930f88cab5717d484fb4741ae9d1dd078cd6";

function runWotsCli(args: string[]): Record<string, unknown> {
  const out = execFileSync(wotsCliBin, args, { encoding: "utf8" });
  return JSON.parse(out);
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForCommitted(
  client: ccc.Client,
  txHash: string,
  timeoutMs = 180_000,
): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await client.getTransaction(txHash);
    if (res?.status === "committed") {
      return;
    }
    if (res?.status === "rejected") {
      throw new Error(`Transaction ${txHash} rejected: ${res.reason ?? "unknown"}`);
    }
    await sleep(2_000);
  }
  throw new Error(`Timed out waiting for tx ${txHash} to commit after ${timeoutMs}ms`);
}

async function waitForLiveCell(
  client: ccc.Client,
  outPoint: ccc.OutPointLike,
  timeoutMs = 60_000,
): Promise<ccc.Cell> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const cell = await client.getCellLive(outPoint, true);
    if (cell) {
      return cell;
    }
    await sleep(1_500);
  }
  throw new Error(
    `Timed out waiting for live cell ${outPoint.txHash}:${outPoint.index} after ${timeoutMs}ms`,
  );
}

function loadTestnetDeployment(): DeploymentConfig {
  const rawScripts = JSON.parse(fs.readFileSync(scriptsJsonPath, "utf8"));
  const dep = rawScripts.testnet?.["wots-c-lock"];
  if (!dep) {
    throw new Error(`Missing testnet["wots-c-lock"] in ${scriptsJsonPath}`);
  }
  const cellDep = dep.cellDeps[0].cellDep;
  return {
    network: "testnet",
    rpcUrl: process.env.CKB_TESTNET_RPC_URL ?? "https://testnet.ckb.dev/rpc",
    codeHash: dep.codeHash,
    hashType: dep.hashType,
    depTxHash: cellDep.outPoint.txHash,
    depIndex: Number(cellDep.outPoint.index),
    depType: cellDep.depType,
  };
}

function deriveVault(client: ccc.Client, deployment: DeploymentConfig, label: string) {
  const masterSeedHex = `0x${crypto.randomBytes(32).toString("hex")}`;
  const { lockArgsHex } = runWotsCli(["keygen-c", masterSeedHex, "0"]) as {
    lockArgsHex: string;
  };
  const lockScript = buildVaultLockScript(lockArgsHex, deployment);
  const address = vaultLockToAddress(lockScript, client);
  console.log(`[${label}] Derived WOTS+C address: ${address}`);
  return { masterSeedHex, lockScript, address };
}

async function main() {
  const deployment = loadTestnetDeployment();
  const client = new ccc.ClientPublicTestnet(
    process.env.CKB_TESTNET_RPC_URL ? { url: process.env.CKB_TESTNET_RPC_URL } : undefined,
  );
  const tip = await client.getTip();
  console.log(`Connected to Pudge Testnet at tip block #${tip}`);
  console.log(
    `Using wots-c-lock codeHash=${deployment.codeHash} hashType=${deployment.hashType} dep=${deployment.depTxHash}:${deployment.depIndex}`,
  );

  const funder = new ccc.SignerCkbPrivateKey(client, ACCOUNT_0_PRIVKEY);
  const funderAddress = await funder.getRecommendedAddress();
  const funderScript = (await ccc.Address.fromString(funderAddress, client)).script;
  const startBal = await client.getBalance([funderScript]);
  console.log(`Account #0 (${funderAddress}) balance: ${ccc.fixedPointToString(startBal)} CKB`);

  // =========================================================================
  // Case 1: Single-input All (292 B witness)
  // =========================================================================
  console.log("\n=== Case 1: Single-input All (292 B witness) ===");
  const vault0 = deriveVault(client, deployment, "Case1");
  const fund0Tx = ccc.Transaction.from({
    outputs: [{ lock: vault0.lockScript, capacity: ccc.fixedPointFrom(150) }],
    outputsData: ["0x"],
  });
  await fund0Tx.completeInputsByCapacity(funder);
  await fund0Tx.completeFeeBy(funder, 2000);
  const fund0Hash = await funder.sendTransaction(fund0Tx);
  console.log(`[Case1] Funding 150 CKB tx = ${fund0Hash}`);
  await waitForCommitted(client, fund0Hash);
  const vault0Cell = await waitForLiveCell(client, { txHash: fund0Hash, index: 0 });

  const placeholder292 = ccc.hexFrom(
    ccc.WitnessArgs.from({ lock: `0x${"00".repeat(292)}` as ccc.Hex }).toBytes(),
  );
  const sweep1Tx = ccc.Transaction.from({
    cellDeps: [
      {
        outPoint: { txHash: deployment.depTxHash, index: deployment.depIndex },
        depType: deployment.depType,
      },
    ],
    inputs: [{ previousOutput: vault0Cell.outPoint }],
    outputs: [{ lock: funderScript, capacity: vault0Cell.cellOutput.capacity }],
    outputsData: ["0x"],
    witnesses: [placeholder292],
  });
  const sweep1Bytes = BigInt(sweep1Tx.toBytes().length + 4);
  const sweep1Fee = (sweep1Bytes * 2000n + 999n) / 1000n;
  sweep1Tx.outputs[0].capacity = vault0Cell.cellOutput.capacity - sweep1Fee;

  const digest1 = await computeCkbTxMessageAll(
    sweep1Tx,
    [{ cellOutput: vault0Cell.cellOutput, outputData: vault0Cell.outputData }],
    [0],
  );
  const sign1 = runWotsCli(["sign-c", vault0.masterSeedHex, "0", digest1]) as {
    sigHex: string;
    ctr: number;
  };
  sweep1Tx.witnesses[0] = ccc.hexFrom(
    ccc.WitnessArgs.from({ lock: sign1.sigHex as ccc.Hex }).toBytes(),
  );
  const cycles1 = await client.estimateCycles(sweep1Tx);
  const sweep1Hash = await client.sendTransaction(sweep1Tx);
  console.log(
    `[Case1] Sweep tx = ${sweep1Hash} (ctr=${sign1.ctr}, fee=${sweep1Fee} shannons, estimateCycles=${cycles1})`,
  );
  await waitForCommitted(client, sweep1Hash);
  console.log("[Case1] Committed!");

  // =========================================================================
  // Case 2: Multi-input same Script Group All (292 B witness)
  // =========================================================================
  console.log("\n=== Case 2: Multi-input same Script Group All (292 B witness) ===");
  const vault1 = deriveVault(client, deployment, "Case2");
  const fund1Tx = ccc.Transaction.from({
    outputs: [
      { lock: vault1.lockScript, capacity: ccc.fixedPointFrom(100) },
      { lock: vault1.lockScript, capacity: ccc.fixedPointFrom(100) },
    ],
    outputsData: ["0x", "0x"],
  });
  await fund1Tx.completeInputsByCapacity(funder);
  await fund1Tx.completeFeeBy(funder, 2000);
  const fund1Hash = await funder.sendTransaction(fund1Tx);
  console.log(`[Case2] Funding 2 x 100 CKB tx = ${fund1Hash}`);
  await waitForCommitted(client, fund1Hash);
  const vault1Cell0 = await waitForLiveCell(client, { txHash: fund1Hash, index: 0 });
  const vault1Cell1 = await waitForLiveCell(client, { txHash: fund1Hash, index: 1 });

  const totalCap2 = vault1Cell0.cellOutput.capacity + vault1Cell1.cellOutput.capacity;
  const sweep2Tx = ccc.Transaction.from({
    cellDeps: [
      {
        outPoint: { txHash: deployment.depTxHash, index: deployment.depIndex },
        depType: deployment.depType,
      },
    ],
    inputs: [
      { previousOutput: vault1Cell0.outPoint },
      { previousOutput: vault1Cell1.outPoint },
    ],
    outputs: [{ lock: funderScript, capacity: totalCap2 }],
    outputsData: ["0x"],
    witnesses: [placeholder292, "0x"],
  });
  const sweep2Bytes = BigInt(sweep2Tx.toBytes().length + 4);
  const sweep2Fee = (sweep2Bytes * 2000n + 999n) / 1000n;
  sweep2Tx.outputs[0].capacity = totalCap2 - sweep2Fee;

  const digest2 = await computeCkbTxMessageAll(
    sweep2Tx,
    [
      { cellOutput: vault1Cell0.cellOutput, outputData: vault1Cell0.outputData },
      { cellOutput: vault1Cell1.cellOutput, outputData: vault1Cell1.outputData },
    ],
    [0, 1],
  );
  const sign2 = runWotsCli(["sign-c", vault1.masterSeedHex, "0", digest2]) as {
    sigHex: string;
    ctr: number;
  };
  sweep2Tx.witnesses[0] = ccc.hexFrom(
    ccc.WitnessArgs.from({ lock: sign2.sigHex as ccc.Hex }).toBytes(),
  );
  const cycles2 = await client.estimateCycles(sweep2Tx);
  const sweep2Hash = await client.sendTransaction(sweep2Tx);
  console.log(
    `[Case2] Multi-input sweep tx = ${sweep2Hash} (ctr=${sign2.ctr}, fee=${sweep2Fee} shannons, estimateCycles=${cycles2})`,
  );
  await waitForCommitted(client, sweep2Hash);
  console.log("[Case2] Committed!");

  // =========================================================================
  // Case 3: Partial Sighash (0x01, 293 B witness) — Bump Fee without re-signing
  // =========================================================================
  console.log("\n=== Case 3: Partial Sighash Bump Fee without re-signing (293 B witness) ===");
  const vault2 = deriveVault(client, deployment, "Case3");
  const fund2Tx = ccc.Transaction.from({
    outputs: [
      { lock: vault2.lockScript, capacity: ccc.fixedPointFrom(150) },
      { lock: funderScript, capacity: ccc.fixedPointFrom(100) },
      { lock: funderScript, capacity: ccc.fixedPointFrom(120) },
    ],
    outputsData: ["0x", "0x", "0x"],
  });
  await fund2Tx.completeInputsByCapacity(funder);
  await fund2Tx.completeFeeBy(funder, 2000);
  const fund2Hash = await funder.sendTransaction(fund2Tx);
  console.log(`[Case3] Setup (Vault2 + SponsorA + SponsorB) tx = ${fund2Hash}`);
  await waitForCommitted(client, fund2Hash);
  const vault2Cell = await waitForLiveCell(client, { txHash: fund2Hash, index: 0 });
  const sponsorA = await waitForLiveCell(client, { txHash: fund2Hash, index: 1 });
  const sponsorB = await waitForLiveCell(client, { txHash: fund2Hash, index: 2 });

  const placeholderPartial = ccc.hexFrom(
    ccc.WitnessArgs.from({ lock: `0x01${"00".repeat(292)}` as ccc.Hex }).toBytes(),
  );
  const partialBaseTx = ccc.Transaction.from({
    cellDeps: [
      {
        outPoint: { txHash: deployment.depTxHash, index: deployment.depIndex },
        depType: deployment.depType,
      },
    ],
    inputs: [{ previousOutput: vault2Cell.outPoint }],
    outputs: [{ lock: funderScript, capacity: vault2Cell.cellOutput.capacity }],
    outputsData: ["0x"],
    witnesses: [placeholderPartial],
  });
  const partialDigest = await computeCkbTxPartialMessage(
    partialBaseTx,
    [{ cellOutput: vault2Cell.cellOutput, outputData: vault2Cell.outputData }],
    [0],
  );
  const sign3 = runWotsCli(["sign-c", vault2.masterSeedHex, "0", partialDigest]) as {
    sigHex: string;
    ctr: number;
  };
  const frozenWotsWitness = ccc.hexFrom(
    ccc.WitnessArgs.from({
      lock: `0x01${sign3.sigHex.slice(2)}` as ccc.Hex,
    }).toBytes(),
  );
  console.log(`[Case3] Signed WOTS+C ONCE (293 B Partial Sighash, ctr=${sign3.ctr})`);

  const buildSponsoredTx = async (sponsorCell: ccc.Cell, feeShannons: bigint) => {
    const tx = ccc.Transaction.from({
      cellDeps: [
        {
          outPoint: { txHash: deployment.depTxHash, index: deployment.depIndex },
          depType: deployment.depType,
        },
      ],
      inputs: [
        { previousOutput: vault2Cell.outPoint },
        { previousOutput: sponsorCell.outPoint },
      ],
      outputs: [
        { lock: funderScript, capacity: vault2Cell.cellOutput.capacity },
        { lock: funderScript, capacity: sponsorCell.cellOutput.capacity - feeShannons },
      ],
      outputsData: ["0x", "0x"],
      witnesses: [frozenWotsWitness, "0x"],
    });
    await tx.addCellDepsOfKnownScripts(client, ccc.KnownScript.Secp256k1Blake160);
    return funder.signTransaction(tx);
  };

  const txA = await buildSponsoredTx(sponsorA, 2_000n);
  const cyclesA = await client.estimateCycles(txA);
  console.log(`[Case3] txA (SponsorA, fee=2,000 shannons) estimateCycles = ${cyclesA}`);

  const txB = await buildSponsoredTx(sponsorB, 500_000n);
  const cyclesB = await client.estimateCycles(txB);
  console.log(
    `[Case3] txB (SponsorB, fee=500,000 shannons, same frozen witness) estimateCycles = ${cyclesB}`,
  );

  const txHashA = await client.sendTransaction(txA);
  console.log(`[Case3] Broadcast txA = ${txHashA}`);

  let settledViaB = false;
  let txHashB: string | null = null;
  try {
    txHashB = await client.sendTransaction(txB);
    console.log(`[Case3] Broadcast bumped txB (RBF) = ${txHashB}`);
    await waitForCommitted(client, txHashB);
    settledViaB = true;
    const statusA = await client.getTransaction(txHashA);
    console.log(`[Case3] txB committed! Previous txA status = ${statusA?.status ?? "dropped/unknown"}`);
    if (statusA?.status === "committed") {
      throw new Error(`Expected txA to be replaced by txB, but txA is also committed!`);
    }
  } catch (err) {
    // Only fall back if txA already committed in <1s before txB reached mempool
    const statusA = await client.getTransaction(txHashA);
    if (statusA?.status === "committed") {
      console.log(`[Case3] txA committed before txB could replace it (${txHashA})`);
    } else {
      throw err;
    }
  }

  const remaining = await client.getCellLive(vault2Cell.outPoint, true);
  if (remaining) {
    throw new Error(`Vault2 cell ${vault2Cell.outPoint.txHash}:0 is still live!`);
  }
  const endBal = await client.getBalance([funderScript]);
  console.log(
    `[Case3] Vault2 spent cleanly (settled=${settledViaB ? txHashB : txHashA})! Account #0 ending balance: ${ccc.fixedPointToString(endBal)} CKB`,
  );
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
