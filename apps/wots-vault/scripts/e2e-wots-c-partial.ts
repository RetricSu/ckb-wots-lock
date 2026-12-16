import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ccc } from "@ckb-ccc/core";
import {
  buildVaultLockScript,
  createDevnetClient,
  fetchVaultChainStatus,
  fundVaultFromDevnetFaucet,
  vaultLockToAddress,
  waitForTxCommitted,
} from "../src/ckb";
import { computeCkbTxPartialMessage } from "../src/rfc446";
import type { DeploymentConfig } from "../src/types";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(appRoot, "../..");
const scriptsJsonPath = path.join(repoRoot, "deployment", "scripts.json");
const wotsCliBin = path.join(appRoot, "src-tauri", "target", "debug", "wots_cli");

const SPONSOR_PRIVKEY =
  "0x9f315d5a9618a39fdc487c7a67a8581d40b045bd7a42d83648ca80ef3b2cb4a1"; // offckb Account #1
const RECIPIENT_ADDRESS =
  "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqvarm0tahu0qfkq6ktuf3wd8azaas0h24c9myfz6"; // offckb Account #2

function runWotsCli(args: string[]): Record<string, unknown> {
  const out = execFileSync(wotsCliBin, args, { encoding: "utf8" });
  return JSON.parse(out);
}

async function main() {
  const rawScripts = JSON.parse(fs.readFileSync(scriptsJsonPath, "utf8"));
  const dep = rawScripts.devnet["wots-c-lock"];
  const cellDep = dep.cellDeps[0].cellDep;
  const deployment: DeploymentConfig = {
    network: "devnet",
    rpcUrl: process.env.CKB_RPC_URL ?? "http://127.0.0.1:8114",
    codeHash: dep.codeHash,
    hashType: dep.hashType,
    depTxHash: cellDep.outPoint.txHash,
    depIndex: cellDep.outPoint.index,
    depType: cellDep.depType,
  };

  const client = await createDevnetClient(deployment.rpcUrl);
  const tip = await client.getTip();
  console.log(`Connected to devnet at tip block #${tip}`);

  // 1. Create two distinct Sponsor fee cells on Account #1 so Fee A and Fee B use different OutPoints
  const sponsorSigner = new ccc.SignerCkbPrivateKey(client, SPONSOR_PRIVKEY);
  const sponsorAddr = await sponsorSigner.getRecommendedAddress();
  console.log("Creating two distinct Sponsor fee cells on Devnet Account #1...");
  await fundVaultFromDevnetFaucet(client, sponsorAddr, 200);
  await fundVaultFromDevnetFaucet(client, sponsorAddr, 300);

  const sponsorCells: ccc.Cell[] = [];
  for await (const c of sponsorSigner.findCells()) {
    sponsorCells.push(c);
    if (sponsorCells.length >= 2) break;
  }
  if (sponsorCells.length < 2) {
    throw new Error("Expected at least 2 sponsor cells");
  }
  const [sponsorA, sponsorB] = sponsorCells;

  // 2. Fund a fresh WOTS+C Vault with 500 CKB
  const masterSeedHex = `0x${crypto.randomBytes(32).toString("hex")}`;
  const { lockArgsHex } = runWotsCli(["keygen-c", masterSeedHex, "0"]) as {
    lockArgsHex: string;
  };
  const lockScript = buildVaultLockScript(lockArgsHex, deployment);
  const vaultAddr = vaultLockToAddress(lockScript, client);
  console.log(`Derived WOTS+C Vault #0 address: ${vaultAddr}`);
  const fundTx = await fundVaultFromDevnetFaucet(client, vaultAddr, 500);
  console.log(`Funded 500 CKB! tx = ${fundTx}`);

  const funded = await fetchVaultChainStatus(client, lockScript, false);
  const vaultCell = funded.liveCells[0];
  if (!vaultCell) throw new Error("Vault cell missing");

  // 3. Construct Partial Sighash message (binds Vault cell + Output[0] exact 500 CKB to Account #2)
  const recipientAddr = await ccc.Address.fromString(RECIPIENT_ADDRESS, client);
  const placeholderPartial = ccc.WitnessArgs.from({
    lock: `0x01${"00".repeat(292)}`,
  }).toBytes();

  const partialBaseTx = ccc.Transaction.from({
    cellDeps: [
      {
        outPoint: { txHash: deployment.depTxHash, index: deployment.depIndex },
        depType: deployment.depType,
      },
    ],
    inputs: [{ previousOutput: vaultCell.outPoint }],
    outputs: [{ lock: recipientAddr.script, capacity: vaultCell.cellOutput.capacity }],
    outputsData: ["0x"],
    witnesses: [ccc.hexFrom(placeholderPartial)],
  });

  const partialDigest = await computeCkbTxPartialMessage(
    partialBaseTx,
    [{ cellOutput: vaultCell.cellOutput, outputData: vaultCell.outputData }],
    [0],
  );
  console.log(`Partial Sighash digest = ${partialDigest}`);

  // Sign WOTS+C ONCE and freeze the 293-byte witness lock payload!
  const { sigHex, ctr } = runWotsCli([
    "sign-c",
    masterSeedHex,
    "0",
    partialDigest,
  ]) as { sigHex: string; ctr: number };
  const frozenWotsWitness = ccc.hexFrom(
    ccc.WitnessArgs.from({
      lock: `0x01${sigHex.slice(2)}` as ccc.Hex,
    }).toBytes(),
  );
  console.log(`Signed WOTS+C ONCE (293 B witness, ctr=${ctr})`);

  // Helper to attach any Sponsor cell & fee WITHOUT touching `frozenWotsWitness`
  const buildSponsoredTx = async (sponsorCell: ccc.Cell, feeShannons: bigint) => {
    const tx = ccc.Transaction.from({
      cellDeps: [
        {
          outPoint: { txHash: deployment.depTxHash, index: deployment.depIndex },
          depType: deployment.depType,
        },
      ],
      inputs: [
        { previousOutput: vaultCell.outPoint },
        { previousOutput: sponsorCell.outPoint },
      ],
      outputs: [
        { lock: recipientAddr.script, capacity: vaultCell.cellOutput.capacity },
        {
          lock: (await ccc.Address.fromString(sponsorAddr, client)).script,
          capacity: sponsorCell.cellOutput.capacity - feeShannons,
        },
      ],
      outputsData: ["0x", "0x"],
      witnesses: [frozenWotsWitness, "0x"],
    });
    await tx.addCellDepsOfKnownScripts(client, ccc.KnownScript.Secp256k1Blake160);
    return sponsorSigner.signTransaction(tx);
  };

  // 4. Test Fee A (estimate_cycles on live devnet node)
  const txA = await buildSponsoredTx(sponsorA, 500_000n);
  const cyclesA = await client.estimateCycles(txA);
  console.log(
    `Sponsor A (fee 0.005 CKB, OutPoint ${sponsorA.outPoint.txHash.slice(0, 10)}...) -> estimateCycles = ${cyclesA}`,
  );

  // 5. Swap to Sponsor B (10x fee bump = 0.05 CKB) WITHOUT re-signing WOTS+C, estimate & broadcast!
  const txB = await buildSponsoredTx(sponsorB, 5_000_000n);
  const cyclesB = await client.estimateCycles(txB);
  console.log(
    `Sponsor B (fee 0.05 CKB, OutPoint ${sponsorB.outPoint.txHash.slice(0, 10)}...) WITHOUT re-signing WOTS+C -> estimateCycles = ${cyclesB}`,
  );

  const txHash = await client.sendTransaction(txB);
  await waitForTxCommitted(client, txHash);
  console.log(`Fee-bumped WOTS+C Partial Sighash tx committed! tx = ${txHash}`);

  const after = await fetchVaultChainStatus(client, lockScript, false);
  if (after.status.lifecycle !== "BURNED" || after.status.balanceShannons !== 0n) {
    throw new Error(`Expected BURNED with 0 balance, got ${JSON.stringify(after.status)}`);
  }
  console.log("Verified WOTS+C Vault #0 spent 100% of its 500 CKB to recipient and is BURNED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
