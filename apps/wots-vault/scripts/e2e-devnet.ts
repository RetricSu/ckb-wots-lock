import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEVNET_ACCOUNT_1_ADDRESS,
  buildVaultLockScript,
  createDevnetClient,
  fetchVaultChainStatus,
  finalizeAndBroadcastSweep,
  formatCkb,
  fundVaultFromDevnetFaucet,
  prepareSweepTx,
  vaultLockToAddress,
} from "../src/ckb";
import type { DeploymentConfig } from "../src/types";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(appRoot, "../..");
const scriptsJsonPath = path.join(repoRoot, "deployment", "scripts.json");
const wotsCliBin = path.join(appRoot, "src-tauri", "target", "debug", "wots_cli");

function runWotsCli(args: string[]): Record<string, string> {
  const out = execFileSync(wotsCliBin, args, { encoding: "utf8" });
  return JSON.parse(out);
}

async function main() {
  const rawScripts = JSON.parse(fs.readFileSync(scriptsJsonPath, "utf8"));
  const dep = rawScripts.devnet["wots-plus-lock"];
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
  console.log(`Connected to ${deployment.network} at tip block #${tip}`);

  const masterSeedHex = `0x${crypto.randomBytes(32).toString("hex")}`;
  const { lockArgsHex } = runWotsCli(["keygen", masterSeedHex, "0"]);
  const lockScript = buildVaultLockScript(lockArgsHex, deployment);
  const vaultAddr = vaultLockToAddress(lockScript, client);
  console.log(`Derived Vault #0 address: ${vaultAddr}`);
  console.log(`Vault #0 lock.args: ${lockArgsHex}`);

  const before = await fetchVaultChainStatus(client, lockScript, false);
  if (before.status.lifecycle !== "UNUSED") {
    throw new Error(`Expected UNUSED, got ${before.status.lifecycle}`);
  }

  console.log("Funding Vault #0 with 500 CKB from Devnet Account #0...");
  const fundTx = await fundVaultFromDevnetFaucet(client, vaultAddr, 500);
  console.log(`Funded! tx = ${fundTx}`);

  const funded = await fetchVaultChainStatus(client, lockScript, false);
  if (funded.status.lifecycle !== "FUNDED" || funded.status.balanceShannons !== 500_00000000n) {
    throw new Error(`Unexpected funded status: ${JSON.stringify(funded.status)}`);
  }
  console.log(
    `Vault #0 funded on-chain: ${formatCkb(funded.status.balanceShannons)} CKB (${funded.liveCells.length} cell)`,
  );

  const prepared = await prepareSweepTx(
    client,
    deployment,
    funded.liveCells,
    DEVNET_ACCOUNT_1_ADDRESS,
  );
  console.log(`Prepared Sweep tx_hash = ${prepared.txHash}`);
  console.log(`CKB_TX_MESSAGE_ALL (RFC 446) = ${prepared.messageDigestHex}`);

  const { witnessLockHex } = runWotsCli([
    "sign",
    masterSeedHex,
    "0",
    prepared.messageDigestHex,
  ]);
  const { txHash, cycles } = await finalizeAndBroadcastSweep(
    client,
    prepared,
    witnessLockHex,
  );
  console.log(`Sweep committed on devnet! tx = ${txHash}, cycles = ${cycles}`);

  const after = await fetchVaultChainStatus(client, lockScript, false);
  if (after.status.lifecycle !== "BURNED" || after.status.balanceShannons !== 0n) {
    throw new Error(`Expected BURNED with 0 balance, got ${JSON.stringify(after.status)}`);
  }
  console.log("Verified on-chain Vault #0 is now BURNED with 0 live CKB!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
