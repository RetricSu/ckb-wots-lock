import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

/**
 * Opt-in real-node Devnet precheck for Partial dynamic fee & Sponsor conflict-aware coin selection.
 * Run against a local devnet whose min_rbf_rate > min_fee_rate (offckb default: 1500 vs 1000).
 *
 * Required env:
 *   CKB_RPC_URL          e.g. http://127.0.0.1:28114
 * Optional env:
 *   ELF_DIR              dir containing wots-c-lock and wots-plus-lock stripped ELFs
 *   WOTS_CLI_BIN         path to compiled wots_cli binary
 */
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(appRoot, "../..");
const rpcUrl = process.env.CKB_RPC_URL || "http://127.0.0.1:8114";
const elfDir = process.env.ELF_DIR || path.join(repoRoot, "build", "release");
const wotsCliBin = process.env.WOTS_CLI_BIN || path.join(appRoot, "src-tauri", "target", "debug", "wots_cli");

const tmpDir = fs.mkdtempSync(path.join(appRoot, ".partial-devnet-e2e-"));
try {
  const esbuildDir = fs.readdirSync(path.join(appRoot, "node_modules", ".pnpm")).find((e) => /^esbuild@\d/.test(e));
  const esbuildBin = path.join(appRoot, "node_modules", ".pnpm", esbuildDir, "node_modules", "esbuild", "bin", "esbuild");
  execFileSync(
    esbuildBin,
    ["src/ckb.ts", "--bundle", "--platform=node", "--format=cjs", "--external:@ckb-ccc/core", "--external:@ckb-ccc/core/*", `--outdir=${tmpDir}`],
    { cwd: appRoot, stdio: "inherit" },
  );
  fs.writeFileSync(path.join(tmpDir, "package.json"), JSON.stringify({ type: "commonjs" }));

  const require = createRequire(import.meta.url);
  const ckbMod = require(path.join(tmpDir, "ckb.js"));
  const { ccc } = require("@ckb-ccc/core");

  const client = await ckbMod.createDevnetClient(rpcUrl);
  const poolPolicy = await ckbMod.getPartialPoolPolicy(client);
  console.log("Connected:", rpcUrl, "pool policy:", poolPolicy);
  assert.ok(poolPolicy.minRbfRate > poolPolicy.minFeeRate, "devnet must enable RBF for this precheck");

  const faucetSigner = new ccc.SignerCkbPrivateKey(client, ckbMod.DEVNET_FAUCET_PRIVKEY);
  const faucetScript = (await faucetSigner.getRecommendedAddressObj()).script;
  const faucetBal = await client.getBalance([faucetScript]);
  console.log("Faucet balance (CKB):", ccc.fixedPointToString(faucetBal));
  assert.ok(faucetBal > 10_000n * 100_000_000n, "faucet needs funding");

  function runWotsCli(args) {
    return JSON.parse(execFileSync(wotsCliBin, args, { encoding: "utf8" }));
  }

  async function sendOutputsFromFaucet(outputs) {
    await client.cache.clear();
    const tx = ccc.Transaction.from({ outputs });
    await tx.completeInputsByCapacity(faucetSigner);
    await tx.completeFeeBy(faucetSigner, 2_000);
    const signed = await faucetSigner.signTransaction(tx);
    const txHash = await client.sendTransactionNoCache(signed);
    const st = await ckbMod.waitForTxCommitted(client, txHash, 60_000);
    assert.equal(st, "committed", `faucet funding tx ${txHash} failed to commit`);
    return txHash;
  }

  async function deployContract(elfName) {
    const bytes = fs.readFileSync(path.join(elfDir, elfName));
    const codeHash = ccc.hashCkb(bytes);
    const occupied = BigInt(bytes.length + 200) * 100_000_000n;
    await client.cache.clear();
    const tx = ccc.Transaction.from({
      outputs: [{ lock: faucetScript, capacity: occupied }],
      outputsData: [ccc.hexFrom(bytes)],
    });
    await tx.completeInputsByCapacity(faucetSigner);
    await tx.completeFeeBy(faucetSigner, 2_000);
    const signed = await faucetSigner.signTransaction(tx);
    const txHash = await client.sendTransactionNoCache(signed);
    const st = await ckbMod.waitForTxCommitted(client, txHash, 60_000);
    assert.equal(st, "committed");
    return {
      network: "devnet",
      variant: elfName === "wots-c-lock" ? "wots-c" : "wots-plus",
      rpcUrl,
      codeHash,
      hashType: "data1",
      depTxHash: txHash,
      depIndex: 0,
      depType: "code",
    };
  }

  async function fetchVaultCellsUncached(lockScript) {
    for (let attempt = 0; attempt < 20; attempt++) {
      const cells = [];
      for await (const c of client.findCellsOnChain({ script: lockScript, scriptType: "lock", scriptSearchMode: "exact", withData: true })) {
        cells.push(c);
      }
      if (cells.length > 0) return cells;
      await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error("Vault live cells not visible via uncached indexer after commit");
  }

  async function makeFundedVault(variant, dep, count, amountCkbEach = 100n) {
    const master = `0x${crypto.randomBytes(32).toString("hex")}`;
    const kg = variant === "wots-c"
      ? runWotsCli(["keygen-c", master, "0"])
      : runWotsCli(["keygen", master, "0"]);
    const lock = ckbMod.buildVaultLockScript(kg.lockArgsHex, dep);
    const addr = ckbMod.vaultLockToAddress(lock, client);
    const cap = amountCkbEach * 100_000_000n;
    await sendOutputsFromFaucet(Array.from({ length: count }, () => ({ lock, capacity: cap })));
    const liveCells = await fetchVaultCellsUncached(lock);
    assert.equal(liveCells.length, count);
    return { master, addr, liveCells };
  }

  async function prepareAndSign(variant, dep, vault, countLabel) {
    const dest = ckbMod.DEVNET_ACCOUNT_1_ADDRESS;
    const prep = await ckbMod.prepareSweepTx(client, dep, vault.liveCells, dest, "partial");
    let witnessLockHex;
    if (variant === "wots-c") {
      const { sigHex } = runWotsCli(["sign-c", vault.master, "0", prep.messageDigestHex]);
      witnessLockHex = `0x01${sigHex.slice(2)}`;
    } else {
      const { witnessLockHex: w } = runWotsCli(["sign", vault.master, "0", prep.messageDigestHex]);
      witnessLockHex = `0x01${w.slice(2)}`;
    }
    assert.equal((witnessLockHex.length - 2) / 2, ckbMod.getWitnessLockBytes(variant, "partial"));
    console.log(`${countLabel}: signed Partial digest once, witnessLock=${(witnessLockHex.length - 2) / 2} B, inputs=${vault.liveCells.length}`);
    return { prep, witnessLockHex, dest };
  }

  // Deploy fresh ELFs on this devnet.
  const v2Dep = await deployContract("wots-c-lock");
  const v1Dep = await deployContract("wots-plus-lock");
  console.log("Deployed wots-c-lock:", v2Dep.codeHash, "wots-plus-lock:", v1Dep.codeHash);

  // Dedicated fresh sponsor wallets so cell sets are controlled.
  const initialSponsorPriv = `0x${crypto.randomBytes(32).toString("hex")}`;
  const initialSponsorSigner = new ccc.SignerCkbPrivateKey(client, initialSponsorPriv);
  const initialSponsorLock = (await initialSponsorSigner.getRecommendedAddressObj()).script;
  await sendOutputsFromFaucet(Array.from({ length: 6 }, () => ({ lock: initialSponsorLock, capacity: 500n * 100_000_000n })));

  // --- Case 1: v1 Partial default fee rate (1000 sh/KB), real node precheck + commit ---
  const v1Vault = await makeFundedVault("wots-plus", v1Dep, 1, 100n);
  const v1Signed = await prepareAndSign("wots-plus", v1Dep, v1Vault, "Case1 v1");
  const v1Res = await ckbMod.broadcastSponsoredPartialTx(client, {
    deployment: v1Dep,
    partialInputs: v1Signed.prep.partialInputs,
    destinationAddress: v1Signed.dest,
    outputShannons: v1Signed.prep.outputShannons,
    frozenWitnessLockHex: v1Signed.witnessLockHex,
    sponsorPrivKeyHex: initialSponsorPriv,
    fee: {}, // default rate = 1000 sh/KB
  });
  console.log("Case1 v1 Partial broadcast result:", v1Res);
  assert.ok(v1Res.feeShannons > 2_000n);
  assert.ok(v1Res.feeShannons * 1_000n >= BigInt(v1Res.sizeBytes) * 1_000n);
  assert.ok(v1Res.feeRateShannonsPerKb >= 1_000n);
  assert.equal(await ckbMod.waitForTxCommitted(client, v1Res.txHash, 60_000), "committed");
  console.log("✅ Case 1 passed (committed):", v1Res.txHash);

  // --- Case 2: 30-input v2 Partial default fee rate, real node precheck + commit ---
  const v2Vault30 = await makeFundedVault("wots-c", v2Dep, 30, 100n);
  const v2Signed30 = await prepareAndSign("wots-c", v2Dep, v2Vault30, "Case2 v2-30");
  const v2Res30 = await ckbMod.broadcastSponsoredPartialTx(client, {
    deployment: v2Dep,
    partialInputs: v2Signed30.prep.partialInputs,
    destinationAddress: v2Signed30.dest,
    outputShannons: v2Signed30.prep.outputShannons,
    frozenWitnessLockHex: v2Signed30.witnessLockHex,
    sponsorPrivKeyHex: initialSponsorPriv,
    fee: {},
  });
  console.log("Case2 30-input v2 Partial broadcast result:", v2Res30);
  assert.ok(v2Res30.sizeBytes > 2_000);
  assert.ok(v2Res30.feeRateShannonsPerKb >= 1_000n);
  assert.ok(v2Res30.feeShannons * 1_000n >= BigInt(v2Res30.sizeBytes) * 1_000n);
  assert.equal(await ckbMod.waitForTxCommitted(client, v2Res30.txHash, 60_000), "committed");
  console.log("✅ Case 2 passed (committed):", v2Res30.txHash);

  // --- Case 3: multiple small Sponsor UTXOs merged on real chain ---
  const smallSponsorPriv = `0x${crypto.randomBytes(32).toString("hex")}`;
  const smallSponsorSigner = new ccc.SignerCkbPrivateKey(client, smallSponsorPriv);
  const smallSponsorLock = (await smallSponsorSigner.getRecommendedAddressObj()).script;
  await sendOutputsFromFaucet(Array.from({ length: 5 }, () => ({ lock: smallSponsorLock, capacity: 20n * 100_000_000n })));

  const vSmallVault = await makeFundedVault("wots-c", v2Dep, 1, 100n);
  const vSmallSigned = await prepareAndSign("wots-c", v2Dep, vSmallVault, "Case3 small-sponsor");
  const smallRes = await ckbMod.broadcastSponsoredPartialTx(client, {
    deployment: v2Dep,
    partialInputs: vSmallSigned.prep.partialInputs,
    destinationAddress: vSmallSigned.dest,
    outputShannons: vSmallSigned.prep.outputShannons,
    frozenWitnessLockHex: vSmallSigned.witnessLockHex,
    sponsorPrivKeyHex: smallSponsorPriv,
    fee: { feeRateShannonsPerKb: 1_000n },
  });
  console.log("Case3 small Sponsor UTXOs result:", smallRes);
  assert.ok(smallRes.sponsorInputCount >= 2, `expected >=2 merged sponsor inputs, got ${smallRes.sponsorInputCount}`);
  assert.ok(smallRes.feeRateShannonsPerKb >= 1_000n);
  assert.equal(await ckbMod.waitForTxCommitted(client, smallRes.txHash, 60_000), "committed");
  console.log("✅ Case 3 passed (committed, merged inputs =", smallRes.sponsorInputCount, ")");

  // --- Case 4: immediate RBF bump excludes txA change, no WOTS re-sign, policy failure clear ---
  const bumpSponsorPriv = `0x${crypto.randomBytes(32).toString("hex")}`;
  const bumpSponsorSigner = new ccc.SignerCkbPrivateKey(client, bumpSponsorPriv);
  const bumpSponsorLock = (await bumpSponsorSigner.getRecommendedAddressObj()).script;
  await sendOutputsFromFaucet(Array.from({ length: 3 }, () => ({ lock: bumpSponsorLock, capacity: 200n * 100_000_000n })));

  const rbfVault = await makeFundedVault("wots-c", v2Dep, 1, 100n);
  const rbfSigned = await prepareAndSign("wots-c", v2Dep, rbfVault, "Case4 rbf");

  const txARes = await ckbMod.broadcastSponsoredPartialTx(client, {
    deployment: v2Dep,
    partialInputs: rbfSigned.prep.partialInputs,
    destinationAddress: rbfSigned.dest,
    outputShannons: rbfSigned.prep.outputShannons,
    frozenWitnessLockHex: rbfSigned.witnessLockHex,
    sponsorPrivKeyHex: bumpSponsorPriv,
    fee: { feeRateShannonsPerKb: 1_000n },
  });
  console.log("Case4 txA:", txARes);
  const stA = await ckbMod.getTxStatus(client, txARes.txHash);
  console.log("Case4 txA status right after broadcast:", stA);
  assert.ok(stA === "pending" || stA === "proposed" || stA === "committed");

  // Negative real-chain check: changing Output[0] capacity without re-signing must fail VM precheck.
  const tamperPlan = await ckbMod.planSponsoredPartialTx(client, {
    deployment: v2Dep,
    partialInputs: rbfSigned.prep.partialInputs,
    destinationAddress: rbfSigned.dest,
    outputShannons: rbfSigned.prep.outputShannons,
    frozenWitnessLockHex: rbfSigned.witnessLockHex,
    sponsorPrivKeyHex: bumpSponsorPriv,
  });
  assert.equal(tamperPlan.sponsorCells.some((c) => c.outPoint.txHash === txARes.txHash), false, "txA change excluded from tamper plan too");
  const tamperTx = tamperPlan.tx.clone();
  tamperTx.outputs[0].capacity += 1n;
  const tamperSigned = await new ccc.SignerCkbPrivateKey(client, bumpSponsorPriv).signTransaction(tamperTx);
  let tamperRejected = false;
  try {
    await client.estimateCycles(tamperSigned);
  } catch (err) {
    tamperRejected = true;
    console.log("Case4 tampered Output[0] rejected by VM as expected:", String(err).slice(0, 200));
  }
  assert.ok(tamperRejected, "tampered Output[0] with old frozen WOTS signature MUST be rejected");

  if (stA === "pending" || stA === "proposed") {
    // Bump fee below RBF minimum -> must fail clearly before broadcast.
    const bumpPlanHigh = await ckbMod.planSponsoredPartialTx(client, {
      deployment: v2Dep,
      partialInputs: rbfSigned.prep.partialInputs,
      destinationAddress: rbfSigned.dest,
      outputShannons: rbfSigned.prep.outputShannons,
      frozenWitnessLockHex: rbfSigned.witnessLockHex,
      sponsorPrivKeyHex: bumpSponsorPriv,
      fee: { targetFeeShannons: 2_000_000n, replaceTxHash: txARes.txHash },
    });
    await assert.rejects(
      ckbMod.broadcastSponsoredPartialTx(client, {
        deployment: v2Dep,
        partialInputs: rbfSigned.prep.partialInputs,
        destinationAddress: rbfSigned.dest,
        outputShannons: rbfSigned.prep.outputShannons,
        frozenWitnessLockHex: rbfSigned.witnessLockHex,
        sponsorPrivKeyHex: bumpSponsorPriv,
        fee: { targetFeeShannons: bumpPlanHigh.minRequiredFeeShannons - 1n, replaceTxHash: txARes.txHash },
      }),
      /Fee too low for node RBF policy/,
    );

    const txBRes = await ckbMod.broadcastSponsoredPartialTx(client, {
      deployment: v2Dep,
      partialInputs: rbfSigned.prep.partialInputs,
      destinationAddress: rbfSigned.dest,
      outputShannons: rbfSigned.prep.outputShannons,
      frozenWitnessLockHex: rbfSigned.witnessLockHex,
      sponsorPrivKeyHex: bumpSponsorPriv,
      fee: { targetFeeShannons: BigInt(Math.max(Number(bumpPlanHigh.minRequiredFeeShannons) + 500, 10_000)), replaceTxHash: txARes.txHash, excludeTxHashes: [txARes.txHash] },
    });
    console.log("Case4 txB RBF result:", txBRes);
    assert.equal(txBRes.rbfMode, "replace-pending");
    assert.equal(txBRes.feeShannons, BigInt(Math.max(Number(bumpPlanHigh.minRequiredFeeShannons) + 500, 10_000)));
    // Verify txB inputs do not reference txA outputs via direct RPC tx lookup.
    const txBRpc = await client.getTransactionNoCache(txBRes.txHash);
    assert.ok(txBRpc.transaction.inputs.every((inp) => inp.previousOutput.txHash !== txARes.txHash));
    assert.equal(await ckbMod.waitForTxCommitted(client, txBRes.txHash, 60_000), "committed");
    console.log("✅ Case 4 passed (txB RBF committed without WOTS re-sign, txA change excluded):", txBRes.txHash);
  } else {
    console.log("⚠️ Case 4 txA mined before bump window; RBF live branch skipped (fast 0.5s mining).");
  }

  console.log("\nALL DEVNET PARTIAL FEE/COIN-SELECTION PRECHECKS PASSED");
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
