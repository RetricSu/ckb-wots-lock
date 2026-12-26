#!/usr/bin/env node
/**
 * End-to-end verification of WOOV Mobile Guard protocol v2:
 *
 * 1. Cross-language parity (Rust `guard.rs`/`keystore.rs` <-> TS `mobileGuardProtocol.ts`):
 *    - Every Rust-generated production URI parses in TS and re-encodes byte-identically.
 *    - TS `computeGuardCode6` matches Rust `compute_guard_code6` for all 5 domains.
 *    - TS `computeQrAuthTagHex`/`verifyQrAuthTagHex` + `build*QrAuthMessage` accept Rust's
 *      256-bit HMAC origin tags and reject single-field/1-bit tampering.
 *    - `previewMock.ts` v2 generators also round-trip cleanly through `parseGuardUri` + QRCode.create.
 *    - Legacy `v: 1` JSON URIs still parse; unsupported versions (`v: 99` JSON, `0x03` binary)
 *      fail with clear readable errors and never throw non-Error/panic.
 *
 * 2. Real `QRCode.create(uri, { errorCorrectionLevel: "M" })` capacity & density for all 52
 *    Rust-generated production URIs (PAIR / BACKUP / APPROVE / BURN / HANDOVER parameter matrix).
 *
 * 3. `jsQR` single-code decoding verification (clean camera ppm 1..4, exact browser SVG raster,
 *    and mild blur + glare + noise pass-rate ladder).
 *
 * 4. `buildQrSvgPath` / `QrCodeBox` non-throwing behavior on oversized payloads, and
 *    `tryPersistMobileGuardState` QuotaExceededError atomic fail-safe behavior under simulated
 *    WebKit 5 MiB localStorage quota.
 *
 * Run from anywhere:
 *   node apps/wots-vault/scripts/verify-guard-v2-qr.mjs
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import QRCode from "qrcode";
import jsQR from "jsqr";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(__dirname, "..");
const workspace = path.resolve(appDir, "../..");

const proto = await import(path.join(appDir, "src/mobileGuardProtocol.ts"));
const { buildQrSvgPath } = await import(path.join(appDir, "src/qrUtils.ts"));
const {
  GUARD_PROTOCOL_VERSION,
  MOBILE_GUARD_STORAGE_KEY,
  MOBILE_GUARD_STORAGE_QUOTA_BYTES,
  MOBILE_GUARD_STORAGE_WARN_BYTES,
  buildApproveQrAuthMessage,
  buildBackupQrAuthMessage,
  buildBurnQrAuthMessage,
  computeGuardCode6,
  computeQrAuthTagHex,
  createEmptyMobileGuardState,
  encodeGuardUri,
  estimateMobileGuardStateBytes,
  parseGuardUri,
  tryCommitMobileGuardState,
  tryPersistMobileGuardState,
  verifyQrAuthTagHex,
  computeKeystoreDigestHex,
  withMobileGuardStateLock,
} = proto;

assert.equal(GUARD_PROTOCOL_VERSION, 2, "GUARD_PROTOCOL_VERSION must be 2");

// ---------------------------------------------------------------------------
// 0. Run real Rust example to obtain production-generated URIs
// ---------------------------------------------------------------------------
console.log("Running Rust `guard_v2_vectors` example...");
const cargoManifest = path.join(appDir, "src-tauri", "Cargo.toml");
const rustStdout = execFileSync(
  "cargo",
  ["run", "--quiet", "--manifest-path", cargoManifest, "--example", "guard_v2_vectors"],
  { encoding: "utf8", cwd: workspace, maxBuffer: 64 * 1024 * 1024 },
);
const rustData = JSON.parse(rustStdout.trim());
const qrCases = rustData.qr_cases;
const parityUris = rustData.parity_uris;
console.log(`Loaded ${qrCases.length} production Rust QR cases + ${parityUris.length} pinned parity vectors.`);

function authMessageFor(parsed) {
  if (parsed.action === "backup") return buildBackupQrAuthMessage(parsed.payload);
  if (parsed.action === "approve") return buildApproveQrAuthMessage(parsed.payload);
  if (parsed.action === "burn") return buildBurnQrAuthMessage(parsed.payload);
  return null;
}

async function expectedCode6ForCase(secret, c, payload) {
  switch (c.action) {
    case "pair":
      return computeGuardCode6(secret, "PAIR", payload.deviceId, "pair", payload.keystoreDigestHex);
    case "backup":
      return computeGuardCode6(secret, "BACKUP", payload.deviceId, payload.lockArgsHex, payload.contentHashHex);
    case "approve":
      return computeGuardCode6(secret, "APPROVE", payload.deviceId, payload.lockArgsHex, payload.sighashDigestHex);
    case "burn":
      return computeGuardCode6(secret, "BURN", payload.deviceId, payload.lockArgsHex, payload.burnRecord.txHash);
    case "handover":
      return computeGuardCode6(
        payload.newPairingSecretHex,
        "HANDOVER",
        payload.newDeviceId,
        "handover",
        payload.keystoreDigestHex,
      );
    default:
      throw new Error(`Unknown action ${c.action}`);
  }
}

// ---------------------------------------------------------------------------
// 1. Cross-language parity & security invariants
// ---------------------------------------------------------------------------
console.log("\n=== 1. Cross-language parity (Rust <-> TS) ===");
const allCases = [...qrCases, ...parityUris];
let pairCount = 0;
let authCheckedCount = 0;

for (const c of allCases) {
  const parsed = await parseGuardUri(c.uri);
  assert.equal(parsed.action, c.action, `${c.label || "parity"} action mismatch`);
  assert.equal(parsed.payload.v, 2, `${c.label || "parity"} expected v=2 payload`);

  // TS re-encoding of parsed Rust payload must reproduce the exact Rust URI string.
  const reencoded = encodeGuardUri(c.action, parsed.payload);
  assert.equal(reencoded, c.uri, `TS re-encode mismatch for ${c.label || c.action}`);

  // TS WebCrypto 6-digit code matches Rust compute_guard_code6.
  const tsCode = await expectedCode6ForCase(c.pairing_secret_hex, c, parsed.payload);
  assert.equal(tsCode, c.expected_code6, `code6 mismatch for ${c.label || c.action}`);

  const authMsg = authMessageFor(parsed);
  if (authMsg !== null) {
    authCheckedCount++;
    const payload = parsed.payload;
    // Verify Rust's HMAC tag with TS canonical message + WebCrypto HMAC.
    const ok = await verifyQrAuthTagHex(c.pairing_secret_hex, authMsg, payload.authTagHex);
    assert.equal(ok, true, `TS failed to verify Rust HMAC tag on ${c.label}`);
    const tsTag = await computeQrAuthTagHex(c.pairing_secret_hex, authMsg);
    assert.equal(tsTag, payload.authTagHex, `TS HMAC tag mismatch on ${c.label || c.action}`);
    if (c.expected_auth_tag_hex != null) {
      assert.equal(tsTag, c.expected_auth_tag_hex, `TS HMAC tag mismatch on ${c.label}`);
    }

    // 1-bit tamper of tag rejected.
    const tamperedTag = payload.authTagHex.slice(0, -2) + (payload.authTagHex.slice(-2) === "00" ? "01" : "00");
    assert.equal(await verifyQrAuthTagHex(c.pairing_secret_hex, authMsg, tamperedTag), false);

    // Field tamper on canonical message rejected:
    if (parsed.action === "backup") {
      const mut = { ...payload, rev: payload.rev + 1 };
      assert.equal(await verifyQrAuthTagHex(c.pairing_secret_hex, buildBackupQrAuthMessage(mut), payload.authTagHex), false);
    } else if (parsed.action === "approve") {
      const mut = { ...payload, destination: payload.destination + "x" };
      assert.equal(await verifyQrAuthTagHex(c.pairing_secret_hex, buildApproveQrAuthMessage(mut), payload.authTagHex), false);
      const mut2 = { ...payload, feeShannons: String(BigInt(payload.feeShannons) + 1n) };
      assert.equal(await verifyQrAuthTagHex(c.pairing_secret_hex, buildApproveQrAuthMessage(mut2), payload.authTagHex), false);
    } else if (parsed.action === "burn") {
      const mut = {
        ...payload,
        burnRecord: { ...payload.burnRecord, txHash: "0x" + "00".repeat(32) },
      };
      assert.equal(await verifyQrAuthTagHex(c.pairing_secret_hex, buildBurnQrAuthMessage(mut), payload.authTagHex), false);
    }
  }

  if (c.action === "pair") {
    pairCount++;
    assert.equal(parsed.payload.inlineEnvelope, undefined, "production PAIR must not inline base envelope");
  }
  if (c.label === "pair_devname_bom") {
    assert.ok(parsed.payload.deviceName.startsWith("\u{feff}") && parsed.payload.deviceName.endsWith("\u{feff}"), "leading/trailing U+FEFF must be preserved verbatim");
  }
}

// Pin exact deterministic vectors (hardcoded shared expected values).
const pinnedExpected = {
  pair: { code6: "634346" },
  backup: { code6: "302637", tag: "0x91cc148aa8688ffb0db8003fce697a165770aa7e4e4a4700f72ba27274a015a5" },
  approve: { code6: "564955", tag: "0x33cf0d87bf11aa7c982be735b3f68a8042c2ed95043b4b5d6e7d36a33932f0e6" },
  burn: { code6: "123428", tag: "0xcb030d2c98dc45fb42f6e9457014bf1e11340524e48c421bffcf2e1697970def" },
  handover: { code6: "907623" },
};
for (const p of parityUris) {
  const exp = pinnedExpected[p.action];
  assert.equal(p.expected_code6, exp.code6, `pinned code6 mismatch for ${p.action}`);
  const parsed = await parseGuardUri(p.uri);
  if (exp.tag) assert.equal(parsed.payload.authTagHex, exp.tag, `pinned tag mismatch for ${p.action}`);
}

// Legacy v1 JSON URI still parses; unsupported versions produce clear errors.
const legacyPairV1 = {
  v: 1,
  deviceId: "dev_legacy",
  deviceName: "Legacy",
  pairingSecretHex: "0x" + "11".repeat(32),
  rev: 3,
  kdfSaltB64: "c2FsdA==",
  keystoreDigestHex: "0x" + "22".repeat(32),
};
const v1Uri = encodeGuardUri("pair", legacyPairV1);
const v1Parsed = await parseGuardUri(v1Uri);
assert.equal(v1Parsed.payload.v, 1);
assert.equal(v1Parsed.payload.deviceId, "dev_legacy");

const badUriChecks = [
  "not a uri at all",
  "woov://guard/unknown?p=AAAA",
  "woov://guard/pair",
  "woov://guard/pair?p=@@@@not-base64",
  "woov://guard/pair?p=" + Buffer.from(JSON.stringify({ v: 99, deviceId: "x" })).toString("base64url"),
  "woov://guard/pair?p=" + Buffer.from([3, 1, 0, 0]).toString("base64url"),
  "woov://guard/backup?p=" + Buffer.from([2, 2, 0]).toString("base64url"), // truncated v2
  "woov://guard/approve?p=" + Buffer.from(JSON.stringify({ v: 1, deviceId: "dev_x", rev: 1 })).toString("base64url"), // v1 missing lockArgsHex etc.
];
for (const bad of badUriChecks) {
  let threw = false;
  try {
    await parseGuardUri(bad);
  } catch (err) {
    threw = true;
    assert.ok(err instanceof Error && err.message.length > 5, `expected readable Error for ${bad}`);
    if (bad.includes("%") || bad.includes("OGRhdGVkSWQi")) {
      // version checks below
    }
  }
  assert.equal(threw, true, `Expected parseGuardUri to reject: ${bad}`);
}
// Explicit version-error readability assertions:
await assert.rejects(
  parseGuardUri("woov://guard/pair?p=" + Buffer.from(JSON.stringify({ v: 99 })).toString("base64url")),
  /Unsupported WOOV Guard protocol version: 99/,
);
await assert.rejects(
  parseGuardUri("woov://guard/pair?p=" + Buffer.from([3, 1]).toString("base64url")),
  /Unsupported WOOV Guard protocol version: 3/,
);

// Reserved flag bits in APPROVE/BURN must be rejected (not silently ignored).
for (const targetAction of ["approve", "burn"]) {
  const sample = await parseGuardUri(qrCases.find((c) => c.action === targetAction).uri);
  void sample;
  const raw = Buffer.from(qrCases.find((c) => c.action === targetAction).uri.split("?p=")[1], "base64url");
  raw[27] |= 0x80; // reserved bit 7 set (offset: 2 hdr + 17 device_id + 8 rev = 27)
  const badUri = `woov://guard/${targetAction}?p=${raw.toString("base64url")}`;
  await assert.rejects(parseGuardUri(badUri), /reserved flag bits/);
}
// TS-side BOM U+FEFF round-trip byte identity
{
  const src = {
    v: 2, deviceId: "dev_00112233445566778899aabbccddeeff", deviceName: "\u{feff}Edge\u{feff}",
    pairingSecretHex: "0x" + "11".repeat(32), rev: 9, kdfSaltB64: "AQIDBAUGBwgJCgsMDQ4PEA==",
    keystoreDigestHex: "0x" + "22".repeat(32),
  };
  const u = encodeGuardUri("pair", src);
  const parsed = await parseGuardUri(u);
  assert.equal(parsed.payload.deviceName, "\u{feff}Edge\u{feff}");
  assert.equal(encodeGuardUri("pair", parsed.payload), u);
}

// Cross-tab atomic APPROVE lock test (simulates two tabs sharing localStorage, both with stale React state)
{
  const sharedStore = new Map();
  globalThis.localStorage = {
    getItem: (k) => (sharedStore.has(k) ? sharedStore.get(k) : null),
    setItem: (k, v) => { sharedStore.set(k, String(v)); },
    removeItem: (k) => { sharedStore.delete(k); },
  };
  const initial = {
    ...createEmptyMobileGuardState(),
    paired: true, activeDeviceId: "dev_" + "ab".repeat(16), pairingSecretHex: "0x" + "cd".repeat(32), revision: 3,
  };
  globalThis.localStorage.setItem(MOBILE_GUARD_STORAGE_KEY, JSON.stringify(initial));
  // Both tab A and tab B capture stale snapshots of state before either approves:
  const staleTabA = JSON.parse(sharedStore.get(MOBILE_GUARD_STORAGE_KEY));
  const staleTabB = JSON.parse(sharedStore.get(MOBILE_GUARD_STORAGE_KEY));
  assert.equal(Object.keys(staleTabB.approvedVaults).length, 0);

  const key = "0x" + "42".repeat(32);
  const digest1 = "0x" + "11".repeat(32);
  const digest2 = "0x" + "22".repeat(32);
  const makeApprovalMutator = (lockArgsKey, digest) => (cur) => {
    if (!cur.paired || cur.activeDeviceId !== initial.activeDeviceId) return { abortReason: "ABORT:" };
    const existing = cur.approvedVaults[lockArgsKey];
    if (existing && existing.sighashDigestHex.toLowerCase() !== digest) return { abortReason: "ABORT:" };
    return {
      next: {
        ...cur,
        approvedVaults: {
          ...cur.approvedVaults,
          [lockArgsKey]: existing ?? {
            sighashDigestHex: digest, approvedAtUnix: 1700000000, destination: "ckt1dest",
            amountShannons: "100", feeShannons: "10", variant: "wots-c", index: 0, sighashMode: "all",
          },
        },
      },
    };
  };

  // Tab A approves digest1 first.
  const resA = tryCommitMobileGuardState(makeApprovalMutator(key, digest1));
  assert.equal(resA.ok, true);
  // Tab B (staleTabB still has empty approvedVaults in memory!) attempts different digest2:
  void staleTabA; void staleTabB;
  const resB = tryCommitMobileGuardState(makeApprovalMutator(key, digest2));
  assert.equal(resB.ok, false, "tab B stale conflicting approval must be refused");
  assert.equal(resB.reason, "ABORT:");
  // Persisted approval must STILL be digest1 (not overwritten by tab B).
  const persistedAfter = JSON.parse(sharedStore.get(MOBILE_GUARD_STORAGE_KEY));
  assert.equal(persistedAfter.approvedVaults[key].sighashDigestHex, digest1);

  // Idempotent same-digest retry from tab B succeeds (re-displays same code).
  const resBRetry = tryCommitMobileGuardState(makeApprovalMutator(key, digest1));
  assert.equal(resBRetry.ok, true);
  const codeA = await computeGuardCode6(initial.pairingSecretHex, "APPROVE", initial.activeDeviceId, key, digest1);
  const codeB = await computeGuardCode6(initial.pairingSecretHex, "APPROVE", initial.activeDeviceId, key, resBRetry.state.approvedVaults[key].sighashDigestHex);
  assert.equal(codeA, codeB);

  // Quota failure inside atomic commit fails closed without altering stored approval.
  const prevRaw = sharedStore.get(MOBILE_GUARD_STORAGE_KEY);
  globalThis.localStorage = {
    getItem: (k) => sharedStore.get(k) ?? null,
    setItem: () => { const e = new Error("QuotaExceededError"); e.name = "QuotaExceededError"; throw e; },
  };
  const resQuota = tryCommitMobileGuardState((cur) => ({
    next: { ...cur, revision: cur.revision + 1 },
  }));
  assert.equal(resQuota.ok, false);
  assert.equal(resQuota.isQuotaExceeded, true);
  assert.equal(sharedStore.get(MOBILE_GUARD_STORAGE_KEY), prevRaw);
}

// `previewMock.ts` generators consistency check (loaded via Vite ssrLoadModule for bundler resolution).
globalThis.localStorage = {
  getItem: () => null,
  setItem: () => {},
  removeItem: () => {},
};
const { createServer } = await import("vite");
const viteServer = await createServer({
  root: appDir,
  logLevel: "silent",
  server: { middlewareMode: true },
  appType: "custom",
});
const previewMock = await viteServer.ssrLoadModule("/src/previewMock.ts");
{
  const baseSt = previewMock.createInitialPreviewGuardState();
  const { nextState: s1, session: pairSess } = await previewMock.previewBeginPairing(baseSt);
  assert.equal(pairSess.inlineEnvelopeIncluded, false);
  QRCode.create(pairSess.uri, { errorCorrectionLevel: "M" });
  const parsedPair = await parseGuardUri(pairSess.uri);
  assert.equal(parsedPair.payload.v, 2);
  // App.tsx preview handleExportBackup exports previewGuard.baseEnvelope -> digest must match PAIR QR.
  const exportedDigest = await computeKeystoreDigestHex(baseSt.baseEnvelope);
  assert.equal(exportedDigest.toLowerCase(), parsedPair.payload.keystoreDigestHex.toLowerCase(), "preview exported .woov must match PAIR digest");

  // Pair mock guard directly with generated secret for subsequent mock QRs.
  const pPayload = parsedPair.payload;
  let pairedSt = await previewMock.previewConfirmPairing(s1, await computeGuardCode6(pPayload.pairingSecretHex, "PAIR", pPayload.deviceId, "pair", pPayload.keystoreDigestHex));
  const vInfo = {
    index: 1, variant: "wots-c", lockArgsHex: "0x" + "ab".repeat(32),
    pkRootHex: "0x" + "cd".repeat(16), pubSeedHex: "0x" + "ef".repeat(16),
    hasSecretKey: true, backupConfirmed: false, burnRecord: null,
  };
  const { nextState: sBackup, session: backupSess } = await previewMock.previewGetBackupQr(pairedSt, vInfo);
  QRCode.create(backupSess.uri, { errorCorrectionLevel: "M" });
  const parsedBackup = await parseGuardUri(backupSess.uri);
  assert.equal(await verifyQrAuthTagHex(pairedSt.activePairingSecretHex, buildBackupQrAuthMessage(parsedBackup.payload), parsedBackup.payload.authTagHex), true);

  const approveSess = await previewMock.previewBuildApproveQr(pairedSt, vInfo, "0x" + "12".repeat(32), "partial", DEST_97(), "10000000000", "2000");
  QRCode.create(approveSess.uri, { errorCorrectionLevel: "M" });
  const parsedApprove = await parseGuardUri(approveSess.uri);
  assert.equal(await verifyQrAuthTagHex(pairedSt.activePairingSecretHex, buildApproveQrAuthMessage(parsedApprove.payload), parsedApprove.payload.authTagHex), true);

  const burnedVault = {
    ...vInfo,
    hasSecretKey: false,
    burnRecord: {
      index: 1, messageDigestHex: "0x" + "12".repeat(32), txHash: "0x" + "34".repeat(32),
      destination: DEST_97(), cycles: 1000, witnessBytes: 293, signedAtUnix: Math.floor(Date.now() / 1000),
      variant: "wots-c", sighashMode: "partial", witnessLockHex: null, ctr: 10, bumpCount: 0,
      lastFeeShannons: 2000, partialInputs: [], partialOutputShannons: "10000000000",
      burnSyncedToGuard: false, preparedTxJson: null, lifecycle: "confirmed_on_chain", broadcastCompleted: true,
    },
  };
  const burnSess = await previewMock.previewBuildBurnQr(pairedSt, burnedVault);
  QRCode.create(burnSess.uri, { errorCorrectionLevel: "M" });
  const parsedBurn = await parseGuardUri(burnSess.uri);
  assert.equal(await verifyQrAuthTagHex(pairedSt.activePairingSecretHex, buildBurnQrAuthMessage(parsedBurn.payload), parsedBurn.payload.authTagHex), true);
  assert.equal(parsedBurn.payload.confirmedOnChain, true);
  assert.equal(proto.isBurnReceiptConfirmedOnChain(parsedBurn.payload), true);

  const { session: handoverSess } = await previewMock.previewBeginHandover(pairedSt);
  QRCode.create(handoverSess.uri, { errorCorrectionLevel: "M" });
  assert.equal((await parseGuardUri(handoverSess.uri)).action, "handover");
  void pairedSt;
}
console.log(`PASS: ${allCases.length} Rust cases (incl. ${authCheckedCount} HMAC-authenticated QRs) + pinned vectors + v1 compat + previewMock all verified.`);

function DEST_97() {
  return "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew";
}

// ---------------------------------------------------------------------------
// 2. QRCode.create (EC level M) capacity & module density checks
// ---------------------------------------------------------------------------
// BURN flag 0x08 gate: legacy 0x04-only and forged flag flips must fail closed.
{
  const burnCase = rustData.qr_cases.find((c) => c.action === "burn");
  const parsed = await parseGuardUri(burnCase.uri);
  const secret = burnCase.pairing_secret_hex;
  assert.equal(proto.isBurnReceiptConfirmedOnChain(parsed.payload), true);
  assert.equal(await verifyQrAuthTagHex(secret, buildBurnQrAuthMessage(parsed.payload), parsed.payload.authTagHex), true);

  // Strip 0x08 and re-sign with the real pairing secret (simulates an old buggy desktop
  // that truthfully authenticated a broadcast-only receipt): phone gate MUST still reject.
  const legacyBody = {
    ...parsed.payload,
    confirmedOnChain: false,
    burnRecord: { ...parsed.payload.burnRecord, lifecycle: "rpc_accepted_pending", broadcastCompleted: true },
  };
  legacyBody.authTagHex = await computeQrAuthTagHex(secret, buildBurnQrAuthMessage(legacyBody));
  const legacyParsed = await parseGuardUri(proto.encodeGuardUri("burn", legacyBody));
  assert.equal(legacyParsed.payload.burnRecord.broadcastCompleted, true);
  assert.equal(await verifyQrAuthTagHex(secret, buildBurnQrAuthMessage(legacyParsed.payload), legacyParsed.payload.authTagHex), true);
  assert.equal(proto.isBurnReceiptConfirmedOnChain(legacyParsed.payload), false);

  // Raw 1-bit flip of flag 0x08 in the original authenticated URI fails HMAC verification.
  const raw = Buffer.from(burnCase.uri.split("p=")[1], "base64url");
  // flags byte sits after 2-byte header + 17-byte deviceId + 8-byte rev = index 27
  const flagsOffset = 2 + 17 + 8;
  assert.equal(raw[flagsOffset] & 0x08, 0x08);
  raw[flagsOffset] ^= 0x08;
  const tamperedUri = `woov://guard/burn?p=${raw.toString("base64url")}`;
  const tampered = await parseGuardUri(tamperedUri);
  assert.equal(proto.isBurnReceiptConfirmedOnChain(tampered.payload), false);
  assert.equal(await verifyQrAuthTagHex(secret, buildBurnQrAuthMessage(tampered.payload), tampered.payload.authTagHex), false);
  assert.equal(proto.isBurnReceiptConfirmedOnChain({ v: 1, burnRecord: { broadcastCompleted: true } }), false);
  console.log("PASS: BURN 0x08 confirmation gate rejects authenticated legacy 0x04-only, bit-flip, and v1 receipts.");
}

console.log("\n=== 2. Real QRCode.create(..., { errorCorrectionLevel: 'M' }) density ===");
const qrRows = [];
const models = new Map();

for (const c of qrCases) {
  const model = QRCode.create(c.uri, { errorCorrectionLevel: "M" }); // must never throw
  const count = model.modules.size;
  const version = (count - 17) / 4;
  const innerSvgPx = c.render_size - 26; // .qr-frame border-box (12px padding + 1px border each side)
  const moduleCssPx = innerSvgPx / (count + 4); // QrCodeBox quiet = 2 -> viewBox count + 4

  assert.ok(Buffer.byteLength(c.uri, "utf8") < 2331, `${c.label} URI too close to EC-M cap`);
  if (c.action === "backup" || c.action === "burn") {
    assert.ok(count <= 65, `${c.label} modules ${count} > 65 (V12-M target)`);
  }
  if (c.action === "approve") {
    assert.ok(moduleCssPx >= 2.5, `${c.label} APPROVE module CSS px ${moduleCssPx} < 2.5`);
  }

  models.set(c.label, model);
  qrRows.push({
    label: c.label,
    action: c.action,
    uri_bytes: Buffer.byteLength(c.uri, "utf8"),
    qr_version: version,
    modules: `${count}x${count}`,
    render_prop_size_px: c.render_size,
    inner_svg_px: innerSvgPx,
    module_css_px: Number(moduleCssPx.toFixed(3)),
    module_retina2x_px: Number((moduleCssPx * 2).toFixed(3)),
  });
}

// Summarize per-action stats:
const actionSummary = {};
for (const r of qrRows) {
  const a = (actionSummary[r.action] ||= {
    cases: 0,
    min_uri_bytes: Infinity,
    max_uri_bytes: 0,
    min_modules: Infinity,
    max_modules: 0,
    min_version: Infinity,
    max_version: 0,
    min_module_css_px: Infinity,
    max_module_css_px: 0,
  });
  a.cases++;
  a.min_uri_bytes = Math.min(a.min_uri_bytes, r.uri_bytes);
  a.max_uri_bytes = Math.max(a.max_uri_bytes, r.uri_bytes);
  a.min_modules = Math.min(a.min_modules, Number(r.modules.split("x")[0]));
  a.max_modules = Math.max(a.max_modules, Number(r.modules.split("x")[0]));
  a.min_version = Math.min(a.min_version, r.qr_version);
  a.max_version = Math.max(a.max_version, r.qr_version);
  a.min_module_css_px = Math.min(a.min_module_css_px, r.module_css_px);
  a.max_module_css_px = Math.max(a.max_module_css_px, r.module_css_px);
}
console.table(
  Object.entries(actionSummary).map(([action, s]) => ({
    action,
    cases: s.cases,
    "URI bytes (min..max)": `${s.min_uri_bytes}..${s.max_uri_bytes}`,
    "QR version": `V${s.min_version}..V${s.max_version}`,
    "modules (min..max)": `${s.min_modules}..${s.max_modules}`,
    "CSS px/module (min..max)": `${s.min_module_css_px.toFixed(2)}..${s.max_module_css_px.toFixed(2)}`,
  })),
);

// ---------------------------------------------------------------------------
// 3. jsQR single-code decode verification
// ---------------------------------------------------------------------------
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function renderCameraRgba(model, gridPx, quietPx, blurPasses = 0, gradient = 0, noise = 0, seed = 12345) {
  const count = model.modules.size;
  const W = gridPx + quietPx * 2;
  const g = new Float32Array(W * W).fill(251);
  for (let y = 0; y < gridPx; y++) {
    for (let x = 0; x < gridPx; x++) {
      let dark = 0;
      for (let sy = 0; sy < 4; sy++) {
        for (let sx = 0; sx < 4; sx++) {
          const mx = Math.floor(((x + (sx + 0.5) / 4) / gridPx) * count);
          const my = Math.floor(((y + (sy + 0.5) / 4) / gridPx) * count);
          if (model.modules.data[my * count + mx]) dark++;
        }
      }
      g[(y + quietPx) * W + (x + quietPx)] = 251 - (dark / 16) * (251 - 17);
    }
  }
  let cur = g;
  for (let p = 0; p < blurPasses; p++) {
    const next = new Float32Array(W * W);
    for (let y = 0; y < W; y++) {
      for (let x = 0; x < W; x++) {
        let sum = 0;
        for (let dy = -1; dy <= 1; dy++) {
          for (let dx = -1; dx <= 1; dx++) {
            const yy = Math.min(W - 1, Math.max(0, y + dy));
            const xx = Math.min(W - 1, Math.max(0, x + dx));
            sum += cur[yy * W + xx];
          }
        }
        next[y * W + x] = sum / 9;
      }
    }
    cur = next;
  }
  const rand = mulberry32(seed);
  const rgba = new Uint8ClampedArray(W * W * 4);
  for (let y = 0; y < W; y++) {
    for (let x = 0; x < W; x++) {
      const factor = 1 + gradient * ((x / (W - 1)) * 2 - 1);
      const v = Math.min(255, Math.max(0, cur[y * W + x] * factor + (rand() - 0.5) * 2 * noise));
      rgba.set([v, v, v, 255], (y * W + x) * 4);
    }
  }
  return { rgba, W, H: W };
}

function renderExactSvgRgba(model, innerPx, quietOuterPx) {
  const units = model.modules.size + 4; // quiet = 2 in QrCodeBox viewBox
  const W = innerPx + quietOuterPx * 2;
  const rgba = new Uint8ClampedArray(W * W * 4);
  for (let i = 0; i < rgba.length; i += 4) {
    rgba[i] = 251; rgba[i + 1] = 251; rgba[i + 2] = 252; rgba[i + 3] = 255;
  }
  for (let y = 0; y < innerPx; y++) {
    for (let x = 0; x < innerPx; x++) {
      let dark = 0;
      for (let sy = 0; sy < 4; sy++) {
        for (let sx = 0; sx < 4; sx++) {
          const mx = Math.floor(((x + (sx + 0.5) / 4) / innerPx) * units - 2);
          const my = Math.floor(((y + (sy + 0.5) / 4) / innerPx) * units - 2);
          if (mx >= 0 && mx < model.modules.size && my >= 0 && my < model.modules.size && model.modules.data[my * model.modules.size + mx]) {
            dark++;
          }
        }
      }
      const v = Math.round(251 - (dark / 16) * (251 - 17));
      const p = ((y + quietOuterPx) * W + (x + quietOuterPx)) * 4;
      rgba[p] = v; rgba[p + 1] = v; rgba[p + 2] = v;
    }
  }
  return { rgba, W, H: W };
}

console.log("\n=== 3. jsQR decode simulation ===");
let cleanPassCount = 0;
let exactSvg2xPassCount = 0;
const jsqrSummary = {};

for (const r of qrRows) {
  const model = models.get(r.label);
  const uri = qrCases.find((c) => c.label === r.label).uri;

  // Clean single-QR camera capture at 1, 2, 3, 4 px/module -> must decode exact URI.
  const cleanPasses = [];
  for (const ppm of [1, 2, 3, 4]) {
    const gridPx = Math.round(r.modulesCount ?? model.modules.size) * ppm;
    const quietPx = Math.max(8, ppm * 4);
    const { rgba, W, H } = renderCameraRgba(model, gridPx, quietPx);
    const decoded = jsQR(rgba, W, H);
    cleanPasses.push(Boolean(decoded && decoded.data === uri));
  }
  assert.ok(cleanPasses.every(Boolean), `jsQR clean decode failed for ${r.label}: ${cleanPasses}`);
  cleanPassCount++;

  // Exact browser SVG rasterization at 2x Retina device pixels:
  const exact2x = renderExactSvgRgba(model, r.inner_svg_px * 2, 24);
  const dec2x = jsQR(exact2x.rgba, exact2x.W, exact2x.H);
  const exact2xPass = Boolean(dec2x && dec2x.data === uri);
  if (exact2xPass) exactSvg2xPassCount++;

  // Mild camera conditions ladder (1 blur pass, ±10% glare, ±3 noise, 11 scales 1.5..4.0 ppm):
  let mildPass = 0;
  let mildTotal = 0;
  for (let p = 1.5; p <= 4.001; p += 0.25) {
    const ppm = Number(p.toFixed(2));
    const count = model.modules.size;
    const gridPx = Math.round(count * ppm);
    const totalModules = count + Math.round((count * 24) / r.inner_svg_px);
    const quietPx = Math.max(12, Math.round(totalModules * ppm) - gridPx);
    const { rgba, W, H } = renderCameraRgba(model, gridPx, quietPx, 1, 0.1, 3);
    const dec = jsQR(rgba, W, H);
    mildTotal++;
    if (dec && dec.data === uri) mildPass++;
  }

  const s = (jsqrSummary[r.action] ||= {
    cases: 0,
    clean_ppm_1_to_4_pass: 0,
    exact_svg_2x_retina_pass: 0,
    mild_scale_pass_sum: 0,
    mild_scale_total: 0,
  });
  s.cases++;
  s.clean_ppm_1_to_4_pass += 1;
  s.exact_svg_2x_retina_pass += exact2xPass ? 1 : 0;
  s.mild_scale_pass_sum += mildPass;
  s.mild_scale_total += mildTotal;
}

console.table(
  Object.entries(jsqrSummary).map(([action, s]) => ({
    action,
    cases: s.cases,
    "clean jsQR (1-4 ppm)": `${s.clean_ppm_1_to_4_pass}/${s.cases}`,
    "exact SVG 2x Retina jsQR": `${s.exact_svg_2x_retina_pass}/${s.cases}`,
    "mild blur+glare pass rate": `${((s.mild_scale_pass_sum / s.mild_scale_total) * 100).toFixed(1)}%`,
  })),
);

// ---------------------------------------------------------------------------
// 4. Non-throwing QR path builder + localStorage QuotaExceededError fail-safe
// ---------------------------------------------------------------------------
console.log("\n=== 4. Overflow & QuotaExceededError resilience ===");
for (const huge of ["x".repeat(2500), "woov://guard/backup?p=" + "A".repeat(50000), "汉字".repeat(2000)]) {
  const res = buildQrSvgPath(huge);
  assert.equal(res.ok, false, "oversized string must return ok:false instead of throwing");
  assert.ok(typeof res.error === "string" && res.error.length > 0);
}
assert.equal(buildQrSvgPath("woov://guard/pair?p=short").ok, true);
console.log("PASS: buildQrSvgPath never throws on oversized strings (returns ok:false + fallback path).");

// Render real `QrCodeBox` React component + `ErrorBoundary` via react-dom/server to prove no white-screen crash.
const { renderToStaticMarkup } = await import("react-dom/server");
const React = await import("react");
const { QrCodeBox } = await viteServer.ssrLoadModule("/src/components/QrCodeBox.tsx");
const { ErrorBoundary } = await viteServer.ssrLoadModule("/src/components/ErrorBoundary.tsx");

const normalHtml = renderToStaticMarkup(React.createElement(QrCodeBox, { value: qrCases[0].uri, size: 356 }));
assert.ok(normalHtml.includes('role="img"'), "QrCodeBox renders QR svg for valid v2 URI");
const hugeHtml = renderToStaticMarkup(
  React.createElement(QrCodeBox, { value: "A".repeat(60000), size: 356 }),
);
assert.ok(!hugeHtml.includes('role="img"'), "oversized QR renders fallback without QR svg");
assert.ok(hugeHtml.includes("Copy URI"), "fallback renders Copy URI button label");
assert.ok(hugeHtml.includes('role="alert"'), "fallback is an accessible alert");
console.log("PASS: QrCodeBox component renders fallback + Copy button on 60,000-char input without throwing.");

// WebKit 5 MiB localStorage simulation (key+value byte accounting like WebKit StorageMap).
function makeWebKitLocalStorage() {
  const store = new Map();
  let forceQuotaError = false;
  return {
    getItem(k) {
      return store.has(k) ? store.get(k) : null;
    },
    setItem(k, v) {
      const kBytes = Buffer.byteLength(k, "utf8") + 48;
      const vBytes = Buffer.byteLength(String(v), "utf8") + 48;
      // Compute total size replacing existing key's old size atomically (WebKit behavior).
      let total = 0;
      for (const [ek, ev] of store) {
        total += Buffer.byteLength(ek, "utf8") + 48 + Buffer.byteLength(ev, "utf8") + 48;
      }
      if (store.has(k)) {
        total -= kBytes + Buffer.byteLength(store.get(k), "utf8") + 48;
      }
      const newTotal = total + kBytes + vBytes;
      if (forceQuotaError || newTotal > MOBILE_GUARD_STORAGE_QUOTA_BYTES) {
        const err = new Error("QuotaExceededError: The quota has been exceeded.");
        err.name = "QuotaExceededError";
        throw err;
      }
      store.set(k, String(v));
    },
    removeItem(k) {
      store.delete(k);
    },
    __setForceQuotaError(v) {
      forceQuotaError = v;
    },
  };
}

const mockLs = makeWebKitLocalStorage();
globalThis.localStorage = mockLs;

const baseState = {
  ...createEmptyMobileGuardState(),
  paired: true,
  activeDeviceId: "dev_" + "ab".repeat(16),
  activeDeviceName: "MacBook-Pro",
  pairingSecretHex: "0x" + "cd".repeat(32),
  revision: 5,
  kdfSaltB64: "AQIDBAUGBwgJCgsMDQ4PEA==",
};
assert.equal(tryPersistMobileGuardState(baseState).ok, true);
const savedSnapshotRaw = mockLs.getItem(MOBILE_GUARD_STORAGE_KEY);

// Simulate QuotaExceededError on APPROVE-like write:
const approveState = {
  ...baseState,
  approvedVaults: {
    ["0x" + "99".repeat(32)]: {
      sighashDigestHex: "0x" + "ab".repeat(32),
      approvedAtUnix: 1700000000,
      destination: DEST_97(),
      amountShannons: "10000000000",
      feeShannons: "2000",
      variant: "wots-c",
      index: 1,
      sighashMode: "all",
    },
  },
};
mockLs.__setForceQuotaError(true);
const failRes = tryPersistMobileGuardState(approveState);
assert.equal(failRes.ok, false);
assert.equal(failRes.isQuotaExceeded, true);
assert.equal(mockLs.getItem(MOBILE_GUARD_STORAGE_KEY), savedSnapshotRaw, "failed write must not overwrite previous persisted state");

mockLs.__setForceQuotaError(false);
assert.equal(tryPersistMobileGuardState(approveState).ok, true);

// Measure storage growth & max vaults under WebKit 5 MiB with new compact v2 entries:
function buildPhoneStateAtN(n, mode) {
  const st = {
    ...baseState,
    incrementalPatches: {},
    everPatchedLockArgs: {},
    approvedVaults: {},
    publicBurnReceipts: {},
  };
  for (let i = 1; i <= n; i++) {
    const key = "0x" + i.toString(16).padStart(64, "0");
    st.everPatchedLockArgs[key] = true;
    if (mode !== "burn_synced") {
      st.incrementalPatches[key] = {
        variant: "wots-c", index: i, lockArgsHex: key, createdAtUnix: 1700000000 + i,
        nonceB64: "MTIzNDU2Nzg5MDEy",
        patchCipherB64: Buffer.from(Uint8Array.from({ length: 81 }, (_, j) => j)).toString("base64"),
        contentHashHex: "0x" + "44".repeat(32),
      };
    }
    st.approvedVaults[key] = {
      sighashDigestHex: "0x" + "ab".repeat(32),
      approvedAtUnix: 1700000000 + i,
      destination: DEST_97(),
      amountShannons: "10000000000",
      feeShannons: "2000",
      variant: "wots-c",
      index: i,
      sighashMode: "all",
    };
    if (mode === "burn_synced") {
      st.publicBurnReceipts[key] = {
        variant: "wots-c", index: i, lockArgsHex: key, createdAtUnix: 1700000000 + i,
        tombstoneNonceB64: "8PHy8/T19vf4+fr7",
        tombstoneCipherB64: "AAMGCQwPEhUYGx4hJCcqLTAzNjk8",
        burnRecord: {
          index: i, messageDigestHex: "0x" + "77".repeat(32), txHash: "0x" + "77".repeat(32),
          destination: "", cycles: null, witnessBytes: 292, signedAtUnix: 1700000000 + i,
          variant: "wots-c", sighashMode: "all", witnessLockHex: null, ctr: null, bumpCount: 0,
          lastFeeShannons: null, partialInputs: [], partialOutputShannons: null,
          burnSyncedToGuard: true, broadcastCompleted: true,
        },
      };
    }
  }
  return st;
}

const storageLimits = {};
for (const mode of ["backup_plus_approve", "burn_synced_full_cycle"]) {
  const m = mode === "burn_synced_full_cycle" ? "burn_synced" : "other";
  let lo = 0;
  let hi = 30000;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi + 1) / 2);
    const sz = estimateMobileGuardStateBytes(buildPhoneStateAtN(mid, m)) + MOBILE_GUARD_STORAGE_KEY.length + 96;
    if (sz <= MOBILE_GUARD_STORAGE_QUOTA_BYTES) lo = mid;
    else hi = mid - 1;
  }
  storageLimits[mode] = {
    max_vaults_webkit_5mib: lo,
    bytes_per_vault_approx: Math.round(estimateMobileGuardStateBytes(buildPhoneStateAtN(1000, m)) / 1000),
  };
}
console.log("Phone localStorage 5 MiB capacity with compact v2 entries:", storageLimits);
console.log(`Early-warning threshold: ${(MOBILE_GUARD_STORAGE_WARN_BYTES / 1048576).toFixed(2)} MiB`);

// Web Locks unavailable -> withMobileGuardStateLock MUST throw and NEVER run callback unprotected.
{
  const desc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  try {
    Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });
    let ran = false;
    await assert.rejects(
      withMobileGuardStateLock(() => { ran = true; return 123; }),
      /Cross-tab Web Locks/,
    );
    assert.equal(ran, false, "callback must never run without Web Locks mutual exclusion");

    // Also test async callback cannot run unprotected.
    let asyncRan = false;
    await assert.rejects(
      withMobileGuardStateLock(async () => { asyncRan = true; }),
      /Cross-tab Web Locks/,
    );
    assert.equal(asyncRan, false);
  } finally {
    if (desc) Object.defineProperty(globalThis, "navigator", desc);
    else delete globalThis.navigator;
  }
  console.log("PASS: missing navigator.locks fails closed (throws before executing any state mutation callback).");
}

console.log("\n=== 5. Cross-language A/B/C phone-shadow `.woov` recovery loop (TS -> Rust import) ===");
const sf = rustData.shadow_fixture;
{
  let st = {
    ...createEmptyMobileGuardState(),
    paired: true,
    activeDeviceId: sf.device_id,
    activeDeviceName: "MacBook-Pro",
    pairingSecretHex: sf.pairing_secret_hex,
    revision: sf.revision,
    kdfSaltB64: sf.kdf_salt_b64,
    baseEnvelope: sf.base_envelope,
  };

  for (const v of sf.vaults) {
    // 1) Phone scans BACKUP QR and persists patch.
    const parsedB = await parseGuardUri(v.backup_uri);
    assert.equal(parsedB.action, "backup");
    const pb = parsedB.payload;
    assert.equal(await verifyQrAuthTagHex(sf.pairing_secret_hex, buildBackupQrAuthMessage(pb), pb.authTagHex), true);
    const bCode = await computeGuardCode6(sf.pairing_secret_hex, "BACKUP", pb.deviceId, pb.lockArgsHex, pb.contentHashHex);
    assert.match(bCode, /^\d{6}$/);
    const key = pb.lockArgsHex.toLowerCase();
    st = {
      ...st,
      revision: Math.max(st.revision, pb.rev),
      incrementalPatches: {
        ...st.incrementalPatches,
        [key]: {
          variant: pb.variant, index: pb.index, lockArgsHex: key, createdAtUnix: pb.createdAtUnix,
          nonceB64: pb.nonceB64, patchCipherB64: pb.patchCipherB64, contentHashHex: pb.contentHashHex.toLowerCase(),
        },
      },
      everPatchedLockArgs: { ...st.everPatchedLockArgs, [key]: true },
    };

    // 2) Only B has BURN QR scanned by phone; C is skipped (stale patch remains on phone!).
    if (v.burn_uri_for_phone) {
      const parsedBurn = await parseGuardUri(v.burn_uri_for_phone);
      assert.equal(parsedBurn.action, "burn");
      const p = parsedBurn.payload;
      assert.equal(p.burnRecord.broadcastCompleted, true);
      assert.equal(proto.isBurnReceiptConfirmedOnChain(p), true, "BURN QR must carry authenticated 0x08 confirmation flag");
      assert.equal(await verifyQrAuthTagHex(sf.pairing_secret_hex, buildBurnQrAuthMessage(p), p.authTagHex), true);
      const burnCode = await computeGuardCode6(sf.pairing_secret_hex, "BURN", p.deviceId, p.lockArgsHex, p.burnRecord.txHash);
      assert.match(burnCode, /^\d{6}$/);

      const nextPatches = { ...st.incrementalPatches };
      delete nextPatches[key];
      st = {
        ...st,
        revision: Math.max(st.revision, p.rev),
        incrementalPatches: nextPatches,
        publicBurnReceipts: {
          ...st.publicBurnReceipts,
          [key]: {
            variant: p.variant, index: p.index, lockArgsHex: key, createdAtUnix: p.createdAtUnix,
            tombstoneNonceB64: p.tombstoneNonceB64, tombstoneCipherB64: p.tombstoneCipherB64,
            burnRecord: {
              index: p.index, messageDigestHex: p.burnRecord.txHash.toLowerCase(), txHash: p.burnRecord.txHash.toLowerCase(),
              destination: "", cycles: null, witnessBytes: p.burnRecord.witnessBytes, signedAtUnix: p.burnRecord.signedAtUnix,
              variant: p.variant, sighashMode: p.burnRecord.sighashMode, witnessLockHex: null, ctr: null, bumpCount: 0,
              lastFeeShannons: null, partialInputs: [], partialOutputShannons: null,
              burnSyncedToGuard: true, broadcastCompleted: true,
            },
          },
        },
      };
      assert.ok(JSON.stringify(st.publicBurnReceipts[key]).length < 1000, "compact phone burn receipt JSON < 1000 B");
    }
  }

  assert.ok(Object.values(st.incrementalPatches).some((p) => p.lockArgsHex.toLowerCase() === sf.vaults.find((v) => v.role === "C").lock_args_hex.toLowerCase()), "C patch intentionally still on phone");

  const assembled = proto.assemblePhoneShadowBackupEnvelope(st);
  const outBuildDir = path.join(workspace, "build");
  fs.mkdirSync(outBuildDir, { recursive: true });
  const woovPath = path.join(outBuildDir, "ts-assembled-shadow.woov");
  const caseJsonPath = path.join(outBuildDir, "ts-shadow-case.json");
  fs.writeFileSync(woovPath, JSON.stringify(assembled, null, 2));
  fs.writeFileSync(
    caseJsonPath,
    JSON.stringify({
      passphrase: sf.passphrase,
      vaults: sf.vaults,
      online_observations: [...sf.vaults.map((v) => v.chain_observation), ...sf.base_observations],
    }, null, 2),
  );

  const rustVerifyOut = execFileSync(
    "cargo",
    ["run", "--quiet", "--manifest-path", cargoManifest, "--example", "guard_v2_vectors", "--", "--verify-shadow", woovPath, caseJsonPath],
    { encoding: "utf8", cwd: workspace, maxBuffer: 16 * 1024 * 1024 },
  );
  const verifyRes = JSON.parse(rustVerifyOut.trim());
  assert.equal(verifyRes.import_succeeded, true);
  assert.equal(verifyRes.a_has_key_after_verify, true);
  assert.equal(verifyRes.blocked_before_confirm, true);
  assert.equal(verifyRes.a_sign_succeeded, true);
  assert.equal(verifyRes.b_wiped_by_tombstone, true);
  assert.equal(verifyRes.c_wiped_by_chain_safety, true);
  assert.equal(verifyRes.c_burn_record_tx_hash, sf.vaults.find((v) => v.role === "C").chain_observation.firstSpendTxHash);
  console.log("PASS: TS-assembled shadow .woov imported by real Rust — A key intact & signs, B wiped by tombstone, C anti-resurrection wiped on chain check (and offline signing blocked pre-check).");
}

// Write full JSON report into gitignored workspace build/ directory.
const outDir = path.join(workspace, "build");
fs.mkdirSync(outDir, { recursive: true });
const outPath = path.join(outDir, "guard-v2-verification.json");
fs.writeFileSync(
  outPath,
  JSON.stringify(
    {
      protocol_version: GUARD_PROTOCOL_VERSION,
      cross_language: {
        rust_cases_verified: qrCases.length,
        parity_vectors_verified: parityUris.length,
        hmac_authenticated_cases_verified: authCheckedCount,
        pair_count: pairCount,
      },
      action_summary: actionSummary,
      qr_results: qrRows,
      jsqr_summary: jsqrSummary,
      storage_webkit_5mib_limits: storageLimits,
      cross_language_abc_shadow_recovery: "PASS",
    },
    null,
    2,
  ),
);
console.log(`\nALL CHECKS PASSED. Report written to ${outPath}`);
await viteServer.close();
