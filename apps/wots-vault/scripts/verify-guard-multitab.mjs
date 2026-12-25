#!/usr/bin/env node
/**
 * Real two-browser-tab verification of WOOV Mobile Guard cross-tab approval locking
 * and non-destructive shadow-backup marker saves using headless Chrome + CDP.
 *
 * Uses real browser `localStorage`, real `navigator.locks` (Web Locks API), and real
 * React `MobileGuardApp` interactions (paste URI -> Process -> click Approve) in TWO
 * separate tabs on the same origin.
 *
 * Requirements: Node >= 22.18 (native TS type-stripping), Chrome/Chromium, `cargo`, `pnpm install` done.
 * Run:
 *   node apps/wots-vault/scripts/verify-guard-multitab.mjs
 * Optional env:
 *   CHROME_BIN=/path/to/chrome
 */

import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(__dirname, "..");
const workspace = path.resolve(appDir, "../..");
const proto = await import(path.join(appDir, "src/mobileGuardProtocol.ts"));

function resolveChromeBin() {
  if (process.env.CHROME_BIN && fs.existsSync(process.env.CHROME_BIN)) return process.env.CHROME_BIN;
  const macPath = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
  if (fs.existsSync(macPath)) return macPath;
  for (const cmd of ["google-chrome", "chromium", "chromium-browser"]) {
    const r = spawnSync("sh", ["-c", `command -v ${cmd}`], { encoding: "utf8" });
    if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
  }
  throw new Error("Chrome/Chromium not found — set CHROME_BIN env var.");
}

const PORT_VITE = 1431;
const PORT_CDP = 9336;

// 1. Real Rust production APPROVE template -> derive 2 HMAC-valid digests for same lock_args.
const cargoManifest = path.join(appDir, "src-tauri", "Cargo.toml");
const rustOut = execFileSync(
  "cargo",
  ["run", "--quiet", "--manifest-path", cargoManifest, "--example", "guard_v2_vectors"],
  { encoding: "utf8", cwd: workspace, maxBuffer: 64 * 1024 * 1024 },
);
const vec = JSON.parse(rustOut.trim());
const approveCase = vec.qr_cases.find((c) => c.action === "approve");
const baseParsed = await proto.parseGuardUri(approveCase.uri);
const baseP = baseParsed.payload;
const secret = approveCase.pairing_secret_hex;

const p1 = { ...baseP, sighashDigestHex: "0x" + "11".repeat(32) };
const p2 = { ...baseP, sighashDigestHex: "0x" + "22".repeat(32) };
p1.authTagHex = await proto.computeQrAuthTagHex(secret, proto.buildApproveQrAuthMessage(p1));
p2.authTagHex = await proto.computeQrAuthTagHex(secret, proto.buildApproveQrAuthMessage(p2));
const uri1 = proto.encodeGuardUri("approve", p1);
const uri2 = proto.encodeGuardUri("approve", p2);
const lockKey = p1.lockArgsHex.toLowerCase();
const deviceId = p1.deviceId;

const baseEnvelope = vec.shadow_fixture.base_envelope;
const initialPhoneState = {
  ...proto.createEmptyMobileGuardState(),
  paired: true,
  activeDeviceId: deviceId,
  activeDeviceName: "TwoTabTestPC",
  pairingSecretHex: secret,
  revision: 10,
  kdfSaltB64: baseEnvelope.kdf.saltB64,
  baseEnvelope,
};

const viteBin = path.join(appDir, "node_modules", ".bin", "vite");
const vite = spawn(viteBin, ["--port", String(PORT_VITE), "--strictPort", "--host", "127.0.0.1"], {
  cwd: appDir,
  stdio: ["ignore", "pipe", "pipe"],
});
let viteReady = false;
vite.stdout.on("data", (d) => {
  if (String(d).includes(String(PORT_VITE))) viteReady = true;
});

const chrome = spawn(
  resolveChromeBin(),
  [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    `--remote-debugging-port=${PORT_CDP}`,
    `--user-data-dir=/tmp/woov-2tab-${Date.now()}`,
    "--window-size=1280,900",
    "about:blank",
  ],
  { stdio: "ignore" },
);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

try {
  for (let i = 0; i < 80 && !viteReady; i++) await sleep(200);
  assert.ok(viteReady, "vite dev server did not start");
  let cdpReady = false;
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${PORT_CDP}/json/version`);
      if (r.ok) {
        cdpReady = true;
        break;
      }
    } catch {
      // retry until Chrome remote debugging is listening
    }
    await sleep(200);
  }
  assert.ok(cdpReady, "Chrome DevTools endpoint did not start");

  async function openTab(url) {
    const res = await fetch(`http://127.0.0.1:${PORT_CDP}/json/new?${encodeURIComponent(url)}`, {
      method: "PUT",
    });
    return res.json();
  }
  const t1 = await openTab(`http://127.0.0.1:${PORT_VITE}/?mode=guard`);
  const t2 = await openTab(`http://127.0.0.1:${PORT_VITE}/?mode=guard`);
  await sleep(2500);

  async function connectTab(target) {
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((r) => ws.addEventListener("open", r, { once: true }));
    let seq = 0;
    const pending = new Map();
    ws.addEventListener("message", (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && pending.has(m.id)) {
        pending.get(m.id)(m);
        pending.delete(m.id);
      }
    });
    const send = (method, params = {}) =>
      new Promise((resolve) => {
        const id = ++seq;
        pending.set(id, resolve);
        ws.send(JSON.stringify({ id, method, params }));
      });
    const evaluate = async (expr) => {
      const r = await send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true });
      if (r.result?.exceptionDetails || r.exceptionDetails) {
        throw new Error("Eval failed: " + JSON.stringify(r.result?.exceptionDetails || r.exceptionDetails));
      }
      return r.result?.result?.value;
    };
    return { ws, evaluate };
  }

  const tab1 = await connectTab(t1);
  const tab2 = await connectTab(t2);

  // 1) Verify Web Locks mutual exclusion across tabs.
  const lockCheck1 = tab1.evaluate(`(async () => {
    return navigator.locks.request('woov-test-mutex', async () => {
      localStorage.setItem('__mutex_flag', '1');
      await new Promise(r => setTimeout(r, 120));
      const inside = localStorage.getItem('__mutex_flag');
      localStorage.removeItem('__mutex_flag');
      return inside === '1';
    });
  })()`);
  await sleep(20);
  const lockCheck2 = tab2.evaluate(`(async () => {
    return navigator.locks.request('woov-test-mutex', async () => {
      return localStorage.getItem('__mutex_flag') === null;
    });
  })()`);
  const [lc1, lc2] = await Promise.all([lockCheck1, lockCheck2]);
  assert.equal(lc1, true);
  assert.equal(lc2, true);
  console.log("PASS: real navigator.locks mutually excludes across two browser tabs");

  // Seed paired phone state and load both React apps fresh.
  await tab1.evaluate(`localStorage.setItem('woov-mobile-guard-state-v1', ${JSON.stringify(JSON.stringify(initialPhoneState))}); 'ok'`);
  await tab1.evaluate(`location.reload(); 'ok'`);
  await tab2.evaluate(`location.reload(); 'ok'`);
  await sleep(2500);

  async function scanAndOpenApprove(tab, uri) {
    await tab.evaluate(`(() => {
      const ta = document.querySelector('textarea');
      const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value').set;
      setter.call(ta, ${JSON.stringify(uri)});
      ta.dispatchEvent(new Event('input', { bubbles: true }));
      return true;
    })()`);
    await tab.evaluate(`(() => {
      const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Process URI') || x.textContent.includes('解析 URI'));
      b.click(); return true;
    })()`);
    await sleep(1200);
  }

  await scanAndOpenApprove(tab1, uri1);
  await scanAndOpenApprove(tab2, uri2);

  // Fire APPROVE clicks in BOTH tabs CONCURRENTLY (different digests for the same lock_args).
  await Promise.all([
    tab1.evaluate(`(() => { const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Approve One-Time Sign') || x.textContent.includes('批准单次签发')); b.click(); return true; })()`),
    tab2.evaluate(`(() => { const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Approve One-Time Sign') || x.textContent.includes('批准单次签发')); b.click(); return true; })()`),
  ]);
  await sleep(2000);

  const st1 = await tab1.evaluate(`({ code: document.querySelector('[data-testid="guard-code6-display"]')?.textContent || null, blocked: Boolean(document.querySelector('[data-testid="block-double-sign"]')) })`);
  const st2 = await tab2.evaluate(`({ code: document.querySelector('[data-testid="guard-code6-display"]')?.textContent || null, blocked: Boolean(document.querySelector('[data-testid="block-double-sign"]')) })`);
  const persisted = JSON.parse(await tab1.evaluate(`localStorage.getItem('woov-mobile-guard-state-v1')`));
  const persistedDigest = persisted.approvedVaults[lockKey]?.sighashDigestHex;
  console.log("Concurrent result:", { st1, st2, persistedDigest });

  assert.ok(persistedDigest === p1.sighashDigestHex || persistedDigest === p2.sighashDigestHex);
  assert.ok(!(st1.code && st2.code), "BOTH tabs must NOT display codes for different digests!");
  if (persistedDigest === p1.sighashDigestHex) {
    assert.ok(st1.code && !st2.code);
    assert.equal(st2.blocked, true);
  } else {
    assert.ok(st2.code && !st1.code);
    assert.equal(st1.blocked, true);
  }

  // 2) Saving shadow backup from either tab must only update save markers (never erase approval).
  await tab1.evaluate(`(() => { const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Save .woov Shadow Backup') || x.textContent.includes('保存 .woov 影子备份')); if (b && !b.disabled) b.click(); return true; })()`);
  await sleep(800);
  const afterSave = JSON.parse(await tab1.evaluate(`localStorage.getItem('woov-mobile-guard-state-v1')`));
  assert.equal(afterSave.approvedVaults[lockKey]?.sighashDigestHex, persistedDigest);

  // 3) Reload & scan conflicting digest -> hard double-sign block.
  await tab1.evaluate(`location.reload(); 'ok'`);
  await sleep(1500);
  await scanAndOpenApprove(tab1, persistedDigest === p1.sighashDigestHex ? uri2 : uri1);
  const blockedAfterReload = await tab1.evaluate(`Boolean(document.querySelector('[data-testid="block-double-sign"]'))`);
  assert.equal(blockedAfterReload, true);

  console.log("PASS: two real Chrome tabs concurrent APPROVE — exactly one digest persisted & one code shown, loser hard-blocked, Save Shadow never erases approvals.");

  // 4) Real no-lock browser environment: tab with navigator.locks disabled must NEVER display
  //    even an idempotent already-approved code, and must show storage error banner.
  const t3 = await openTab("about:blank");
  // Open CDP session with Page domain enabled to inject pre-document script disabling Web Locks.
  const rawWs = new WebSocket(t3.webSocketDebuggerUrl);
  await new Promise((r) => rawWs.addEventListener("open", r, { once: true }));
  let rawSeq = 0;
  const rawPending = new Map();
  rawWs.addEventListener("message", (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && rawPending.has(m.id)) { rawPending.get(m.id)(m); rawPending.delete(m.id); }
  });
  const rawSend = (method, params = {}) =>
    new Promise((resolve) => { const id = ++rawSeq; rawPending.set(id, resolve); rawWs.send(JSON.stringify({ id, method, params })); });

  await rawSend("Page.enable");
  await rawSend("Page.addScriptToEvaluateOnNewDocument", {
    source: "Object.defineProperty(navigator, 'locks', { value: undefined, configurable: true });",
  });
  // Prepare state with pre-existing idempotent approval on lockKey for digest1.
  const preApprovedState = JSON.parse(JSON.stringify(initialPhoneState));
  preApprovedState.approvedVaults[lockKey] = {
    sighashDigestHex: p1.sighashDigestHex, approvedAtUnix: 1700000000, destination: p1.destination,
    amountShannons: p1.amountShannons, feeShannons: p1.feeShannons,
    variant: p1.variant, index: p1.index, sighashMode: p1.sighashMode,
  };
  await rawSend("Page.navigate", { url: `http://127.0.0.1:${PORT_VITE}/` });
  await sleep(2500);
  await rawSend("Runtime.evaluate", {
    expression: `localStorage.setItem('woov-mobile-guard-state-v1', ${JSON.stringify(JSON.stringify(preApprovedState))});`,
  });
  await rawSend("Page.navigate", { url: `http://127.0.0.1:${PORT_VITE}/?mode=guard` });
  await sleep(2500);

  // Confirm locks is really undefined in this tab, then paste exact idempotent uri1:
  const locksMissing = await rawSend("Runtime.evaluate", { expression: "navigator.locks === undefined", returnByValue: true });
  assert.equal(locksMissing.result?.result?.value, true, "navigator.locks must be undefined in simulated no-lock tab");

  await rawSend("Runtime.evaluate", {
    expression: `(() => {
      const ta = document.querySelector('textarea');
      const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value').set;
      setter.call(ta, ${JSON.stringify(uri1)});
      ta.dispatchEvent(new Event('input', { bubbles: true }));
    })()`,
  });
  await rawSend("Runtime.evaluate", {
    expression: `(() => {
      const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Process URI') || x.textContent.includes('解析 URI'));
      b.click();
    })()`,
  });
  await sleep(2000);

  const noLockCheck = await rawSend("Runtime.evaluate", {
    expression: `({
      codeShown: Boolean(document.querySelector('[data-testid="guard-code6-display"]')),
      storageErrShown: Boolean(document.querySelector('[data-testid="mobile-storage-error"]')),
    })`,
    returnByValue: true,
  });
  const nl = noLockCheck.result?.result?.value;
  console.log("No-lock idempotent rescan result:", nl);
  assert.equal(nl?.codeShown, false, "idempotent rescan must NOT display code without Web Locks");
  assert.equal(nl?.storageErrShown, true, "no-lock environment must show storage error banner");
  console.log("PASS: real browser with navigator.locks disabled shows NO code on idempotent rescan and displays storage error.");

  rawWs.close();
  await fetch(`http://127.0.0.1:${PORT_CDP}/json/close/${t3.id}`);

  // 5) Standalone "Attach Base .woov" with wrong KDF salt must be rejected (never mixes salts).
  {
    // Reset shared localStorage to clean paired state on tab1 & reload tab1:
    await tab1.evaluate(`localStorage.setItem('woov-mobile-guard-state-v1', ${JSON.stringify(JSON.stringify(initialPhoneState))}); 'ok'`);
    await tab1.evaluate(`location.reload(); 'ok'`);
    await sleep(2000);
    const wrongEnv = {
      ...baseEnvelope,
      kdf: { ...baseEnvelope.kdf, saltB64: "Zm9vYmFyYmF6cXV4" }, // different salt from baseEnvelope
      nonceB64: "AAAAAAAAAAAAAAA=",
    };
    await tab1.evaluate(`(() => {
      const row = document.querySelector('.mg-util-row');
      const input = row.querySelector('input[type="file"]');
      const dt = new DataTransfer();
      dt.items.add(new File([${JSON.stringify(JSON.stringify(wrongEnv))}], 'wrong.woov', { type: 'application/json' }));
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
      return true;
    })()`);
    await sleep(1200);
    const afterAttach = JSON.parse(await tab1.evaluate(`localStorage.getItem('woov-mobile-guard-state-v1')`));
    assert.equal(afterAttach.baseEnvelope.kdf.saltB64, baseEnvelope.kdf.saltB64, "wrong-salt base attach must NOT replace baseEnvelope");
    assert.equal(afterAttach.baseEnvelope.nonceB64, baseEnvelope.nonceB64, "base nonce unchanged");
    console.log("PASS: standalone attach with mismatched KDF salt rejected (baseEnvelope and salt unchanged).");
  }

  // 6) Stale BACKUP scan followed by re-pair on ANOTHER tab with same deviceId but rotated pairing secret & salt:
  //    clicking Backup Confirm afterwards MUST fail lock-internal HMAC and NOT write old-salt patch.
  {
    const backupCase = vec.qr_cases.find((c) => c.action === "backup");
    const bp = (await proto.parseGuardUri(backupCase.uri)).payload;
    const bkKey = bp.lockArgsHex.toLowerCase();
    const oldSecret = backupCase.pairing_secret_hex;
    const oldSalt = baseEnvelope.kdf.saltB64;
    const pairedOld = {
      ...proto.createEmptyMobileGuardState(),
      paired: true,
      activeDeviceId: bp.deviceId,
      activeDeviceName: "PC",
      pairingSecretHex: oldSecret,
      revision: 5,
      kdfSaltB64: oldSalt,
      baseEnvelope,
    };
    await tab1.evaluate(`localStorage.setItem('woov-mobile-guard-state-v1', ${JSON.stringify(JSON.stringify(pairedOld))}); 'ok'`);
    await tab1.evaluate(`location.reload(); 'ok'`);
    await sleep(2000);

    // Tab 1 scans BACKUP QR (valid under old secret) and opens confirm card (before clicking confirm).
    await tab1.evaluate(`(() => {
      const ta = document.querySelector('textarea');
      const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value').set;
      setter.call(ta, ${JSON.stringify(backupCase.uri)});
      ta.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await tab1.evaluate(`(() => {
      const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Process URI') || x.textContent.includes('解析 URI'));
      b.click();
    })()`);
    await sleep(1200);

    // Tab 2 (another tab) re-pairs SAME deviceId with rotated pairing secret & new salt (clears patches like handleConfirmPair).
    const pairedNew = {
      ...pairedOld,
      pairingSecretHex: "0x" + "99".repeat(32),
      kdfSaltB64: "AAAAAAAAAAAAAAAAAAAAAA==",
      incrementalPatches: {},
      publicBurnReceipts: {},
      revision: 6,
    };
    await tab2.evaluate(`(async () => {
      await navigator.locks.request('woov-mobile-guard-state-lock-v1', { mode: 'exclusive' }, () => {
        localStorage.setItem('woov-mobile-guard-state-v1', ${JSON.stringify(JSON.stringify(pairedNew))});
      });
      return true;
    })()`);
    await sleep(500);

    // Tab 1 now clicks Backup Confirm on the previously scanned (old-secret) card:
    const clickedBackupConfirm = await tab1.evaluate(`(() => {
      const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Save Encrypted Patch') || x.textContent.includes('保存加密增量'));
      if (!b) return false;
      b.click(); return true;
    })()`);
    assert.equal(clickedBackupConfirm, true, "tab1 backup confirm button was visible before clicking");
    await sleep(1500);

    const afterRace = JSON.parse(await tab1.evaluate(`localStorage.getItem('woov-mobile-guard-state-v1')`));
    const codeAfterRace = await tab1.evaluate(`Boolean(document.querySelector('[data-testid="guard-code6-display"]'))`);
    const authBlockAfterRace = await tab1.evaluate(`Boolean(document.querySelector('[data-testid="block-unauthenticated-qr"]'))`);
    console.log("Re-pair race check:", {
      patchWritten: Boolean(afterRace.incrementalPatches[bkKey]),
      totalPatches: Object.keys(afterRace.incrementalPatches).length,
      codeAfterRace,
      authBlockAfterRace,
    });
    assert.equal(afterRace.incrementalPatches[bkKey], undefined, "old-salt patch must NOT be saved into re-paired state");
    assert.equal(Object.keys(afterRace.incrementalPatches).length, 0, "incrementalPatches stays clean (no mixed-salt shadow)");
    assert.equal(codeAfterRace, false, "no BACKUP code issued under mismatched binding");
    assert.equal(authBlockAfterRace, true, "unauthenticated block card shown after re-pair race");
    console.log("PASS: re-pair secret/salt rotation between scan and confirm blocks old BACKUP — no mixed-salt shadow, no code.");
  }

  tab1.ws.close();
  tab2.ws.close();
  await fetch(`http://127.0.0.1:${PORT_CDP}/json/close/${t1.id}`);
  await fetch(`http://127.0.0.1:${PORT_CDP}/json/close/${t2.id}`);
} finally {
  chrome.kill("SIGKILL");
  vite.kill("SIGTERM");
}
