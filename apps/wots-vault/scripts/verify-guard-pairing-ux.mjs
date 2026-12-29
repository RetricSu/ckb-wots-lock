#!/usr/bin/env node
/**
 * Verification of WOOV Mobile Guard phone–PC pairing / cooperation UX edge-case hardening:
 *
 * Part A (pure Node, real `src/mobileGuardProtocol.ts`):
 *  - `validateImportedMobileGuardState` rejects malformed / incomplete / wrong-version files.
 *  - `normalizeMobileGuardState` never lets null maps overwrite `{}` defaults.
 *
 * Part B (real headless Chrome + CDP + Vite dev + real Rust `guard_v2_vectors` HMAC vectors):
 *  Phone side (`?mode=guard`):
 *  1. PAIR idempotent recovery after phone page reload: already-paired phone re-scanning the same
 *     PAIR QR immediately re-shows the exact Rust HMAC code without re-fetching base `.woov`.
 *  2. Re-Pair of same PC with a new secret shows the re-bind note and requires base verification.
 *  3. HANDOVER two-phase deadlock regression: phone confirms handover -> tab reloads before user
 *     types code on new PC -> re-scanning the same HANDOVER QR re-shows the exact same 6-digit code
 *     (no `block-handover-same-pc` / stale revision deadlock) and does not double-bump revision.
 *  4. Unpaired phone scanning an APPROVE QR shows actionable Re-Pair guidance.
 *  5. Reset Guard is two-step (first click never wipes state) and Import State validates input and
 *     asks confirmation before replacing non-empty state (no white screen on malformed JSON).
 *
 *  Desktop side (browser preview mode under vite dev):
 *  6. Wrong 6-digit code in PAIR modal renders inline `[data-testid="guard-modal-error"]` INSIDE the
 *     dialog (not hidden behind backdrop in global notice), and typing clears it.
 *  7. Escape closes PAIR modal and clears `pendingPairingSecretHex` in preview desktop state.
 *  8. Already-paired PC Settings shows `guard-repair-btn` (Re-Pair Phone) instead of hiding re-pair.

 * Requirements: Node >= 22.18 (native TS type-stripping), Chrome/Chromium, cargo, `pnpm install`.
 * Run:
 *   node apps/wots-vault/scripts/verify-guard-pairing-ux.mjs
 * Optional env: CHROME_BIN=/path/to/chrome
 */

import QRCode from "qrcode";
import { pasteGuardLink } from "./paste-guard-link.mjs";
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(__dirname, "..");
const workspace = path.resolve(appDir, "../..");
const proto = await import(path.join(appDir, "src/mobileGuardProtocol.ts"));

// ---------------- Part A: pure state validation / normalization ----------------
{
  assert.equal(proto.validateImportedMobileGuardState(null).ok, false);
  assert.equal(proto.validateImportedMobileGuardState([]).ok, false);
  assert.equal(proto.validateImportedMobileGuardState({}).ok, false);
  assert.equal(proto.validateImportedMobileGuardState({ version: 99 }).ok, false);
  assert.equal(
    proto.validateImportedMobileGuardState({ version: 1, incrementalPatches: "corrupt" }).ok,
    false,
  );
  assert.equal(
    proto.validateImportedMobileGuardState({ version: 1, approvedVaults: [1, 2] }).ok,
    false,
  );
  assert.equal(
    proto.validateImportedMobileGuardState({
      version: 1,
      paired: true,
      activeDeviceId: "dev_x",
      pairingSecretHex: "0x1234",
    }).ok,
    false,
    "paired import with short pairing secret must be rejected",
  );
  assert.equal(
    proto.validateImportedMobileGuardState({
      version: 1,
      paired: true,
      activeDeviceId: "dev_x",
      pairingSecretHex: "0x" + "11".repeat(32),
      revision: -5,
    }).ok,
    false,
  );

  const valid = proto.validateImportedMobileGuardState({
    version: 1,
    paired: false,
    revision: 7,
    incrementalPatches: null,
    approvedVaults: null,
    publicBurnReceipts: null,
  });
  assert.equal(valid.ok, true);
  assert.equal(valid.state.revision, 7);
  assert.deepEqual(valid.state.incrementalPatches, {});

  const norm = proto.normalizeMobileGuardState({
    incrementalPatches: null,
    everPatchedLockArgs: null,
    approvedVaults: undefined,
    publicBurnReceipts: null,
  });
  assert.deepEqual(norm.incrementalPatches, {});
  assert.deepEqual(norm.everPatchedLockArgs, {});
  assert.deepEqual(norm.approvedVaults, {});
  assert.deepEqual(norm.publicBurnReceipts, {});
  console.log("PASS Part A: guard state validation & null-map normalization");
}

// ---------------- Part B: real browser CDP flows ----------------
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

const cargoManifest = path.join(appDir, "src-tauri", "Cargo.toml");
const rustOut = execFileSync(
  "cargo",
  ["run", "--quiet", "--manifest-path", cargoManifest, "--example", "guard_v2_vectors"],
  { encoding: "utf8", cwd: workspace, maxBuffer: 64 * 1024 * 1024 },
);
const vec = JSON.parse(rustOut.trim());
const pairCase = vec.parity_uris.find((c) => c.action === "pair");
const approveCase = vec.parity_uris.find((c) => c.action === "approve");
const handoverCase = vec.parity_uris.find((c) => c.action === "handover");
const pairP = (await proto.parseGuardUri(pairCase.uri)).payload;
const handoverP = (await proto.parseGuardUri(handoverCase.uri)).payload;

const PORT_VITE = 1437;
const PORT_CDP = 9344;
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "woov-pair-ux-"));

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
    `--user-data-dir=${path.join(tmpDir, "chrome-profile")}`,
    "--window-size=430,900",
    "about:blank",
  ],
  { stdio: "ignore" },
);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(fn, timeoutMs = 15000, label = "condition") {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    last = await fn();
    if (last) return last;
    await sleep(150);
  }
  throw new Error(`Timed out waiting for ${label} (last=${JSON.stringify(last)})`);
}

try {
  await waitFor(async () => {
    try {
      const r = await fetch(`http://127.0.0.1:${PORT_VITE}/`);
      return r.ok || viteReady;
    } catch {
      return false;
    }
  }, 20000, "vite dev server");
  await waitFor(async () => {
    try {
      const r = await fetch(`http://127.0.0.1:${PORT_CDP}/json/version`);
      return r.ok;
    } catch {
      return false;
    }
  }, 20000, "Chrome DevTools endpoint");

  const openTab = async (url) => {
    const res = await fetch(
      `http://127.0.0.1:${PORT_CDP}/json/new?${encodeURIComponent(url)}`,
      { method: "PUT" },
    );
    return res.json();
  };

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
    await send("Page.enable");
    await send("DOM.enable");
    return { ws, send, evaluate };
  }

  const phoneUrl = `http://127.0.0.1:${PORT_VITE}/?mode=guard`;
  const phone = await connectTab(await openTab(phoneUrl));
  await sleep(2000);

  const seedPhone = async (stateObj) => {
    await phone.evaluate(
      `localStorage.setItem(${JSON.stringify(proto.MOBILE_GUARD_STORAGE_KEY)}, ${JSON.stringify(JSON.stringify(stateObj))}); 'ok'`,
    );
    await phone.evaluate(`location.reload(); 'ok'`);
    await sleep(1600);
  };

  const readShownCode = async (tab) => {
    return tab.evaluate(`(document.querySelector('[data-testid="guard-code6-display"]')?.textContent || '').replace(/\\s+/g, '') || null`);
  };

  // The mobile landing page is a single scan task. Use a phone-size viewport.
  await phone.send("Emulation.setDeviceMetricsOverride", {
    width: 320, height: 568, deviceScaleFactor: 2, mobile: true,
  });
  const home = await phone.evaluate(`({
    fits: document.documentElement.scrollWidth <= innerWidth,
    cameraVisible: document.querySelector('[data-testid="guard-open-camera"]').getBoundingClientRect().bottom <= innerHeight,
    manualEntryClosed: !document.querySelector('textarea'),
    toolsClosed: !document.querySelector('.mg-tools details[open]'),
  })`);
  assert.deepEqual(home, { fits: true, cameraVisible: true, manualEntryClosed: true, toolsClosed: true });
  await pasteGuardLink(phone.evaluate, "ordinary text");
  await waitFor(() => phone.evaluate(`Boolean(document.querySelector('.mg-toast[role="alert"]'))`));
  assert.equal(await readShownCode(phone), null);
  await phone.evaluate(`document.querySelector('.mg-paste button[type="button"]').click()`);
  await waitFor(() => phone.evaluate(`Boolean(document.querySelector('[data-testid="guard-open-camera"]'))`));

  await phone.evaluate(`document.querySelector('[data-testid="guard-open-paste"]').click()`);
  assert.equal(await phone.evaluate(`document.querySelector('#mg-link').value`), "", "cancel forgets the pasted link");
  await phone.evaluate(`document.querySelector('.mg-paste button[type="button"]').click()`);

  // Exercise video decoding with a canvas stream. No physical camera permission needed.
  const openCamera = () => phone.evaluate(`document.querySelector('[data-testid="guard-open-camera"]').click()`);
  await phone.evaluate(`navigator.mediaDevices.getUserMedia = async () => {
    throw new DOMException("Camera denied", "NotAllowedError");
  }; true`);
  await openCamera();
  await waitFor(() => phone.evaluate(`Boolean(document.querySelector('.mg-toast[role="alert"]'))`));
  assert.equal(await phone.evaluate(`Boolean(document.querySelector('video'))`), false);

  const scanVideo = async value => {
    const qr = await QRCode.toDataURL(value, { width: 480 });
    await phone.evaluate(`navigator.mediaDevices.getUserMedia = async () => {
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = 480;
      const image = new Image();
      image.src = ${JSON.stringify(qr)};
      await image.decode();
      const stream = canvas.captureStream(10);
      window.guardTrack = stream.getVideoTracks()[0];
      canvas.getContext("2d").drawImage(image, 0, 0);
      return stream;
    }; window.guardTrack = null; true`);
    await openCamera();
    await waitFor(() => phone.evaluate(`window.guardTrack?.readyState === "ended" && !document.querySelector("video")`),
      6000, "camera released after scan");
  };
  await scanVideo("ordinary text");
  assert.equal(await phone.evaluate(`Boolean(document.querySelector('.mg-toast[role="alert"]'))`), true);
  assert.equal(await readShownCode(phone), null);
  await scanVideo(pairCase.uri);
  assert.equal(await phone.evaluate(`Boolean(document.querySelector('[data-testid="pair-fetch-base-lan-btn"]'))`), true);
  assert.equal(await readShownCode(phone), null);
  console.log("PASS B0: narrow landing, invalid link, denied camera, ordinary QR, then a valid PAIR video frame");

  // --- B1. PAIR idempotent re-show after reload (no base .woov needed) ---
  const seededPairState = {
    ...proto.createEmptyMobileGuardState(),
    paired: true,
    activeDeviceId: pairP.deviceId,
    activeDeviceName: pairP.deviceName,
    pairingSecretHex: pairP.pairingSecretHex,
    revision: pairP.rev,
    kdfSaltB64: pairP.kdfSaltB64,
    baseEnvelope: null,
  };
  await seedPhone(seededPairState);
  await pasteGuardLink(phone.evaluate, pairCase.uri);
  const shownPairCode = await waitFor(() => readShownCode(phone), 8000, "idempotent PAIR code");
  assert.equal(shownPairCode, pairCase.expected_code6);
  const pairCompletedNoBaseFetch = await phone.evaluate(
    `!document.querySelector('[data-testid="pair-fetch-base-lan-btn"]')`,
  );
  assert.equal(pairCompletedNoBaseFetch, true, "idempotent PAIR must not demand base fetch again");

  assert.equal(await phone.evaluate(`Boolean(document.querySelector('.mg-review, .mg-tools, .mg-home, textarea'))`), false);
  await phone.evaluate(`Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async () => { throw new DOMException("Denied", "NotAllowedError"); } },
  }); document.querySelector('.mg-code .copy-btn').click()`);
  await waitFor(() => phone.evaluate(`/Copy failed|复制失败/.test(document.querySelector('.mg-code .copy-btn').innerText)`));
  assert.equal(await readShownCode(phone), pairCase.expected_code6);
  await phone.evaluate(`document.querySelector('[data-testid="guard-done"]').click()`);
  await waitFor(() => phone.evaluate(`Boolean(document.querySelector('.mg-home'))`));
  assert.equal(await readShownCode(phone), null);

  // Reload again and re-scan once more (simulates repeated refresh before entering code on PC).
  await phone.evaluate(`location.reload(); 'ok'`);
  await sleep(1600);
  await pasteGuardLink(phone.evaluate, pairCase.uri);
  assert.equal(await waitFor(() => readShownCode(phone), 8000, "PAIdempotent PAIR code after 2nd reload"), pairCase.expected_code6);
  console.log("PASS B1: PAIR idempotent re-show across phone tab reloads without base fetch");

  // --- B2. Same-PC re-pair with NEW secret shows re-bind note and gates on base ---
  const newSecret = "0x" + "77".repeat(32);
  const pRebind = {
    ...pairP,
    pairingSecretHex: newSecret,
    rev: pairP.rev + 1,
  };
  const rebindUri = proto.encodeGuardUri("pair", pRebind);
  await seedPhone(seededPairState);
  await pasteGuardLink(phone.evaluate, rebindUri);
  await sleep(1200);
  const rebindUi = await phone.evaluate(`({
    text: document.body.innerText,
    confirmDisabled: document.querySelector('[data-testid="guard-confirm-pair"]')?.disabled,
    fetchBtn: Boolean(document.querySelector('[data-testid="pair-fetch-base-lan-btn"]')),
  })`);
  assert.equal(rebindUi.confirmDisabled, true, "new-secret re-pair must verify base first");
  assert.equal(rebindUi.fetchBtn, true, "new-secret re-pair offers base fetch/attach");
  assert.ok(
    rebindUi.text.includes("already paired on your phone") || rebindUi.text.includes("已绑定这台电脑"),
    `re-bind note must be shown (got ${rebindUi.text.slice(0, 400)})`,
  );
  console.log("PASS B2: same-PC new-secret Re-Pair shows note and gates on base verification");

  assert.equal(await phone.evaluate(`document.documentElement.scrollWidth <= innerWidth`), true);
  await phone.evaluate(`document.querySelector('[data-testid="guard-back"]').click()`);
  await waitFor(() => phone.evaluate(`Boolean(document.querySelector('.mg-home'))`));
  assert.equal(await readShownCode(phone), null);

  // --- B3. HANDOVER two-phase reload recovery ---
  const oldDeviceId = "dev_" + "ab".repeat(16);
  const oldSecret = "0x" + "cd".repeat(32);
  const phoneBeforeHandover = {
    ...proto.createEmptyMobileGuardState(),
    paired: true,
    activeDeviceId: oldDeviceId,
    activeDeviceName: "Old PC",
    pairingSecretHex: oldSecret,
    revision: Math.max(0, handoverP.rev - 1),
    kdfSaltB64: handoverP.kdfSaltB64,
  };
  await seedPhone(phoneBeforeHandover);
  await pasteGuardLink(phone.evaluate, handoverCase.uri);
  await sleep(1000);
  await phone.evaluate(`(() => {
    const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Confirm Handover') || x.textContent.includes('确认交接'));
    b.click();
    return true;
  })()`);
  const firstHandoverCode = await waitFor(() => readShownCode(phone), 8000, "initial HANDOVER code");
  assert.equal(firstHandoverCode, handoverCase.expected_code6);
  const phoneAfterFirst = await phone.evaluate(
    `JSON.parse(localStorage.getItem(${JSON.stringify(proto.MOBILE_GUARD_STORAGE_KEY)}))`,
  );
  assert.equal(phoneAfterFirst.activeDeviceId, handoverP.newDeviceId);
  assert.equal(phoneAfterFirst.revision, Math.max(phoneBeforeHandover.revision, handoverP.rev) + 1);
  assert.ok(phoneAfterFirst.previousBinding, "previousBinding snapshot persisted");

  // Phone browser tab reloads BEFORE code is typed on the new PC.
  await phone.evaluate(`location.reload(); 'ok'`);
  await sleep(1600);
  await pasteGuardLink(phone.evaluate, handoverCase.uri);
  const reloadedHandoverCode = await waitFor(
    () => readShownCode(phone),
    8000,
    "idempotent HANDOVER code after reload",
  );
  assert.equal(reloadedHandoverCode, firstHandoverCode);
  assert.equal(
    await phone.evaluate(`Boolean(document.querySelector('[data-testid="block-handover-same-pc"]'))`),
    false,
    "samePcBlock must NOT block idempotent re-display of an already-committed handover",
  );
  const phoneAfterReloadScan = await phone.evaluate(
    `JSON.parse(localStorage.getItem(${JSON.stringify(proto.MOBILE_GUARD_STORAGE_KEY)}))`,
  );
  assert.equal(phoneAfterReloadScan.revision, phoneAfterFirst.revision, "revision must not double-bump");
  console.log("PASS B3: HANDOVER survives phone reload before PC code entry (idempotent code recovery)");

  // --- B4. Unpaired phone scanning APPROVE gets actionable Re-Pair guidance ---
  await phone.evaluate(`localStorage.removeItem(${JSON.stringify(proto.MOBILE_GUARD_STORAGE_KEY)}); 'ok'`);
  await phone.evaluate(`location.reload(); 'ok'`);
  await sleep(1500);
  await pasteGuardLink(phone.evaluate, approveCase.uri);
  await sleep(1200);
  const unpairedInactive = await phone.evaluate(`(() => {
    const el = document.querySelector('[data-testid="block-inactive-device"]');
    return el ? el.innerText : null;
  })()`);
  assert.ok(unpairedInactive, "inactive block must render for unpaired phone scanning APPROVE");
  assert.ok(
    unpairedInactive.includes("Re-Pair") || unpairedInactive.includes("重新配对"),
    `unpaired inactive card must include Re-Pair guidance (got ${unpairedInactive})`,
  );
  console.log("PASS B4: unpaired phone scanning APPROVE shows concrete Re-Pair guidance");

  // --- B5. Reset two-step + Import validation & confirm-before-overwrite ---
  await seedPhone({ ...seededPairState, baseEnvelope: vec.shadow_fixture.base_envelope });
  // Open Manage Tools <details>.
  await phone.evaluate(`document.querySelector('.mg-manage-card').open = true; true`);
  await phone.evaluate(`document.querySelector('[data-testid="mobile-reset-guard-open-btn"]').click(); true`);
  await sleep(300);
  assert.equal(
    await phone.evaluate(`Boolean(document.querySelector('[data-testid="mobile-reset-guard-confirm-box"]'))`),
    true,
  );
  let stAfterOpenReset = await phone.evaluate(
    `JSON.parse(localStorage.getItem(${JSON.stringify(proto.MOBILE_GUARD_STORAGE_KEY)}))`,
  );
  assert.equal(stAfterOpenReset.paired, true, "first reset click must NOT wipe guard state");
  // Cancel first, then confirm in second pass.
  await phone.evaluate(`(() => {
    const box = document.querySelector('[data-testid="mobile-reset-guard-confirm-box"]');
    [...box.querySelectorAll('button')].find(b => b.textContent.includes('Cancel') || b.textContent.includes('取消')).click();
    return true;
  })()`);
  assert.equal(await phone.evaluate(`Boolean(document.querySelector('[data-testid="mobile-reset-guard-confirm-box"]'))`), false);

  await phone.evaluate(`document.querySelector('[data-testid="mobile-reset-guard-open-btn"]').click(); true`);
  await sleep(200);
  await phone.evaluate(`document.querySelector('[data-testid="mobile-reset-guard-confirm-btn"]').click(); true`);
  await sleep(500);
  stAfterOpenReset = await phone.evaluate(
    `JSON.parse(localStorage.getItem(${JSON.stringify(proto.MOBILE_GUARD_STORAGE_KEY)}))`,
  );
  assert.equal(stAfterOpenReset.paired, false, "confirmed reset clears paired flag");
  console.log("PASS B5a: Reset Guard requires explicit two-step confirmation");

  // Malformed import file: rejected cleanly with notice, state untouched.
  await seedPhone({ ...seededPairState, baseEnvelope: vec.shadow_fixture.base_envelope });
  await phone.evaluate(`document.querySelector('.mg-manage-card').open = true; true`);
  const badImportPath = path.join(tmpDir, "bad-guard-state.json");
  fs.writeFileSync(
    badImportPath,
    JSON.stringify({ version: 1, paired: true, activeDeviceId: "dev_x", pairingSecretHex: "bad", incrementalPatches: "oops" }),
  );
  async function setImportFile(filePath) {
    const doc = await phone.send("DOM.getDocument");
    const inputsRes = await phone.send("DOM.querySelectorAll", {
      nodeId: doc.result.root.nodeId,
      selector: '.mg-manage-card input[type="file"][accept=".json,application/json"]',
    });
    assert.equal(inputsRes.result.nodeIds.length, 1, "CDP located exact import-state input node");
    await phone.send("DOM.setFileInputFiles", {
      nodeId: inputsRes.result.nodeIds[0],
      files: [filePath],
    });
  }

  await setImportFile(badImportPath);
  await sleep(800);
  const badImportUi = await phone.evaluate(`({
    toast: document.querySelector('.mg-toast')?.textContent || '',
    bodyHasErrorBoundary: document.body.innerText.includes('unexpected error'),
    stored: JSON.parse(localStorage.getItem(${JSON.stringify(proto.MOBILE_GUARD_STORAGE_KEY)})),
  })`);
  assert.ok(badImportUi.toast.includes("Invalid Guard state file") || badImportUi.toast.includes("Guard 数据文件无效"));
  assert.equal(badImportUi.bodyHasErrorBoundary, false);
  assert.equal(badImportUi.stored.paired, true, "bad import must not replace existing paired state");
  assert.equal(badImportUi.stored.activeDeviceId, pairP.deviceId);

  // Valid import on non-empty state: asks confirmation before replacing.
  const goodImportPath = path.join(tmpDir, "good-guard-state.json");
  fs.writeFileSync(
    goodImportPath,
    JSON.stringify({ version: 1, paired: false, revision: 3, incrementalPatches: null, approvedVaults: null }),
  );
  await setImportFile(goodImportPath);
  await sleep(600);
  assert.equal(
    await phone.evaluate(`Boolean(document.querySelector('[data-testid="mobile-import-guard-confirm-box"]'))`),
    true,
    "valid import on non-empty state shows confirmation prompt first",
  );
  assert.equal(
    await phone.evaluate(`JSON.parse(localStorage.getItem(${JSON.stringify(proto.MOBILE_GUARD_STORAGE_KEY)})).revision`),
    pairP.rev,
    "import not applied before user confirms",
  );
  await phone.evaluate(`document.querySelector('[data-testid="mobile-import-guard-confirm-btn"]').click(); true`);
  await sleep(600);
  const afterImport = await phone.evaluate(
    `JSON.parse(localStorage.getItem(${JSON.stringify(proto.MOBILE_GUARD_STORAGE_KEY)}))`,
  );
  assert.equal(afterImport.revision, 3);
  assert.equal(afterImport.paired, false);
  console.log("PASS B5b: Import State rejects malformed input and confirms before overwriting state");

  // --- B6–B8. Desktop App preview mode: inline modal error, Escape cancel cleanup, Re-Pair button ---
  const desktop = await connectTab(await openTab(`http://127.0.0.1:${PORT_VITE}/`));
  await sleep(2500);
  await desktop.evaluate(`(() => {
    const b = [...document.querySelectorAll('button')].find(x => x.textContent.trim() === 'Settings' || x.textContent.trim() === '设置');
    b.click();
    return true;
  })()`);
  await sleep(800);

  // B8a. Unpaired PC shows Pair button -> opens modal.
  await desktop.evaluate(`(() => {
    const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Pair Mobile Guard') || x.textContent.includes('配对 Mobile Guard'));
    b.click();
    return true;
  })()`);
  await waitFor(() => desktop.evaluate(`Boolean(document.querySelector('[role="dialog"] .guard-code-input'))`), 8000, "desktop PAIR modal");

  // B6. Wrong code shows inline error inside dialog; typing clears it.
  const wrongCodeInfo = await desktop.evaluate(`(async () => {
    const st = JSON.parse(localStorage.getItem('woov-desktop-preview-guard-v1'));
    return { secret: st.pendingPairingSecretHex, digest: st.pendingPairingDigestHex, deviceId: st.deviceId };
  })()`);
  const realPairCode = await proto.computeGuardCode6(
    wrongCodeInfo.secret,
    "PAIR",
    wrongCodeInfo.deviceId,
    "pair",
    wrongCodeInfo.digest,
  );
  const wrongCode = String((Number(realPairCode) + 1) % 1_000_000).padStart(6, "0");
  await desktop.evaluate(`(() => {
    const inp = document.querySelector('[role="dialog"] .guard-code-input');
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
    setter.call(inp, ${JSON.stringify(wrongCode)});
    inp.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`);
  await sleep(300);
  await desktop.evaluate(`(() => {
    const dlg = document.querySelector('[role="dialog"]');
    const btn = [...dlg.querySelectorAll('button')].find(b => b.type === 'submit');
    btn.click();
    return true;
  })()`);
  const modalErrText = await waitFor(
    () => desktop.evaluate(`(document.querySelector('[role="dialog"] [data-testid="guard-modal-error"]')?.textContent || '').trim() || null`),
    8000,
    "inline guard modal error",
  );
  assert.ok(modalErrText.length > 0);
  assert.equal(
    await desktop.evaluate(`Boolean(document.querySelector('[role="dialog"] .guard-code-input'))`),
    true,
    "modal stays open after wrong code",
  );
  // Typing clears error.
  await desktop.evaluate(`(() => {
    const inp = document.querySelector('[role="dialog"] .guard-code-input');
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
    setter.call(inp, '12');
    inp.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`);
  await sleep(250);
  assert.equal(
    await desktop.evaluate(`Boolean(document.querySelector('[data-testid="guard-modal-error"]'))`),
    false,
  );
  console.log("PASS B6: wrong 6-digit PAIR code renders localized inline error inside modal & clears on edit");

  // B7. Escape cancels modal and clears pending pairing secret in preview state.
  await desktop.evaluate(`window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' })); true`);
  await sleep(500);
  assert.equal(await desktop.evaluate(`Boolean(document.querySelector('[role="dialog"]'))`), false);
  assert.equal(
    await desktop.evaluate(`JSON.parse(localStorage.getItem('woov-desktop-preview-guard-v1')).pendingPairingSecretHex`),
    null,
  );
  console.log("PASS B7: Escape closes PAIR modal and clears pending pairing secret");

  // B8b. Paired desktop shows Re-Pair Phone button and hides self-handover in advanced settings.
  await desktop.evaluate(`(() => {
    const st = JSON.parse(localStorage.getItem('woov-desktop-preview-guard-v1'));
    st.paired = true;
    st.needsHandover = false;
    st.recoveryPending = false;
    st.activePairingSecretHex = st.pendingPairingSecretHex || st.activePairingSecretHex || ${JSON.stringify("0x" + "55".repeat(32))};
    localStorage.setItem('woov-desktop-preview-guard-v1', JSON.stringify(st));
    return true;
  })()`);
  await desktop.evaluate(`location.reload(); 'ok'`);
  await sleep(2500);
  await desktop.evaluate(`(() => {
    const b = [...document.querySelectorAll('button')].find(x => x.textContent.trim() === 'Settings' || x.textContent.trim() === '设置');
    b.click();
    return true;
  })()`);
  await sleep(800);
  assert.equal(await desktop.evaluate(`Boolean(document.querySelector('[data-testid="guard-repair-btn"]'))`), true);
  await desktop.evaluate(`document.querySelector('.guard-advanced-details').open = true; true`);
  await sleep(300);
  const advHasHandover = await desktop.evaluate(`(() => {
    const adv = document.querySelector('.guard-advanced-details');
    return [...adv.querySelectorAll('button')].some(b => b.textContent.includes('Handover to This PC') || b.textContent.includes('交接为主力电脑'));
  })()`);
  assert.equal(advHasHandover, false, "active paired PC must not offer a self-handover button in advanced settings");

  // Clicking Re-Pair opens PAIR modal with LAN hint; Escape closes cleanly.
  await desktop.evaluate(`document.querySelector('[data-testid="guard-repair-btn"]').click(); true`);
  await waitFor(() => desktop.evaluate(`Boolean(document.querySelector('[role="dialog"] .guard-code-input'))`), 8000, "Re-Pair modal");
  const rePairDialogText = await desktop.evaluate(`document.querySelector('[role="dialog"]').innerText`);
  assert.ok(rePairDialogText.includes("Fetch from PC") || rePairDialogText.includes("从电脑获取基础"));

  console.log("PASS B8: already-paired PC offers Re-Pair Phone (with clear guidance) and no self-handover");

  // --- B9. Monotonic 4-state intent lock: lock before QR -> phone approve -> restart desktop -> resume & burn ---
  await desktop.send("Page.bringToFront");
  await desktop.evaluate(`window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' })); true`);
  await sleep(300);
  // Go back to Assets view and open Send on Vault #0 (already paired in preview mode).
  await desktop.evaluate(`(() => {
    const b = [...document.querySelectorAll('button')].find(x => x.textContent.trim() === 'Assets' || x.textContent.trim() === '资产');
    if (b) b.click();
    return true;
  })()`);
  await waitFor(() => desktop.evaluate(`Boolean(document.querySelector('[data-testid="hero-send-btn"]'))`), 8000, "hero send ready");
  await desktop.evaluate(`document.querySelector('[data-testid="hero-send-btn"]').click(); true`);
  await waitFor(() => desktop.evaluate(`Boolean(document.querySelector('[role="dialog"]'))`), 8000, "send form opened");
  await desktop.evaluate(`(() => {
    const dlg = document.querySelector('[role="dialog"]');
    const btn = [...dlg.querySelectorAll('button')].find(b => b.textContent.includes('Review Transaction') || b.textContent.includes('下一步'));
    btn.click();
    return true;
  })()`);
  // Pre-lock screen MUST NOT render APPROVE QR or code input yet!
  await waitFor(() => desktop.evaluate(`Boolean(document.querySelector('[data-testid="lock-intent-hold-btn"]'))`), 8000, "pre-lock hold btn");
  assert.equal(
    await desktop.evaluate(`Boolean(document.querySelector('#send-approve-code-input'))`),
    false,
    "APPROVE code input MUST NOT render before intent is locked",
  );
  // Trigger 1.2s hold on lock-intent-hold-btn (use Space keydown + fallback pointerdown).
  await desktop.evaluate(`(() => {
    const btn = document.querySelector('[data-testid="lock-intent-hold-btn"]');
    btn.focus();
    btn.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, cancelable: true, pointerId: 1 }));
    return true;
  })()`);
  try {
    await waitFor(
      () => desktop.evaluate(`Boolean(document.querySelector('#send-approve-code-input')) && Boolean(document.querySelector('[data-testid="intent-locked-strip"]'))`),
      6000,
      "intent locked & APPROVE QR rendered",
    );
  } catch (err) {
    const diag = await desktop.evaluate(`({
      intents: localStorage.getItem('woov-desktop-preview-locked-intents-v1'),
      holdText: document.querySelector('[data-testid="lock-intent-hold-btn"]')?.textContent,
      dialogText: document.querySelector('[role="dialog"]')?.innerText?.slice(0, 600),
      notice: document.querySelector('.ok-toast')?.textContent,
    })`);
    console.error("B9 diag:", JSON.stringify(diag, null, 2));
    throw err;
  }
  // Extract the exact APPROVE URI emitted by Desktop and check monotonic lock controls.
  const b9Info = await desktop.evaluate(`(() => {
    const g = JSON.parse(localStorage.getItem('woov-desktop-preview-guard-v1'));
    const intents = JSON.parse(localStorage.getItem('woov-desktop-preview-locked-intents-v1'));
    const intent = intents['wots-c:0'];
    const approveUri = document.querySelector('.guard-send-box')?.getAttribute('data-approve-uri') || '';
    return {
      secret: g.activePairingSecretHex,
      deviceId: g.deviceId,
      deviceName: g.deviceName,
      kdfSaltB64: g.kdfSaltB64,
      rev: g.revision,
      digest: intent.messageDigestHex,
      lockArgs: "0x9e348a10c4f82e71b30562d917440bc1f02a63d8e71a99c3810644a9c2817f04",
      approveUri,
      hasBackBtn: [...document.querySelector('[role="dialog"]').querySelectorAll('button')].some(b => b.textContent.includes('Back & Edit') || b.textContent.includes('返回修改')),
      hasCloseResumeBtn: Boolean(document.querySelector('[data-testid="close-locked-intent-btn"]')),
    };
  })()`);
  assert.ok(b9Info.approveUri.startsWith("woov://guard/approve?"), "Desktop must expose APPROVE QR URI");
  assert.equal(b9Info.hasBackBtn, false, "locked intent must hide Back & Edit (forward-only)");
  assert.equal(b9Info.hasCloseResumeBtn, true, "locked intent must show Close (Resume Anytime)");

  // Scan the exact Desktop APPROVE URI on the live Phone MobileGuardApp tab!
  const codeC1 = await proto.computeGuardCode6(
    b9Info.secret,
    "APPROVE",
    b9Info.deviceId,
    b9Info.lockArgs,
    b9Info.digest,
  );
  await phone.send("Page.bringToFront");
  await seedPhone({
    ...proto.createEmptyMobileGuardState(),
    paired: true,
    activeDeviceId: b9Info.deviceId,
    activeDeviceName: b9Info.deviceName || "Preview PC",
    pairingSecretHex: b9Info.secret,
    revision: b9Info.rev || 1,
    kdfSaltB64: b9Info.kdfSaltB64 || "AAAA",
  });
  await pasteGuardLink(phone.evaluate, b9Info.approveUri);
  await waitFor(
    () => phone.evaluate(`Boolean(document.querySelector('[data-testid="guard-confirm-approval"]'))`),
    8000,
    "phone approve confirm button",
  );
  await phone.evaluate(`document.querySelector('[data-testid="guard-confirm-approval"]').click(); true`);
  const phoneIssuedCode = await waitFor(() => readShownCode(phone), 8000, "phone APPROVE code");
  assert.equal(phoneIssuedCode, codeC1, "phone APPROVE code must match Desktop HMAC code");

  // Type C1 into Desktop input, DO NOT submit, and reload the page (simulate closing Desktop App)!
  await desktop.send("Page.bringToFront");
  await desktop.evaluate(`(() => {
    const inp = document.querySelector('#send-approve-code-input');
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
    setter.call(inp, ${JSON.stringify(phoneIssuedCode)});
    inp.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`);
  await sleep(200);
  await desktop.evaluate(`location.reload(); 'ok'`);
  await waitFor(
    () => desktop.evaluate(`Boolean(document.querySelector('[data-testid="hero-locked-intent-banner"]'))`),
    10000,
    "hero locked intent banner after reload",
  );
  // Resume locked sweep -> opens directly in locked confirm view with same D1 digest!
  await desktop.evaluate(`document.querySelector('[data-testid="hero-send-btn"]').click(); true`);
  await waitFor(
    () => desktop.evaluate(`Boolean(document.querySelector('[data-testid="intent-locked-strip"]')) && Boolean(document.querySelector('#send-approve-code-input')) && Boolean(document.querySelector('.guard-send-box')?.getAttribute('data-approve-uri'))`),
    8000,
    "resumed locked confirm view",
  );
  const resumedApproveUri = await desktop.evaluate(
    `document.querySelector('.guard-send-box')?.getAttribute('data-approve-uri') || ''`,
  );
  // Scan resumed APPROVE URI on Phone -> must idempotently re-show the EXACT same C1 without clicking approve again!
  await phone.send("Page.bringToFront");
  await phone.evaluate(`location.reload(); 'ok'`);
  await sleep(1400);
  await pasteGuardLink(phone.evaluate, resumedApproveUri);
  const phoneResumedCode = await waitFor(() => readShownCode(phone), 8000, "idempotent phone APPROVE code");
  assert.equal(phoneResumedCode, codeC1, "resumed APPROVE QR must idempotently re-show exact same 6-digit code");

  // Enter original C1 and submit -> Vault #0 transitions to burned!
  await desktop.send("Page.bringToFront");
  await desktop.evaluate(`(() => {
    const inp = document.querySelector('#send-approve-code-input');
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
    setter.call(inp, ${JSON.stringify(phoneResumedCode)});
    inp.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`);
  await sleep(200);
  await desktop.evaluate(`document.querySelector('.send-approve-submit-btn').click(); true`);
  await waitFor(
    () => desktop.evaluate(`!document.querySelector('[role="dialog"]') && !localStorage.getItem('woov-desktop-preview-locked-intents-v1')?.includes('wots-c:0')`),
    8000,
    "vault burned and locked intent cleared",
  );
  console.log("PASS B9: monotonic 4-state intent lock survives reload and completes with original 6-digit code");

  phone.ws.close();
  desktop.ws.close();
  console.log("ALL GUARD PAIRING UX CHECKS PASSED.");
} finally {
  try {
    chrome.kill("SIGKILL");
  } catch {}
  try {
    vite.kill("SIGKILL");
  } catch {}
  try {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  } catch {}
}
