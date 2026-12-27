#!/usr/bin/env node
/**
 * End-to-end verification of built-in LAN HTTPS distribution of WOOV Mobile Guard:
 *
 * 1. Launches the real Rust `LanGuardServer` (`lan_guard_probe` example) with the production
 *    `dist/` frontend embedded by `build.rs`, a real self-signed LAN TLS key/cert, and a pending
 *    PAIR session serving the encrypted base `.woov` at `/guard-pair-base.json`.
 * 2. Opens `https://127.0.0.1:<port>/?mode=guard` in real headless Chrome (CDP):
 *    - Before bypassing certificate warnings, Chrome refuses the self-signed cert
 *      (`chrome-error://` / `ERR_CERT_AUTHORITY_INVALID`), proving real HTTPS (not plain HTTP).
 *    - After simulating the user's "Proceed / Continue" click (`Security.setIgnoreCertificateErrors`),
 *      the page is a full secure context: `isSecureContext`, `crypto.subtle`, `navigator.locks`,
 *      `navigator.mediaDevices.getUserMedia` all present, and NO insecure-context warning banner.
 *    - Embedded JS/CSS bundles all load and mount `MobileGuardApp` (`?mode=guard` client routing).
 * 3. Full wireless PAIR flow on the phone page:
 *    - Paste PAIR URI -> Process URI -> click "Fetch from PC (LAN)" (`/guard-pair-base.json`).
 *    - Base envelope SHA-256 digest & KDF salt verified locally -> PAIR confirm button enabled.
 *    - Click Confirm PAIR -> 6-digit code rendered matches Rust `compute_guard_code6` byte-for-byte.
 *
 * Run (after `pnpm install` and `pnpm build` in apps/wots-vault):
 *   node apps/wots-vault/scripts/verify-lan-guard.mjs
 * Optional env: CHROME_BIN=/path/to/chrome
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(__dirname, "..");
const cargoManifest = path.join(appDir, "src-tauri", "Cargo.toml");
const PORT_CDP = 9348;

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

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

assert.ok(
  fs.existsSync(path.join(appDir, "dist", "index.html")),
  "dist/index.html missing — run `pnpm --dir apps/wots-vault build` first",
);

// 1. Start real Rust LanGuardServer probe (stdout first line = JSON info, stays alive).
const probeBinRes = spawnSync(
  "cargo",
  ["build", "--quiet", "--manifest-path", cargoManifest, "--example", "lan_guard_probe", "--message-format", "json"],
  { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
);
assert.equal(probeBinRes.status, 0, `cargo build probe failed: ${probeBinRes.stderr}`);
let probeBin = null;
for (const line of probeBinRes.stdout.split("\n")) {
  if (!line.trim().startsWith("{")) continue;
  try {
    const msg = JSON.parse(line);
    if (msg.reason === "compiler-artifact" && msg.executable && msg.target?.name === "lan_guard_probe") {
      probeBin = msg.executable;
    }
  } catch {
    // ignore non-JSON cargo output lines
  }
}
assert.ok(probeBin && fs.existsSync(probeBin), "lan_guard_probe executable path not found from cargo build");

const probe = spawn(probeBin, ["--duration-secs", "90"], { stdio: ["ignore", "pipe", "pipe"] });
let probeInfo = null;
await new Promise((resolve, reject) => {
  let buf = "";
  const timer = setTimeout(() => reject(new Error("Timed out waiting for LAN probe JSON")), 30000);
  probe.stdout.on("data", (d) => {
    buf += String(d);
    const nl = buf.indexOf("\n");
    if (nl >= 0) {
      clearTimeout(timer);
      probeInfo = JSON.parse(buf.slice(0, nl));
      resolve();
    }
  });
  probe.stderr.on("data", (d) => process.stderr.write(d));
  probe.on("exit", (code) => {
    clearTimeout(timer);
    reject(new Error(`LAN probe exited early with code ${code}`));
  });
});

const chrome = spawn(
  resolveChromeBin(),
  [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    `--remote-debugging-port=${PORT_CDP}`,
    `--user-data-dir=/tmp/woov-lan-verify-${Date.now()}`,
    "--window-size=430,900",
    "about:blank",
  ],
  { stdio: "ignore" },
);

const cleanup = async () => {
  try {
    chrome.kill("SIGKILL");
  } catch {
    // ignore
  }
  try {
    probe.kill("SIGKILL");
  } catch {
    // ignore
  }
};

try {
  assert.equal(probeInfo.running, true, "LanGuardServer must report running=true");
  assert.ok(probeInfo.port > 0, "port must be bound");
  assert.ok(
    typeof probeInfo.pairBaseTokenHex === "string" && /^[0-9a-f]{64}$/.test(probeInfo.pairBaseTokenHex),
    `pairBaseTokenHex must be 64 lowercase hex chars: ${String(probeInfo.pairBaseTokenHex)}`,
  );
  assert.ok(
    typeof probeInfo.certFingerprintSha256 === "string" && /^[0-9a-f]{64}$/.test(probeInfo.certFingerprintSha256),
    `certFingerprintSha256 must be 64 lowercase hex chars: ${String(probeInfo.certFingerprintSha256)}`,
  );
  assert.ok(
    probeInfo.primaryUrl.startsWith(`https://`) &&
      probeInfo.primaryUrl.endsWith(`:${probeInfo.port}/?mode=guard&fp=${probeInfo.certFingerprintSha256}`),
    `primaryUrl must be LAN https URL with ?mode=guard&fp=<certFingerprintSha256>: ${probeInfo.primaryUrl}`,
  );
  console.log(`LAN server running: primaryUrl=${probeInfo.primaryUrl} fp=${probeInfo.certFingerprintSha256.slice(0, 12)}…`);

  // Verify token-gated `/guard-pair-base.json` using Node HTTPS (self-signed allowed only for probe test).
  const httpsMod = await import("node:https");
  const httpsGetStatus = (reqPath) =>
    new Promise((resolve, reject) => {
      const req = httpsMod.get(
        {
          hostname: "127.0.0.1",
          port: probeInfo.port,
          path: reqPath,
          rejectUnauthorized: false,
        },
        (res) => {
          let body = "";
          res.setEncoding("utf8");
          res.on("data", (c) => {
            body += c;
          });
          res.on("end", () => resolve({ status: res.statusCode, body }));
        },
      );
      req.on("error", reject);
    });

  const unauthRes = await httpsGetStatus("/guard-pair-base.json");
  assert.ok(
    unauthRes.status === 403 || unauthRes.status === 404,
    `unauthenticated GET /guard-pair-base.json must return 403 (or 404), got ${unauthRes.status}`,
  );
  const badTokenRes = await httpsGetStatus(`/guard-pair-base.json?token=${"0".repeat(64)}`);
  assert.equal(
    badTokenRes.status,
    403,
    `wrong-token GET /guard-pair-base.json must return 403, got ${badTokenRes.status}`,
  );
  const authRes = await httpsGetStatus(`/guard-pair-base.json?token=${probeInfo.pairBaseTokenHex}`);
  assert.equal(
    authRes.status,
    200,
    `authenticated GET /guard-pair-base.json?token=... must return 200, got ${authRes.status}`,
  );
  console.log("PASS: /guard-pair-base.json rejects unauthenticated/wrong-token (403) and accepts valid token (200)");

  let cdpReady = false;
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${PORT_CDP}/json/version`);
      if (r.ok) {
        cdpReady = true;
        break;
      }
    } catch {
      // retry
    }
    await sleep(200);
  }
  assert.ok(cdpReady, "Chrome DevTools endpoint did not start");

  const created = await (
    await fetch(`http://127.0.0.1:${PORT_CDP}/json/new?about:blank`, { method: "PUT" })
  ).json();

  const ws = new WebSocket(created.webSocketDebuggerUrl);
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
  const evaluate = async (expression) => {
    const r = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (r.result?.exceptionDetails || r.exceptionDetails) {
      throw new Error("Eval failed: " + JSON.stringify(r.result?.exceptionDetails || r.exceptionDetails));
    }
    return r.result?.result?.value;
  };

  await send("Page.enable");
  await send("Security.enable");

  const guardUrl = `https://127.0.0.1:${probeInfo.port}/?mode=guard`;

  // Step A: Without bypassing certificate warnings, self-signed HTTPS must be blocked by Chrome.
  const navBlocked = await send("Page.navigate", { url: guardUrl });
  await sleep(1500);
  const blockedUrl = await evaluate("window.location.href");
  assert.ok(
    (navBlocked.result && navBlocked.result.errorText) || String(blockedUrl).startsWith("chrome-error://"),
    `self-signed HTTPS without bypass must be rejected by browser (got ${JSON.stringify({ navBlocked: navBlocked.result, blockedUrl })})`,
  );
  console.log("PASS: self-signed HTTPS enforced (browser blocks with cert warning until user continues)");

  // Step B: Simulate user clicking "Continue / Proceed" on the self-signed cert prompt.
  await send("Security.setIgnoreCertificateErrors", { ignore: true });
  await send("Page.navigate", { url: guardUrl });
  await sleep(3000);

  const envCheck = await evaluate(`({
    url: location.href,
    secure: window.isSecureContext,
    subtle: !!globalThis.crypto?.subtle,
    locks: !!navigator.locks,
    media: !!navigator.mediaDevices?.getUserMedia,
    insecureBanner: Boolean(document.querySelector('[data-testid="mobile-insecure-context"]')),
    hasTextarea: Boolean(document.querySelector('textarea')),
    scripts: performance.getEntriesByType('resource').filter(e => e.name.includes('/assets/')).length,
  })`);
  console.log("Phone page environment on LAN HTTPS:", envCheck);
  assert.equal(envCheck.secure, true, "isSecureContext must be true");
  assert.equal(envCheck.subtle, true, "crypto.subtle must be available");
  assert.equal(envCheck.locks, true, "navigator.locks must be available");
  assert.equal(envCheck.media, true, "getUserMedia must be exposed on secure context");
  assert.equal(envCheck.insecureBanner, false, "insecure context warning banner must NOT be shown");
  assert.equal(envCheck.hasTextarea, true, "MobileGuardApp must mount from ?mode=guard");
  assert.ok(envCheck.scripts >= 2, "embedded JS and CSS bundles must be fetched over LAN HTTPS");

  // Step C: Scan (paste) PAIR URI -> Fetch base .woov from LAN -> digest verified -> Confirm -> 6-digit code.
  const typed = await evaluate(`(() => {
    const ta = document.querySelector('textarea');
    const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value').set;
    setter.call(ta, ${JSON.stringify(probeInfo.pairUri)});
    ta.dispatchEvent(new Event('input', { bubbles: true }));
    const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Process URI') || x.textContent.includes('解析 URI'));
    b.click();
    return true;
  })()`);
  assert.ok(typed);

  let fetchBtnReady = false;
  for (let i = 0; i < 40; i++) {
    fetchBtnReady = await evaluate(`Boolean(document.querySelector('[data-testid="pair-fetch-base-lan-btn"]'))`);
    if (fetchBtnReady) break;
    await sleep(200);
  }
  assert.ok(fetchBtnReady, "PAIR scan card with LAN fetch base button must appear");
  await evaluate(`document.querySelector('[data-testid="pair-fetch-base-lan-btn"]').click(); true`);

  let pairConfirmEnabled = false;
  for (let i = 0; i < 40; i++) {
    pairConfirmEnabled = await evaluate(`(() => {
      const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Bind PC & Show PAIR Code') || x.textContent.includes('绑定主机并显示 PAIR 码'));
      return Boolean(b && !b.disabled);
    })()`);
    if (pairConfirmEnabled) break;
    await sleep(200);
  }
  assert.ok(pairConfirmEnabled, "Fetch from PC (LAN) must verify base digest & enable PAIR confirm");

  await evaluate(`(() => {
    const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Bind PC & Show PAIR Code') || x.textContent.includes('绑定主机并显示 PAIR 码'));
    b.click();
    return true;
  })()`);

  let shownCode = null;
  for (let i = 0; i < 40; i++) {
    shownCode = await evaluate(`document.querySelector('[data-testid="guard-code6-display"]')?.textContent || null`);
    if (shownCode) break;
    await sleep(200);
  }
  const normalized = (shownCode || "").replace(/\s+/g, "");
  assert.equal(
    normalized,
    probeInfo.expectedPairCode6,
    `phone 6-digit PAIR code must match Rust compute_guard_code6 (got ${normalized}, expected ${probeInfo.expectedPairCode6})`,
  );
  console.log(`PASS: full phone LAN flow (HTTPS entry QR URL -> secure context -> PAIR scan -> LAN base .woov fetch & digest check -> 6-digit code ${shownCode}) matches Rust.`);

  ws.close();
  await fetch(`http://127.0.0.1:${PORT_CDP}/json/close/${created.id}`);
  console.log("ALL LAN DISTRIBUTION CHECKS PASSED.");
} finally {
  await cleanup();
}
