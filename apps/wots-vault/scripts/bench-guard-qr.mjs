// Empirical QR capacity / density / `jsQR` decode test using the exact libraries & options
// used by `apps/wots-vault`:
// - `qrcode` `QRCode.create(value, { errorCorrectionLevel: "M" })` (from `QrCodeBox.tsx`)
// - `jsqr` `jsQR(data, width, height)` (from `MobileGuardApp.tsx` `scanFrame`)
// - real `src-tauri` generated URIs + real patches/envelopes (`build/bench-guard-rust.json`)
// - real `saveMobileGuardState` / `assemblePhoneShadowBackupEnvelope` from `src/mobileGuardProtocol.ts`

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import QRCode from "qrcode";
import jsQR from "jsqr";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const workspace = path.resolve(__dirname, "../../..");
const rustData = JSON.parse(
  fs.readFileSync(path.join(workspace, "build/bench-guard-rust.json"), "utf8"),
);

// Exact logic mirrored verbatim from `src/mobileGuardProtocol.ts` (kept inline so this script runs on
// any Node >= 18 without requiring native TypeScript type-stripping).
const MOBILE_GUARD_STORAGE_KEY = "woov-mobile-guard-state-v1";

function saveMobileGuardState(state) {
  localStorage.setItem(MOBILE_GUARD_STORAGE_KEY, JSON.stringify(state));
}

function assemblePhoneShadowBackupEnvelope(state) {
  if (!state.baseEnvelope) {
    throw new Error("Base .woov envelope not attached yet");
  }
  const patches = Object.values(state.incrementalPatches).sort(
    (a, b) => a.index - b.index || a.variant.localeCompare(b.variant),
  );
  const receipts = Object.values(state.publicBurnReceipts).sort(
    (a, b) => a.index - b.index || a.variant.localeCompare(b.variant),
  );
  const baseCount = state.baseEnvelope.meta?.vaultCount ?? 2;
  const everPatched = state.everPatchedLockArgs ?? {};
  const uniqueIncrementalKeys = new Set(patches.map((p) => p.lockArgsHex.toLowerCase()));
  for (const r of receipts) {
    const key = r.lockArgsHex.toLowerCase();
    if (everPatched[key]) uniqueIncrementalKeys.add(key);
  }
  let maxC = 1;
  let maxPlus = 1;
  for (const item of [...patches, ...receipts]) {
    if (item.variant === "wots-c") maxC = Math.max(maxC, item.index + 1);
    else if (item.variant === "wots-plus") maxPlus = Math.max(maxPlus, item.index + 1);
  }
  const estimatedVaultCount = Math.max(baseCount + uniqueIncrementalKeys.size, maxC + maxPlus);
  const nowUnix = Math.floor(Date.now() / 1000);
  return {
    format: state.baseEnvelope.format,
    version: state.baseEnvelope.version,
    kdf: state.baseEnvelope.kdf,
    cipher: state.baseEnvelope.cipher,
    nonceB64: state.baseEnvelope.nonceB64,
    ciphertextB64: state.baseEnvelope.ciphertextB64,
    meta: {
      revision: state.revision,
      updatedAtUnix: nowUnix,
      lastDeviceId: state.activeDeviceId ?? state.baseEnvelope.meta?.lastDeviceId ?? "unknown",
      lastDeviceName: state.activeDeviceName ?? state.baseEnvelope.meta?.lastDeviceName ?? "WOOV Desktop",
      vaultCount: estimatedVaultCount,
      guardEnabled: true,
    },
    ...(patches.length > 0 ? { incrementalPatches: patches } : {}),
    ...(receipts.length > 0 ? { publicBurnReceipts: receipts } : {}),
  };
}

// ---------------------------------------------------------------------------
// Part 1: `QRCode.create` at EC level "M" — capacity, module count, pixel density
// ---------------------------------------------------------------------------
const EC_M_MAX_BYTE_MODE_V40 = 2331; // byte-mode capacity of Version 40-M (ISO/IEC 18004)

const qrResults = [];
const qrModels = new Map();

for (const q of rustData.node_inputs.qr_cases) {
  const uriBytes = Buffer.byteLength(q.uri, "utf8");
  let model = null;
  let err = null;
  try {
    model = QRCode.create(q.uri, { errorCorrectionLevel: "M" });
  } catch (e) {
    err = String(e && e.message ? e.message : e);
  }
  if (!model) {
    qrResults.push({
      label: q.label,
      action: q.action,
      uri_bytes: uriBytes,
      qrcode_create_ok: false,
      qrcode_error: err,
      render_prop_size_px: q.render_px,
    });
    console.log(`[THROW] ${q.label}: uri=${uriBytes} B -> QRCode.create failed: ${err}`);
    continue;
  }
  const count = model.modules.size;
  const version = (count - 17) / 4;
  qrModels.set(q.label, { model, count, render_px: q.render_px, label: q.label });
  // Actual rendered inner SVG px inside `.qr-frame` (box-sizing: border-box, padding 12px each side, border 1px each side):
  const inner_svg_px = q.render_px - 26;
  const module_css_px = inner_svg_px / (count + 2);
  const module_retina2x_px = 2 * module_css_px;
  qrResults.push({
    label: q.label,
    action: q.action,
    uri_bytes: uriBytes,
    qrcode_create_ok: true,
    qr_version: version,
    modules: `${count}x${count}`,
    render_prop_size_px: q.render_px,
    inner_svg_px_after_12px_padding_and_1px_border: inner_svg_px,
    module_css_px: Number(module_css_px.toFixed(3)),
    module_retina2x_device_px: Number(module_retina2x_px.toFixed(3)),
  });
  console.log(
    `[OK] ${q.label}: uri=${uriBytes} B -> V${version}-M (${count}x${count} modules), inner SVG=${inner_svg_px}px -> ${module_css_px.toFixed(2)} CSS px/module (${module_retina2x_px.toFixed(2)} retina px/module)`,
  );
}

// Also test max QR EC-M byte capacity boundary explicitly:
for (const targetLen of [2330, 2331, 2332]) {
  try {
    const m = QRCode.create("a".repeat(targetLen), { errorCorrectionLevel: "M" });
    console.log(`Raw byte-mode capacity check len=${targetLen}: OK, version=${(m.modules.size - 17) / 4}`);
  } catch (e) {
    console.log(`Raw byte-mode capacity check len=${targetLen}: THROW ${e.message}`);
  }
}

// ---------------------------------------------------------------------------
// Part 2: `jsQR` decode tests (each QR rendered individually, matching `MobileGuardApp.tsx` single-symbol scan)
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

function renderSingleQrRgba(model, gridPx, quietPx, blurPasses, gradient, noise, seed = 12345) {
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

// Exact browser SVG rasterization of `QrCodeBox` viewBox (`count+2` SVG units rendered at `innerPx` px)
function renderExactSvgRgba(model, innerPx, quietOuterPx) {
  const units = model.modules.size + 2; // QrCodeBox viewBox is count + 2*quiet where quiet=1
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
          const mx = Math.floor(((x + (sx + 0.5) / 4) / innerPx) * units - 1);
          const my = Math.floor(((y + (sy + 0.5) / 4) / innerPx) * units - 1);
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

const decodeMatrix = [];
for (const item of qrResults) {
  if (!item.qrcode_create_ok) continue;
  const { model, count } = qrModels.get(item.label);
  const innerPx = item.render_prop_size_px - 26;

  // A) Clean camera capture at integer camera px per module (ideal focus, flat lighting):
  const cleanIntegerPpm = {};
  for (const ppm of [1, 2, 3, 4]) {
    const gridPx = Math.round(count * ppm);
    const quietPx = Math.max(8, Math.round(gridPx / count) * 4);
    const { rgba, W, H } = renderSingleQrRgba(model, gridPx, quietPx, 0, 0, 0);
    cleanIntegerPpm[`${ppm}px_per_module`] = Boolean(jsQR(rgba, W, H));
  }

  // B) Mild camera conditions: 1 pass 3x3 blur, ±10% linear glare, ±3 gray noise, camera ppm ladder 1.5..4.0 (step 0.25).
  //    Report pass rate over 11 scale points (fractional scales expose grid-moiré sensitivity of jsQR).
  const mildResults = [];
  for (let p = 1.5; p <= 4.001; p += 0.25) {
    const ppm = Number(p.toFixed(2));
    const gridPx = Math.round(count * ppm);
    const totalModules = count + Math.round((count * 24) / innerPx); // CSS quiet padding + 1 module
    const gridTotal = Math.round(totalModules * ppm);
    const quietPx = Math.max(12, gridTotal - gridPx); // approximate CSS white frame quiet margin in px
    const { rgba, W, H } = renderSingleQrRgba(model, gridPx, quietPx, 1, 0.1, 3);
    mildResults.push({ ppm, pass: Boolean(jsQR(rgba, W, H)) });
  }
  const mildPassRate = Number((mildResults.filter((r) => r.pass).length / mildResults.length).toFixed(3));

  // C) Exact browser SVG raster at 1x monitor pixels and 2x Retina device pixels (jsQR directly on those pixels):
  const exact1x = renderExactSvgRgba(model, innerPx, 12);
  const exact2x = renderExactSvgRgba(model, innerPx * 2, 24);
  const exact1xPass = Boolean(jsQR(exact1x.rgba, exact1x.W, exact1x.H));
  const exact2xPass = Boolean(jsQR(exact2x.rgba, exact2x.W, exact2x.H));

  const row = {
    label: item.label,
    uri_bytes: item.uri_bytes,
    qr_version: item.qr_version,
    modules: item.modules,
    module_css_px: item.module_css_px,
    module_retina2x_px: item.module_retina2x_device_px,
    clean_camera_integer_px_per_module_pass: cleanIntegerPpm,
    mild_blur_glare_pass_fraction_over_11_scales_1p5_to_4_ppm: mildPassRate,
    mild_per_scale: mildResults,
    jsqr_on_exact_browser_svg_1x_monitor_pixels: exact1xPass,
    jsqr_on_exact_browser_svg_2x_retina_pixels: exact2xPass,
  };
  decodeMatrix.push(row);
  console.log(
    `[jsQR] ${item.label} (${count}x${count}, ${item.module_css_px} CSS px/mod): clean integer ppm 1/2/3/4 pass=${Object.values(cleanIntegerPpm).filter(Boolean).length}/4, mild blur+glare scale pass=${(mildPassRate * 100).toFixed(1)}%, exact 1x monitor=${exact1xPass ? 'PASS' : 'FAIL'}, exact 2x retina=${exact2xPass ? 'PASS' : 'FAIL'}`,
  );
}

// ---------------------------------------------------------------------------
// Part 3: Phone `localStorage` growth (real `saveMobileGuardState` from mobileGuardProtocol.ts)
// with WebKit source-verified 5 MiB quota (5,242,880 B, ASCII string size = length + overhead)
// ---------------------------------------------------------------------------
// WebKit `StorageNamespaceProvider.cpp`: localStorageDatabaseQuotaInBytes = 5*1024*1024 = 5,242,880 B.
// `StorageMap::setItem` checks `newSize = key.sizeInBytes() + value.sizeInBytes()`; for ASCII `StringImpl::sizeInBytes() = length() + sizeof(StringImpl)`.
const WEBKIT_LOCALSTORAGE_QUOTA_BYTES = 5 * 1024 * 1024;
const KEY_OVERHEAD = MOBILE_GUARD_STORAGE_KEY.length + 64; // includes sizeof(StringImpl) ~48B

function makeMockLocalStorage() {
  const store = new Map();
  return {
    getItem(k) {
      return store.has(k) ? store.get(k) : null;
    },
    setItem(k, v) {
      const size = Buffer.byteLength(k, "utf8") + 48 + Buffer.byteLength(v, "utf8") + 48;
      // All JSON chars here are ASCII -> length == utf8 byte length
      if (size > WEBKIT_LOCALSTORAGE_QUOTA_BYTES) {
        const err = new Error("QuotaExceededError: localStorage quota exceeded (simulated WebKit 5 MiB)");
        err.name = "QuotaExceededError";
        throw err;
      }
      store.set(k, String(v));
    },
    removeItem(k) {
      store.delete(k);
    },
  };
}

const mockLS = makeMockLocalStorage();
globalThis.localStorage = mockLS;

const ni = rustData.node_inputs;
const baseEnv = ni.base_envelope;
const patchC = ni.sample_patches[0]; // real wots-c patch
const patchP = ni.sample_patches[1]; // real wots-plus patch
const receiptC = ni.sample_burn_receipts[0]; // real v2 All burn receipt (~2,182B JSON)
const receiptPartialC = ni.sample_burn_receipts[1]; // real v2 Partial burn receipt (~4,246B JSON)

// Initial paired state per MobileGuardApp `handleConfirmPair`:
function freshPhoneState() {
  return {
    version: 1,
    paired: true,
    activeDeviceId: "dev_" + "ab".repeat(16),
    activeDeviceName: "MacBook-Pro.local",
    pairingSecretHex: "0x" + "cd".repeat(32),
    revision: 2,
    kdfSaltB64: baseEnv.kdf.saltB64,
    baseEnvelope: baseEnv,
    incrementalPatches: {},
    everPatchedLockArgs: {},
    approvedVaults: {},
    publicBurnReceipts: {},
    unsavedChanges: 1,
    lastSavedAtUnix: null,
    updatedAtUnix: Math.floor(Date.now() / 1000),
  };
}

// Synthetic distinct lockArgs for N vaults (same 0x+64 hex format):
function lockArgsAt(i) {
  return ("0x" + i.toString(16).padStart(64, "0")).toLowerCase();
}

const dest97 = "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew";

// Measure growth curves and exact localStorage quota crossing point by binary/linear search.
function measureGrowth(mode) {
  // mode: "backed_up_unspent" (BACKUP only), "approved_unsynced_burn" (BACKUP + APPROVE, no BURN QR),
  //       "full_cycle_burn_synced" (BACKUP + APPROVE + BURN receipt), "full_cycle_partial_receipt"
  const checkpoints = [0, 1, 10, 50, 100, 200, 500, 1000, 1500, 2000, 3000, 5000, 8000];
  const rows = [];
  for (const n of checkpoints) {
    const st = freshPhoneState();
    for (let i = 1; i <= n; i++) {
      const key = lockArgsAt(i);
      const tmpl = i % 2 === 0 ? patchC : patchP;
      st.incrementalPatches[key] = {
        variant: tmpl.variant,
        index: i,
        lockArgsHex: key,
        createdAtUnix: 1760000000 + i,
        nonceB64: tmpl.nonceB64,
        patchCipherB64: tmpl.patchCipherB64,
        contentHashHex: tmpl.contentHashHex,
      };
      st.everPatchedLockArgs[key] = true;
      if (mode !== "backed_up_unspent") {
        st.approvedVaults[key] = {
          sighashDigestHex: "0x" + "ab".repeat(32),
          approvedAtUnix: 1760000000 + i,
          destination: dest97,
          amountShannons: "10000000000",
          feeShannons: "2000",
          variant: tmpl.variant,
          index: i,
          sighashMode: tmpl.variant === "wots-c" ? "all" : "partial",
        };
      }
      if (mode === "full_cycle_burn_synced" || mode === "full_cycle_partial_receipt") {
        delete st.incrementalPatches[key];
        const rtmpl = mode === "full_cycle_partial_receipt" ? receiptPartialC : receiptC;
        st.publicBurnReceipts[key] = {
          ...rtmpl,
          index: i,
          lockArgsHex: key,
        };
      }
    }
    const jsonLen = JSON.stringify(st).length;
    // Also test assembled `.woov` shadow envelope size (for export file size reference):
    let shadowWoovBytes = null;
    try {
      const env = assemblePhoneShadowBackupEnvelope(st);
      shadowWoovBytes = JSON.stringify(env, null, 2).length;
    } catch {}
    rows.push({ vaults: n, phone_localStorage_json_chars: jsonLen, assembled_shadow_woov_pretty_bytes: shadowWoovBytes });
  }
  return rows;
}

// Find max N that fits WebKit 5 MiB localStorage for each lifecycle mode (build state once and test exact threshold by binary search on serialized size — exact).
function findQuotaLimit(mode, buildStateAtN) {
  let lo = 0;
  let hi = 20000;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi + 1) / 2);
    const st = buildStateAtN(mid);
    const size = JSON.stringify(st).length + KEY_OVERHEAD;
    if (size <= WEBKIT_LOCALSTORAGE_QUOTA_BYTES) lo = mid;
    else hi = mid - 1;
  }
  const st = buildStateAtN(lo);
  saveMobileGuardState(st); // must succeed at limit
  let failedAtPlus1 = false;
  try {
    saveMobileGuardState(buildStateAtN(lo + 1));
  } catch (e) {
    failedAtPlus1 = e && e.name === "QuotaExceededError";
  }
  return { max_vaults_fitting_webkit_5mib: lo, plus_one_throws_quota_exceeded: failedAtPlus1, json_chars_at_max: JSON.stringify(st).length };
}

function buildStateFor(mode, n) {
  const st = freshPhoneState();
  for (let i = 1; i <= n; i++) {
    const key = lockArgsAt(i);
    const tmpl = i % 2 === 0 ? patchC : patchP;
    st.incrementalPatches[key] = {
      variant: tmpl.variant,
      index: i,
      lockArgsHex: key,
      createdAtUnix: 1760000000 + i,
      nonceB64: tmpl.nonceB64,
      patchCipherB64: tmpl.patchCipherB64,
      contentHashHex: tmpl.contentHashHex,
    };
    st.everPatchedLockArgs[key] = true;
    if (mode !== "backed_up_unspent") {
      st.approvedVaults[key] = {
        sighashDigestHex: "0x" + "ab".repeat(32),
        approvedAtUnix: 1760000000 + i,
        destination: dest97,
        amountShannons: "10000000000",
        feeShannons: "2000",
        variant: tmpl.variant,
        index: i,
        sighashMode: "all",
      };
    }
    if (mode === "full_cycle_burn_synced") {
      delete st.incrementalPatches[key];
      st.publicBurnReceipts[key] = { ...receiptC, index: i, lockArgsHex: key };
    }
  }
  return st;
}

const storageSummary = {};
for (const mode of ["backed_up_unspent", "approved_unsynced_burn", "full_cycle_burn_synced"]) {
  const growth = measureGrowth(mode);
  const limit = findQuotaLimit(mode, (n) => buildStateFor(mode, n));
  storageSummary[mode] = { growth, webkit_5mib_limit: limit };
  console.log(
    `[localStorage] ${mode}: max ~${limit.max_vaults_fitting_webkit_5mib} vaults under WebKit 5 MiB (plus-one throws QuotaExceededError: ${limit.plus_one_throws_quota_exceeded}); at 1,000 vaults JSON = ${(growth.find((g) => g.vaults === 1000)?.phone_localStorage_json_chars / 1048576 || 0).toFixed(2)} MiB`,
  );
}

// Also measure how many times phone `.woov` shadow export stays importable on PC (assembles cleanly) — already tested via assemblePhoneShadowBackupEnvelope above.

const nodeReport = {
  qr_results: qrResults,
  jsqr_decode_simulation: decodeMatrix,
  qr_ec_m_max_byte_mode: EC_M_MAX_BYTE_MODE_V40,
  phone_localStorage: {
    quota_model: "WebKit StorageNamespaceProvider.cpp localStorageDatabaseQuotaInBytes = 5*1024*1024 = 5,242,880 bytes; ASCII StringImpl::sizeInBytes() = length()",
    scenarios: storageSummary,
  },
};
// Assemble the A/B/C recovery simulation shadow .woov via the exact mirrored function for Rust import verification.
const recoveryCase = JSON.parse(
  fs.readFileSync(path.join(workspace, "build/bench-guard-recovery-case.json"), "utf8"),
);
const laA = recoveryCase.expected.a.lock_args_hex.toLowerCase();
const laB = recoveryCase.expected.b.lock_args_hex.toLowerCase();
const laC = recoveryCase.expected.c.lock_args_hex.toLowerCase();
const recPhoneState = {
  version: 1,
  paired: true,
  activeDeviceId: "dev_phone_test",
  activeDeviceName: "MacBook-Pro.local",
  pairingSecretHex: "0x" + "cd".repeat(32),
  revision: recoveryCase.base_envelope.meta?.revision ?? 5,
  kdfSaltB64: recoveryCase.base_envelope.kdf.saltB64,
  baseEnvelope: recoveryCase.base_envelope,
  incrementalPatches: { [laA]: recoveryCase.patch_a, [laC]: recoveryCase.patch_c },
  everPatchedLockArgs: { [laA]: true, [laB]: true, [laC]: true },
  approvedVaults: {},
  publicBurnReceipts: { [laB]: recoveryCase.receipt_b },
  unsavedChanges: 0,
  lastSavedAtUnix: Math.floor(Date.now() / 1000),
  updatedAtUnix: Math.floor(Date.now() / 1000),
};
const assembledShadow = assemblePhoneShadowBackupEnvelope(recPhoneState);
const shadowPath = path.join(workspace, "build/bench-phone-shadow-assembled.woov");
fs.writeFileSync(shadowPath, JSON.stringify(assembledShadow, null, 2));
nodeReport.recovery_shadow_simulation = {
  phone_state_json_chars: JSON.stringify(recPhoneState).length,
  assembled_woov_file_bytes: fs.statSync(shadowPath).size,
  assembled_path: shadowPath,
  note: "Verify by running: cargo run --manifest-path apps/wots-vault/src-tauri/Cargo.toml --release --example guard_backup_probe -- --verify-shadow build/bench-phone-shadow-assembled.woov",
};

const outPath = path.join(workspace, "build/bench-guard-node.json");
fs.writeFileSync(outPath, JSON.stringify(nodeReport, null, 2));
console.log("Wrote", outPath);
