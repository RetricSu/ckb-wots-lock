import type { BurnRecord, SighashMode, VaultVariant } from "./types";

export const GUARD_URI_PREFIX = "woov://guard/";
export const MOBILE_GUARD_STORAGE_KEY = "woov-mobile-guard-state-v1";
export const GUARD_PROTOCOL_VERSION = 1;

export type GuardAction = "pair" | "backup" | "approve" | "burn" | "handover";

export interface KdfParams {
  algorithm: string;
  mCost: number;
  tCost: number;
  pCost: number;
  saltB64: string;
}

export interface EnvelopeMetadata {
  revision: number;
  updatedAtUnix: number;
  lastDeviceId: string;
  lastDeviceName: string;
  vaultCount: number;
  guardEnabled: boolean;
}

export interface EncryptedVaultPatch {
  variant: VaultVariant;
  index: number;
  lockArgsHex: string;
  createdAtUnix: number;
  nonceB64: string;
  patchCipherB64: string;
  contentHashHex: string;
}

export interface PublicBurnReceipt {
  variant: VaultVariant;
  index: number;
  lockArgsHex: string;
  pkRootHex?: string;
  pubSeedHex?: string;
  randomizerHex?: string | null;
  createdAtUnix?: number;
  tombstoneNonceB64?: string;
  tombstoneCipherB64?: string;
  burnRecord: BurnRecord;
}

export interface EncryptedEnvelope {
  format: string;
  version: number;
  kdf: KdfParams;
  cipher: string;
  nonceB64: string;
  ciphertextB64: string;
  meta?: EnvelopeMetadata;
  incrementalPatches?: EncryptedVaultPatch[];
  publicBurnReceipts?: PublicBurnReceipt[];
}

export interface GuardPairPayload {
  v: number;
  deviceId: string;
  deviceName: string;
  pairingSecretHex: string;
  rev: number;
  kdfSaltB64: string;
  keystoreDigestHex: string;
  inlineEnvelope?: EncryptedEnvelope;
}

export interface GuardBackupPayload {
  v: number;
  deviceId: string;
  deviceName: string;
  rev: number;
  kdfSaltB64: string;
  variant: VaultVariant;
  index: number;
  lockArgsHex: string;
  createdAtUnix: number;
  nonceB64: string;
  patchCipherB64: string;
  contentHashHex: string;
  authTagHex?: string;
}

export interface GuardApprovePayload {
  v: number;
  deviceId: string;
  deviceName: string;
  rev: number;
  variant: VaultVariant;
  index: number;
  lockArgsHex: string;
  sighashDigestHex: string;
  sighashMode: SighashMode;
  destination: string;
  amountShannons: string;
  feeShannons: string;
  authTagHex?: string;
}

export interface GuardBurnPayload {
  v: number;
  deviceId: string;
  rev: number;
  variant: VaultVariant;
  index: number;
  lockArgsHex: string;
  pkRootHex?: string;
  pubSeedHex?: string;
  randomizerHex?: string | null;
  createdAtUnix?: number;
  tombstoneNonceB64?: string;
  tombstoneCipherB64?: string;
  authTagHex?: string;
  burnRecord: BurnRecord;
}

export interface GuardHandoverPayload {
  v: number;
  newDeviceId: string;
  newDeviceName: string;
  newPairingSecretHex: string;
  rev: number;
  kdfSaltB64: string;
  keystoreDigestHex: string;
}

export type ParsedGuardUri =
  | { action: "pair"; payload: GuardPairPayload }
  | { action: "backup"; payload: GuardBackupPayload }
  | { action: "approve"; payload: GuardApprovePayload }
  | { action: "burn"; payload: GuardBurnPayload }
  | { action: "handover"; payload: GuardHandoverPayload };

export interface GuardStatus {
  deviceId: string;
  deviceName: string;
  paired: boolean;
  needsHandover: boolean;
  needsResync: boolean;
  recoveryPending: boolean;
  revision: number;
  updatedAtUnix: number;
  pendingBackupCount: number;
  unsyncedBurnCount: number;
  totalVaultCount: number;
  latestVaultCreatedAtUnix: number;
}

export interface GuardQrSession {
  action: GuardAction;
  uri: string;
  revision: number;
  digestHex: string;
  inlineEnvelopeIncluded: boolean;
}

export interface ApprovedVaultEntry {
  sighashDigestHex: string;
  approvedAtUnix: number;
  destination: string;
  amountShannons: string;
  feeShannons: string;
  variant: VaultVariant;
  index: number;
  sighashMode: SighashMode;
}

export interface MobileGuardState {
  version: 1;
  paired: boolean;
  activeDeviceId: string | null;
  activeDeviceName: string | null;
  pairingSecretHex: string | null;
  revision: number;
  kdfSaltB64: string | null;
  baseEnvelope: EncryptedEnvelope | null;
  incrementalPatches: Record<string, EncryptedVaultPatch>;
  everPatchedLockArgs?: Record<string, true>;
  approvedVaults: Record<string, ApprovedVaultEntry>;
  publicBurnReceipts: Record<string, PublicBurnReceipt>;
  unsavedChanges: number;
  lastSavedAtUnix: number | null;
  updatedAtUnix: number;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function hexToBytes(hexStr: string): Uint8Array {
  const clean = hexStr.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex0x(bytes: Uint8Array): string {
  let out = "0x";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function randomHexBytes(byteLen: number): string {
  const buf = new Uint8Array(byteLen);
  globalThis.crypto.getRandomValues(buf);
  return bytesToHex0x(buf);
}

export async function sha256Hex(utf8Text: string): Promise<string> {
  const data = textEncoder.encode(utf8Text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return bytesToHex0x(new Uint8Array(digest));
}

export async function hmacSha256Bytes(
  keyBytes: Uint8Array,
  messageBytes: Uint8Array,
): Promise<Uint8Array> {
  const keyCopy = new Uint8Array(keyBytes.length);
  keyCopy.set(keyBytes);
  const msgCopy = new Uint8Array(messageBytes.length);
  msgCopy.set(messageBytes);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    keyCopy.buffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", cryptoKey, msgCopy.buffer);
  return new Uint8Array(sig);
}

/**
 * Computes the 6-digit WOOV Mobile Guard HMAC confirmation code using WebCrypto.
 * Matches Rust `guard::compute_guard_code6` byte-for-byte.
 */
export async function computeGuardCode6(
  pairingSecretHex: string,
  domain: string,
  deviceId: string,
  subject: string,
  payloadDigestHex: string,
): Promise<string> {
  const keyBytes = hexToBytes(pairingSecretHex);
  if (keyBytes.length !== 32) {
    throw new Error(`Expected 32-byte pairing secret, got ${keyBytes.length} bytes`);
  }
  const normalizedSubject = /^0x/i.test(subject.trim())
    ? subject.trim().toLowerCase()
    : subject.trim();
  const normalizedDigest = payloadDigestHex.trim().toLowerCase();
  const msg = `${domain}|${deviceId}|${normalizedSubject}|${normalizedDigest}`;
  const tag = await hmacSha256Bytes(keyBytes, textEncoder.encode(msg));
  const num =
    (((tag[0] << 24) >>> 0) | (tag[1] << 16) | (tag[2] << 8) | tag[3]) >>> 0;
  return String(num % 1_000_000).padStart(6, "0");
}

export function normalizeGuardCodeInput(raw: string): string {
  return raw.replace(/[\s-]+/g, "");
}

export function formatGuardCode6(code: string): string {
  const clean = normalizeGuardCodeInput(code);
  if (clean.length !== 6) return code;
  return `${clean.slice(0, 3)} ${clean.slice(3)}`;
}

export async function verifyGuardCode6(
  pairingSecretHex: string,
  domain: string,
  deviceId: string,
  subject: string,
  payloadDigestHex: string,
  providedCode: string,
): Promise<boolean> {
  const clean = normalizeGuardCodeInput(providedCode);
  if (!/^\d{6}$/.test(clean)) return false;
  const expected = await computeGuardCode6(
    pairingSecretHex,
    domain,
    deviceId,
    subject,
    payloadDigestHex,
  );
  let diff = 0;
  for (let i = 0; i < 6; i++) {
    diff |= clean.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Computes a full 256-bit HMAC-SHA256 origin authentication tag (`0x` + 64 lowercase hex chars)
 * for PC -> Phone QR payloads (`BACKUP`, `APPROVE`, `BURN`).
 * Matches Rust `guard::compute_qr_auth_tag_hex` byte-for-byte.
 */
export async function computeQrAuthTagHex(
  pairingSecretHex: string,
  canonicalMsg: string,
): Promise<string> {
  const keyBytes = hexToBytes(pairingSecretHex);
  if (keyBytes.length !== 32) {
    throw new Error(`Expected 32-byte pairing secret, got ${keyBytes.length} bytes`);
  }
  const tag = await hmacSha256Bytes(keyBytes, textEncoder.encode(canonicalMsg));
  return bytesToHex0x(tag);
}

/**
 * Constant-time verification of a 256-bit HMAC-SHA256 QR origin authentication tag.
 */
export async function verifyQrAuthTagHex(
  pairingSecretHex: string,
  canonicalMsg: string,
  providedTagHex: string | undefined,
): Promise<boolean> {
  if (!providedTagHex) return false;
  let providedBytes: Uint8Array;
  try {
    providedBytes = hexToBytes(providedTagHex);
  } catch {
    return false;
  }
  if (providedBytes.length !== 32) return false;
  const expectedHex = await computeQrAuthTagHex(pairingSecretHex, canonicalMsg);
  const expectedBytes = hexToBytes(expectedHex);
  let diff = 0;
  for (let i = 0; i < 32; i++) {
    diff |= providedBytes[i] ^ expectedBytes[i];
  }
  return diff === 0;
}

export function buildBackupQrAuthMessage(p: GuardBackupPayload): string {
  return `QR_BACKUP|${p.v}|${p.deviceId}|${p.rev}|${p.kdfSaltB64.trim()}|${p.variant}|${p.index}|${p.lockArgsHex.trim().toLowerCase()}|${p.createdAtUnix}|${p.nonceB64.trim()}|${p.patchCipherB64.trim()}|${p.contentHashHex.trim().toLowerCase()}`;
}

export function buildApproveQrAuthMessage(p: GuardApprovePayload): string {
  return `QR_APPROVE|${p.v}|${p.deviceId}|${p.rev}|${p.variant}|${p.index}|${p.lockArgsHex.trim().toLowerCase()}|${p.sighashDigestHex.trim().toLowerCase()}|${p.sighashMode}|${p.destination}|${p.amountShannons}|${p.feeShannons}`;
}

export function buildBurnQrAuthMessage(p: GuardBurnPayload): string {
  return `QR_BURN|${p.v}|${p.deviceId}|${p.rev}|${p.variant}|${p.index}|${p.lockArgsHex.trim().toLowerCase()}|${p.burnRecord.txHash.trim().toLowerCase()}|${(p.tombstoneNonceB64 ?? "").trim()}|${(p.tombstoneCipherB64 ?? "").trim()}`;
}

/**
 * Canonical digest identifying a base `.woov` envelope.
 * Matches Rust `guard::compute_keystore_digest_hex` byte-for-byte.
 */
export async function computeKeystoreDigestHex(env: EncryptedEnvelope): Promise<string> {
  const canonical = `${env.kdf.saltB64.trim()}|${env.nonceB64.trim()}|${env.ciphertextB64.trim()}`;
  return sha256Hex(canonical);
}

/**
 * Canonical content hash for an encrypted vault patch.
 * Matches Rust `guard::compute_patch_content_hash_hex` byte-for-byte.
 */
export async function computePatchContentHashHex(
  variant: VaultVariant,
  index: number,
  lockArgsHex: string,
  nonceB64: string,
  patchCipherB64: string,
): Promise<string> {
  const canonical = `${variant}|${index}|${lockArgsHex.trim().toLowerCase()}|${nonceB64.trim()}|${patchCipherB64.trim()}`;
  return sha256Hex(canonical);
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function base64UrlEncodeUtf8(input: string): string {
  const b64 = bytesToBase64(textEncoder.encode(input));
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecodeUtf8(input: string): string {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(pad);
  return textDecoder.decode(base64ToBytes(padded));
}

export function encodeGuardUri(action: GuardAction, payload: object): string {
  const json = JSON.stringify(payload);
  const encoded = base64UrlEncodeUtf8(json);
  return `${GUARD_URI_PREFIX}${action}?p=${encoded}`;
}

export function parseGuardUri(uri: string): ParsedGuardUri {
  const trimmed = uri.trim();
  if (!trimmed.startsWith(GUARD_URI_PREFIX)) {
    throw new Error("Invalid WOOV Guard QR URI (expected woov://guard/...)");
  }
  const rest = trimmed.slice(GUARD_URI_PREFIX.length);
  const qIdx = rest.indexOf("?p=");
  if (qIdx < 0) {
    throw new Error("Missing ?p= payload parameter in WOOV Guard URI");
  }
  const action = rest.slice(0, qIdx) as GuardAction;
  const encoded = rest.slice(qIdx + 3);
  if (!["pair", "backup", "approve", "burn", "handover"].includes(action)) {
    throw new Error(`Unsupported WOOV Guard action: ${action}`);
  }
  const jsonText = base64UrlDecodeUtf8(encoded);
  const payload = JSON.parse(jsonText) as Record<string, unknown>;
  if (payload.v !== GUARD_PROTOCOL_VERSION) {
    throw new Error(`Unsupported WOOV Guard protocol version: ${String(payload.v)}`);
  }

  switch (action) {
    case "pair":
      return { action, payload: payload as unknown as GuardPairPayload };
    case "backup":
      return { action, payload: payload as unknown as GuardBackupPayload };
    case "approve":
      return { action, payload: payload as unknown as GuardApprovePayload };
    case "burn":
      return { action, payload: payload as unknown as GuardBurnPayload };
    case "handover":
      return { action, payload: payload as unknown as GuardHandoverPayload };
  }
}

export function createEmptyMobileGuardState(): MobileGuardState {
  return {
    version: 1,
    paired: false,
    activeDeviceId: null,
    activeDeviceName: null,
    pairingSecretHex: null,
    revision: 0,
    kdfSaltB64: null,
    baseEnvelope: null,
    incrementalPatches: {},
    everPatchedLockArgs: {},
    approvedVaults: {},
    publicBurnReceipts: {},
    unsavedChanges: 0,
    lastSavedAtUnix: null,
    updatedAtUnix: Math.floor(Date.now() / 1000),
  };
}

export function loadMobileGuardState(): MobileGuardState {
  try {
    const raw = localStorage.getItem(MOBILE_GUARD_STORAGE_KEY);
    if (!raw) return createEmptyMobileGuardState();
    const parsed = JSON.parse(raw) as Partial<MobileGuardState>;
    return {
      ...createEmptyMobileGuardState(),
      ...parsed,
      version: 1,
      incrementalPatches: parsed.incrementalPatches ?? {},
      everPatchedLockArgs: parsed.everPatchedLockArgs ?? {},
      approvedVaults: parsed.approvedVaults ?? {},
      publicBurnReceipts: parsed.publicBurnReceipts ?? {},
    };
  } catch {
    return createEmptyMobileGuardState();
  }
}

export function saveMobileGuardState(state: MobileGuardState): void {
  localStorage.setItem(MOBILE_GUARD_STORAGE_KEY, JSON.stringify(state));
}

/**
 * Produces a valid `.woov` encrypted shadow backup envelope from Phone Guard state
 * (without ever needing the user's passphrase or decrypting any secret key).
 */
export function assemblePhoneShadowBackupEnvelope(
  state: MobileGuardState,
): EncryptedEnvelope {
  if (!state.baseEnvelope) {
    throw new Error(
      "Base .woov envelope not attached yet — attach your exported .woov file first.",
    );
  }
  const patches = Object.values(state.incrementalPatches).sort(
    (a, b) => a.index - b.index || a.variant.localeCompare(b.variant),
  );
  const receipts = Object.values(state.publicBurnReceipts).sort(
    (a, b) => a.index - b.index || a.variant.localeCompare(b.variant),
  );
  const baseCount = state.baseEnvelope.meta?.vaultCount ?? 2;
  const everPatched = state.everPatchedLockArgs ?? {};
  const uniqueIncrementalKeys = new Set<string>(
    patches.map((p) => p.lockArgsHex.toLowerCase()),
  );
  for (const r of receipts) {
    const key = r.lockArgsHex.toLowerCase();
    if (everPatched[key]) {
      uniqueIncrementalKeys.add(key);
    }
  }
  let maxC = 1;
  let maxPlus = 1;
  for (const item of [...patches, ...receipts]) {
    if (item.variant === "wots-c") {
      maxC = Math.max(maxC, item.index + 1);
    } else if (item.variant === "wots-plus") {
      maxPlus = Math.max(maxPlus, item.index + 1);
    }
  }
  const byIndices = maxC + maxPlus;
  const estimatedVaultCount = Math.max(
    baseCount + uniqueIncrementalKeys.size,
    byIndices,
  );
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
      lastDeviceName:
        state.activeDeviceName ?? state.baseEnvelope.meta?.lastDeviceName ?? "WOOV Desktop",
      vaultCount: estimatedVaultCount,
      guardEnabled: true,
    },
    ...(patches.length > 0 ? { incrementalPatches: patches } : {}),
    ...(receipts.length > 0 ? { publicBurnReceipts: receipts } : {}),
  };
}
