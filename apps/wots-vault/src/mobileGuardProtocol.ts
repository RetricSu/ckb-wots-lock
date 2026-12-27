import type { BurnRecord, SighashMode, VaultVariant } from "./types";

export const GUARD_URI_PREFIX = "woov://guard/";
export const MOBILE_GUARD_STORAGE_KEY = "woov-mobile-guard-state-v1";
export const GUARD_PROTOCOL_VERSION = 2;
/** WebKit iOS Safari / WKWebView localStorage hard quota (5 MiB). */
export const MOBILE_GUARD_STORAGE_QUOTA_BYTES = 5 * 1024 * 1024;
/** Early-warning threshold (3.5 MiB) before localStorage approaches quota exhaustion. */
export const MOBILE_GUARD_STORAGE_WARN_BYTES = Math.floor(3.5 * 1024 * 1024);

export type GuardAction = "pair" | "backup" | "approve" | "burn" | "handover";

const ACTION_CODE_BY_ACTION: Record<GuardAction, number> = {
  pair: 1,
  backup: 2,
  approve: 3,
  burn: 4,
  handover: 5,
};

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
  /** Present in legacy v1 payloads; omitted in compact v2 (paired name is already on phone). */
  deviceName?: string;
  /** Present in legacy v1 payloads; omitted in compact v2 (paired KDF salt is already on phone). */
  kdfSaltB64?: string;
  rev: number;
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
  /** Present in legacy v1 payloads; omitted in compact v2. */
  deviceName?: string;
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
  /** Authenticated v2 flag bit 0x08: backend verified uncached committed + >=6 confirmations. */
  confirmedOnChain?: boolean;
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
  sessionId?: string | null;
}

export interface GuardLanInfo {
  running: boolean;
  port: number;
  primaryUrl: string;
  candidateUrls: string[];
  certFingerprintSha256?: string | null;
  error: string | null;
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

export interface PreviousPcBinding {
  activeDeviceId: string;
  activeDeviceName: string | null;
  pairingSecretHex: string;
  revision: number;
  kdfSaltB64: string | null;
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
  /** Previous PC binding saved during HANDOVER so a mistaken handover can be undone. */
  previousBinding?: PreviousPcBinding | null;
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

const SECURE_CONTEXT_ERR =
  "WebCrypto (crypto.subtle) is unavailable in this context. Open WOOV Mobile Guard over HTTPS or localhost (a secure context), not plain http://192.168.x.x, then try again.";

function requireSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(SECURE_CONTEXT_ERR);
  }
  return subtle;
}

export async function sha256Hex(utf8Text: string): Promise<string> {
  const data = textEncoder.encode(utf8Text);
  const digest = await requireSubtleCrypto().digest("SHA-256", data);
  return bytesToHex0x(new Uint8Array(digest));
}

export async function hmacSha256Bytes(
  keyBytes: Uint8Array,
  messageBytes: Uint8Array,
): Promise<Uint8Array> {
  const subtle = requireSubtleCrypto();
  const keyCopy = new Uint8Array(keyBytes.length);
  keyCopy.set(keyBytes);
  const msgCopy = new Uint8Array(messageBytes.length);
  msgCopy.set(messageBytes);
  const cryptoKey = await subtle.importKey(
    "raw",
    keyCopy.buffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await subtle.sign("HMAC", cryptoKey, msgCopy.buffer);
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
  canonicalMsg: string | Uint8Array,
): Promise<string> {
  const keyBytes = hexToBytes(pairingSecretHex);
  if (keyBytes.length !== 32) {
    throw new Error(`Expected 32-byte pairing secret, got ${keyBytes.length} bytes`);
  }
  const msgBytes = typeof canonicalMsg === "string" ? textEncoder.encode(canonicalMsg) : canonicalMsg;
  const tag = await hmacSha256Bytes(keyBytes, msgBytes);
  return bytesToHex0x(tag);
}

/**
 * Constant-time verification of a 256-bit HMAC-SHA256 QR origin authentication tag.
 */
export async function verifyQrAuthTagHex(
  pairingSecretHex: string,
  canonicalMsg: string | Uint8Array,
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

export function buildBackupQrAuthMessage(p: GuardBackupPayload): string | Uint8Array {
  if (p.v === GUARD_PROTOCOL_VERSION) {
    return concatBytes(textEncoder.encode("WOOV2_QR_BACKUP\0"), encodeBackupBodyV2(p));
  }
  return `QR_BACKUP|${p.v}|${p.deviceId}|${p.rev}|${(p.kdfSaltB64 ?? "").trim()}|${p.variant}|${p.index}|${p.lockArgsHex.trim().toLowerCase()}|${p.createdAtUnix}|${p.nonceB64.trim()}|${p.patchCipherB64.trim()}|${p.contentHashHex.trim().toLowerCase()}`;
}

export function buildApproveQrAuthMessage(p: GuardApprovePayload): string | Uint8Array {
  if (p.v === GUARD_PROTOCOL_VERSION) {
    return concatBytes(textEncoder.encode("WOOV2_QR_APPROVE\0"), encodeApproveBodyV2(p));
  }
  return `QR_APPROVE|${p.v}|${p.deviceId}|${p.rev}|${p.variant}|${p.index}|${p.lockArgsHex.trim().toLowerCase()}|${p.sighashDigestHex.trim().toLowerCase()}|${p.sighashMode}|${p.destination}|${p.amountShannons}|${p.feeShannons}`;
}

/**
 * A BURN QR may wipe the phone's last incremental key patch ONLY when the new
 * authenticated v2 flag 0x08 is present. Legacy 0x04-only or v1 receipts could
 * originate from pending/timeout broadcasts and are rejected fail-closed.
 */
export function isBurnReceiptConfirmedOnChain(
  p: Pick<GuardBurnPayload, "v" | "confirmedOnChain" | "burnRecord">,
): boolean {
  return (
    p.v === GUARD_PROTOCOL_VERSION &&
    p.confirmedOnChain === true &&
    p.burnRecord.broadcastCompleted === true
  );
}

export function buildBurnQrAuthMessage(p: GuardBurnPayload): string | Uint8Array {
  if (p.v === GUARD_PROTOCOL_VERSION) {
    return concatBytes(textEncoder.encode("WOOV2_QR_BURN\0"), encodeBurnBodyV2(p));
  }
  return `QR_BURN|${p.v}|${p.deviceId}|${p.rev}|${p.variant}|${p.index}|${p.lockArgsHex.trim().toLowerCase()}|${p.burnRecord.txHash.trim().toLowerCase()}|${(p.tombstoneNonceB64 ?? "").trim()}|${(p.tombstoneCipherB64 ?? "").trim()}`;
}

/** True when the BACKUP salt check passes (v2 omits salt and uses paired active-PC secret + stored salt). */
export function backupSaltMatches(
  stateSaltB64: string | null,
  p: Pick<GuardBackupPayload, "v" | "kdfSaltB64">,
): boolean {
  if (p.v === GUARD_PROTOCOL_VERSION) return true;
  return stateSaltB64 === (p.kdfSaltB64 ?? "");
}

/**
 * Canonical digest identifying a base `.woov` envelope.
 * Matches Rust `guard::compute_keystore_digest_hex` byte-for-byte.
 */
export async function computeKeystoreDigestHex(env: EncryptedEnvelope): Promise<string> {
  const canonical = `${env.kdf.saltB64.trim()}|${env.nonceB64.trim()}|${env.ciphertextB64.trim()}`;
  return sha256Hex(canonical);
}

function normalize0xLower(raw: string): string {
  const t = raw.trim().toLowerCase();
  return t.startsWith("0x") ? t : `0x${t}`;
}

/**
 * Deterministic SHA-256 token required on `GET /guard-pair-base.json?token=<hex>`.
 * Matches Rust `lan_server::compute_lan_pair_base_token_hex` byte-for-byte.
 */
export async function computeLanPairBaseTokenHex(
  secretHex: string,
  digestHex: string,
): Promise<string> {
  const msg = `woov-lan-pair-base-v1|${normalize0xLower(secretHex)}|${normalize0xLower(digestHex)}`;
  const digest = await requireSubtleCrypto().digest("SHA-256", textEncoder.encode(msg));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// ---------------------------------------------------------------------------
// Passphrase policy & live entropy strength meter (parity with Rust keystore.rs)
// ---------------------------------------------------------------------------

export const MIN_PASSPHRASE_LEN = 12;

const WEAK_PASSPHRASE_SUBSTRINGS = [
  "password",
  "qwerty",
  "12345678",
  "letmein",
  "admin123",
  "woovvault",
  "changeme",
  "iloveyou",
];

const ASCII_SEQUENCES = [
  "01234567890123456789",
  "0123456789abcdef",
  "abcdefghijklmnopqrstuvwxyz",
  "98765432109876543210",
  "fedcba9876543210",
  "zyxwvutsrqponmlkjihgfedcba",
];

function hasSequentialRun12(lower: string): boolean {
  const chars = Array.from(lower);
  if (chars.length < MIN_PASSPHRASE_LEN) return false;
  for (let i = 0; i <= chars.length - MIN_PASSPHRASE_LEN; i++) {
    const win = chars.slice(i, i + MIN_PASSPHRASE_LEN);
    if (!win.every((c) => c.charCodeAt(0) < 128)) continue;
    const s = win.join("");
    if (ASCII_SEQUENCES.some((seq) => seq.includes(s))) return true;
    let asc = true;
    let desc = true;
    for (let j = 1; j < s.length; j++) {
      const prev = s.charCodeAt(j - 1);
      const curr = s.charCodeAt(j);
      if (curr !== ((prev + 1) & 0xff)) asc = false;
      if (prev !== ((curr + 1) & 0xff)) desc = false;
    }
    if (asc || desc) return true;
  }
  return false;
}

export type PassphraseStrengthLevel = "empty" | "weak" | "fair" | "strong" | "pq";

export interface PassphraseStrength {
  level: PassphraseStrengthLevel;
  score: number; // 0..100
  length: number;
  entropyBits: number;
  valid: boolean;
  error: string | null;
}

/**
 * Validates a **new** passphrase (keystore creation / passphrase change).
 * Never call on unlock or `.woov` import so legacy 8–11 char backups stay unlockable.
 */
export function validateNewPassphraseClient(passphrase: string): string | null {
  const chars = Array.from(passphrase);
  if (chars.length < MIN_PASSPHRASE_LEN) {
    return `passphrase must be at least ${MIN_PASSPHRASE_LEN} characters`;
  }
  if (chars.every((c) => c === chars[0])) {
    return "passphrase is too weak (all characters are identical)";
  }
  for (let period = 1; period <= 3; period++) {
    if (chars.length > period && chars.every((c, i) => c === chars[i % period])) {
      return "passphrase is too weak (repeating short pattern)";
    }
  }
  const lower = passphrase.toLowerCase();
  if (hasSequentialRun12(lower)) {
    return "passphrase is too weak (contains a sequential ASCII run)";
  }
  const strippedAlpha = Array.from(lower)
    .filter((c) => c >= "a" && c <= "z")
    .join("");
  const strippedAlnum = Array.from(lower)
    .filter((c) => (c >= "a" && c <= "z") || (c >= "0" && c <= "9"))
    .join("");
  for (const weak of WEAK_PASSPHRASE_SUBSTRINGS) {
    if (
      (chars.length < 16 && lower.includes(weak)) ||
      strippedAlpha === weak ||
      strippedAlnum === weak
    ) {
      return "passphrase is too weak (matches a common weak phrase)";
    }
  }
  return null;
}

/** Estimates live passphrase strength & entropy bits for UI feedback. */
export function estimatePassphraseStrength(passphrase: string): PassphraseStrength {
  const chars = Array.from(passphrase);
  const length = chars.length;
  if (length === 0) {
    return { level: "empty", score: 0, length: 0, entropyBits: 0, valid: false, error: null };
  }

  const error = validateNewPassphraseClient(passphrase);
  let pool = 0;
  if (/[a-z]/.test(passphrase)) pool += 26;
  if (/[A-Z]/.test(passphrase)) pool += 26;
  if (/[0-9]/.test(passphrase)) pool += 10;
  if (/[\s]/.test(passphrase)) pool += 1;
  if (/[^a-zA-Z0-9\s]/.test(passphrase)) pool += 32;
  if (/[^\x00-\x7f]/.test(passphrase)) pool += 64;
  if (pool === 0) pool = 26;

  // Penalize low uniqueness (repeated characters) when estimating effective entropy.
  const uniqueRatio = new Set(chars).size / Math.max(1, length);
  const effectiveFactor = uniqueRatio < 0.35 ? 0.35 : uniqueRatio < 0.55 ? 0.7 : 1.0;
  const wordCount = passphrase.trim().split(/\s+/).filter(Boolean).length;
  const rawEntropy = length * Math.log2(pool) * effectiveFactor;
  // Multi-word passphrases (Diceware style) get a floor reflecting ~11 bits/word (2048+ wordlist).
  const entropyBits = Math.round(
    error
      ? Math.min(rawEntropy, 28)
      : Math.max(rawEntropy, wordCount >= 4 ? wordCount * 11 : 0),
  );

  if (error) {
    return {
      level: "weak",
      score: Math.max(10, Math.min(28, Math.round((length / MIN_PASSPHRASE_LEN) * 28))),
      length,
      entropyBits,
      valid: false,
      error,
    };
  }
  if (entropyBits >= 90 || (length >= 20 && entropyBits >= 75)) {
    return { level: "pq", score: 100, length, entropyBits, valid: true, error: null };
  }
  if (entropyBits >= 68 || length >= 16) {
    return { level: "strong", score: 78, length, entropyBits, valid: true, error: null };
  }
  return { level: "fair", score: 52, length, entropyBits, valid: true, error: null };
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

export function base64UrlEncodeBytes(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function base64UrlToBytes(input: string): Uint8Array {
  const clean = input.trim();
  if (!/^[A-Za-z0-9_-]*$/.test(clean) || clean.length % 4 === 1) {
    throw new Error("Invalid base64url string in guard URI");
  }
  const normalized = clean.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (normalized.length % 4)) % 4;
  return base64ToBytes(normalized + "=".repeat(pad));
}

export function base64UrlEncodeUtf8(input: string): string {
  return base64UrlEncodeBytes(textEncoder.encode(input));
}

export function base64UrlDecodeUtf8(input: string): string {
  return textDecoder.decode(base64UrlToBytes(input));
}

// ---------------------------------------------------------------------------
// v2 compact canonical binary wire format (matches Rust `guard.rs` byte-for-byte)
// ---------------------------------------------------------------------------

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

class BinWriter {
  private parts: number[] = [];

  u8(v: number): void {
    this.parts.push(v & 0xff);
  }

  u16le(v: number): void {
    this.parts.push(v & 0xff, (v >>> 8) & 0xff);
  }

  u32le(v: number): void {
    this.u16le(v & 0xffff);
    this.u16le(Math.floor(v / 0x10000) & 0xffff);
  }

  u64le(v: number): void {
    if (!Number.isSafeInteger(v) || v < 0) {
      throw new Error(`Invalid u64 integer for binary guard encoding: ${v}`);
    }
    const big = BigInt(v);
    for (let i = 0; i < 8; i++) {
      this.u8(Number((big >> BigInt(i * 8)) & 0xffn));
    }
  }

  raw(bytes: Uint8Array): void {
    for (let i = 0; i < bytes.length; i++) this.parts.push(bytes[i]);
  }

  bytesU8(bytes: Uint8Array): void {
    if (bytes.length > 255) throw new Error("Byte slice exceeds u8 length in guard payload");
    this.u8(bytes.length);
    this.raw(bytes);
  }

  bytesU16(bytes: Uint8Array): void {
    if (bytes.length > 65535) throw new Error("Byte slice exceeds u16 length in guard payload");
    this.u16le(bytes.length);
    this.raw(bytes);
  }

  str16(s: string): void {
    this.bytesU16(textEncoder.encode(s));
  }

  hex32(hexStr: string): void {
    const b = hexToBytes(hexStr);
    if (b.length !== 32) throw new Error(`Expected 32-byte hex field, got ${b.length} bytes`);
    this.raw(b);
  }

  b64U8(b64: string, label: string): void {
    let raw: Uint8Array;
    try {
      raw = base64ToBytes(b64.trim());
    } catch {
      throw new Error(`Invalid base64 for ${label}`);
    }
    this.bytesU8(raw);
  }

  b64U16(b64: string, label: string): void {
    let raw: Uint8Array;
    try {
      raw = base64ToBytes(b64.trim());
    } catch {
      throw new Error(`Invalid base64 for ${label}`);
    }
    this.bytesU16(raw);
  }

  deviceId(id: string): void {
    if (!id) throw new Error("device_id cannot be empty");
    if (id.length === 36 && id.startsWith("dev_") && /^[0-9a-fA-F]{32}$/.test(id.slice(4))) {
      this.u8(0x00);
      this.raw(hexToBytes(id.slice(4)));
      return;
    }
    this.u8(0x01);
    this.str16(id);
  }

  decimal(s: string): void {
    const t = s.trim();
    if (!/^\d+$/.test(t)) throw new Error(`Invalid non-negative decimal integer: '${s}'`);
    let n = BigInt(t);
    const out: number[] = [];
    while (n > 0n) {
      out.push(Number(n & 0xffn));
      n >>= 8n;
    }
    if (out.length > 32) throw new Error("Decimal value exceeds 256-bit range");
    out.reverse();
    this.bytesU8(Uint8Array.from(out));
  }

  finish(): Uint8Array {
    return Uint8Array.from(this.parts);
  }
}

class BinReader {
  private pos = 0;
  private readonly buf: Uint8Array;
  constructor(buf: Uint8Array) {
    this.buf = buf;
  }

  take(n: number): Uint8Array {
    if (n < 0 || this.pos + n > this.buf.length) {
      throw new Error("Truncated WOOV Guard v2 binary payload");
    }
    const s = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }

  u8(): number {
    return this.take(1)[0];
  }

  u16le(): number {
    const s = this.take(2);
    return s[0] | (s[1] << 8);
  }

  u32le(): number {
    const s = this.take(4);
    return (s[0] | (s[1] << 8) | (s[2] << 16) | (s[3] << 24)) >>> 0;
  }

  u64le(): number {
    const s = this.take(8);
    let v = 0n;
    for (let i = 7; i >= 0; i--) {
      v = (v << 8n) | BigInt(s[i]);
    }
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("u64 value exceeds safe integer range in guard payload");
    }
    return Number(v);
  }

  str16(): string {
    const len = this.u16le();
    // ignoreBOM: true keeps leading U+FEFF identical to Rust `str::from_utf8` (default strips BOM!).
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(this.take(len));
  }

  bytesU8(): Uint8Array {
    const len = this.u8();
    return this.take(len);
  }

  bytesU16(): Uint8Array {
    const len = this.u16le();
    return this.take(len);
  }

  deviceId(): string {
    const tag = this.u8();
    if (tag === 0x00) return `dev_${Array.from(this.take(16)).map((b) => b.toString(16).padStart(2, "0")).join("")}`;
    if (tag === 0x01) {
      const s = this.str16();
      if (!s) throw new Error("device_id cannot be empty");
      return s;
    }
    throw new Error(`Invalid device_id encoding tag: ${tag}`);
  }

  bytes32Hex(): string {
    return bytesToHex0x(this.take(32));
  }

  decimal(): string {
    const raw = this.bytesU8();
    if (raw.length > 32 || (raw.length > 0 && raw[0] === 0)) {
      throw new Error("Non-canonical decimal byte encoding in guard payload");
    }
    let n = 0n;
    for (const b of raw) n = (n << 8n) | BigInt(b);
    return n.toString(10);
  }

  finish(): void {
    if (this.pos !== this.buf.length) {
      throw new Error(`Trailing bytes in WOOV Guard v2 binary payload (${this.buf.length - this.pos} extra bytes)`);
    }
  }
}

function variantCodeV2(v: VaultVariant): number {
  return v === "wots-c" ? 0 : 1;
}

function variantFromCodeV2(code: number): VaultVariant {
  if (code === 0) return "wots-c";
  if (code === 1) return "wots-plus";
  throw new Error(`Invalid vault variant code: ${code}`);
}

function packetHeaderV2(action: GuardAction): BinWriter {
  const w = new BinWriter();
  w.u8(GUARD_PROTOCOL_VERSION);
  w.u8(ACTION_CODE_BY_ACTION[action]);
  return w;
}

function checkPacketHeaderV2(raw: Uint8Array, action: GuardAction): BinReader {
  if (raw.length < 2 || raw[0] !== GUARD_PROTOCOL_VERSION || raw[1] !== ACTION_CODE_BY_ACTION[action]) {
    throw new Error("WOOV Guard v2 binary header/action mismatch");
  }
  return new BinReader(raw.subarray(2));
}

function encodePairBodyV2(p: GuardPairPayload): Uint8Array {
  const w = packetHeaderV2("pair");
  w.deviceId(p.deviceId);
  w.str16(p.deviceName);
  w.hex32(p.pairingSecretHex);
  w.u64le(p.rev);
  w.b64U8(p.kdfSaltB64, "kdfSaltB64");
  w.hex32(p.keystoreDigestHex);
  if (p.inlineEnvelope) {
    w.u8(1);
    const json = textEncoder.encode(JSON.stringify(p.inlineEnvelope));
    w.u32le(json.length);
    w.raw(json);
  } else {
    w.u8(0);
  }
  return w.finish();
}

function encodeBackupBodyV2(p: GuardBackupPayload): Uint8Array {
  const w = packetHeaderV2("backup");
  w.deviceId(p.deviceId);
  w.u64le(p.rev);
  w.u8(variantCodeV2(p.variant));
  w.u32le(p.index);
  if (!Number.isInteger(p.createdAtUnix) || p.createdAtUnix < 0 || p.createdAtUnix > 0xffffffff) {
    throw new Error("createdAtUnix exceeds u32 compact range");
  }
  w.u32le(p.createdAtUnix);
  w.hex32(p.lockArgsHex);
  w.b64U8(p.nonceB64, "nonceB64");
  w.b64U16(p.patchCipherB64, "patchCipherB64");
  return w.finish();
}

function encodeApproveBodyV2(p: GuardApprovePayload): Uint8Array {
  const w = packetHeaderV2("approve");
  w.deviceId(p.deviceId);
  w.u64le(p.rev);
  w.u8(variantCodeV2(p.variant) | (p.sighashMode === "partial" ? 0x02 : 0));
  w.u32le(p.index);
  w.hex32(p.lockArgsHex);
  w.hex32(p.sighashDigestHex);
  w.decimal(p.amountShannons);
  w.decimal(p.feeShannons);
  w.str16(p.destination);
  return w.finish();
}

function encodeBurnBodyV2(p: GuardBurnPayload): Uint8Array {
  const w = packetHeaderV2("burn");
  w.deviceId(p.deviceId);
  w.u64le(p.rev);
  let flags = variantCodeV2(p.variant);
  if (p.burnRecord.sighashMode === "partial") flags |= 0x02;
  if (p.burnRecord.broadcastCompleted) flags |= 0x04;
  if (p.confirmedOnChain) flags |= 0x08;
  w.u8(flags);
  w.u32le(p.index);
  const created = p.createdAtUnix ?? 0;
  if (!Number.isInteger(created) || created < 0 || created > 0xffffffff) {
    throw new Error("createdAtUnix exceeds u32 compact range");
  }
  w.u32le(created);
  w.hex32(p.lockArgsHex);
  w.hex32(p.burnRecord.txHash);
  w.b64U8(p.tombstoneNonceB64 ?? "", "tombstoneNonceB64");
  w.b64U16(p.tombstoneCipherB64 ?? "", "tombstoneCipherB64");
  return w.finish();
}

function encodeHandoverBodyV2(p: GuardHandoverPayload): Uint8Array {
  const w = packetHeaderV2("handover");
  w.deviceId(p.newDeviceId);
  w.str16(p.newDeviceName);
  w.hex32(p.newPairingSecretHex);
  w.u64le(p.rev);
  w.b64U8(p.kdfSaltB64, "kdfSaltB64");
  w.hex32(p.keystoreDigestHex);
  return w.finish();
}

function encodeV2Packet(action: GuardAction, payload: object): Uint8Array {
  switch (action) {
    case "pair":
      return encodePairBodyV2(payload as GuardPairPayload);
    case "backup": {
      const p = payload as GuardBackupPayload;
      return concatBytes(encodeBackupBodyV2(p), hex32ToBytesStrict(p.authTagHex, "authTagHex"));
    }
    case "approve": {
      const p = payload as GuardApprovePayload;
      return concatBytes(encodeApproveBodyV2(p), hex32ToBytesStrict(p.authTagHex, "authTagHex"));
    }
    case "burn": {
      const p = payload as GuardBurnPayload;
      return concatBytes(encodeBurnBodyV2(p), hex32ToBytesStrict(p.authTagHex, "authTagHex"));
    }
    case "handover":
      return encodeHandoverBodyV2(payload as GuardHandoverPayload);
  }
}

function hex32ToBytesStrict(hexStr: string | undefined, label: string): Uint8Array {
  if (!hexStr) throw new Error(`Missing ${label} (32-byte hex) for v2 guard encoding`);
  const b = hexToBytes(hexStr);
  if (b.length !== 32) throw new Error(`Expected 32-byte ${label}, got ${b.length}`);
  return b;
}

export function encodeGuardUri(action: GuardAction, payload: object): string {
  const p = payload as { v?: number };
  if (p.v === GUARD_PROTOCOL_VERSION) {
    return `${GUARD_URI_PREFIX}${action}?p=${base64UrlEncodeBytes(encodeV2Packet(action, payload))}`;
  }
  if (p.v === 1) {
    const encoded = base64UrlEncodeUtf8(JSON.stringify(payload));
    return `${GUARD_URI_PREFIX}${action}?p=${encoded}`;
  }
  throw new Error(`Unsupported WOOV Guard protocol version: ${String(p.v)} (supported: 1, ${GUARD_PROTOCOL_VERSION})`);
}

export async function parseGuardUri(uri: string): Promise<ParsedGuardUri> {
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
  const encoded = rest.slice(qIdx + 3).split("&")[0];
  if (!["pair", "backup", "approve", "burn", "handover"].includes(action)) {
    throw new Error(`Unsupported WOOV Guard action: ${action}`);
  }

  let raw: Uint8Array;
  try {
    raw = base64UrlToBytes(encoded);
  } catch (e) {
    throw new Error(`Invalid base64url guard payload: ${e instanceof Error ? e.message : String(e)}`);
  }

  // Protocol v2 compact binary format (byte 0 == 0x02, byte 1 == action code).
  if (raw.length > 0 && raw[0] === GUARD_PROTOCOL_VERSION) {
    return parseV2BinaryPacket(action, raw);
  }
  if (raw.length > 0 && raw[0] >= 3 && raw[0] <= 64 && raw[0] !== 0x7b && raw[0] !== 0x5b) {
    throw new Error(
      `Unsupported WOOV Guard protocol version: ${raw[0]} (supported: 1, ${GUARD_PROTOCOL_VERSION})`,
    );
  }

  // Legacy v1 JSON format compatibility (validate required fields before returning typed objects
  // so malformed v1 QR payloads never reach render and crash dereferences).
  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(base64UrlDecodeUtf8(encoded)) as Record<string, unknown>;
  } catch {
    throw new Error("Invalid or unsupported WOOV Guard QR payload encoding");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("Invalid v1 guard payload: expected JSON object");
  }
  if (payload.v !== 1) {
    throw new Error(
      `Unsupported WOOV Guard protocol version: ${String(payload.v)} (supported: 1, ${GUARD_PROTOCOL_VERSION})`,
    );
  }
  validateLegacyV1Payload(action, payload);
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

function validateLegacyV1Payload(action: GuardAction, p: Record<string, unknown>): void {
  const str = (k: string) => {
    if (typeof p[k] !== "string" || !(p[k] as string).trim()) {
      throw new Error(`Invalid legacy v1 ${action} payload: missing/invalid ${k}`);
    }
  };
  const hex32 = (k: string) => {
    if (typeof p[k] !== "string" || !/^0x[0-9a-fA-F]{64}$/.test((p[k] as string).trim())) {
      throw new Error(`Invalid legacy v1 ${action} payload: ${k} must be 0x + 64 hex chars`);
    }
  };
  const num = (k: string) => {
    if (typeof p[k] !== "number" || !Number.isFinite(p[k]) || (p[k] as number) < 0) {
      throw new Error(`Invalid legacy v1 ${action} payload: invalid ${k}`);
    }
  };
  const variant = () => {
    if (p.variant !== "wots-c" && p.variant !== "wots-plus") {
      throw new Error(`Invalid legacy v1 ${action} payload: invalid variant`);
    }
  };
  switch (action) {
    case "pair":
      str("deviceId"); str("deviceName"); hex32("pairingSecretHex"); num("rev"); str("kdfSaltB64"); hex32("keystoreDigestHex");
      return;
    case "backup":
      str("deviceId"); str("kdfSaltB64"); variant(); num("index"); hex32("lockArgsHex"); num("createdAtUnix"); str("nonceB64"); str("patchCipherB64"); hex32("contentHashHex"); str("authTagHex");
      return;
    case "approve":
      str("deviceId"); num("rev"); variant(); num("index"); hex32("lockArgsHex"); hex32("sighashDigestHex");
      if (p.sighashMode !== "all" && p.sighashMode !== "partial") {
        throw new Error("Invalid legacy v1 approve payload: invalid sighashMode");
      }
      if (typeof p.destination !== "string") {
        throw new Error("Invalid legacy v1 approve payload: invalid destination");
      }
      if (typeof p.amountShannons !== "string" || !/^\d+$/.test(p.amountShannons)) {
        throw new Error("Invalid legacy v1 approve payload: invalid amountShannons");
      }
      if (typeof p.feeShannons !== "string" || !/^\d+$/.test(p.feeShannons)) {
        throw new Error("Invalid legacy v1 approve payload: invalid feeShannons");
      }
      str("authTagHex");
      return;
    case "burn": {
      str("deviceId"); num("rev"); variant(); num("index"); hex32("lockArgsHex"); str("tombstoneNonceB64"); str("tombstoneCipherB64"); str("authTagHex");
      const br = p.burnRecord as Record<string, unknown> | null | undefined;
      if (!br || typeof br !== "object" || typeof br.txHash !== "string" || !br.txHash.trim()) {
        throw new Error("Invalid legacy v1 burn payload: missing/invalid burnRecord.txHash");
      }
      return;
    }
    case "handover":
      str("newDeviceId"); str("newDeviceName"); hex32("newPairingSecretHex"); num("rev"); str("kdfSaltB64"); hex32("keystoreDigestHex");
      return;
  }
}

async function parseV2BinaryPacket(action: GuardAction, raw: Uint8Array): Promise<ParsedGuardUri> {
  switch (action) {
    case "pair": {
      const r = checkPacketHeaderV2(raw, "pair");
      const deviceId = r.deviceId();
      const deviceName = r.str16();
      const pairingSecretHex = r.bytes32Hex();
      const rev = r.u64le();
      const kdfSaltB64 = bytesToBase64(r.bytesU8());
      const keystoreDigestHex = r.bytes32Hex();
      const inlineFlag = r.u8();
      let inlineEnvelope: EncryptedEnvelope | undefined;
      if (inlineFlag === 1) {
        const len = r.u32le();
        inlineEnvelope = JSON.parse(
          new TextDecoder("utf-8", { ignoreBOM: true }).decode(r.take(len)),
        ) as EncryptedEnvelope;
      } else if (inlineFlag !== 0) {
        throw new Error(`Invalid inline envelope flag: ${inlineFlag}`);
      }
      r.finish();
      const payload: GuardPairPayload = {
        v: GUARD_PROTOCOL_VERSION,
        deviceId,
        deviceName,
        pairingSecretHex,
        rev,
        kdfSaltB64,
        keystoreDigestHex,
        ...(inlineEnvelope ? { inlineEnvelope } : {}),
      };
      return { action, payload };
    }
    case "backup": {
      const r = checkPacketHeaderV2(raw, "backup");
      const deviceId = r.deviceId();
      const rev = r.u64le();
      const variant = variantFromCodeV2(r.u8());
      const index = r.u32le();
      const createdAtUnix = r.u32le();
      const lockArgsHex = r.bytes32Hex();
      const nonceB64 = bytesToBase64(r.bytesU8());
      const patchCipherB64 = bytesToBase64(r.bytesU16());
      const authTagHex = r.bytes32Hex();
      r.finish();
      const contentHashHex = await computePatchContentHashHex(
        variant,
        index,
        lockArgsHex,
        nonceB64,
        patchCipherB64,
      );
      const payload: GuardBackupPayload = {
        v: GUARD_PROTOCOL_VERSION,
        deviceId,
        rev,
        variant,
        index,
        lockArgsHex,
        createdAtUnix,
        nonceB64,
        patchCipherB64,
        contentHashHex,
        authTagHex,
      };
      return { action, payload };
    }
    case "approve": {
      const r = checkPacketHeaderV2(raw, "approve");
      const deviceId = r.deviceId();
      const rev = r.u64le();
      const flags = r.u8();
      if ((flags & ~0x03) !== 0) {
        throw new Error("Non-zero reserved flag bits in APPROVE payload");
      }
      const variant = variantFromCodeV2(flags & 0x01);
      const sighashMode: SighashMode = (flags & 0x02) !== 0 ? "partial" : "all";
      const index = r.u32le();
      const lockArgsHex = r.bytes32Hex();
      const sighashDigestHex = r.bytes32Hex();
      const amountShannons = r.decimal();
      const feeShannons = r.decimal();
      const destination = r.str16();
      const authTagHex = r.bytes32Hex();
      r.finish();
      const payload: GuardApprovePayload = {
        v: GUARD_PROTOCOL_VERSION,
        deviceId,
        rev,
        variant,
        index,
        lockArgsHex,
        sighashDigestHex,
        sighashMode,
        destination,
        amountShannons,
        feeShannons,
        authTagHex,
      };
      return { action, payload };
    }
    case "burn": {
      const r = checkPacketHeaderV2(raw, "burn");
      const deviceId = r.deviceId();
      const rev = r.u64le();
      const flags = r.u8();
      if ((flags & ~0x0f) !== 0) {
        throw new Error("Non-zero reserved flag bits in BURN payload");
      }
      const variant = variantFromCodeV2(flags & 0x01);
      const sighashMode: SighashMode = (flags & 0x02) !== 0 ? "partial" : "all";
      const broadcastCompleted = (flags & 0x04) !== 0;
      const confirmedOnChain = (flags & 0x08) !== 0;
      const index = r.u32le();
      const createdAtUnix = r.u32le();
      const lockArgsHex = r.bytes32Hex();
      const txHash = r.bytes32Hex();
      const tombstoneNonceB64 = bytesToBase64(r.bytesU8());
      const tombstoneCipherB64 = bytesToBase64(r.bytesU16());
      const authTagHex = r.bytes32Hex();
      r.finish();
      const witnessBytes =
        (variant === "wots-c" ? 292 : 2176) + (sighashMode === "partial" ? 1 : 0);
      const burnRecord: BurnRecord = {
        index,
        messageDigestHex: txHash,
        txHash,
        destination: "",
        cycles: null,
        witnessBytes,
        signedAtUnix: createdAtUnix,
        variant,
        sighashMode,
        witnessLockHex: null,
        ctr: null,
        bumpCount: 0,
        lastFeeShannons: null,
        partialInputs: [],
        partialOutputShannons: null,
        burnSyncedToGuard: true,
        lifecycle: confirmedOnChain
          ? "confirmed_on_chain"
          : broadcastCompleted
            ? "rpc_accepted_pending"
            : "signed_frozen",
        broadcastCompleted,
      };
      const payload: GuardBurnPayload = {
        v: GUARD_PROTOCOL_VERSION,
        deviceId,
        rev,
        variant,
        index,
        lockArgsHex,
        createdAtUnix,
        tombstoneNonceB64,
        tombstoneCipherB64,
        authTagHex,
        confirmedOnChain,
        burnRecord,
      };
      return { action, payload };
    }
    case "handover": {
      const r = checkPacketHeaderV2(raw, "handover");
      const newDeviceId = r.deviceId();
      const newDeviceName = r.str16();
      const newPairingSecretHex = r.bytes32Hex();
      const rev = r.u64le();
      const kdfSaltB64 = bytesToBase64(r.bytesU8());
      const keystoreDigestHex = r.bytes32Hex();
      r.finish();
      const payload: GuardHandoverPayload = {
        v: GUARD_PROTOCOL_VERSION,
        newDeviceId,
        newDeviceName,
        newPairingSecretHex,
        rev,
        kdfSaltB64,
        keystoreDigestHex,
      };
      return { action, payload };
    }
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

export function isValidPairingSecretHex(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^0x[0-9a-fA-F]{64}$/.test(value.trim())
  );
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Normalizes persisted/parsed guard state so nullable/missing dictionary fields can never
 * overwrite `{}` defaults and cause `Object.keys(...)` crashes on render.
 */
export function normalizeMobileGuardState(
  parsed: Partial<MobileGuardState> | null | undefined,
): MobileGuardState {
  const src = isPlainRecord(parsed) ? parsed : {};
  const base = createEmptyMobileGuardState();
  const dictOr = <T,>(v: unknown): Record<string, T> =>
    isPlainRecord(v) ? (v as Record<string, T>) : {};
  const numOr = (v: unknown, fallback: number) =>
    typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.floor(v) : fallback;
  return {
    ...base,
    ...src,
    version: 1,
    paired: Boolean(src.paired),
    activeDeviceId: typeof src.activeDeviceId === "string" && src.activeDeviceId ? src.activeDeviceId : null,
    activeDeviceName: typeof src.activeDeviceName === "string" ? src.activeDeviceName : null,
    pairingSecretHex: isValidPairingSecretHex(src.pairingSecretHex)
      ? (src.pairingSecretHex as string).toLowerCase()
      : null,
    revision: numOr(src.revision, 0),
    kdfSaltB64: typeof src.kdfSaltB64 === "string" && src.kdfSaltB64 ? src.kdfSaltB64 : null,
    baseEnvelope: isPlainRecord(src.baseEnvelope)
      ? (src.baseEnvelope as unknown as EncryptedEnvelope)
      : null,
    incrementalPatches: dictOr<EncryptedVaultPatch>(src.incrementalPatches),
    everPatchedLockArgs: dictOr<true>(src.everPatchedLockArgs),
    approvedVaults: dictOr<ApprovedVaultEntry>(src.approvedVaults),
    publicBurnReceipts: dictOr<PublicBurnReceipt>(src.publicBurnReceipts),
    previousBinding: isPlainRecord(src.previousBinding)
      ? (src.previousBinding as unknown as PreviousPcBinding)
      : null,
    unsavedChanges: numOr(src.unsavedChanges, 0),
    lastSavedAtUnix: typeof src.lastSavedAtUnix === "number" ? src.lastSavedAtUnix : null,
    updatedAtUnix: numOr(src.updatedAtUnix, base.updatedAtUnix),
  };
}

export type ValidateImportedGuardStateResult =
  | { ok: true; state: MobileGuardState }
  | { ok: false; error: string };

/**
 * Validates an imported Guard State JSON file before allowing it to replace local state.
 * Rejects malformed shapes and `paired: true` states missing a valid device binding / secret.
 */
export function validateImportedMobileGuardState(
  value: unknown,
): ValidateImportedGuardStateResult {
  if (!isPlainRecord(value)) {
    return { ok: false, error: "Guard state file must be a JSON object." };
  }
  if (value.version !== 1) {
    return { ok: false, error: "Unsupported Guard state version (expected version: 1)." };
  }
  if (
    value.revision !== undefined &&
    (typeof value.revision !== "number" ||
      !Number.isSafeInteger(value.revision) ||
      value.revision < 0)
  ) {
    return { ok: false, error: "Invalid revision field in Guard state file." };
  }
  for (const key of [
    "incrementalPatches",
    "everPatchedLockArgs",
    "approvedVaults",
    "publicBurnReceipts",
  ] as const) {
    const v = value[key];
    if (v !== undefined && v !== null && !isPlainRecord(v)) {
      return { ok: false, error: `Invalid ${key} map in Guard state file.` };
    }
  }
  if (value.pairingSecretHex !== undefined && value.pairingSecretHex !== null) {
    if (!isValidPairingSecretHex(value.pairingSecretHex)) {
      return { ok: false, error: "Invalid pairing secret in Guard state file." };
    }
  }
  if (value.paired) {
    if (typeof value.activeDeviceId !== "string" || !value.activeDeviceId.trim()) {
      return { ok: false, error: "Paired Guard state is missing activeDeviceId." };
    }
    if (!isValidPairingSecretHex(value.pairingSecretHex)) {
      return { ok: false, error: "Paired Guard state is missing a valid pairingSecretHex." };
    }
  }
  const state = normalizeMobileGuardState(value as Partial<MobileGuardState>);
  // Fail closed if normalization had to drop a broken pairing secret on a paired record.
  if (state.paired && (!state.activeDeviceId || !state.pairingSecretHex)) {
    return { ok: false, error: "Guard state pairing binding is incomplete." };
  }
  return { ok: true, state };
}

export function loadMobileGuardState(): MobileGuardState {
  try {
    const raw = localStorage.getItem(MOBILE_GUARD_STORAGE_KEY);
    if (!raw) return createEmptyMobileGuardState();
    return normalizeMobileGuardState(JSON.parse(raw) as Partial<MobileGuardState>);
  } catch {
    return createEmptyMobileGuardState();
  }
}

export function saveMobileGuardState(state: MobileGuardState): void {
  localStorage.setItem(MOBILE_GUARD_STORAGE_KEY, JSON.stringify(state));
}

/** UTF-8 byte size of the serialized guard state JSON (proxy for localStorage quota usage). */
export function estimateMobileGuardStateBytes(state: MobileGuardState): number {
  return textEncoder.encode(JSON.stringify(state)).length;
}

export type MobileGuardPersistResult =
  | { ok: true; bytes: number }
  | { ok: false; bytes: number; error: string; isQuotaExceeded: boolean };

/**
 * Persists guard state to localStorage without throwing. On QuotaExceededError or any storage
 * failure, returns `{ ok: false }` so callers NEVER treat unpersisted state as saved or reveal
 * a 6-digit code before durable persistence succeeds.
 */
export function tryPersistMobileGuardState(
  state: MobileGuardState,
): MobileGuardPersistResult {
  let bytes = 0;
  try {
    const json = JSON.stringify(state);
    bytes = textEncoder.encode(json).length;
    localStorage.setItem(MOBILE_GUARD_STORAGE_KEY, json);
    return { ok: true, bytes };
  } catch (err) {
    return { ok: false, bytes, error: describeStorageError(err), isQuotaExceeded: isQuotaError(err) };
  }
}

function isQuotaError(err: unknown): boolean {
  const name = err instanceof Error ? err.name : "";
  const code = (err as { code?: number } | null)?.code;
  const msg = String(err instanceof Error ? err.message : err);
  return (
    name === "QuotaExceededError" ||
    name === "NS_ERROR_DOM_QUOTA_REACHED" ||
    code === 22 ||
    code === 1014 ||
    /quota/i.test(msg)
  );
}

function describeStorageError(err: unknown): string {
  return String(err instanceof Error ? err.message : err);
}

export const MOBILE_GUARD_LOCK_NAME = "woov-mobile-guard-state-lock-v1";
export const MOBILE_GUARD_LOCK_UNAVAILABLE_ERR =
  "Cross-tab Web Locks (navigator.locks) is unavailable in this browser context. Refusing to write Mobile Guard state or issue confirmation codes without cross-tab mutual exclusion. Open Mobile Guard over HTTPS/localhost in an up-to-date browser (Chrome/Edge 69+, Safari 15.4+, Firefox 96+). You can still use Export Guard State JSON for backup.";

/**
 * Exclusive cross-tab / cross-context mutex via the Web Locks API (`navigator.locks`).
 * FAIL CLOSED: if Web Locks is unavailable, throws `MOBILE_GUARD_LOCK_UNAVAILABLE_ERR`
 * WITHOUT executing `fn`, so callers never write guard state or issue codes unprotected.
 */
export async function withMobileGuardStateLock<T>(
  fn: () => Promise<T> | T,
): Promise<T> {
  const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
  if (!locks || typeof locks.request !== "function") {
    throw new Error(MOBILE_GUARD_LOCK_UNAVAILABLE_ERR);
  }
  return locks.request(MOBILE_GUARD_LOCK_NAME, { mode: "exclusive" }, () =>
    Promise.resolve(fn()),
  );
}

export type MobileGuardCommitResult =
  | { ok: true; state: MobileGuardState }
  | {
      ok: false;
      reason: string;
      isQuotaExceeded?: boolean;
      current?: MobileGuardState;
    };

/**
 * Atomic compare-and-insert critical section against `localStorage` for cross-tab safety.
 *
 * `mutate` runs SYNCHRONOUSLY on the latest persisted state re-read from `localStorage`
 * (never a stale React closure snapshot) and either returns `{ next }` to persist or
 * `{ abortReason }` to refuse without writing. There is NO `await` between the final
 * read, conflict check and `localStorage.setItem`, so two tabs on the same origin cannot
 * interleave inside the critical section and overwrite each other's approval lock.
 */
export function tryCommitMobileGuardState(
  mutate: (current: MobileGuardState) =>
    | { next: MobileGuardState }
    | { abortReason: string },
): MobileGuardCommitResult {
  let current: MobileGuardState;
  try {
    const raw = localStorage.getItem(MOBILE_GUARD_STORAGE_KEY);
    current = raw
      ? ({ ...createEmptyMobileGuardState(), ...(JSON.parse(raw) as MobileGuardState) } as MobileGuardState)
      : createEmptyMobileGuardState();
  } catch (err) {
    return {
      ok: false,
      reason: `Failed reading current persisted guard state: ${describeStorageError(err)}`,
      isQuotaExceeded: false,
    };
  }

  let decision: { next: MobileGuardState } | { abortReason: string };
  try {
    decision = mutate(current);
  } catch (err) {
    return {
      ok: false,
      reason: describeStorageError(err),
      current,
    };
  }

  if ("abortReason" in decision) {
    return { ok: false, reason: decision.abortReason, current };
  }

  const persistRes = tryPersistMobileGuardState(decision.next);
  if (!persistRes.ok) {
    return {
      ok: false,
      reason: persistRes.error,
      isQuotaExceeded: persistRes.isQuotaExceeded,
      current,
    };
  }
  return { ok: true, state: decision.next };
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
