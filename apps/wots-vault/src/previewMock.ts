import type {
  DeploymentConfig,
  DualChainInspection,
  LockedSweepIntent,
  SighashMode,
  TxOnChainStatus,
  VaultChainStatus,
  VaultInfo,
  VaultVariant,
  WalletSnapshot,
} from "./types";
import {
  GUARD_PROTOCOL_VERSION,
  buildApproveQrAuthMessage,
  buildBackupQrAuthMessage,
  buildBurnQrAuthMessage,
  bytesToBase64,
  computeKeystoreDigestHex,
  computePatchContentHashHex,
  computeQrAuthTagHex,
  encodeGuardUri,
  randomHexBytes,
  verifyGuardCode6,
  type EncryptedEnvelope,
  type EncryptedVaultPatch,
  type GuardApprovePayload,
  type GuardBackupPayload,
  type GuardBurnPayload,
  type GuardQrSession,
  type GuardStatus,
} from "./mobileGuardProtocol";

/**
 * Browser-only UI preview mode active strictly under `vite dev` when Tauri runtime
 * globals are absent. Production desktop bundles always execute real Tauri IPC & RPC calls.
 */
export const isBrowserPreview = (): boolean =>
  import.meta.env.DEV &&
  typeof window !== "undefined" &&
  !("__TAURI_INTERNALS__" in window);

export const PREVIEW_RECIPIENT_ADDRESS =
  "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqvwg2cen8extgq8s5puft8vf40px3f599cytcyd8";
export const PREVIEW_TIP_BLOCK = "23407190";

export const PREVIEW_DEPLOYMENTS: DeploymentConfig[] = [
  {
    network: "testnet",
    variant: "wots-c",
    rpcUrl: "https://testnet.ckb.dev/rpc",
    explorerTxBaseUrl: "https://pudge.explorer.nervos.org/transaction/",
    codeHash: "0xfe32c5bdcafb95d3f314a3856eda0c9a0c5c1db678b66918c7874b678695947f",
    hashType: "type",
    depTxHash: "0xa6bd7e6216e5429da0c6a095875b9c8297bab37d5d53612f9f7ec01b37069d53",
    depIndex: 0,
    depType: "code",
  },
  {
    network: "devnet",
    variant: "wots-c",
    rpcUrl: "http://127.0.0.1:8114",
    explorerTxBaseUrl: null,
    codeHash: "0x6d7d04d47d07f25cc57a82eeda86df2757c3fe6606637ef60cbe88cb713fe335",
    hashType: "type",
    depTxHash: "0x2d47177a43b9adb805088d08f5d50f582233a1287f1ce57dded5af14ab68f0b4",
    depIndex: 0,
    depType: "code",
  },
  {
    network: "devnet",
    variant: "wots-plus",
    rpcUrl: "http://127.0.0.1:8114",
    explorerTxBaseUrl: null,
    codeHash: "0xd392417d1db347c2b7e0b208d4751490649c80f61bdb135815bce3b989990690",
    hashType: "type",
    depTxHash: "0x4bfe86050e7f4dc3456fd02fd631051ddc8c6b732db600d54bb4b6c6a7154da0",
    depIndex: 0,
    depType: "code",
  },
];

export interface PreviewVaultState {
  info: VaultInfo;
  address: string;
  chainStatus: VaultChainStatus;
  txStatus: TxOnChainStatus;
}

const PREVIEW_DIGEST_A =
  "0x2e110d6aeefc6097312010872e17674d6f6425277f8333c7d060e0fbd3427bbc";
const PREVIEW_DIGEST_B =
  "0x7f4c9a18e2b50361d9c4f281a60e374d1b85f2c96a4103e7d8c21a90e3b47f12";

const PREVIEW_LOCKED_INTENTS_KEY = "woov-desktop-preview-locked-intents-v1";

export function loadPreviewLockedIntents(): Record<string, LockedSweepIntent> {
  try {
    const raw = localStorage.getItem(PREVIEW_LOCKED_INTENTS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, LockedSweepIntent>)
      : {};
  } catch {
    return {};
  }
}

export function savePreviewLockedIntent(
  variant: VaultVariant,
  index: number,
  intent: LockedSweepIntent,
): void {
  const cur = loadPreviewLockedIntents();
  cur[`${variant}:${index}`] = intent;
  try {
    localStorage.setItem(PREVIEW_LOCKED_INTENTS_KEY, JSON.stringify(cur));
  } catch {
    // ignore storage quota errors in dev preview
  }
}

export function clearPreviewLockedIntent(
  variant: VaultVariant,
  index: number,
): void {
  const cur = loadPreviewLockedIntents();
  delete cur[`${variant}:${index}`];
  try {
    localStorage.setItem(PREVIEW_LOCKED_INTENTS_KEY, JSON.stringify(cur));
  } catch {
    // ignore storage errors in dev preview
  }
}

export function createInitialPreviewState(): Record<VaultVariant, PreviewVaultState[]> {
  const savedIntents = loadPreviewLockedIntents();
  const base: Record<VaultVariant, PreviewVaultState[]> = {
    "wots-c": [
      {
        info: {
          index: 0,
          variant: "wots-c",
          lockArgsHex:
            "0x9e348a10c4f82e71b30562d917440bc1f02a63d8e71a99c3810644a9c2817f04",
          pkRootHex: "0xf02a63d8e71a99c3810644a9c2817f04",
          pubSeedHex: "0x9e348a10c4f82e71b30562d917440bc1",
          hasSecretKey: true,
          backupConfirmed: true,
          guardBackupVerified: true,
          addressUnlocked: true,
          burnRecord: null,
        },
        address:
          "ckt1qrlr93daetaet5lnzj3c2mk6pjdqchqakeutv6gcc7r5keuxjk287qtwcezjz6lx76plqg3zr3f58v39eduuenjyf8643ldj6llz4prge5zzfx8l",
        chainStatus: {
          lifecycle: "FUNDED",
          balanceShannons: 15_000_000_000n,
          liveCellCount: 1,
          historyTxHashes: [
            "0xddbd6d121622fa2d697e2577391e89c1174ea717641a476751d883a1f8569884",
          ],
        },
        txStatus: "unknown",
      },
      {
        info: {
          index: 1,
          variant: "wots-c",
          lockArgsHex:
            "0x3c91a47d2f0e8815b4c2619e08d37f12a7e5c0139b4f218c6e0d33a18f2b9c71",
          pkRootHex: "0xa7e5c0139b4f218c6e0d33a18f2b9c71",
          pubSeedHex: "0x3c91a47d2f0e8815b4c2619e08d37f12",
          hasSecretKey: true,
          backupConfirmed: true,
          guardBackupVerified: true,
          addressUnlocked: true,
          burnRecord: null,
        },
        address:
          "ckt1qrlr93daetaet5lnzj3c2mk6pjdqchqakeutv6gcc7r5keuxjk287qduy7ffvqxqwcd85nh2u24ylhy8fxv6ak3j3s7ke3xuypyyss29zymv025s",
        chainStatus: {
          lifecycle: "UNUSED",
          balanceShannons: 0n,
          liveCellCount: 0,
          historyTxHashes: [],
        },
        txStatus: "unknown",
      },
      {
        info: {
          index: 2,
          variant: "wots-c",
          lockArgsHex:
            "0x58b0e2194f1c73a8d6029e4f11c8a530d9e471b23a08fc551e92a077b3d6e19a",
          pkRootHex: "0xd9e471b23a08fc551e92a077b3d6e19a",
          pubSeedHex: "0x58b0e2194f1c73a8d6029e4f11c8a530",
          hasSecretKey: false,
          backupConfirmed: true,
          burnRecord: {
            index: 2,
            messageDigestHex: PREVIEW_DIGEST_A,
            txHash:
              "0x36e39815cad7c5bd7e265939aa7e3dfc60a428a790f89463a3264a90dbe19da7",
            destination: PREVIEW_RECIPIENT_ADDRESS,
            cycles: 11_444_597,
            witnessBytes: 293,
            signedAtUnix: 1797415200,
            variant: "wots-c",
            sighashMode: "partial",
            witnessLockHex: `0x01${"ab".repeat(292)}`,
            ctr: 1389,
            bumpCount: 0,
            lastFeeShannons: 2000,
            partialInputs: [
              {
                txHash:
                  "0x14f579c08fc022942956d53fe2b8a1c29a49e3f596c5bcaabe353013ac1a2143",
                index: 0,
                capacityShannons: "15000000000",
                outputDataHex: "0x",
              },
            ],
            partialOutputShannons: "15000000000",
            burnSyncedToGuard: true,
            lifecycle: "rpc_accepted_pending",
            lastObservedStatus: "pending",
            broadcastCompleted: true,
          },
        },
        address:
          "ckt1qrlr93daetaet5lnzj3c2mk6pjdqchqakeutv6gcc7r5keuxjk287qw78ukpsrhqfayr0j834e0tp5dw0schf6ncljngzx22vydclwrw7sz86cfs",
        chainStatus: {
          lifecycle: "BURNED",
          balanceShannons: 0n,
          liveCellCount: 0,
          historyTxHashes: [
            "0x36e39815cad7c5bd7e265939aa7e3dfc60a428a790f89463a3264a90dbe19da7",
          ],
        },
        txStatus: "pending",
      },
      {
        info: {
          index: 3,
          variant: "wots-c",
          lockArgsHex:
            "0x8177fa20c3b905e4192a4c8d30e1b57249a203e8c6712d9504b8fa12c70e33d8",
          pkRootHex: "0x49a203e8c6712d9504b8fa12c70e33d8",
          pubSeedHex: "0x8177fa20c3b905e4192a4c8d30e1b572",
          hasSecretKey: false,
          backupConfirmed: true,
          burnRecord: {
            index: 3,
            messageDigestHex: PREVIEW_DIGEST_B,
            txHash:
              "0xcfd33ba63017490e24e0690a14e76bf6b5c532650a8b4a8f55ebef32e16e34b8",
            destination: PREVIEW_RECIPIENT_ADDRESS,
            cycles: 9_793_226,
            witnessBytes: 292,
            signedAtUnix: 1797414900,
            variant: "wots-c",
            sighashMode: "all",
            witnessLockHex: `0x${"cd".repeat(292)}`,
            ctr: 1063,
            bumpCount: 0,
            lastFeeShannons: 1164,
            partialInputs: [],
            partialOutputShannons: null,
            burnSyncedToGuard: true,
            lifecycle: "confirmed_on_chain",
            lastObservedStatus: "committed",
            confirmations: 6,
            broadcastCompleted: true,
          },
        },
        address:
          "ckt1qrlr93daetaet5lnzj3c2mk6pjdqchqakeutv6gcc7r5keuxjk287q28t5k5r0y3m4w2m79d8e5r7y3m9p6v0q2s4w6n8r2t5y7u9i1o3p5a7z2k4p3",
        chainStatus: {
          lifecycle: "BURNED",
          balanceShannons: 0n,
          liveCellCount: 0,
          historyTxHashes: [
            "0xcfd33ba63017490e24e0690a14e76bf6b5c532650a8b4a8f55ebef32e16e34b8",
          ],
        },
        txStatus: "committed",
      },
    ],
    "wots-plus": [
      {
        info: {
          index: 0,
          variant: "wots-plus",
          lockArgsHex:
            "0x77b1a92e04cd88103b9f54e2c619a8037f40e1925c8a31d6f0b9e24c17a53308",
          pkRootHex:
            "0x11c48f20e7395a0bc621d8e4790f12a54b608e33d92a7c185e40f91b2c683d04",
          pubSeedHex:
            "0x90a1c7b2f834e61509c3d418e7b2a560f13d8274c90e6a1583b72f40d619c8e2",
          hasSecretKey: true,
          burnRecord: null,
        },
        address:
          "ckt1qrdeyfqrn3w89k2l0v4m8n6p2q4r6s8t0u2v4w6x8y0z2a4c6e8g0j2l4n6p8r0t2v4x6z8a0c2e4g6j8l0n2p4r6t8v0x2z4a6c8e0g2j4l6n8p",
        chainStatus: {
          lifecycle: "FUNDED",
          balanceShannons: 50_000_000_000n,
          liveCellCount: 1,
          historyTxHashes: [],
        },
        txStatus: "unknown",
      },
    ],
  };
  for (const variant of ["wots-c", "wots-plus"] as VaultVariant[]) {
    base[variant] = base[variant].map((item) => {
      if (item.info.burnRecord) return item;
      const lockedIntent = savedIntents[`${variant}:${item.info.index}`] ?? null;
      return lockedIntent ? { ...item, info: { ...item.info, lockedIntent } } : item;
    });
  }
  return base;
}

export function previewToSnapshot(
  items: PreviewVaultState[],
): WalletSnapshot {
  const vaults = items.map((v) => v.info);
  const activeSecretCount = vaults.filter((v) => v.hasSecretKey).length;
  return {
    vaults,
    activeSecretCount,
    burnedKeyCount: vaults.length - activeSecretCount,
  };
}

export function buildPreviewDualInspection(
  digestHex: string,
  partial: boolean,
  ctr = 1063,
): DualChainInspection {
  // Deterministic 16-byte set summing strictly to SWN = 2040
  const v2Digits = [184, 72, 219, 95, 146, 61, 203, 118, 44, 175, 130, 88, 169, 102, 193, 43];
  const nibbleHex = digestHex.replace(/^0x/, "").padEnd(64, "a").slice(0, 64);
  const messageDigits = Array.from({ length: 64 }, (_, i) =>
    Number.parseInt(nibbleHex[i] ?? "0", 16),
  );
  const sumMsg = messageDigits.reduce((acc, d) => acc + d, 0);
  const csum = 64 * 15 - sumMsg;
  const checksumDigits = [(csum >> 8) & 0xf, (csum >> 4) & 0xf, csum & 0xf];
  const signSteps = sumMsg + checksumDigits.reduce((a, b) => a + b, 0);
  const recoverySteps = 1005 - signSteps;

  return {
    v1: {
      messageDigestHex: digestHex,
      messageDigits,
      checksumDigits,
      checksumValue: csum,
      signSteps,
      recoverySteps,
      estSha256Calls: recoverySteps * 3 + 66 * 4 + 1,
      sigBytes: 2144,
      witnessLockBytes: partial ? 2177 : 2176,
    },
    v2: {
      messageDigestHex: digestHex,
      digits: v2Digits,
      ctr,
      constantSum: 2040,
      signSteps: 2040,
      recoverySteps: 2040,
      estSha256Calls: 2043,
      sigBytes: 292,
      witnessLockBytes: partial ? 293 : 292,
    },
  };
}

export function buildPreviewDigest(vaultIndex: number, mode: SighashMode): string {
  return mode === "partial"
    ? `0x2e110d6aeefc6097312010872e17674d6f6425277f8333c7d060e0fbd3427b${vaultIndex}c`
    : `0x7f4c9a18e2b50361d9c4f281a60e374d1b85f2c96a4103e7d8c21a90e3b47f${vaultIndex}2`;
}

export interface PreviewGuardInternalState {
  deviceId: string;
  deviceName: string;
  paired: boolean;
  needsHandover: boolean;
  needsResync: boolean;
  recoveryPending: boolean;
  revision: number;
  updatedAtUnix: number;
  kdfSaltB64: string;
  activePairingSecretHex: string | null;
  pendingPairingSecretHex: string | null;
  pendingPairingDigestHex: string | null;
  pendingHandoverSecretHex: string | null;
  pendingHandoverDigestHex: string | null;
  pendingPatches: Record<string, EncryptedVaultPatch>;
  baseEnvelope: EncryptedEnvelope;
}

const PREVIEW_GUARD_STORAGE_KEY = "woov-desktop-preview-guard-v1";

export function createInitialPreviewGuardState(): PreviewGuardInternalState {
  try {
    const saved = localStorage.getItem(PREVIEW_GUARD_STORAGE_KEY);
    if (saved) {
      return JSON.parse(saved) as PreviewGuardInternalState;
    }
  } catch {
    // ignore
  }
  const saltBytes = new Uint8Array(16);
  const nonceBytes = new Uint8Array(12);
  const ctBytes = new Uint8Array(48);
  globalThis.crypto.getRandomValues(saltBytes);
  globalThis.crypto.getRandomValues(nonceBytes);
  globalThis.crypto.getRandomValues(ctBytes);
  const kdfSaltB64 = bytesToBase64(saltBytes);
  const deviceId = `dev_${randomHexBytes(16).slice(2)}`;
  const now = Math.floor(Date.now() / 1000);
  const baseEnvelope: EncryptedEnvelope = {
    format: "woov-keystore",
    version: 1,
    kdf: {
      algorithm: "argon2id",
      mCost: 65536,
      tCost: 3,
      pCost: 1,
      saltB64: kdfSaltB64,
    },
    cipher: "aes-256-gcm",
    nonceB64: bytesToBase64(nonceBytes),
    ciphertextB64: bytesToBase64(ctBytes),
    meta: {
      revision: 1,
      updatedAtUnix: now,
      lastDeviceId: deviceId,
      lastDeviceName: "WOOV Preview Desktop",
      vaultCount: 5,
      guardEnabled: false,
    },
  };
  return {
    deviceId,
    deviceName: "WOOV Preview Desktop",
    paired: false,
    needsHandover: false,
    needsResync: false,
    recoveryPending: false,
    revision: 1,
    updatedAtUnix: now,
    kdfSaltB64,
    activePairingSecretHex: null,
    pendingPairingSecretHex: null,
    pendingPairingDigestHex: null,
    pendingHandoverSecretHex: null,
    pendingHandoverDigestHex: null,
    pendingPatches: {},
    baseEnvelope,
  };
}

export function savePreviewGuardState(st: PreviewGuardInternalState): void {
  try {
    localStorage.setItem(PREVIEW_GUARD_STORAGE_KEY, JSON.stringify(st));
  } catch {
    // ignore
  }
}

export function previewGuardToStatus(
  st: PreviewGuardInternalState,
  store: Record<VaultVariant, PreviewVaultState[]>,
): GuardStatus {
  const all = [...(store["wots-c"] ?? []), ...(store["wots-plus"] ?? [])];
  const pendingBackupCount = all.filter(
    (v) => v.info.backupConfirmed === false && !v.info.burnRecord,
  ).length;
  const unsyncedBurnCount = all.filter(
    (v) => v.info.burnRecord && !v.info.burnRecord.burnSyncedToGuard,
  ).length;
  return {
    deviceId: st.deviceId,
    deviceName: st.deviceName,
    paired: st.paired,
    needsHandover: st.needsHandover,
    needsResync: st.needsResync,
    recoveryPending: Boolean(st.recoveryPending),
    revision: st.revision,
    updatedAtUnix: st.updatedAtUnix,
    pendingBackupCount,
    unsyncedBurnCount,
    totalVaultCount: all.length,
    latestVaultCreatedAtUnix: st.updatedAtUnix,
  };
}

export async function previewBeginPairing(
  st: PreviewGuardInternalState,
): Promise<{ nextState: PreviewGuardInternalState; session: GuardQrSession }> {
  const secretHex = randomHexBytes(32);
  const digestHex = await computeKeystoreDigestHex(st.baseEnvelope);
  const rev = Math.max(st.revision, 1);
  const uri = encodeGuardUri("pair", {
    v: GUARD_PROTOCOL_VERSION,
    deviceId: st.deviceId,
    deviceName: st.deviceName,
    pairingSecretHex: secretHex,
    rev,
    kdfSaltB64: st.kdfSaltB64,
    keystoreDigestHex: digestHex,
  });
  const nextState: PreviewGuardInternalState = {
    ...st,
    pendingPairingSecretHex: secretHex,
    pendingPairingDigestHex: digestHex,
    updatedAtUnix: Math.floor(Date.now() / 1000),
  };
  savePreviewGuardState(nextState);
  return {
    nextState,
    session: {
      action: "pair",
      uri,
      revision: rev,
      digestHex,
      inlineEnvelopeIncluded: false,
    },
  };
}

export async function previewConfirmPairing(
  st: PreviewGuardInternalState,
  code: string,
): Promise<PreviewGuardInternalState> {
  if (!st.pendingPairingSecretHex || !st.pendingPairingDigestHex) {
    throw new Error("No pending pairing session");
  }
  const ok = await verifyGuardCode6(
    st.pendingPairingSecretHex,
    "PAIR",
    st.deviceId,
    "pair",
    st.pendingPairingDigestHex,
    code,
  );
  if (!ok) throw new Error("Invalid 6-digit PAIR confirmation code");
  const next: PreviewGuardInternalState = {
    ...st,
    paired: true,
    needsHandover: false,
    needsResync: false,
    recoveryPending: false,
    activePairingSecretHex: st.pendingPairingSecretHex,
    pendingPairingSecretHex: null,
    pendingPairingDigestHex: null,
    revision: Math.max(st.revision, 1),
    updatedAtUnix: Math.floor(Date.now() / 1000),
  };
  savePreviewGuardState(next);
  return next;
}

export async function previewGetBackupQr(
  st: PreviewGuardInternalState,
  vault: VaultInfo,
): Promise<{ nextState: PreviewGuardInternalState; session: GuardQrSession }> {
  if (!st.paired || !st.activePairingSecretHex) throw new Error("Mobile Guard is not paired");
  const key = `${vault.variant}:${vault.index}`;
  let patch = st.pendingPatches[key];
  if (!patch) {
    const nonce = new Uint8Array(12);
    const cipher = new Uint8Array(81);
    globalThis.crypto.getRandomValues(nonce);
    globalThis.crypto.getRandomValues(cipher);
    const nonceB64 = bytesToBase64(nonce);
    const patchCipherB64 = bytesToBase64(cipher);
    const contentHashHex = await computePatchContentHashHex(
      vault.variant,
      vault.index,
      vault.lockArgsHex,
      nonceB64,
      patchCipherB64,
    );
    patch = {
      variant: vault.variant,
      index: vault.index,
      lockArgsHex: vault.lockArgsHex.toLowerCase(),
      createdAtUnix: Math.floor(Date.now() / 1000),
      nonceB64,
      patchCipherB64,
      contentHashHex,
    };
  }
  const basePayload: GuardBackupPayload = {
    v: GUARD_PROTOCOL_VERSION,
    deviceId: st.deviceId,
    rev: st.revision,
    variant: patch.variant,
    index: patch.index,
    lockArgsHex: patch.lockArgsHex,
    createdAtUnix: patch.createdAtUnix,
    nonceB64: patch.nonceB64,
    patchCipherB64: patch.patchCipherB64,
    contentHashHex: patch.contentHashHex,
  };
  const authTagHex = await computeQrAuthTagHex(
    st.activePairingSecretHex,
    buildBackupQrAuthMessage(basePayload),
  );
  const uri = encodeGuardUri("backup", { ...basePayload, authTagHex });
  const nextState: PreviewGuardInternalState = {
    ...st,
    pendingPatches: { ...st.pendingPatches, [key]: patch },
  };
  savePreviewGuardState(nextState);
  return {
    nextState,
    session: {
      action: "backup",
      uri,
      revision: st.revision,
      digestHex: patch.contentHashHex,
      inlineEnvelopeIncluded: false,
    },
  };
}

export async function previewVerifyBackupCode(
  st: PreviewGuardInternalState,
  vault: VaultInfo,
  code: string,
): Promise<PreviewGuardInternalState> {
  const key = `${vault.variant}:${vault.index}`;
  const patch = st.pendingPatches[key];
  if (!st.activePairingSecretHex || !patch) {
    throw new Error("No pending backup patch found for this vault");
  }
  const ok = await verifyGuardCode6(
    st.activePairingSecretHex,
    "BACKUP",
    st.deviceId,
    vault.lockArgsHex.toLowerCase(),
    patch.contentHashHex,
    code,
  );
  if (!ok) throw new Error("Invalid 6-digit BACKUP confirmation code");
  const nextPatches = { ...st.pendingPatches };
  delete nextPatches[key];
  const next: PreviewGuardInternalState = {
    ...st,
    pendingPatches: nextPatches,
    updatedAtUnix: Math.floor(Date.now() / 1000),
  };
  savePreviewGuardState(next);
  return next;
}

export async function previewBuildApproveQr(
  st: PreviewGuardInternalState,
  vault: VaultInfo,
  sighashDigestHex: string,
  sighashMode: SighashMode,
  destination: string,
  amountShannons: string,
  feeShannons: string,
): Promise<GuardQrSession> {
  if (!st.paired || !st.activePairingSecretHex) {
    throw new Error("Mobile Guard is not paired");
  }
  const basePayload: GuardApprovePayload = {
    v: GUARD_PROTOCOL_VERSION,
    deviceId: st.deviceId,
    rev: st.revision,
    variant: vault.variant,
    index: vault.index,
    lockArgsHex: vault.lockArgsHex.toLowerCase(),
    sighashDigestHex: sighashDigestHex.toLowerCase(),
    sighashMode,
    destination,
    amountShannons,
    feeShannons,
  };
  const authTagHex = await computeQrAuthTagHex(
    st.activePairingSecretHex,
    buildApproveQrAuthMessage(basePayload),
  );
  const uri = encodeGuardUri("approve", { ...basePayload, authTagHex });
  return {
    action: "approve",
    uri,
    revision: st.revision,
    digestHex: sighashDigestHex.toLowerCase(),
    inlineEnvelopeIncluded: false,
  };
}

export async function previewBuildBurnQr(
  st: PreviewGuardInternalState,
  vault: VaultInfo,
): Promise<GuardQrSession> {
  if (!st.paired || !st.activePairingSecretHex) {
    throw new Error("Mobile Guard is not paired");
  }
  if (!vault.burnRecord) throw new Error("Vault has no burn record");
  if (vault.burnRecord.lifecycle !== "confirmed_on_chain") {
    throw new Error("Cannot sync burn receipt before uncached chain confirmation (>= 6 confirmations)");
  }
  const tombNonce = new Uint8Array(12);
  const tombCipher = new Uint8Array(21);
  globalThis.crypto.getRandomValues(tombNonce);
  globalThis.crypto.getRandomValues(tombCipher);
  const tombstoneNonceB64 = bytesToBase64(tombNonce);
  const tombstoneCipherB64 = bytesToBase64(tombCipher);
  const basePayload: GuardBurnPayload = {
    v: GUARD_PROTOCOL_VERSION,
    deviceId: st.deviceId,
    rev: st.revision,
    variant: vault.variant,
    index: vault.index,
    lockArgsHex: vault.lockArgsHex.toLowerCase(),
    createdAtUnix: vault.burnRecord.signedAtUnix,
    tombstoneNonceB64,
    tombstoneCipherB64,
    burnRecord: {
      ...vault.burnRecord,
      preparedTxJson: null,
      burnSyncedToGuard: true,
      lifecycle: "confirmed_on_chain",
      broadcastCompleted: true,
    },
    confirmedOnChain: true,
  };
  const authTagHex = await computeQrAuthTagHex(
    st.activePairingSecretHex,
    buildBurnQrAuthMessage(basePayload),
  );
  const uri = encodeGuardUri("burn", { ...basePayload, authTagHex });
  return {
    action: "burn",
    uri,
    revision: st.revision,
    digestHex: vault.burnRecord.txHash.toLowerCase(),
    inlineEnvelopeIncluded: false,
  };
}

export async function previewBeginHandover(
  st: PreviewGuardInternalState,
): Promise<{ nextState: PreviewGuardInternalState; session: GuardQrSession }> {
  const secretHex = randomHexBytes(32);
  const digestHex = await computeKeystoreDigestHex(st.baseEnvelope);
  const uri = encodeGuardUri("handover", {
    v: GUARD_PROTOCOL_VERSION,
    newDeviceId: st.deviceId,
    newDeviceName: st.deviceName,
    newPairingSecretHex: secretHex,
    rev: st.revision,
    kdfSaltB64: st.kdfSaltB64,
    keystoreDigestHex: digestHex,
  });
  const nextState: PreviewGuardInternalState = {
    ...st,
    pendingHandoverSecretHex: secretHex,
    pendingHandoverDigestHex: digestHex,
    updatedAtUnix: Math.floor(Date.now() / 1000),
  };
  savePreviewGuardState(nextState);
  return {
    nextState,
    session: {
      action: "handover",
      uri,
      revision: st.revision,
      digestHex,
      inlineEnvelopeIncluded: false,
    },
  };
}

export async function previewConfirmHandover(
  st: PreviewGuardInternalState,
  code: string,
): Promise<PreviewGuardInternalState> {
  if (!st.pendingHandoverSecretHex || !st.pendingHandoverDigestHex) {
    throw new Error("No pending handover session");
  }
  const ok = await verifyGuardCode6(
    st.pendingHandoverSecretHex,
    "HANDOVER",
    st.deviceId,
    "handover",
    st.pendingHandoverDigestHex,
    code,
  );
  if (!ok) throw new Error("Invalid 6-digit HANDOVER confirmation code");
  const next: PreviewGuardInternalState = {
    ...st,
    paired: true,
    needsHandover: false,
    needsResync: false,
    recoveryPending: false,
    activePairingSecretHex: st.pendingHandoverSecretHex,
    pendingHandoverSecretHex: null,
    pendingHandoverDigestHex: null,
    revision: st.revision + 1,
    updatedAtUnix: Math.floor(Date.now() / 1000),
  };
  savePreviewGuardState(next);
  return next;
}
