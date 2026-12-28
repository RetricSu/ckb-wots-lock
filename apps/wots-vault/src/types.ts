export type VaultVariant = "wots-c" | "wots-plus";
export type SighashMode = "all" | "partial";
export type TxOnChainStatus =
  | "pending"
  | "proposed"
  | "committed"
  | "rejected"
  | "unknown"
  | "dropped";

export type BurnLifecycle =
  | "signed_frozen"
  | "rpc_accepted_pending"
  | "confirmed_on_chain"
  | "guard_burn_archived";

export interface FrozenInputRef {
  txHash: string;
  index: number;
  capacityShannons: string;
  outputDataHex: string;
}

export interface BurnRecord {
  index: number;
  messageDigestHex: string;
  txHash: string;
  destination: string;
  cycles: number | null;
  witnessBytes: number;
  signedAtUnix: number;
  variant: VaultVariant;
  sighashMode: SighashMode;
  witnessLockHex: string | null;
  ctr: number | null;
  bumpCount: number;
  lastFeeShannons: number | null;
  partialInputs: FrozenInputRef[];
  partialOutputShannons: string | null;
  burnSyncedToGuard?: boolean;
  preparedTxJson?: string | null;
  /** Full signed transaction bytes persisted before RPC broadcast. */
  signedTxBytesHex?: string | null;
  /** Authoritative lifecycle state machine field. */
  lifecycle?: BurnLifecycle;
  lastObservedStatus?: string | null;
  confirmations?: number | null;
  confirmedAtUnix?: number | null;
  /** LEGACY mirror only — never use alone to decide BURN sync or cleanup. */
  broadcastCompleted?: boolean;
}

export interface KeystoreStatus {
  initialized: boolean;
  unlocked: boolean;
  keystorePath: string;
}

export interface ImportBackupResult {
  initialized: boolean;
  unlocked: boolean;
  keystorePath: string;
  mode: "restored" | "merged";
  addedCount: number;
  alreadyPresentCount: number;
  localOnlyUnburnedPreserved: number;
  burnAppliedCount: number;
  quarantinedCount: number;
  preImportBackupPath: string | null;
}

export interface LockedSweepIntent {
  network: string;
  scriptId?: string | null;
  destination: string;
  destinationIsPqVault: boolean;
  sighashMode: SighashMode;
  lockedInputs: FrozenInputRef[];
  totalInputShannons: string;
  outputShannons: string;
  feeShannons: number;
  feeRateShPerKb: number;
  quotedSponsorFeeShannons?: string | null;
  sizeInBlockBytes: number;
  unsignedTxBytesHex: string;
  txHash: string;
  messageDigestHex: string;
  lockedAtUnix: number;
}

export interface LockSweepIntentResult {
  lockedIntent: LockedSweepIntent;
  approveSession: import("./mobileGuardProtocol").GuardQrSession | null;
  wallet: WalletSnapshot;
}

export interface VaultInfo {
  index: number;
  variant: VaultVariant;
  lockArgsHex: string;
  pkRootHex: string;
  pubSeedHex: string;
  hasSecretKey: boolean;
  backupConfirmed?: boolean;
  guardBackupVerified?: boolean;
  localBackupExportedAt?: number | null;
  unbackedRiskAcknowledged?: boolean;
  addressUnlocked?: boolean;
  burnRecord: BurnRecord | null;
  lockedIntent?: LockedSweepIntent | null;
  chainUnverified?: boolean;
  restoredFromBackup?: boolean;
  chainVerifiedScriptIds?: string[];
  chainConfirmedScriptIds?: string[];
}

export interface VaultChainObservation {
  lockArgsHex: string;
  scriptId: string;
  chainChecked: boolean;
  liveCellCount: number;
  historyTxCount: number;
  spendTxCount: number;
  firstSpendTxHash: string | null;
}

export interface ChainSafetyReport {
  wipedOnChainLockArgs: string[];
  verifiedActiveCount: number;
  quarantinedCount: number;
}

export interface WalletSnapshot {
  vaults: VaultInfo[];
  activeSecretCount: number;
  burnedKeyCount: number;
}

export interface DeploymentConfig {
  network: string;
  variant?: VaultVariant;
  rpcUrl: string;
  explorerTxBaseUrl?: string | null;
  codeHash: string;
  hashType: "type" | "data" | "data1" | "data2";
  depTxHash: string;
  depIndex: number;
  depType: "code" | "depGroup";
}

export interface ChainInspection {
  messageDigestHex: string;
  messageDigits: number[];
  checksumDigits: number[];
  checksumValue: number;
  signSteps: number;
  recoverySteps: number;
  estSha256Calls: number;
  sigBytes: number;
  witnessLockBytes: number;
}

export interface WotsCInspection {
  messageDigestHex: string;
  digits: number[];
  ctr: number;
  constantSum: number;
  signSteps: number;
  recoverySteps: number;
  estSha256Calls: number;
  sigBytes: number;
  witnessLockBytes: number;
}

export interface DualChainInspection {
  v1: ChainInspection;
  v2: WotsCInspection;
}

export interface NodeFeePolicy {
  minFeeRateShPerKb: number;
  minRbfRateShPerKb: number;
  lowShPerKb: number;
  normalShPerKb: number;
  highShPerKb: number;
  source: string;
}

export interface PreparedSweepQuote {
  variant: VaultVariant;
  index: number;
  lockArgsHex: string;
  sighashMode: SighashMode;
  destination: string;
  destinationIsPqVault: boolean;
  totalInputShannons: string;
  outputShannons: string;
  feeShannons: number;
  feeRateShPerKb: number;
  sizeInBlockBytes: number;
  txHash: string;
  messageDigestHex: string;
  unsignedTxBytesHex: string;
  partialInputs: FrozenInputRef[];
  feePolicy: NodeFeePolicy;
  dualInspection: DualChainInspection;
}

export interface SignVaultResult {
  witnessLockHex: string;
  inspection: ChainInspection;
  dualInspection: DualChainInspection;
  burnRecord: BurnRecord;
  signedTxBytesHex?: string | null;
  cycles?: number | null;
}

export type VaultLifecycle = "UNUSED" | "FUNDED" | "BURNED";

export interface VaultChainStatus {
  lifecycle: VaultLifecycle;
  balanceShannons: bigint;
  liveCellCount: number;
  historyTxHashes: string[];
}
