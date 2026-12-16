export interface BurnRecord {
  index: number;
  messageDigestHex: string;
  txHash: string;
  destination: string;
  cycles: number | null;
  witnessBytes: number;
  signedAtUnix: number;
}

export interface VaultInfo {
  index: number;
  lockArgsHex: string;
  pkRootHex: string;
  pubSeedHex: string;
  burnRecord: BurnRecord | null;
}

export interface WalletSnapshot {
  masterSeedHex: string;
  vaults: VaultInfo[];
}

export interface DeploymentConfig {
  network: string;
  rpcUrl: string;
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

export interface SignVaultResult {
  witnessLockHex: string;
  inspection: ChainInspection;
  burnRecord: BurnRecord;
}

export type VaultLifecycle = "UNUSED" | "FUNDED" | "BURNED";

export interface VaultChainStatus {
  lifecycle: VaultLifecycle;
  balanceShannons: bigint;
  liveCellCount: number;
  historyTxHashes: string[];
}
