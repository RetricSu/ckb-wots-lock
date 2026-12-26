import { ccc } from "@ckb-ccc/core";

const MSG_DOMAIN_TAG = new TextEncoder().encode("ckb-wots-msg----");
const MSG_DOMAIN_PARTIAL = new TextEncoder().encode("ckb-wots-part---");

function u32Le(value: number): Uint8Array {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, value, true);
  return buf;
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, chunk) => acc + chunk.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable in this environment");
  }
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}

/**
 * Computes the SHA-256 `CKB_TX_MESSAGE_ALL` (RFC PR #446 Proposal) digest matching
 * `crates/wots-lock-common` (used by both `wots-plus-lock` and `wots-c-lock`) bit-for-bit.
 */
export async function computeCkbTxMessageAll(
  tx: ccc.Transaction,
  inputCells: ReadonlyArray<{ cellOutput: ccc.CellOutput; outputData: ccc.Hex }>,
  groupIndices: ReadonlyArray<number>,
): Promise<ccc.Hex> {
  if (groupIndices.length === 0) {
    throw new Error("groupIndices must be non-empty");
  }
  if (inputCells.length !== tx.inputs.length) {
    throw new Error(
      `inputCells count (${inputCells.length}) != tx.inputs count (${tx.inputs.length})`,
    );
  }

  const chunks: Uint8Array[] = [MSG_DOMAIN_TAG];

  // 1. Transaction hash
  chunks.push(ccc.bytesFrom(tx.hash()));

  // 2. All input cells: CellOutput || len(CellData) || CellData
  for (const cell of inputCells) {
    chunks.push(cell.cellOutput.toBytes());
    const dataBytes = ccc.bytesFrom(cell.outputData);
    chunks.push(u32Le(dataBytes.length));
    chunks.push(dataBytes);
  }

  // 3. First witness of current group: len(inputType) || inputType || len(outputType) || outputType
  const firstIdx = groupIndices[0];
  const firstRaw = tx.witnesses[firstIdx] ?? "0x";
  const firstWitness = ccc.WitnessArgs.fromBytes(firstRaw);
  const inputTypeSlice = ccc.mol.BytesOpt.encode(firstWitness.inputType);
  const outputTypeSlice = ccc.mol.BytesOpt.encode(firstWitness.outputType);

  chunks.push(u32Le(inputTypeSlice.length));
  chunks.push(inputTypeSlice);
  chunks.push(u32Le(outputTypeSlice.length));
  chunks.push(outputTypeSlice);

  // 4. Remaining witnesses in current script group
  for (let i = 1; i < groupIndices.length; i++) {
    const idx = groupIndices[i];
    if (idx < tx.witnesses.length) {
      const wBytes = ccc.bytesFrom(tx.witnesses[idx]);
      chunks.push(u32Le(wBytes.length));
      chunks.push(wBytes);
    }
  }

  // 5. Trailing witnesses beyond inputs.length
  for (let idx = tx.inputs.length; idx < tx.witnesses.length; idx++) {
    const wBytes = ccc.bytesFrom(tx.witnesses[idx]);
    chunks.push(u32Le(wBytes.length));
    chunks.push(wBytes);
  }

  const digest = await sha256(concatBytes(chunks));
  return ccc.hexFrom(digest);
}

/**
 * Computes the SHA-256 `PartialSingle` (`SIGHASH_SINGLE | ANYONECANPAY`) digest matching
 * `crates/wots-lock-common/src/lib.rs` bit-for-bit.
 */
export async function computeCkbTxPartialMessage(
  tx: ccc.Transaction,
  groupInputCells: ReadonlyArray<{ cellOutput: ccc.CellOutput; outputData: ccc.Hex }>,
  groupIndices: ReadonlyArray<number>,
): Promise<ccc.Hex> {
  if (groupIndices.length === 0 || groupInputCells.length !== groupIndices.length) {
    throw new Error("groupIndices and groupInputCells must match and be non-empty");
  }
  if (tx.outputs.length === 0) {
    throw new Error("Output[0] is required in PartialSingle mode");
  }

  const chunks: Uint8Array[] = [MSG_DOMAIN_PARTIAL];

  // 1. Group inputs: CellInput || CellOutput || len(CellData) || CellData
  for (let i = 0; i < groupIndices.length; i++) {
    const idx = groupIndices[i];
    const cell = groupInputCells[i];
    chunks.push(tx.inputs[idx].toBytes());
    chunks.push(cell.cellOutput.toBytes());
    const dataBytes = ccc.bytesFrom(cell.outputData);
    chunks.push(u32Le(dataBytes.length));
    chunks.push(dataBytes);
  }

  // 2. Target Output[0]: CellOutput || len(CellData) || CellData
  chunks.push(tx.outputs[0].toBytes());
  const out0Data = ccc.bytesFrom(tx.outputsData[0] ?? "0x");
  chunks.push(u32Le(out0Data.length));
  chunks.push(out0Data);

  // 3. First witness (`inputType` & `outputType` only) + remaining group witnesses
  const firstIdx = groupIndices[0];
  const firstRaw = tx.witnesses[firstIdx] ?? "0x";
  const firstWitness = ccc.WitnessArgs.fromBytes(firstRaw);
  const inputTypeSlice = ccc.mol.BytesOpt.encode(firstWitness.inputType);
  const outputTypeSlice = ccc.mol.BytesOpt.encode(firstWitness.outputType);
  chunks.push(u32Le(inputTypeSlice.length));
  chunks.push(inputTypeSlice);
  chunks.push(u32Le(outputTypeSlice.length));
  chunks.push(outputTypeSlice);

  for (let i = 1; i < groupIndices.length; i++) {
    const idx = groupIndices[i];
    if (idx < tx.witnesses.length) {
      const wBytes = ccc.bytesFrom(tx.witnesses[idx]);
      chunks.push(u32Le(wBytes.length));
      chunks.push(wBytes);
    }
  }

  const digest = await sha256(concatBytes(chunks));
  return ccc.hexFrom(digest);
}
