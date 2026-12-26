#!/usr/bin/env python3
"""Independent reference calculator for SHA-256 CKB_TX_MESSAGE_ALL (RFC PR #446 Proposal).

Reads a JSON payload from stdin (or file path arg), independently parses
Molecule `WitnessArgs` table offsets for the first witness in the script group,
computes `SHA256(b"ckb-wots-msg----" || ...)` per `docs/spec.md` Section 3.3,
and asserts exact byte-for-byte equality with `expected_digest_hex`.
"""

import hashlib
import json
import struct
import sys

DOMAIN_TAG = b"ckb-wots-msg----"


def u32_le(n: int) -> bytes:
    return struct.pack("<I", n)


def parse_witness_args_type_slices(raw: bytes) -> tuple[bytes, bytes]:
    """Independently parses Molecule `WitnessArgs` table to extract raw BytesOpt
    slices for `input_type` and `output_type`, deliberately excluding `lock`."""
    if len(raw) < 4:
        raise ValueError("WitnessArgs shorter than 4 bytes")
    total_size = struct.unpack_from("<I", raw, 0)[0]
    if total_size != len(raw):
        raise ValueError(f"WitnessArgs size mismatch: header={total_size} actual={len(raw)}")
    if total_size == 4:
        return b"", b""

    if total_size < 16:
        raise ValueError("Non-empty WitnessArgs header shorter than 16 bytes")
    off_lock, off_in_type, off_out_type = struct.unpack_from("<III", raw, 4)
    if not (16 <= off_lock <= off_in_type <= off_out_type <= total_size):
        raise ValueError("Invalid WitnessArgs field offsets")

    input_type_slice = raw[off_in_type:off_out_type]
    output_type_slice = raw[off_out_type:total_size]
    return input_type_slice, output_type_slice


def compute_ckb_tx_message_all(payload: dict) -> bytes:
    h = hashlib.sha256()
    h.update(DOMAIN_TAG)

    # 1. tx_hash
    tx_hash = bytes.fromhex(payload["tx_hash_hex"])
    if len(tx_hash) != 32:
        raise ValueError("tx_hash must be 32 bytes")
    h.update(tx_hash)

    # 2. all input cells: CellOutput || len(CellData) || CellData
    for cell in payload["input_cells"]:
        cell_output = bytes.fromhex(cell["cell_output_hex"])
        cell_data = bytes.fromhex(cell["cell_data_hex"])
        h.update(cell_output)
        h.update(u32_le(len(cell_data)))
        h.update(cell_data)

    # 3. first witness of group: len(input_type) || input_type || len(output_type) || output_type
    first_witness_raw = bytes.fromhex(payload["first_witness_hex"])
    input_type, output_type = parse_witness_args_type_slices(first_witness_raw)
    h.update(u32_le(len(input_type)))
    h.update(input_type)
    h.update(u32_le(len(output_type)))
    h.update(output_type)

    # 4. remaining group witnesses
    for w_hex in payload["group_witnesses_hex"]:
        w = bytes.fromhex(w_hex)
        h.update(u32_le(len(w)))
        h.update(w)

    # 5. trailing witnesses beyond inputs.len()
    for w_hex in payload["trailing_witnesses_hex"]:
        w = bytes.fromhex(w_hex)
        h.update(u32_le(len(w)))
        h.update(w)

    return h.digest()


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] != "-":
        with open(sys.argv[1], "r", encoding="utf-8") as f:
            payload = json.load(f)
    else:
        payload = json.load(sys.stdin)

    digest = compute_ckb_tx_message_all(payload).hex()
    expected = payload["expected_digest_hex"]
    if digest != expected:
        sys.stderr.write(f"RFC 446 mismatch!\n  python: {digest}\n  rust:   {expected}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
