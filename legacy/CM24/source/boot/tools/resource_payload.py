#!/usr/bin/env python3
"""Pack the exact official 6.4 resource as a PNRS ordinary-document envelope.

PNRS v1 keeps the first 1024 bytes free of TI OS signatures. The unchanged
resource begins at byte 1024; the launcher must verify it before publishing it.
This module only handles host files, never an OS-install or device operation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct

MAGIC = b"PNRS\r\n\x1a\n"
VERSION = 1
HEADER_BYTES = 1024
RAW_BYTES = 14_544_630
RAW_SHA256 = "7a7fea033432820d204d0daeec73fdbf64dfaed9e1d56bf55d47381e0d0d39a0"
FIELDS = struct.Struct("<8sIIII32s")
DOCUMENT_NAME = "resource.pnrs.tns"


def _raw_valid(raw: bytes) -> None:
    if len(raw) != RAW_BYTES:
        raise ValueError("official resource length mismatch")
    if hashlib.sha256(raw).hexdigest() != RAW_SHA256:
        raise ValueError("official resource SHA256 mismatch")


def pack_resource(raw: bytes) -> bytes:
    """Accept only the pinned official resource, with no caller hash override."""
    _raw_valid(raw)
    header = FIELDS.pack(MAGIC, VERSION, HEADER_BYTES, RAW_BYTES, 0,
                         bytes.fromhex(RAW_SHA256))
    return header + bytes(HEADER_BYTES - len(header)) + raw


def inspect_resource(blob: bytes) -> dict:
    """Validate the complete header, exact total length and complete payload."""
    if len(blob) < HEADER_BYTES:
        raise ValueError("truncated PNRS header")
    magic, version, header_bytes, raw_bytes, flags, digest = FIELDS.unpack_from(blob)
    if magic != MAGIC or version != VERSION or header_bytes != HEADER_BYTES:
        raise ValueError("unsupported PNRS header")
    if flags or any(blob[FIELDS.size:HEADER_BYTES]):
        raise ValueError("nonzero PNRS flags or reserved bytes")
    if raw_bytes != RAW_BYTES or digest.hex() != RAW_SHA256:
        raise ValueError("PNRS does not identify the pinned official resource")
    if len(blob) != HEADER_BYTES + raw_bytes:
        raise ValueError("PNRS length mismatch: truncated or trailing data")
    _raw_valid(blob[HEADER_BYTES:])
    return {
        "schema": "phoe-resource-envelope-v1", "magic_hex": MAGIC.hex(),
        "version": VERSION, "header_bytes": HEADER_BYTES,
        "payload_offset": HEADER_BYTES, "payload_bytes": RAW_BYTES,
        "payload_sha256": RAW_SHA256, "flags": 0,
        "reserved_bytes_zero": True, "container_bytes": len(blob),
        "container_sha256": hashlib.sha256(blob).hexdigest(),
        "document_filename": DOCUMENT_NAME,
        "physical_transfer_verified": False,
    }


def unpack_resource(blob: bytes) -> bytes:
    inspect_resource(blob)
    return blob[HEADER_BYTES:]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["pack", "unpack", "verify"])
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.operation != "verify" and not args.output:
        parser.error("--output is required")
    if args.operation == "verify" and args.output:
        parser.error("verify does not write an output")
    try:
        data = args.input.read_bytes()
        blob = pack_resource(data) if args.operation == "pack" else data
        report = inspect_resource(blob)
        result = unpack_resource(blob) if args.operation == "unpack" else blob
        if args.output:
            if args.output.resolve() == args.input.resolve():
                raise ValueError("output must not replace the input")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("xb") as output:
                output.write(result)
        print(json.dumps(report, indent=2))
        return 0
    except (OSError, ValueError, struct.error) as error:
        parser.exit(1, f"resource container rejected: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
