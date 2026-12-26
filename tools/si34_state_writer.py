# SPDX-License-Identifier: MIT
"""Supply a same-format, bounded-scratch string encoder for both ScriptApp resources.

The original document API, scripts, state reader, second legacy text resource,
VM, error handling and native code all remain unchanged. This only operates
on a private offline build image; the input image is always read-only.
"""

import hashlib
import re
from pathlib import Path

WRITER = Path(__file__).resolve().parents[1] / "src/save_service/state_writer.lua"
OFFSET = 0xB3C954
LENGTH = 887
ORIGINAL = "3c65433540b568605591ec244cd6956af809828821481bf78ecc3445d97928b7"


def writer_source(source: bytes) -> bytes:
    """Pack our single-line literals and whole-line comments for this slot."""
    if not source.isascii() or b"\0" in source:
        raise ValueError("invalid ScriptApp source")
    body = b" ".join(
        line
        for line in map(bytes.strip, source.splitlines())
        if line and not line.startswith(b"--")
    )

    def space(match: re.Match[bytes]) -> bytes:
        if not match[0].isspace():
            return match[0]  # preserve literal bytes verbatim
        pair = body[match.start() - 1 : match.start()] + body[match.end() : match.end() + 1]
        return b" " if pair.isalnum() or pair in (b"--", b"..") else b""

    packed = re.sub(rb"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\s+", space, body)
    if not 0 < len(packed) <= LENGTH:
        raise ValueError("invalid ScriptApp capacity")
    return packed


def pack_state_slot(slot: bytes) -> tuple[bytes, bytes]:
    """Both 6.4 editions contain the same writer and terminating NUL."""
    if (
        len(slot) != LENGTH + 1
        or slot[-1] != 0
        or hashlib.sha256(slot[:-1]).hexdigest() != ORIGINAL
    ):
        raise ValueError("6.4 ScriptApp writer resource differs")
    source = WRITER.read_bytes()
    # Keep the original length and terminator for either length-based or
    # C-string consumers. No bytes of the next string are touched.
    return source, writer_source(source).ljust(LENGTH, b" ")


def apply_state_writer(image: bytearray, original: bytes) -> dict[str, str | int]:
    if not isinstance(image, bytearray):
        raise TypeError("mutable build image required")
    end = OFFSET + LENGTH
    if image[OFFSET : end + 1] != original[OFFSET : end + 1]:
        raise ValueError("CM24 ScriptApp writer resource differs")
    source, replacement = pack_state_slot(original[OFFSET : end + 1])
    image[OFFSET:end] = replacement
    return {
        "schema": "si34-cm24-scriptapp-state/1",
        "id": "cm24-scriptapp-linear-state-v3",
        "address": 0x10000000 + OFFSET,
        "bytes": LENGTH,
        "before_sha256": ORIGINAL,
        "source_sha256": hashlib.sha256(source).hexdigest(),
        "after_sha256": hashlib.sha256(replacement).hexdigest(),
    }
