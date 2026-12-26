"""Keep 6.4 log requests in a timer HISR out of blocking task queues."""

import struct
from pathlib import Path

from cx_guest.boot import BASE, branch
from cx_guest.early import CURRENT, assemble

SOURCE = Path(__file__).resolve().parents[2] / "src/cx64_boot"
LOG_PAUSE = 0x100ADF70
LOG_REQUEST = 0x116C3000


def log_request(work: Path, out: Path) -> list[str]:
    """Adapt only the guest log driver's timeout argument in HISR context."""
    with (work / "entry.bin").open("rb") as f:
        f.seek(LOG_PAUSE - BASE)
        code = f.read(0xA0)
    for offset, word in (
        (0, 0xE92D40F0),  # saved registers
        (0x24, 0xE1A05001),  # saved timeout
        (0x50, branch(LOG_PAUSE + 0x50, 0x103A6A8C, True)),
        (0x84, branch(LOG_PAUSE + 0x84, 0x103A5710, True)),
        (0x98, 0xE58D5000),  # event timeout
        (0x9C, branch(LOG_PAUSE + 0x9C, 0x103A2784, True)),
    ):
        if code[offset : offset + 4] != struct.pack("<I", word):
            raise ValueError("unexpected guest log driver ABI")
    binary = assemble(
        out,
        SOURCE / "pn_cx_log_request.S",
        LOG_REQUEST,
        128,
        "pn_cx_log_request",
        f"pn_current_thread={CURRENT:#x}",
    )
    return [
        "--load",
        hex(LOG_REQUEST),
        str(binary),
        "--set32",
        hex(LOG_PAUSE),
        hex(branch(LOG_PAUSE, LOG_REQUEST)),
    ]
