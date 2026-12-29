"""Bind native file transfer and critical notices to the same guest storage policy."""

import struct
from typing import NamedTuple

from cx_guest.boot import BASE, branch


class SpaceCalls(NamedTuple):
    put: int
    node_info: int
    critical_notice: int

    def target(self, image: bytes | bytearray) -> int:
        # The three ARM BLs must all refer to the same free-bytes service.
        offset = self.put - BASE
        target = (
            self.put + 8 + 4 * int.from_bytes(image[offset : offset + 3], "little", signed=True)
        )
        if not BASE <= target < BASE + len(image) or any(
            struct.unpack_from("<I", image, pc - BASE)[0] != branch(pc, target, True) for pc in self
        ):
            raise ValueError("inconsistent guest storage services")
        return target

    def bind(self, image: bytearray, fn: int) -> None:
        for pc in self:
            struct.pack_into("<I", image, pc - BASE, branch(pc, fn, True))


def locate(image: bytes | bytearray) -> SpaceCalls:
    def preceding_call(*words: int, alt_load: bool = False) -> int:
        pattern = struct.pack(f"<{len(words)}I", *words)
        pos = image.find(pattern)
        if alt_load and pos == -1:
            pattern = pattern.replace(struct.pack("<I", 0xE59F8364), struct.pack("<I", 0xE59F8354))
            pos = image.find(pattern)
        if pos < 4 or pos % 4 or image.find(pattern, pos + 4) != -1:
            raise ValueError("unknown guest storage call layout")
        return BASE + pos - 4

    # The PUT length check immediately precedes getNodeInfo. Failure returns
    # native -1 before the temporary file is created and before any data ACK.
    put = preceding_call(
        0xE59F3014,
        0xE1500004,
        0x31A00003,
        0x23A00001,  # cmp bytes, length; lo=-1 hs=1
        0xE1A00800,
        0xE1A00840,
        0xE8BD8010,
        0x0000FFFF,
        0xE92D41F0,
        0xE59F8364,
        0xE24DDFC2,
        0xE5981000,
        0xE1A04000,
        0xE58D1304,
        alt_load=True,
    )
    # criticalnotices: free < 250 KiB -> native low-storage state 5.
    notice = preceding_call(0xE3500BFA, 0x33A00005, 0x23A00000, 0xE8BD8008)
    return SpaceCalls(put, put + 60, notice)
