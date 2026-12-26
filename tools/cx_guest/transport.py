"""Single-client model bus for phoeNirvana. No raw hardware access."""

import os
import struct
import subprocess
from collections import Counter
from pathlib import Path
from typing import BinaryIO, Protocol

PAGE = 2048
HEADER = struct.Struct("<8I")
MAGIC = 0x32534E50


class Device(Protocol):
    def read(self, lba: int, count: int) -> bytes: ...
    def write(self, lba: int, data: bytes) -> object: ...
    def sync(self) -> object: ...
    def status(self) -> object: ...


class Local:
    """Run the guest alone on a disposable logical image, without the PNST journal."""

    def __init__(self, image: BinaryIO) -> None:
        self.image = image

    def read(self, lba: int, count: int) -> bytes:
        self.image.seek(lba * PAGE)
        return self.image.read(count * PAGE)

    def write(self, lba: int, data: bytes) -> None:
        self.image.seek(lba * PAGE)
        if self.image.write(data) != len(data):
            raise OSError("short write")

    def sync(self) -> None:
        self.image.flush()
        os.fsync(self.image.fileno())

    def status(self) -> None:
        if self.image.closed:
            raise OSError("image closed")


def exchange(requests: BinaryIO, replies: BinaryIO, disk: Device, sectors: int) -> dict[str, int]:
    # This sequence belongs to the transport, not to the PNST journal. A
    # successful idempotent write need not advance that journal's generation.
    counts: Counter[str] = Counter()
    sequence = 0
    writes = 0
    while packet := requests.read(HEADER.size):
        magic, version, seq, op, start, count, size, reserved = HEADER.unpack(packet)
        if (magic, version, seq, reserved) != (MAGIC, 1, sequence + 1, 0) or op not in range(1, 5):
            raise ValueError("bad request header")
        if op <= 2:
            if not (1 <= count <= 4 and start + count <= sectors and size == PAGE * count):
                raise ValueError("bad extent")
        elif start or size or count:
            raise ValueError("unexpected payload")
        data = b""
        if op == 1:
            data = disk.read(start, count)
            if len(data) != size:
                raise OSError("short read")
        elif op == 2:
            payload = requests.read(size)
            if len(payload) != size:
                raise EOFError("incomplete write")
            disk.write(start, payload)
            writes += 1
        elif op == 3:
            disk.sync()
        else:
            disk.status()
        sequence = seq
        counts[("read", "write", "sync", "status")[op - 1]] += 1
        replies.write(HEADER.pack(MAGIC, 1, sequence, 0, len(data), writes, 0, 0) + data)
        replies.flush()
    return dict(counts)


def execute(cmd: list[str], out: Path, entry: int, disk: Device, sectors: int) -> dict[str, int]:
    rd, sender = os.pipe()
    receiver, wr = os.pipe()
    env = dict(
        os.environ,
        PN_SI2_RPC_PC=hex(entry),
        PN_SI2_RPC_READ_FD=str(rd),
        PN_SI2_RPC_WRITE_FD=str(wr),
    )
    env.pop("PN_SI2_EXPECT_GENERATION", None)
    with (
        os.fdopen(sender, "wb") as replies,
        os.fdopen(receiver, "rb") as requests,
        (out / "console.txt").open("wb") as log,
    ):
        try:
            proc = subprocess.Popen(
                cmd, pass_fds=(rd, wr), env=env, stdout=log, stderr=subprocess.STDOUT
            )
        finally:
            os.close(rd)
            os.close(wr)
        with proc:
            try:
                result = exchange(requests, replies, disk, sectors)
                if proc.wait(timeout=40):
                    raise RuntimeError(f"guest stopped, see {out}/console.txt")
            finally:
                if proc.poll() is None:
                    proc.kill()
        return result
