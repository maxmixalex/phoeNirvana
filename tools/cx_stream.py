"""Run one stock CX resident against a private model-only copy-on-write NAND.

Each method makes a synchronous call into ARM code. The guest 6.4 model can
use the returned sectors directly. No file-backed sector cache is used here.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
from pathlib import Path

from build_cx_resident import ARM, CODE, PAGE, ROOT, identity
from test_cx_resident import ENTRY, FIXTURE, PACKED, STOP, TABLE, make_mmu
from test_cx_stock import instance, instance_header, updated_image

STREAM = Path(__file__).resolve().parents[1] / "tests/model/cx_stream.c"


def prepare(cap: Path, work: Path, disk: Path, pair: str) -> tuple[int, str]:
    uuid, sectors = identity(disk)
    selection = instance(pair)
    selected = uuid + struct.pack("<4I", sectors, 22528 + 2048 * sectors, 1, 0)
    (work / "selection.h").write_text(
        instance_header(selection)
        + "static const unsigned char selected_disk[32]={"
        + ",".join(map(str, selected))
        + "};\n"
    )
    target = work / "test.elf"
    link = ROOT / "src/boot_storage"
    subprocess.run(
        [
            *ARM,
            "-DPNR_SELECT_DISK",
            f"-I{cap}",
            f"-I{work}",
            f"-I{link}",
            f"-I{FIXTURE}",
            "-include",
            cap / "selected.h",
            f"-Wl,-T,{FIXTURE / 'cx_resident.ld'},--just-symbols={cap / 'resident.elf'}",
            FIXTURE / "cx_resident.S",
            STREAM,
            link / "pn_cx_disk.c",
            "-o",
            target,
        ],
        check=True,
    )
    binary = work / "test.bin"
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", target, binary], check=True)
    if binary.stat().st_size > 0xF000:
        raise ValueError("test driver overlaps exchange marker")
    # The model intercepts our own mailbox marker. ARM returns through BX LR.
    with binary.open("r+b") as test:
        test.seek(0xF000)
        test.write(struct.pack("<I", 0xE12FFF1E))
    meta = json.loads((cap / "capsule.json").read_bytes())
    tables = make_mmu(meta["pages"], (cap / "pages.bin").stat().st_size)
    (work / "tables.bin").write_bytes(tables)
    launcher, filename = selection
    return sectors, launcher.rpartition("\\")[0] + "\\" + filename


class Resident:
    def __init__(self, harness: Path, cap: Path, flash: Path, disk: Path, work: Path, pair: str):
        self.work = Path(work)
        self.cap, self.flash = Path(cap), Path(flash)
        work = self.work
        work.mkdir(mode=0o700, parents=True)
        self.sectors, self.target = prepare(self.cap, work, Path(disk), pair)
        self.sequence = 0
        self.generation = 0
        self.closed = False
        self.finished = False
        command: list[str | Path] = [
            harness,
            "--model",
            "cx",
            "--cx-asic",
            "0x10000101",
            "--flash",
            self.flash,
            "--load",
            hex(PACKED),
            self.cap / "pages.bin",
            "--load",
            hex(TABLE),
            work / "tables.bin",
            "--load",
            hex(ENTRY),
            work / "test.bin",
            "--entry",
            hex(ENTRY),
            "--reg",
            "13",
            hex(CODE),
            "--reg",
            "14",
            hex(STOP),
            "--stop-pc",
            hex(STOP),
            "--stop-on-bad",
            "--stop-on-fault",
            "--max-instructions",
            "200000000000",
            "--max-guest-us",
            "2400000000",
            "--summary",
            work / "summary",
            "--dump",
            hex(ENTRY + 0x10000),
            "256",
            work / "result",
            "--dump",
            hex(PACKED),
            str((self.cap / "pages.bin").stat().st_size),
            work / "end.bin",
        ]
        self.conn, child = socket.socketpair()
        self.conn.settimeout(90)
        env = os.environ.copy()
        env.update(
            PN_CX_STREAM_FD=str(child.fileno()),
            PN_NAND_AUDIT=str(work / "audit"),
            PN_NAND_DELTA=str(work / "changes"),
        )
        with child, (work / "log").open("wb") as log:
            self.process = subprocess.Popen(
                command, env=env, pass_fds=(child.fileno(),), stdout=log, stderr=log
            )
        self._transact(0)

    def _receive(self, size: int) -> bytes:
        buf = bytearray()
        while len(buf) < size:
            block = self.conn.recv(size - len(buf))
            if not block:
                raise RuntimeError(f"CX transport ended at {self.sequence}, see {self.work}/log")
            buf.extend(block)
        return bytes(buf)

    def _transact(self, op: int, lba: int = 0, count: int = 0, data: bytes = b"") -> bytes:
        if self.closed:
            raise RuntimeError("resident closed")
        if op in (1, 2) and not (1 <= count <= 4 and 0 <= lba < lba + count <= self.sectors):
            raise ValueError("expected 1 to 4 sectors within selected disk")
        try:
            if op:
                self.sequence += 1
                self.conn.sendall(struct.pack("<4I", self.sequence, op, lba, count) + data)
            seq, rc, n, gen, fault, reply, block, capacity = struct.unpack(
                "<Ii6I", self._receive(32)
            )
            if (
                rc
                or fault
                or (seq, reply, block, capacity, n)
                != (self.sequence, op, lba, self.sectors, count if op == 1 else 0)
            ):
                raise RuntimeError(f"resident seq {seq} op {op} LBA {lba} rc {rc} fault {fault}")
            self.generation = gen
            return self._receive(n * 2048)
        except BaseException:
            self.abort()
            raise

    def read(self, lba: int, count: int) -> bytes:
        return self._transact(1, lba, count)

    def write(self, lba: int, data: bytes) -> int:
        if len(data) % 2048:
            raise ValueError("whole sectors only")
        self._transact(2, lba, len(data) // 2048, bytes(data))
        return self.generation

    def sync(self) -> int:
        self._transact(3)
        return self.generation

    def status(self) -> int:
        self._transact(4)
        return self.generation

    def shutdown(self) -> int:
        self._transact(5)
        self.closed = True
        self.conn.close()
        try:
            if self.process.wait(timeout=45):
                raise RuntimeError(f"CX model failed, see {self.work}/log")
        finally:
            self.abort()
        self._verify()
        self.finished = True
        return self.generation

    def abort(self) -> None:
        self.closed = True
        self.conn.close()
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def _verify(self) -> None:
        meta = json.loads((self.cap / "capsule.json").read_bytes())
        offsets = {row["va"]: row["offset"] for row in meta["pages"]}
        final = (self.work / "end.bin").read_bytes()
        summary = json.loads((self.work / "summary").read_bytes())

        def position(name: str) -> int:
            addr = meta["symbols"][name]
            return int(offsets[addr & -PAGE] + (addr & (PAGE - 1)))

        start = position("pnr_disk_path")
        release = struct.unpack_from("<2I", final, position("pnr_physical31_release_stats"))
        runtime = struct.unpack_from("<20I", final, position("pnr_stats"))
        physical = struct.unpack_from("<9I", final, position("pnr_physical31_stats"))
        if (
            summary["stop_reason"] != "stop-pc"
            or summary["pc"] != STOP
            or summary["ttbr"] != TABLE
            or summary["machine_resets"]
            or summary["unsupported_accesses"]
            or not summary["control"] & 1
            or struct.unpack_from("<I", (self.work / "result").read_bytes())[0] != 100
            or release != (1, 4)
            or any(runtime[:4])
            or runtime[4] != self.sequence + 1
            or physical[0] != 4
            or physical[1]
            or physical[6] != meta["outer_sectors"]
            or physical[8]
            or final[start : start + 128] != self.target.encode().ljust(128, b"\0")
        ):
            raise RuntimeError(f"unclean shutdown {runtime[:9]} {physical} {release}")
        self.stats = runtime
        self.physical = physical

    def updated_image(self) -> Path:
        if not self.finished:
            raise RuntimeError("cold image requires successful shutdown")
        target = self.work / "cold.img"
        if target.exists():
            raise FileExistsError(target)
        return Path(updated_image(self.work, self.flash))
