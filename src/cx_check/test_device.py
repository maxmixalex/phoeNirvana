"""Run an assembled cxcheck.tns on an ARM926, supplying only Ndless file and UI calls."""

import argparse
import io
import struct
from pathlib import Path

import unicorn as uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

CODE = 0x20000000
STOP = CODE + 0xF000
ARG = 0x21000000
DIR = "/documents/CX lab/"
TMP = DIR + "pn-cx-test"
IO = TMP + "/probe.tns"


def run(body: bytes, disk: bytes, action: str) -> None:
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    vm.ctl_set_cpu_model(UC_CPU_ARM_926)
    vm.mem_map(CODE, 65536, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    vm.mem_write(CODE, body)
    vm.mem_map(ARG, 65536)
    vm.mem_write(ARG, struct.pack("<I", ARG + 64))
    vm.mem_write(ARG + 64, (DIR + "learn-2.tns\0").encode())
    vm.reg_write(UC_ARM_REG_SP, ARG + 0xF000)
    vm.reg_write(UC_ARM_REG_LR, STOP)
    vm.reg_write(UC_ARM_REG_R0, 1)
    vm.reg_write(UC_ARM_REG_R1, ARG)
    disk_path = DIR + "learn-2.pnsc.tns"
    files = {} if action == "absent" else {disk_path: disk}
    if action == "collision":
        files[IO] = b"owner"
    saved = files.copy()
    folder = False
    handle = ""
    stream = io.BytesIO()
    written = 0
    flushed = False
    dialogs = []

    def text(at):
        return bytes(vm.mem_read(at, 96)).split(b"\0")[0].decode()

    def syscall(m, n, _):
        nonlocal stream, handle, folder, written, flushed
        assert n == 2
        op = int.from_bytes(m.mem_read(m.reg_read(UC_ARM_REG_PC) - 4, 3), "little")
        a, b, c, d = (
            m.reg_read(i) for i in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        )
        result = 0
        if op == 0:
            assert not handle
            path, mode = text(a), text(b)
            assert path in (disk_path, IO)
            assert path != disk_path or mode == "rb"
            if mode == "rb" and path not in files:
                m.mem_write(ARG + 16, struct.pack("<I", 2))
            else:
                if mode == "wb":
                    assert folder and path == IO and path not in files
                elif path == IO:
                    assert flushed
                handle = path
                stream = io.BytesIO(files.get(path, b""))
                result = 1
        elif op == 1:
            assert handle and b == 1 and d == 1
            data = stream.read(c)
            if action == "bad-read" and handle == IO:
                data = bytes(len(data))
            m.mem_write(a, data)
            result = len(data)
        elif op == 2:
            assert handle == IO and b == 1 and d == 1 and folder
            result = stream.write(m.mem_read(a, c - (action == "full")))
            written += result
        elif op == 3:
            assert handle and a == 1
            if handle == IO:
                files[handle] = stream.getvalue()
            handle = ""
        elif op == 15:
            assert text(a) == TMP and not folder and not handle
            folder = action != "collision"
            result = 0 if folder else 0xFFFFFFFF
        elif op == 16:
            assert folder and text(a) == TMP and IO not in files
            folder = False
        elif op == 19:
            assert folder and not handle and text(a) == IO
            del files[IO]
        elif op == 33:
            assert handle == disk_path and a == 1
            stream.seek(b, c)
        elif op == 69:
            assert handle == IO and a == 1
            flushed = action != "flush"
            result = 0 if flushed else 1
        elif op == 89:
            assert handle == disk_path and a == 1
            result = stream.tell()
        elif op == 30:
            dialogs.append(bytes(m.mem_read(c, 192)).decode("utf-16-le", "replace").split("\0")[0])
        else:
            result = {0x200002: 1, 0x200009: 0, 0x20000C: 1, 14: 0, 61: ARG + 16}[op]
        m.reg_write(UC_ARM_REG_R0, result)

    vm.hook_add(uc.UC_HOOK_INTR, syscall)
    vm.emu_start(CODE, STOP, count=1000000)
    assert vm.reg_read(UC_ARM_REG_PC) == STOP
    assert len(dialogs) == 1 and not folder and not handle and files == saved
    rc = vm.reg_read(UC_ARM_REG_R0)
    if action in ("good", "absent"):
        assert not rc and written == 8192 and flushed
        prefix = f"{disk[47]} MiB" if action == "good" else "8 KiB"
        assert dialogs[0].startswith(prefix), dialogs
    else:
        assert rc and " OK." not in dialogs[0], dialogs
        if action in ("collision", "truncated", "wrong-family", "bad-tree"):
            assert written == 0
    print(action, dialogs[0])


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("program", type=Path)
    p.add_argument("disk", type=Path)
    args = p.parse_args()
    data = args.program.read_bytes()
    assert struct.unpack("<4s8I", data[:36]) == (
        b"Zehn",
        1,
        len(data),
        0,
        1,
        0,
        len(data),
        0,
        268,
    )
    disk = args.disk.read_bytes()
    for case in ("good", "absent", "collision", "full", "flush", "bad-read"):
        run(data[36:], disk, case)
    run(data[36:], disk[:-1], "truncated")
    run(data[36:], disk[:46] + b"\x01" + disk[47:], "wrong-family")
    # A valid master is insufficient if the root index is unreadable.
    offset = 22528 + 80
    meta = int.from_bytes(disk[offset : offset + 4], "little")
    root = 22528 + meta * 2048 + 8
    run(data[36:], disk[:root] + b"\xff" * 4 + disk[root + 4 :], "bad-tree")
