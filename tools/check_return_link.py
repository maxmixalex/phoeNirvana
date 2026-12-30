"""Exercise the shipped ARM return entries with a simulated OS service boundary."""

import argparse
import json
import struct
from pathlib import Path

import unicorn as un
from boot_package import unpack
from return_link import BASE, CM, CX, Slot, resolve
from unicorn import arm_const as reg


def arm_session(
    image: bytes, slot: Slot, abi: dict[str, int], busy: int = -1
) -> tuple[un.Uc, dict[int, str], list[str]]:
    u = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    u.ctl_set_cpu_model(reg.UC_CPU_ARM_926)
    u.mem_map(BASE, 32 << 20)
    u.mem_write(BASE, image)
    task = 0x11B00000

    def put(addr: int, *values: int) -> None:
        u.mem_write(addr, struct.pack(f"<{len(values)}I", *values))

    def word(addr: int) -> int:
        return int(struct.unpack("<I", u.mem_read(addr, 4))[0])

    put(abi["PNGL_CURRENT"], task)
    put(abi["PNGL_EXECUTE"], task)
    put(abi["PNGL_LOG_CLOSED"], 1)
    put(abi["PNGL_LOG_EVENTS"], 0)
    put(abi["PNGL_LOGGER_STATE"], 7)
    put(slot.closes, 0, 0)
    put(abi["PNGL_DRIVE"], 0)
    put(0x1153CFF0 if slot == CX else 0x114FB63C, 0, 0)
    sem = abi["PNGL_VFS"]
    for i in range(8):
        put(sem + 40 * i + 12, 0x53454D41, 0, 0, int(i != busy), 0, 0, 0)
    # Real A: row, its native driver, and all device close variants. Optional
    # ZIP volumes are absent, so no live document is used as a test fixture.
    mounts = abi["PNGL_MOUNT"]
    devs = abi["PNGL_DEVICES"]
    u.mem_write(mounts, bytes(800))
    driver, obj, hook = 0x11A00000, 0x11A01000, 0x11A02000
    put(mounts, abi["PNGL_A_OPS"], driver, devs, 1, 1, 0)
    put(abi["PNGL_A_OPS"] + 8, hook)
    put(driver + 12, 1)
    put(devs + 28, 1)
    put(abi["PNGL_USERS"] + 8, 0)
    handlers = {
        slot.pause: "pause",
        slot.acquire: "acquire",
        slot.drop: "drop",
        slot.sync: "sync",
        0x116D4000 if slot == CX else 0x11703938: "nest",
        hook: "unmount",
    }
    for k in (
        "PNGUI_CURRENT_DOCUMENT",
        "PNGL_MOUNT_LOOKUP",
        "PNGL_DEVICE_FIND",
        "PNGL_DEVICE_CLOSE",
        "PNGL_DEVICE_OBJECT",
        "PNGL_DEVICE_REMOVE",
        "PNGL_SET_EVENTS",
        "PNGL_SEM_TAKE",
        "PNGL_SEM_RELEASE",
        "PNGL_USERS_GET",
        "PNG_DMC_DEALLOCATE_MEMORY",
    ):
        handlers[abi[k]] = k
    events: list[str] = []

    def native(cpu: un.Uc, pc: int, size: int, _: object) -> None:
        fn = handlers.get(pc)
        if fn is None:
            return
        events.append(fn)
        a = cpu.reg_read(reg.UC_ARM_REG_R0)
        b = cpu.reg_read(reg.UC_ARM_REG_R1)
        result = 0
        if fn == "pause":
            put(a, 2, task)
        elif fn == "acquire":
            put(a, 1)
        elif fn == "drop":
            put(a, 0)
        elif fn == "PNGL_MOUNT_LOOKUP":
            if a == 0 and word(mounts + 12):
                result = mounts
        elif fn == "PNGL_SEM_TAKE":
            assert a in range(sem, sem + 320, 40) and b == 0 and word(a + 24) == 1
            put(a + 24, 0)
        elif fn == "PNGL_SEM_RELEASE":
            assert word(a + 24) == 0
            put(a + 24, 1)
        elif fn == "PNGL_USERS_GET":
            put(b, abi["PNGL_USERS"])
        elif fn == "PNGL_DEVICE_FIND":
            name = bytes(cpu.mem_read(a, 8)).split(b"\0")[0]
            close = {
                b"pnlog": abi["PNGL_DEVICE_LOG_CLOSE"],
                b"pnraw": 0x1153C500 if slot == CX else 0x114F9F90,
                b"dfa00": abi["PNGL_DEVICE_DFA_CLOSE"],
                b"dfa": abi["PNGL_DEVICE_DFA_CLOSE"],
                b"fx000": slot.fx,
                b"fx0": slot.fx,
            }
            dev = devs + (0 if name == b"fx000" else 44)
            put(dev + 4, close.get(name, abi["PNGL_DEVICE_ARCHIVE_CLOSE"]))
            put(dev + 24, 1)
            put(b, dev)
        elif fn == "PNGL_DEVICE_OBJECT":
            put(b, obj)
            put(obj, 1)
        elif fn == "PNGL_DEVICE_REMOVE":
            put(a + 24, 0)
        cpu.reg_write(reg.UC_ARM_REG_R0, result)
        cpu.reg_write(reg.UC_ARM_REG_PC, cpu.reg_read(reg.UC_ARM_REG_LR))

    u.hook_add(un.UC_HOOK_CODE, native)
    u.reg_write(reg.UC_ARM_REG_CPSR, 0x13)
    return u, handlers, events


def check(image: bytes, slot: Slot, abi: dict[str, int], busy: int = -1) -> tuple[int, int]:
    u, _, events = arm_session(image, slot, abi, busy)
    receipt, stop = 0x11C00000, 0x11D00000

    def word(addr: int) -> int:
        return int(struct.unpack("<I", u.mem_read(addr, 4))[0])

    for entry in slot.gates:
        u.reg_write(reg.UC_ARM_REG_SP, 0x11F00000)
        u.reg_write(reg.UC_ARM_REG_LR, stop)
        u.reg_write(reg.UC_ARM_REG_R0, receipt)
        u.emu_start(entry, stop, count=50000)
        assert u.reg_read(reg.UC_ARM_REG_PC) == stop
        rc = int(u.reg_read(reg.UC_ARM_REG_R0))
        if rc:
            assert not events.count("unmount")
            return rc, word(receipt + 4)
    assert events.count("sync") == 2 and events.count("unmount") == 1
    assert word(receipt + 12) == 1 and word(receipt + 16) == 1019
    return 0, word(receipt + 4)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("files", type=Path)
    cli.add_argument("exports", type=Path)
    args = cli.parse_args()
    for path in sorted((args.files / "os").glob("*.pnos.tns")):
        stem = path.name.removesuffix(".pnos.tns")
        symbols = json.loads((args.exports / (stem + ".json")).read_bytes())["symbols"]
        abi = resolve({int(k): int(v) for k, v in symbols.items()})
        for family, layout in enumerate((CX, CM), 1):
            image = unpack(args.files, Path(path.name), family=family)
            assert check(image, layout, abi) == (0, 6)
            for busy in range(8):
                assert check(image, layout, abi, busy) == (0xFFFFE957, 0x80000004)
            print(stem, layout.name, "idle and 8 busy cases passed")
