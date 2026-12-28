"""Run both About entry points with changing PNPI, including an alias-stack UI task."""

import struct
from pathlib import Path
from zlib import crc32

import unicorn as uc
from cx_guest.boot import BASE
from cx_guest.splash import lookup
from guest_about import (
    IDENTITY,
    MODEL_CALL,
    PANEL_POINTER,
    PNUI,
    PRODUCT_CALL,
    STATUS_ROWS,
    UI,
)
from unicorn import arm_const as arm


def _record(product: int, signature: int) -> bytes:
    cm = product in (0x11, 0x12)
    fields = struct.pack(
        "<14I",
        0x49504E50,
        0x00400001,
        2 if cm else 1,
        product,
        product << 4,
        0xFE018011 if cm else 0xFC018012,
        (32 if cm else 64) << 20,
        0x10000101,
        signature,
        0,
        1,
        2,
        2,
        4096,
    )
    crc = crc32(fields)
    return fields + struct.pack("<II", crc, (crc ^ 0xFFFFFFFF) | 1)


def check_identity(image: bytes, cx: bool, out: Path) -> None:
    """Use real UI formatting and the paired PNPI validator. Stub native widgets."""
    syms = lookup(out / ("about-noncas.elf" if cx else "about-cas.elf"))
    u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    u.mem_map(BASE, 32 << 20)
    u.mem_write(BASE, image)
    u.mem_map(0x18000000, 0x10000)
    finish, locale, dest = 0x11F00000, 0x11F01000, 0x18000080
    u.mem_write(locale, b"zh_CN\0")
    title = "关于 phoeNirvana"
    lang = 0x10061FFC if cx else 0x10061C3C
    provider = 0x1171300C
    panels: list[str] = []
    revision = 0x120A

    def put(address: int, value: int) -> None:
        u.mem_write(address, struct.pack("<I", value))

    def get(address: int) -> int:
        return int.from_bytes(u.mem_read(address, 4), "little")

    def text(address: int) -> str:
        return bytes(u.mem_read(address, 656)).decode("utf-16-le", "replace").split("\0")[0]

    # Exercise the callback selected by the actual registration literal.
    # Only the original serial producer is simulated here.
    original = 0x1003A500 if cx else 0x1003A610
    registered = get(0x1003A3C4 if cx else 0x1003A4D4)
    assert registered == syms["pn_guest_get_node_info"]
    node = bytearray(b"_" * 256)
    serial = b"0123456789ABCDEF"
    version = 0x0628004A
    node[0x41:0x52] = serial + b"\0"

    def identifier(prefix: int) -> bytes:
        body = f"{prefix:03X}".encode() + serial
        value = 0x37A52D19
        for byte in body:
            value ^= byte << 24
            for _ in range(8):
                value = ((value << 1) ^ (0x04C11DB7 if value >> 31 else 0)) & 0xFFFFFFFF
        return body + f"{value ^ 0xFFFFFFFF:08X}".encode() + b"\0"

    node[0x62:0x7E] = identifier(0)

    def native(cpu: uc.Uc, pc: int, size: int, data: object) -> None:
        a, b, c = (cpu.reg_read(arm.UC_ARM_REG_R0 + i) for i in range(3))
        result = 0
        if pc == provider:
            assert not cx and BASE <= a < 0x12000000 and BASE <= b < 0x12000000
            put(a, product)
            put(b, revision)
        elif pc == original:
            assert a == dest
            cpu.mem_write(a, bytes(node))
            result = 0x2468
        elif pc == UI["pn_native_product_id"][cx]:
            assert a == dest and b == 128
            cpu.mem_write(a, identifier(0))
            result = 27
        elif pc == UI["pn_native_version"][cx]:
            result = version
        elif pc == lang:
            result = locale
        elif pc == UI["png_create_message"][cx]:
            assert text(b) == title
            panels.append(text(c))
        elif pc == UI["png_orig_model"][cx]:
            result = locale
        cpu.reg_write(arm.UC_ARM_REG_R0, result)
        cpu.reg_write(arm.UC_ARM_REG_PC, cpu.reg_read(arm.UC_ARM_REG_LR))

    for target in (
        lang,
        original,
        provider,
        UI["pn_native_version"][cx],
        UI["pn_native_product_id"][cx],
        UI["png_gc"][cx],
        UI["png_create_message"][cx],
        UI["png_orig_model"][cx],
    ):
        u.hook_add(uc.UC_HOOK_CODE, native, begin=target, end=target)

    def call(pc: int, a: int = 0, b: int = 0, stop: int = finish) -> int:
        for register, value in (
            (arm.UC_ARM_REG_R0, a),
            (arm.UC_ARM_REG_R1, b),
            (arm.UC_ARM_REG_LR, stop),
            (arm.UC_ARM_REG_SP, 0x1800F000),
        ):
            u.reg_write(register, value)
        u.emu_start(pc, stop, count=50000)
        assert u.reg_read(arm.UC_ARM_REG_PC) == stop and u.reg_read(arm.UC_ARM_REG_SP) == 0x1800F000
        return int(u.reg_read(arm.UC_ARM_REG_R0))

    # Poison stale host labels. Offset 20 now carries the selected PNOS edition.
    page = PNUI[cx]
    edition = "Non-CAS" if cx else "CAS"  # 6.4 reference images in check_guest_parity
    for field in (16, 18, 22):
        u.mem_write(page + int.from_bytes(u.mem_read(page + field, 2), "little"), b"!\0\0\0")
    put(get(page + 8), 4)
    put(get(page + 12), 80 << 9)
    storage = 0x1153BF80
    u.mem_write(storage, struct.pack("<4I", 0, 80 << 20, 21 << 20, 94 << 20))
    if cx:
        put(IDENTITY[cx] - 4, ((~revision & 0xFFFF) << 16) | revision)
    cases = (
        [
            (0x10, 0x103B1860, "CX", "4.5.0.1180"),
            (0x0F, 0x102F11A0, "CX CAS", "3.1.0.392"),
            (0x0F, 0x103B1E60, "CX CAS", "4.5.0.1180"),
        ]
        if cx
        else [(0x11, 0x102DC6B0, "CM-C CAS", "3.1.0.392"), (0x12, 0x102DBF20, "CM-C", "3.1.0.392")]
    )
    model = MODEL_CALL[cx]
    for product, sig, name, release in cases:
        u.mem_write(IDENTITY[cx], _record(product, sig))
        assert call(syms["pn_guest_board"], dest, dest + 4) == 1
        assert (get(dest), get(dest + 4)) == (product, revision)
        usb = call(syms["pn_guest_usb_name"], product)
        assert u.mem_read(usb, 40).split(b"\0")[0].decode() == "TI-Nspire " + name.replace(
            "CM-C", "CM"
        )
        # Vary the native serial without changing any boot or runtime byte.
        for _ in range(2):
            serial = serial[::-1]
            node[0x41:0x51] = serial
            node[0x62:0x7E] = identifier(0)
            expected = node.copy()
            expected[0x30:0x34] = struct.pack("<I", revision)
            expected[0x40] = {0x10: 0x1F, 0x0F: 0x0F, 0x11: 0x10, 0x12: 0x20}[product]
            expected[0x62:0x7E] = identifier((product << 4) | (revision & 15))
            label = "TI-Nspire " + name.replace("CM-C", "CM")
            expected[0x97:0xD7] = label.encode().ljust(64, b"\0")
            assert call(registered, dest) == 0x2468 and u.mem_read(dest, 256) == expected
            site = PRODUCT_CALL[cx]
            assert call(site, dest, 128, site + 4) == 27
            assert u.mem_read(dest, 28) == expected[0x62:0x7E]
            node[0x41] ^= 1
            assert call(registered, dest) == 0x2468 and u.mem_read(dest, 256) == node
            node[0x41] ^= 1
        assert text(call(model, stop=model + 4)) == name.split()[0]
        call(get(PANEL_POINTER[cx]))
        values = ("TI-Nspire™ " + name, release, "64 MiB" if cx else "32 MiB", "80 MiB", "已启用")
        assert all(v in panels[-1] for v in values) and "!" not in panels[-1]
        assert panels[-1].splitlines()[2].endswith("6.4.0.74 " + edition)
        version = 0x072B0384
        call(get(PANEL_POINTER[cx]))
        assert panels[-1].splitlines()[2].endswith("7.4.3.900 " + edition)
        version = 0x0628004A
    if cx:
        put(IDENTITY[cx] - 4, revision)
        assert call(syms["pn_guest_board"], dest, dest + 4) == 0
        assert call(syms["pn_guest_identity"]) == IDENTITY[cx]
        assert call(registered, dest) == 0x2468 and u.mem_read(dest, 256) == node
        put(IDENTITY[cx] - 4, 0xFFFF0000)
        assert call(syms["pn_guest_board"], dest, dest + 4) == 1 and get(dest + 4) == 0
    put(IDENTITY[cx] + 56, 0)
    assert call(syms["pn_guest_identity"]) == 0
    assert call(registered, dest) == 0x2468 and u.mem_read(dest, 256) == node
    assert call(model, stop=model + 4) == locale
    call(get(PANEL_POINTER[cx]))
    assert panels[-1].count("—") == 3 and "80 MiB" in panels[-1]

    # Run the two branch sites on the original widget ABI. The native code
    # retains and eventually frees its own 128-unit buffers.
    site = image.index(STATUS_ROWS[4:36]) + BASE - 4
    row, sentinel = 0x18001200, b"\xaa" * 8

    def status(value: str, *, available: bool = False) -> str:
        code = site + (36 if available else 0)
        u.mem_write(row, (value + "\0").encode("utf-16-le").ljust(256, b"\xff") + sentinel)
        reg = arm.UC_ARM_REG_R4 if available else arm.UC_ARM_REG_R5
        u.reg_write(reg, row)
        assert call(code, 0x1BBB, stop=code + 4) == 0x1BBB
        assert u.reg_read(reg) == row and u.reg_read(arm.UC_ARM_REG_R1) == row
        assert u.mem_read(row + 256, len(sentinel)) == sentinel
        return text(row)

    assert status("80 MB") == "80 MB"
    assert status("8 MB", available=True) == "8 MB (宿主剩余 21 MiB)"
    u.mem_write(storage, struct.pack("<4I", 1, 105 << 18, 1 << 19, 94 << 20))
    for i in range(13):
        entry = page + 42 + i * 18
        lang_id = bytes(u.mem_read(entry, 6))
        u.mem_write(locale, lang_id)
        title = text(page + int.from_bytes(u.mem_read(entry + 10, 2), "little")).split(".")[0]
        call(get(PANEL_POINTER[cx]))
        rows = panels[-1].splitlines()
        assert len(rows) == 9 and "26.25 MiB" in rows[4] and "80 MiB" in rows[4]
        assert "94 MiB" in rows[5] and "0.50 MiB" in rows[5]
        assert "26.25 MiB" in status("80 MB") and "0.50 MiB" in status("8 MB", available=True)
        if lang_id.startswith(b"en"):
            assert (
                "Host OS" in rows[1]
                and "Host Disk Size" in rows[5]
                and "Original OS" not in rows[1]
            )
            assert rows[4].endswith("26.25 MiB (Sparse, 80 MiB Max)")
            assert rows[5].endswith("94 MiB (0.50 MiB free)")
            assert status("80 MB") == "80 MB (Sparse, 26.25 MiB Used)"
            assert status("8 MB", available=True) == "8 MB (Host: 0.50 MiB)"
        if lang_id.startswith(b"zh_CN"):
            assert "宿主系统" in rows[1] and "宿主磁盘容量" in rows[5]
            assert status("80 MB") == "80 MB (稀疏, 已用 26.25 MiB)"
    assert status("x" * 127) == "x" * 127
    put(storage + 8, 0)
    assert "0 MiB" in status("8 MB", available=True)
    put(storage + 12, 0)
    assert status("8 MB", available=True) == "8 MB"
