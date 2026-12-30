"""Replay first-generation host selection and PNPI handoff in the shipped ARM binaries.

Use synthetic board fields, Ndless service presence and read-only local files.
The regional CX-C and CX-C CAS names share the CX and CX CAS product classes.
This checks neither peripheral timings nor a complete stock-to-guest boot.
Run with a build_unified.sh output directory, including its ELF files.
"""

import argparse
import struct
from io import BytesIO
from pathlib import Path
from typing import NamedTuple

import unicorn as uc
from boot_package import OS, catalog_mode, unpack
from check_shared_build import symbols
from guest_about import IDENTITY
from phoeplatform.board import identify_word, inspect_board
from unicorn import arm_const as arm

BASE, CODE, STACK, STOP = 0x10000000, 0x11C00000, 0x11F00000, 0x11FF0000
UI, CATALOG, INFO, PATH = 0x11A00000, 0x11A07000, 0x11A02000, 0x11A03000
FIRST, SECOND, PNPI = 0x11A04000, 0x11A05000, 0x11A06000
ASIC = 0x10000101
# pn_disk_progress in the ARM launcher ABI, from cx through ram_mib.
HOST_FIELDS = UI + 492


class Host(NamedTuple):
    product: int
    signature: int
    label: str
    cas: bool

    @property
    def cx(self) -> bool:
        return self.product in (15, 16)


HOSTS = (
    Host(0x12, 0x102DBF20, "CM-C", False),
    Host(0x11, 0x102DC6B0, "CM-C CAS", True),
    Host(0x10, 0x103B1860, "CX", False),
    Host(0x0F, 0x103B1E60, "CX CAS", True),
)


class Machine:
    def __init__(self, elf: Path, address: int, image: bytes):
        cpu = self.cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
        cpu.mem_map(BASE, 32 << 20)
        cpu.mem_write(address, image)
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xD3)
        self.symbols = symbols(elf)
        self.bias = address if address == CODE else 0

    def read(self, address: int) -> int:
        return int.from_bytes(self.cpu.mem_read(address, 4), "little")

    def text(self, address: int) -> str:
        return bytes(self.cpu.mem_read(address, 128)).split(b"\0")[0].decode()

    def write(self, address: int, *words: int) -> None:
        self.cpu.mem_write(address, struct.pack(f"<{len(words)}I", *words))

    def call(self, name: str, *args: int) -> int:
        cpu = self.cpu
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
        for i, value in enumerate(args[:4]):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, value)
        if len(args) > 4:
            self.write(STACK, *args[4:])
        cpu.emu_start(self.bias + self.symbols[name][0], STOP, count=2000000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP, name
        return int(cpu.reg_read(arm.UC_ARM_REG_R0))


def files_and_services(m: Machine, files: Path) -> dict[int, BytesIO]:
    """Only model the I/O used by the two real catalog readers."""
    services = {
        CODE + m.symbols[i][0]: i
        for i in (
            "available",
            "hwtype",
            "pn_fopen",
            "pn_fclose",
            "pn_fseek",
            "pn_fread",
        )
    }
    contents = {
        "/phoe/" + str(p.relative_to(files)): p
        for folder in ("runtime", "os")
        for p in (files / folder).rglob("*.tns")
    }
    opened: dict[int, BytesIO] = {}

    def service(cpu: uc.Uc, pc: int, size: int, data: object) -> None:
        a, b, c, d = (cpu.reg_read(arm.UC_ARM_REG_R0 + i) for i in range(4))
        name = services[pc]
        result = 1
        if name == "pn_fopen":
            # Keep the stream for each release adapter independent.
            # Keep cursors independent and still catch unclosed streams.
            assert m.text(b) == "rb" and len(opened) < 2
            result = 2 if 1 in opened else 1
            path = contents[m.text(a)]
            with path.open("rb") as stream:
                opened[result] = BytesIO(
                    stream.read(OS.size) if path.name.endswith(".pnos.tns") else stream.read()
                )
        elif name == "pn_fclose":
            opened.pop(a).close()
            result = 0
        elif name == "pn_fseek":
            opened[a].seek(b, c)
            result = 0
        elif name == "pn_fread":
            buf = opened[d].read(b * c)
            cpu.mem_write(a, buf)
            result = len(buf) // b
        cpu.reg_write(arm.UC_ARM_REG_R0, result)
        cpu.reg_write(arm.UC_ARM_REG_PC, cpu.reg_read(arm.UC_ARM_REG_LR))

    for address in services:
        m.cpu.hook_add(uc.UC_HOOK_CODE, service, begin=address, end=address)
    return opened


def capture(m: Machine, host: Host, flags: int, revision: int) -> bytes:
    geometry = 0xFC018012 if host.cx else 0xFE018011
    raw = bytearray(4096)
    struct.pack_into("<I", raw, 0, 0x796EB03C)
    struct.pack_into("<HH", raw, 0x804, host.product, revision)
    struct.pack_into(
        "<III4H6I",
        raw,
        0x818,
        0x4C9E5F91,
        flags,
        0,
        320,
        240,
        16,
        1,
        0x320000,
        0x20000,
        0x2C0000,
        0x400000,
        0,
        geometry,
    )
    board = inspect_board(bytes(raw))
    stock = identify_word(host.signature)
    assert board.model == stock.model and board.revision == revision
    assert board.ram_mib == (64 if host.cx else 32)
    for page in (FIRST, SECOND):
        m.cpu.mem_write(page, bytes(raw))
    # Reject a mismatched stock edition and two inconsistent reads.
    other = next(h for h in HOSTS if h.cx == host.cx and h.cas != host.cas)
    fn = "pn_platform_identity_capture"
    assert not m.call(fn, PNPI, FIRST, SECOND, ASIC, other.signature, 0, 0)
    m.write(SECOND + 256, 1)
    assert not m.call(fn, PNPI, FIRST, SECOND, ASIC, host.signature, 0, 0)
    m.write(SECOND + 256, 0)
    assert m.call(fn, PNPI, FIRST, SECOND, ASIC, host.signature, 0, 0) == 1
    assert m.call("pn_platform_identity_valid", PNPI) == 1
    assert m.read(PNPI + 12) == host.product and m.read(PNPI + 32) == host.signature
    m.call("pn_describe_host", UI, host.signature, PNPI)
    assert m.text(m.read(HOST_FIELDS + 8)) == "TI-Nspire " + host.label
    assert m.text(m.read(HOST_FIELDS + 12)) == stock.version
    assert m.read(HOST_FIELDS + 16) == board.ram_mib
    return bytes(m.cpu.mem_read(PNPI, 64))


def identity(g: Machine, host: Host, record: bytes, revision: int) -> None:
    address = IDENTITY[host.cx]
    g.cpu.mem_write(address, record)
    if host.cx:
        g.write(address - 4, revision | ((~revision & 0xFFFF) << 16))
    else:

        def cm_service(cpu: uc.Uc, pc: int, size: int, data: object) -> None:
            g.write(cpu.reg_read(arm.UC_ARM_REG_R0), host.product)
            g.write(cpu.reg_read(arm.UC_ARM_REG_R1), revision)
            cpu.reg_write(arm.UC_ARM_REG_R0, 0)
            cpu.reg_write(arm.UC_ARM_REG_PC, cpu.reg_read(arm.UC_ARM_REG_LR))

        hook = g.cpu.hook_add(uc.UC_HOOK_CODE, cm_service, begin=0x1171300C, end=0x1171300C)
    assert g.call("pn_guest_board", INFO, INFO + 4) == 1
    assert (g.read(INFO), g.read(INFO + 4)) == (host.product, revision)
    name = g.text(g.call("pn_guest_usb_name", host.product))
    assert name == "TI-Nspire " + host.label.replace("CM-C", "CM")
    g.write(address + 56, g.read(address + 56) ^ 1)
    assert not g.call("pn_guest_identity")
    if not host.cx:
        g.cpu.hook_del(hook)


def check(build: Path) -> None:
    files = build / "files"
    code = (build / "launcher/launcher.bin").read_bytes()
    assert (files / "launcher.tns").read_bytes()[44:] == code
    m = Machine(build / "launcher/launcher.elf", CODE, code)
    m.cpu.mem_map(0x900A0000, 4096)
    m.write(0x900A0000, ASIC)
    opened = files_and_services(m, files)
    start, length = m.symbols["hosts"]
    hosts = {
        s: (family, product)
        for s, family, product, _, _ in struct.iter_unpack("<5I", code[start : start + length])
    }
    debug = catalog_mode((files / "runtime/guest.pnrt.tns").read_bytes())
    images = sorted((files / "os").glob("*.pnos.tns"))
    assert images
    templates = {h.product: h for h in HOSTS}
    assert {h.signature for h in HOSTS} <= hosts.keys()
    compiled = [templates[product]._replace(signature=s) for s, (_, product) in hosts.items()]
    guests: dict[tuple[int, Path], Machine] = {}
    # Stock firmware without an Ndless entry must never be advertised as a host.
    no_entry = (0x10386E70, 0x103873B0, 0x103A3100, 0x103A3690, 0x103B27D0, 0x103B2EF0)
    for signature in (0, 0x103B1861, 0xFFFFFFFF, *no_entry):
        m.write(BASE + 32, signature)
        assert not m.call("pnnest_launcher_rel") and not m.call("pn_cx_host", signature)
    for h in compiled:
        m.write(BASE + 32, h.signature)
        rel = m.call("pnnest_launcher_rel")
        assert rel and m.read(rel) == (0x103B1860 if h.cx else 0x102DC6B0)
        assert m.read(rel + 4) == (64 if h.cx else 32) << 20
        cx = m.call("pn_cx_host", h.signature)
        family, product = hosts[h.signature]
        assert (cx, family, product) == (int(h.cx), 1 if h.cx else 2, h.product)
        m.write(HOST_FIELDS, cx, product)
        records = [
            (capture(m, h, flags, rev), rev)
            for rev, flags in enumerate((5, 0x85, 0x185) if h.cx else (5,), 1)
        ]
        m.cpu.mem_write(PATH, b"/phoe/os\0")
        assert m.call("pn_catalog_read", CATALOG, PATH, UI) == 1
        assert not opened
        visible = 0
        for file in images:
            with file.open("rb") as f:
                key = OS.unpack(f.read(OS.size))[1]
            edition = key >> 24
            assert edition in (0x1D, 0x1E, 0x1F)
            cas = edition == 0x1E
            expected = cas == h.cas or (debug and h.product == 0x10 and cas)
            m.cpu.mem_write(PATH, b"/phoe/os/" + file.name.encode() + b"\0")
            for fn, args in (
                ("pn_catalog_probe", (CATALOG, PATH, INFO)),
                ("pn_os_probe", (PATH, UI, INFO)),
            ):
                assert m.call(fn, *args) == expected, (fn, h, file)
                if expected:
                    assert m.read(INFO) == key and m.text(INFO + 20).endswith(
                        " Exact" if edition == 0x1F else " CAS" if cas else " Non-CAS"
                    )
            if not expected:
                continue
            visible += 1
            # The ELF follows the host memory layout, including cross-edition debug builds.
            if (family, file) not in guests:
                guests[family, file] = Machine(
                    build / ("about-noncas.elf" if cx else "about-cas.elf"),
                    BASE,
                    unpack(files, Path(file.name), family=family),
                )
            guest = guests[family, file]
            for record, rev in records:
                identity(guest, h, record, rev)
        assert visible and not opened
        print(
            f"{h.label} {identify_word(h.signature).version}: {len(records)} board fixtures, {visible}/{len(images)} PNOS accepted, PNPI OK"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    check(parser.parse_args().build)
