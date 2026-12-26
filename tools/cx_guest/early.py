"""Build first-generation CX guest device providers and a RAM-only model entry."""

import struct
import subprocess
from pathlib import Path

from cx_guest.boot import BASE, branch, command

SOURCE = Path(__file__).resolve().parents[2] / "src/cx64_boot"
CLOCK = 0x10000AB0
DIVIDE = 0x104F70D8
TRANSFER = 0x10040164
CALLBACK_TABLE = 0x11366E30
ENTRY = 0x13FE0000
I2C = 0x1153EE00
SLOT = 0x1153F240
RTC_READ = 0x100174C8
RTC_DRIVER = 0x1153F300
CURRENT = 0x11430858
GPIO_DISPATCH = 0x10008CD4
SLOT_READS = (0x105BC21C, 0x105BC538, 0x105BC5DC, 0x105BC6B4)
# These are 6.4.0.74 non-CAS guest ABI locations, independent of the stock OS.
CLOCKS = (
    (0x10002284, 0x10001DE0),  # APB
    (0x100022B0, 0x10001DE0),
    (0x100022CC, 0x10001DE8),  # AHB
    (0x100022FC, 0x10001DE8),
    (0x10002318, 0x10001DF0),  # CPU
    (0x10002348, 0x10001DF0),
)


def assemble(out: Path, src: Path, address: int, size: int, entry: str, symbols: str = "") -> Path:
    elf = out / (src.stem + ".elf")
    binary = elf.with_suffix(".bin")
    flags = f"-Wl,-Ttext={address:#x},--entry={entry},--build-id=none"
    if symbols:
        flags += ",--defsym=" + symbols
    subprocess.run(
        ["arm-none-eabi-gcc", "-nostdlib", "-marm", "-mcpu=arm926ej-s", flags, src, "-o", elf],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-j.text", "-O", "binary", elf, binary], check=True)
    if not 0 < binary.stat().st_size <= size:
        raise ValueError(f"{src.name} exceeds its allocation")
    return binary


def i2c(early: bytes, out: Path) -> list[str]:
    """Use the first-generation pin mux and clock only for hardware I2C."""
    if struct.unpack_from("<I", early, 0x1000A1AC - BASE)[0] != 0xE1C466BC:
        raise ValueError("I2C start no longer follows IC_ENABLE=0")
    # Both direct stop and request 1002 must report the native timeout.
    sites = {
        0x1000A224: (0xE59F3030, branch(0x1000A224, I2C + 0x80)),
        0x1000A858: (0xE8BD4010, branch(0x1000A858, 0x1000A224, True)),
        0x1000A85C: (branch(0x1000A85C, 0x1000A224), branch(0x1000A85C, 0x1000A768)),
    }
    # Hardware length is one byte. A request spanning all 256 registers
    # wraps to zero and must report a transfer failure, not silent success.
    for pc, target, fail in (
        (0x1000A33C, 0x1000A3B0, 0x1000A2FC),
        (0x1000A474, 0x1000A4CC, 0x1000A434),
    ):
        sites[pc] = (branch(pc, target) & 0x0FFFFFFF, branch(pc, fail) & 0x0FFFFFFF)
    for old, offset, calls in (
        (0x10001FC8, 0, (0x1000A134, 0x1000A158)),
        (0x10001FC8, 0x20, (0x1000A1B0,)),
        (
            0x10002558,
            0x60,
            (0x1000A1A0, 0x1000A2EC, 0x1000A424, 0x1000A508, 0x1000A56C, 0x1000A638),
        ),
        (0x1000A2B0, 0xC0, (0x1000A3F8,)),
    ):
        for pc in calls:
            sites[pc] = (branch(pc, old, True), branch(pc, I2C + offset, True))
    board = assemble(out, SOURCE / "pn_cx_i2c.S", I2C, 512, "pn_cx_i2c_mux")
    args = ["--load", hex(I2C), str(board)]
    for pc, (expected, word) in sites.items():
        if struct.unpack_from("<I", early, pc - BASE)[0] != expected:
            raise ValueError(f"unexpected I2C service at {pc:#x}")
        args += ["--set32", hex(pc), hex(word)]
    return args


def providers(work: Path, out: Path) -> list[str]:
    """Bind the CX memory, clock and optional accessory clients."""
    with (work / "entry.bin").open("rb") as f:
        early = f.read(0x4040C)
        for pc in SLOT_READS:
            f.seek(pc - BASE - 4)
            if f.read(8) != struct.pack("<II", 0xE3A00005, branch(pc, 0x10008F04, True)):
                raise ValueError(f"unexpected WLAN slot query at {pc:#x}")
    points = {
        0x10008F38: branch(0x10008F38, GPIO_DISPATCH, True),
        0x10008F50: 1007,
        RTC_READ: 0xE92D4010,
        RTC_READ + 12: branch(RTC_READ + 12, 0x103A6A8C, True),
        RTC_READ + 0x24: branch(RTC_READ + 0x24, 0x103A6944, True),
        RTC_READ + 0x34: 0x90090000,
        CLOCK: 0xE92D40F8,
        CLOCK + 0x28: branch(CLOCK + 0x28, DIVIDE, True),
        TRANSFER: 0xE3A0332F,
        TRANSFER + 0x50: CALLBACK_TABLE,
        TRANSFER + 0x54: 0xE92D40F8,
        TRANSFER + 0x1E0: 0xE3A0332F,
        TRANSFER + 0x220: 0xE59FC070,
    }
    for (site, _), original in zip(
        CLOCKS,
        (0xE92D4010, 0xE59F0010, 0xE59F3024, 0xE59F0010, 0xE59F3024, 0xE59F0010),
        strict=True,
    ):
        points[site] = original
    for address, expected in points.items():
        if early[address - BASE : address - BASE + 4] != struct.pack("<I", expected):
            raise ValueError(f"unexpected device driver at {address:#x}")
    clock = assemble(
        out, SOURCE / "pn_cx_clocks.S", CLOCK, 0xAC, "pn_cx_clock", f"pn_clock_div={DIVIDE:#x}"
    )
    transfer = assemble(
        out,
        SOURCE / "pn_cx_synchronous.S",
        TRANSFER,
        0x298,
        "pn_dma_init",
        f"pn_dma_state={CALLBACK_TABLE:#x}",
    )
    args = ["--load", hex(CLOCK), str(clock), "--load", hex(TRANSFER), str(transfer)]
    for site, target in CLOCKS:
        args += ["--set32", hex(site), hex(branch(site, target))]
    slot = assemble(
        out,
        SOURCE / "pn_cx_accessory.S",
        SLOT,
        64,
        "pn_cx_accessory",
        f"pn_gpio_dispatch={GPIO_DISPATCH:#x}",
    )
    args += ["--load", hex(SLOT), str(slot)]
    for site in SLOT_READS:
        args += ["--set32", hex(site), hex(branch(site, SLOT, True))]
    rtc = assemble(
        out,
        SOURCE / "pn_cx_rtc.S",
        RTC_DRIVER,
        256,
        "pn_cx_rtc_read",
        f"pn_current_thread={CURRENT:#x}",
    )
    args += [
        "--load",
        hex(RTC_DRIVER),
        str(rtc),
        "--set32",
        hex(RTC_READ),
        hex(branch(RTC_READ, RTC_DRIVER)),
    ]
    args += i2c(early, out)
    # Preserve the display provider above the storage and log services.
    args += ["--set32", "0x10429e70", "0x11540000"]
    return args


def cx_command(work: Path, out: Path) -> list[str]:
    """Run the guest on a bare first-generation CX model. No ROM or NAND input."""
    from cx_guest.display import display

    cmd = command(work, out)
    cmd[cmd.index("--model") + 1] = "cx"
    bootstrap = assemble(out, Path(__file__).with_name("cx_model_entry.S"), ENTRY, 512, "start")
    return [
        *cmd,
        "--cx-asic",
        "0x10000101",
        "--payload",
        str(work / "entry.bin"),
        "--load",
        hex(ENTRY),
        str(bootstrap),
        "--entry",
        hex(ENTRY),
        "--stop-on-bad",
        *providers(work, out),
        *display(work, out),
    ]
