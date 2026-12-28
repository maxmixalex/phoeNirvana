"""Boot Manager installation tests with synthetic OS resources and no TI inputs."""

import struct
import subprocess
import zlib
from pathlib import Path

from grow_disk import CX_PREFIX, PREFIX, SIZES

ROOT = Path(__file__).resolve().parents[2]
CODEC = "legacy/CM24/source/boot/compressed"


def compile_manager(work: Path, *, real: bool = False, debug_allow_cas: bool = False) -> Path:
    def table(prefix: bytes) -> str:
        rows = []
        for mib in SIZES:
            sectors = mib * 512
            row = prefix + bytes([mib]) + struct.pack("<4I", sectors, (sectors + 11) * 2048, 1, 0)
            rows.append("{" + ",".join(map(str, row)) + "}")
        return "{" + ",".join(rows) + "}"

    (work / "disk_family.h").write_text(
        "#include <stdint.h>\n#define PN_DISK_COUNT 5u\n"
        f"static const uint8_t pn_disk_id[5][32]={table(PREFIX)};\n"
        f"static const uint8_t pn_cx_disk_id[5][32]={table(CX_PREFIX)};\n"
    )
    exe = work / "setup"
    subprocess.run(
        [
            "cc",
            "-std=c11",
            "-Wall",
            "-Werror",
            "-O2",
            "-D_DEFAULT_SOURCE",
            "-DPN_UNIFIED",
            *(
                [
                    "-DPN_PAIRED_DECODE",
                    "vendor/monocypher/monocypher.c",
                    "vendor/monocypher/monocypher-ed25519.c",
                ]
                if (work / "runtime_key.h").exists()
                else []
            ),
            *(["-DPN_DEBUG_ALLOW_CAS=1"] if debug_allow_cas else []),
            "-ffunction-sections",
            "-fdata-sections",
            "-Wl,--gc-sections",
            f"-I{work}",
            "-Isrc/boot_display",
            "-Isrc/nest",
            "-Isrc/stock_container",
            "-Isrc/launcher_v2",
            *(
                ["-DPN_REAL_PACKAGE", f"-I{CODEC}", "src/launcher_v2/boot_package.c"]
                if real
                else []
            ),
            "src/stock_container/pnsc_transaction.c",
            "src/launcher_v2/disk_setup.c",
            "src/launcher_v2/disk_grow.c",
            "src/nest/pn_nest_maintenance.c",
            "tests/model/si34_disk_setup_shim.c",
            f"{CODEC}/crc32.c",
            "-o",
            exe,
        ],
        cwd=ROOT,
        check=True,
    )
    return exe


def package(dest: Path, cx: bool = False, version: int = 74, mask: int = 3) -> None:
    # Same structure and extents as the resource manifest, arbitrary content.
    body = bytes([version, mask]) * 550000
    specs = b""
    for i, name in enumerate((b"phoe-os.tco2", b"phoe-embed.zip", b"phoe-log.bin")):
        specs += struct.pack("<4I2H16s", i + 1, len(body), 0, zlib.crc32(body), i + 1, 0, name)
    files = struct.pack("<8sII", b"PNFILES1", 3, zlib.crc32(specs)) + specs + body
    dest.write_bytes(struct.pack("<5I", int(cx), version, mask, len(body), len(files)) + files)


def identity(disk: Path) -> tuple[int, int]:
    with disk.open("rb") as stream:
        stream.seek(11 * 2048 + 128)
        marker, version, instance = struct.unpack("<8sII", stream.read(16))
    if marker != b"PNVD0001":
        raise ValueError("Missing volume identity")
    return int(version), int(instance)
