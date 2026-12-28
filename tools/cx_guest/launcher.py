"""Link a single position-independent launcher with the two original-OS ABIs."""

import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

from build_cx_close import symbols
from build_cx_gate import SHARED
from cx_live_bindings import headers
from phoeplatform.board import identify_word
from test_cx_stock import ROOT

PROJECT = Path(__file__).resolve().parents[2]
CM = ROOT / "legacy/CM24/source/boot"
SRC = ROOT / "src"
APP = PROJECT / "src/launcher_v2"


def capacity_offsets(gate: Path, prefix: bytes, sectors: int) -> tuple[int, int]:
    """Only inactive data slots in the shared gate page are mutable here."""
    layout = symbols(gate / "disk.elf")
    offsets = []
    for key, size, delta in (("pnsi_sectors", 4, 0), ("pnsg_config", 24, 20)):
        address, length = layout[key]
        if (
            length != size
            or address & 3
            or not SHARED <= address < address + size <= SHARED + 0x4000
        ):
            raise ValueError(f"unexpected shared symbol: {key}")
        offset = address + delta - 0x10000000
        at = offset - (0x1540000 - len(prefix))
        if at < 0 or at + 4 > len(prefix) or struct.unpack_from("<I", prefix, at)[0] != sectors:
            raise ValueError(f"stale guest gate capacity: {key}")
        offsets.append(offset)
    if offsets[0] == offsets[1]:
        raise ValueError("capacity fields overlap")
    return offsets[0], offsets[1]


def host_profiles() -> list[tuple[str, str, str, str]]:
    """OS signature, manufacturing enum, device label and release for both UIs."""
    source = (CM / "include/pn_platform_identity.h").read_text()
    profiles = []
    for word, board in re.findall(r"X\((0x[0-9a-fA-F]+), (PN_BOARD_[A-Z_]+),", source):
        entry = identify_word(int(word, 16))
        if "PN_BOARD_" + entry.model.upper().replace("-", "_") != board:
            raise ValueError("OS and device catalogs disagree")
        device = {"cm-cas": "CM-C CAS", "cm": "CM-C", "cx": "CX", "cx-cas": "CX CAS"}[entry.model]
        profiles.append((word, board, device, entry.version))
    if not profiles:
        raise ValueError("No stock profiles found")
    return profiles


def host_labels() -> str:
    profiles = host_profiles()
    versions = [
        f'if(sig=={word}u)ui->stock_version="{version}";' for word, _, _, version in profiles
    ]
    boards = {board: device for _, board, device, _ in profiles}
    labels = [
        f'case {board}:ui->model="TI-Nspire {device}";break;' for board, device in boards.items()
    ]
    return (
        '#include "disk_setup.h"\n'
        "static void pn_describe_host(struct pn_disk_progress *ui,uint32_t sig,"
        "const struct pn_platform_identity *id){\n"
        + "\n".join(versions)
        + "\nif(!id)return;\nui->ram_mib=id->ram_profile_bytes>>20;\n"
        + "switch(id->manufacturing_product){\n"
        + "\n".join(labels)
        + "\n}\n}\n"
    )


def build_revision() -> str:
    """Use the source revision from the package checkout, including local builds."""
    revision = os.environ.get("PN_BUILD_REVISION")
    if revision is None:
        revision = subprocess.check_output(
            ["git", "rev-parse", "--verify", "HEAD"], cwd=PROJECT, text=True
        ).strip()
    if not re.fullmatch(r"[0-9a-f]{10,40}", revision):
        raise ValueError("expected a Git revision in PN_BUILD_REVISION")
    return revision[:12]


def build(
    gate: Path,
    live: Path,
    guest: Path,
    out: Path,
    cm: Path,
    *,
    model: bool = False,
    debug_allow_cas: bool = False,
) -> None:
    out.mkdir(mode=0o700)
    cap = gate / "cap"
    # A private relink kit keeps just the two generated bindings, so a
    # reproducible launcher build need not redistribute a host RAM snapshot.
    if live.is_dir():
        for name in ("live.h", "expected_stock_code.h"):
            (out / name).write_bytes((live / name).read_bytes())
    else:
        services, expect = headers(live.read_bytes())
        (out / "live.h").write_text(services)
        (out / "expected_stock_code.h").write_text(expect)
    (out / "pn_stage_build.h").touch()
    sectors = int(json.loads((cap / "capsule.json").read_bytes())["storage_identity"]["sectors"])
    flags = [
        "arm-none-eabi-gcc",
        "-mcpu=arm926ej-s",
        "-marm",
        "-mfloat-abi=soft",
        "-ffreestanding",
        "-fno-builtin",
        "-Os",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-jump-tables",
        "-fno-unwind-tables",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-nostdlib",
        f"-I{out}",
        f"-I{APP}",
        f"-I{CM}/include",
        f"-I{CM}/compressed",
        f"-I{CM}/compressed/freestanding",
        f"-I{SRC}/cx64_boot",
        f"-I{SRC}/boot_display",
        "-DPN_CX64_LCD",
        "-DPN_COMPRESSED_FAST_MEMORY",
    ]

    def link(name: str, script: Path, *inputs: Path | str) -> bytes:
        elf = out / f"{name}.elf"
        binary = out / f"{name}.bin"
        subprocess.run(
            [*flags, f"-Wl,-T,{script},--gc-sections", *inputs, "-o", elf],
            cwd=out,
            check=True,
        )
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
        return binary.read_bytes()

    disk, gate_count = capacity_offsets(gate, guest.read_bytes(), sectors)
    offsets = (
        f"#define GATE_SECTORS {sectors}u\n"
        f"#define DISK_COUNT_AT {disk:#x}u\n#define GATE_COUNT_AT {gate_count:#x}u\n"
    )
    (out / "transfer.h").write_text(offsets)
    (out / "decoder_layout.h").write_text(
        '#ifndef __ASSEMBLER__\n#include "pn_cx64_decode.h"\n#endif\n'
    )
    # These objects have no board addresses. Both transition images link
    # the same ARM926 code compiled in the first pass. Each LZMA stream
    # uses its own full-size linear output dictionary on both boards.
    common = cm.resolve() / "objects" / "decoder"
    size = len(
        link(
            "sram",
            APP / "pn_cx_flat.ld",
            "-DPN_PACKAGE39",
            "-DPN_CACHED_DECODE",
            "-DPN_DECODE_ANIMATION",
            "-DPN_COMPRESSED_FAST_CRC",
            "-DZ7_SFX",
            '-DPN_BOOT_FONT_HEADER="pn_boot_font.private.h"',
            f"-I{cap}",
            f"-I{cm}",
            f"-I{CM}/compressed/vendor/7zip",
            f"-I{SRC}/boot_storage",
            f"-I{SRC}/cx_power",
            f"-I{SRC}/launcher",
            f"-I{SRC}/nest",
            f"-I{SRC}/stock_container",
            CM / "src/compressed_sram.S",
            APP / "pn_cx_flat.c",
            "-DPN_CX_RETAINED",
            "-DPN_CX_SRAM",
            CM / "src/stage_record.c",
            SRC / "cx64_boot/decoder.c",
            SRC / "boot_display/pn_boot_animation.c",
            # Use the CX memory limits in the shared frame mover too.
            "-include",
            out / "decoder_layout.h",
            SRC / "boot_display/pn_decoder_animation.c",
            common / "memory.c.o",
            common / "crc32.c.o",
            common / "LzmaDec.c.o",
            common / "pn_sha256_armv5.c.o",
            common / "pn_sha256_zero.S.o",
            common / "sha256-armv4.S.o",
            "-lgcc",
        )
    )
    if not 0 < size <= 0xD000 or size % 4:
        raise ValueError("invalid SRAM stage size")
    (out / "transfer.h").write_text(offsets + f"#define SRAM_BYTES {size}u\n")
    (out / "blob.S").write_text(
        '.section .rodata.pn_sram_blob,"a",%progbits\n.balign 8\n.global pn_sram_blob\n'
        '.hidden pn_sram_blob\npn_sram_blob:\n.incbin "sram.bin"\n.section .note.GNU-stack,"",%progbits\n'
    )
    (out / "disk_family.h").write_bytes((cm / "disk_family.h").read_bytes())
    (out / "runtime_key.h").write_bytes((cm / "runtime_key.h").read_bytes())
    compiler = [
        *flags,
        "-fpie",
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-fstack-usage",
        "-DPN_DISK_FAMILY",
        "-DPN_UNIFIED",
        f"-I{CM}/compressed/vendor/7zip",
        f"-I{CM.parent}/runtime",
        *(
            f"-I{SRC}/{item}"
            for item in (
                "launcher",
                "boot_storage",
                "stock_container",
                "nest",
                "power",
                "resident",
                "si3_runtime",
                "virtual_disk",
                "cx_power",
            )
        ),
    ]
    common_flags = [arg for arg in compiler if arg not in ("-DPN_CX64_LCD", f"-I{out}")]
    # Headers for the two native ABIs intentionally share filenames. The
    # expected CM OS words and stage IDs must come from its own input.
    if debug_allow_cas:
        common_flags.append("-DPN_DEBUG_ALLOW_CAS=1")
    common_flags += [
        f'-DPN_BUILD_SHA="{build_revision()}"',
        f"-I{cm}",
        f"-I{out}",
        "-DZ7_SFX",
        "-DPN_STAGE_ENABLED",
        "-DPN_GUEST_CAS=1u",
        "-DPN_LAUNCH_NATIVE",
        "-DPN_LAUNCH_ANIMATION",
        "-DPN_PAIRED_DECODE",
        "-DPN_LAUNCH_NEST",
        '-DPN_BOOT_FONT_HEADER="pn_boot_font.private.h"',
        "-DPN_LAUNCH_BROWSER",
        "-DPN_LAUNCH_CUSTODY",
        "-DPN_LAUNCH_CM31_SERVICE",
        "-DPN_LAUNCH_CM_CRITICAL",
        "-DPN_LAUNCH_CM_WELCOME",
        "-DPNL_CONTAINER_SECTORS=8192u",
        "-DPN_CAPACITY_BIND=1",
        "-DPN_COMPRESSED_FAST_CRC",
    ]
    # disk_family.h is common, and is needed before the historical CM one.
    config = out / "config"
    config.mkdir()
    (config / "boot_identity.h").write_text(host_labels())
    (config / "disk_family.h").write_bytes((out / "disk_family.h").read_bytes())
    common_flags.insert(1, f"-I{config}")

    def obj(source: Path, opts: list[str], prefix: str, *extra: str, cwd: Path = out) -> Path:
        output = out / (prefix + source.name + ".o")
        subprocess.run([*opts, *extra, "-c", source, "-o", output], cwd=cwd, check=True)
        return output

    abi = [
        *compiler,
        f"-I{cap}",
        "-include",
        str(out / "live.h"),
        "-include",
        str(cap / "selected.h"),
    ]
    profile = [
        APP / "pn_live_vfs.c",
        CM / "src/compressed_enter.S",
        CM / "src/sram_prepare.c",
    ]
    cx = [
        obj(source, abi, "cx-")
        for source in [
            *profile,
            APP / "pn_cx_launcher.c",
            APP / "pn_cx_storage.c",
            APP / "pn_cx_record.c",
            APP / "pn_cx_notes.S",
            APP / "pn_cx_nest.c",
            APP / "pn_launcher_rel.c",
            SRC / "nest/pn_nest_retained.c",
            SRC / "boot_storage/pn_cx_disk.c",
            SRC / "stock_container/stock31_selected.c",
            SRC / "cx_power/stock.c",
            SRC / "cx_power/cx_capture_adc.c",
            out / "blob.S",
        ]
    ]
    cx.append(
        obj(
            CM / "src/quiesce.c",
            compiler,
            "cx-",
            # The CX storage service includes both Toshiba and Samsung A1
            # descriptors. The CM table lacks Toshiba A1.
            "-DPN_DRIVER_TOSHIBA_A1=1",
            "-include",
            str(SRC / "cx64_boot/pn_cx64_decode.h"),
        )
    )
    cx.append(obj(APP / "cx_stage.c", compiler, "cx-"))
    # Only ABI-sensitive symbols are private to this partial link. All disk
    # management, CRC, memory functions, menu and screen rendering link once.
    arm = "arm-none-eabi-"
    native = out / "native.o"
    subprocess.run([arm + "ld", "-r", "-o", native, *cx], check=True)
    defined = subprocess.check_output([arm + "nm", "-g", "--defined-only", native], text=True)
    shared = {"pn_cx_host", "pn_cx_launch", "pn_cx_roots", "pn_cx_status", "pnnest_launcher_rel"}
    rename = out / "profile.syms"
    rename.write_text(
        "".join(
            f"{name} cx_{name}\n"
            for line in defined.splitlines()
            if (name := line.split()[-1]) not in shared
        )
    )
    subprocess.run([arm + "objcopy", "--redefine-syms", rename, native], check=True)
    objects = [
        obj(source, common_flags, "boot-")
        for source in [
            PROJECT / "vendor/monocypher/monocypher.c",
            PROJECT / "vendor/monocypher/monocypher-ed25519.c",
            CM / "src/start.S",
            APP / "pn_nest_setup_capacity31.c",
            SRC / "nest/pn_nest_handoff.c",
            SRC / "nest/pn_nest_setup31.c",
            SRC / "nest/pn_nest_rel31_scan.c",
            *profile,
            CM / "src/validate.c",
            CM / "src/quiesce.c",
            CM / "src/stage_record.c",
            CM / "src/runtime_binding.c",
            CM / "src/platform_identity.c",
            SRC / "launcher/pn_launcher_preflight.c",
            SRC / "launcher/read_only_syscalls.S",
            APP / "resident_loader.c",
            APP / "live_enter.c",
            APP / "container_validate.c",
            SRC / "boot_display/pn_boot_animation.c",
            SRC / "boot_display/pn_launcher_animation.c",
            SRC / "stock_container/pnsc_transaction.c",
            CM / "compressed/crc32.c",
            CM / "compressed/memory.c",
            SRC / "boot_hash/pn_sha256_armv5.c",
            SRC / "nest/pn_nest_capacity.c",
            SRC / "power/cm31_service_handoff.c",
            SRC / "power/cm31_launcher_capture.c",
            APP / "disk_setup.c",
            APP / "disk_grow.c",
            APP / "disk_ui.c",
            APP / "boot_package.c",
            SRC / "nest/pn_nest_maintenance.c",
        ]
    ]
    objects.append(
        obj(
            CM / "compressed/vendor/openssl/sha256-armv4.S",
            common_flags,
            "boot-",
            "-D__ARM_MAX_ARCH__=5",
            "-D__ARM_ARCH__=5",
        )
    )
    objects.append(obj(cm / "sram_blob.S", common_flags, "boot-", cwd=cm))
    body = link(
        "launcher",
        CM / "loader.ld",
        "-Wl,--emit-relocs",
        *objects,
        native,
        SRC / "cx_check/stage.S",
        "-lgcc",
    )
    subprocess.run([sys.executable, CM / "tools/check_pic.py", out / "launcher.elf"], check=True)
    # Old Ndless enters at file+4. Current Ndless scans PRG for an embedded
    # Zehn header, which declares direct column-LCD support. Both begin at
    # the very same _start. No second program, file extraction or installer.
    size = 36 + len(body)
    header = struct.pack(
        "<4sI4s8I",
        b"PRG",
        0xEA000008,
        b"Zehn",
        1,
        size,
        0,
        1,
        0,
        size,
        0,
        12 | (1 << 8),
    )
    (out / "launcher.tns").write_bytes(header + body)
    if model:
        from cx_guest.model_api import instrument

        instrument(out, body)


def main() -> None:
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("gate", "live", "guest", "out", "cm"):
        cli.add_argument(arg, type=lambda x: Path(x).resolve())
    cli.add_argument("--model", action="store_true")
    cli.add_argument("--debug-allow-cas", action="store_true")
    build(**vars(cli.parse_args()))


if __name__ == "__main__":
    main()
