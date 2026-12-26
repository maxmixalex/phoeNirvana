"""Run the source-only development checks from any directory."""

import argparse
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
BOOT = "legacy/CM24/source/boot"
CODEC = f"{BOOT}/compressed"
PYTHON = (
    "build.py",
    "tools/project.py",
    "tools/grow_disk.py",
    "tools/si34_state_writer.py",
    "tools/si34_launcher_handoff/disk_family.py",
    "tools/cx64_raster.py",
    "tools/test_cx64_raster_arm.py",
    "tools/test_cx_model.py",
    "tools/prepare_cx.py",
)
BOARD = "host/phoeplatform/board.py"
IDENTITY = (f"{BOOT}/src/platform_identity.c", "tests/model/platform_identity.c")
C = (
    *IDENTITY,
    "src/board_info/capture.c",
    f"{CODEC}/memory.c",
    f"{CODEC}/crc32.c",
    f"{CODEC}/pn_compressed.c",
    "src/boot_hash/pn_sha256_armv5.c",
    "src/launcher_v2/disk_grow.c",
)
FORMAT_ONLY = (
    f"{BOOT}/include/pn_platform_identity.h",
    f"{CODEC}/pn_compressed.h",
    "src/launcher_v2/disk_ui.h",
    "src/launcher_v2/disk_ui.c",
    "src/launcher_v2/disk_setup.h",
    "src/launcher_v2/disk_grow.h",
    "src/launcher_v2/disk_setup.c",
    "tests/model/si34_disk_setup_shim.c",
    "tests/model/grow.c",
)
FLAGS = (
    "-std=c11",
    "-Wall",
    "-Wextra",
    "-Werror",
    f"-I{BOOT}/include",
    f"-I{CODEC}",
    f"-I{CODEC}/vendor/7zip",
    "-DZ7_SFX",
)
CHECKS = ("lint-check", "format-check", "type-check", "c-format-check", "c-tidy", "identity")


def run(*args: str) -> None:
    print("+", *args, flush=True)
    subprocess.run(args, check=True, cwd=ROOT)


def check(task: str) -> None:
    if task == "lint-check":
        run("ruff", "check", "--select", "E9,F821,F822,F823", ".")
        run("ruff", "check", *PYTHON, BOARD)
    elif task == "format-check":
        run("ruff", "format", "--check", *PYTHON, BOARD)
    elif task == "type-check":
        run("mypy", *PYTHON)
        # The parent package also imports the legacy, untyped CM catalog.
        run("mypy", "--follow-imports=skip", BOARD)
    elif task == "c-format-check":
        run("clang-format", "--dry-run", "--Werror", *C, *FORMAT_ONLY)
    elif task == "c-tidy":
        run("clang-tidy", "--quiet", *C, "--", *FLAGS)
        with TemporaryDirectory() as folder:
            # Shape-only declarations for analysis without any private inputs.
            root = Path(folder)
            (root / "expected_image.h").write_text(
                "extern const unsigned char pn_expected_header[128];\n"
            )
            (root / "disk_font.private.h").write_text(
                "#include <stdint.h>\n"
                "struct pn_boot_glyph {uint8_t advance,width;int8_t bearing;uint8_t rows[13];};\n"
                "extern const uint8_t pn_boot_font_map[95];\n"
                "extern const struct pn_boot_glyph pn_boot_font_glyphs[];\n"
            )
            (root / "disk_family.h").write_text(
                "#include <stdint.h>\n#define PN_BASE_BYTES 512u\n#define PN_SETUP_BYTES 10752u\n"
                "#define PN_DISK_COUNT 5u\nextern const uint8_t pn_disk_id[5][32],pn_disk_hash[5][32];\n"
                "extern const uint16_t pn_first[6];\n"
                "extern const struct {uint16_t index,count;} pn_runs[];\n"
            )
            run(
                "clang-tidy",
                "--quiet",
                "src/launcher_v2/disk_setup.c",
                "src/launcher_v2/disk_ui.c",
                "--",
                *FLAGS,
                "-Isrc/boot_display",
                "-Isrc/nest",
                "-Isrc/stock_container",
                f"-I{root}",
            )
    elif task == "identity":
        with TemporaryDirectory() as folder:
            exe = str(Path(folder) / "identity")
            run("cc", *FLAGS, *IDENTITY, "-o", exe)
            run(exe)
    elif task == "format":
        run("ruff", "format", *PYTHON)
        run("clang-format", "-i", *C, *FORMAT_ONLY)
    elif task == "static-check":
        for name in CHECKS:
            check(name)
    else:
        raise ValueError(task)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", choices=(*CHECKS, "format", "static-check"))
    check(parser.parse_args().task)
