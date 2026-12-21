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
    "tools/si34_state_writer.py",
    "tools/cx64_raster.py",
    "tools/test_cx64_raster_arm.py",
)
C = (
    f"{BOOT}/src/platform_identity.c",
    "tests/model/platform_identity.c",
    f"{CODEC}/memory.c",
    f"{CODEC}/crc32.c",
    f"{CODEC}/pn_compressed.c",
    "src/boot_hash/pn_sha256_armv5.c",
)
HEADERS = (f"{BOOT}/include/pn_platform_identity.h", f"{CODEC}/pn_compressed.h")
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
        run("ruff", "check", *PYTHON)
    elif task == "format-check":
        run("ruff", "format", "--check", *PYTHON)
    elif task == "type-check":
        run("mypy", *PYTHON)
    elif task == "c-format-check":
        run("clang-format", "--dry-run", "--Werror", *C, *HEADERS)
    elif task == "c-tidy":
        run("clang-tidy", "--quiet", *C, "--", *FLAGS)
    elif task == "identity":
        with TemporaryDirectory() as folder:
            exe = str(Path(folder) / "identity")
            run("cc", *FLAGS, *C[:2], "-o", exe)
            run(exe)
    elif task == "format":
        run("ruff", "format", *PYTHON)
        run("clang-format", "-i", *C, *HEADERS)
    elif task == "static-check":
        for name in CHECKS:
            check(name)
    else:
        raise ValueError(task)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", choices=(*CHECKS, "format", "static-check"))
    check(parser.parse_args().task)
