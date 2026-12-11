#!/usr/bin/env python3
"""Build and run the C format3 ordinary-file tool; no Python storage engine."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
    if not compiler:
        raise SystemExit("A native C compiler is required")
    with tempfile.TemporaryDirectory(prefix="pnst-file-") as directory:
        executable = Path(directory) / "pnst-file"
        subprocess.run([compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-pedantic", "-I", str(ROOT / "src/stock_container"),
                        str(ROOT / "src/stock_container/pnsc_transaction.c"),
                        str(ROOT / "tools/pnst_file.c"), "-o", str(executable)], check=True)
        return subprocess.run([str(executable), *sys.argv[1:]]).returncode


if __name__ == "__main__":
    raise SystemExit(main())
