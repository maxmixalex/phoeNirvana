"""Public source-only checks. Firmware and calculator access are not required."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "model", "static-check", "status", "hardware"))
    args = parser.parse_args()
    if args.command == "static-check":
        return subprocess.call([sys.executable, "tools/project.py", args.command], cwd=ROOT)
    if args.command == "status":
        print((ROOT / "STATUS.md").read_text())
        return 0
    if args.command == "hardware":
        parser.exit(2, "No physical-device launch is qualified by this public snapshot.\n")
    if args.command == "check":
        names = json.loads((ROOT / "tests/public-suite.json").read_text())["modules"]
        env = dict(
            os.environ,
            PYTHONDONTWRITEBYTECODE="1",
            PYTHONPATH=os.pathsep.join(str(ROOT / x) for x in ("host", "tools", "tests")),
        )
        return subprocess.call([sys.executable, "-m", "unittest", "-v", *names], cwd=ROOT, env=env)
    if not shutil.which("make") or not shutil.which("g++"):
        parser.exit(2, "Model compilation requires make, a C/C++ compiler, and zlib headers.\n")
    with tempfile.TemporaryDirectory(prefix="phoenirq-model-") as temporary:
        target = Path(temporary) / "firebird"
        shutil.copytree(
            ROOT / "models/firebird", target, ignore=shutil.ignore_patterns("*.o", "phoe-harness")
        )
        result = subprocess.call(
            [
                "make",
                "-C",
                str(target / "headless-usb-pmu-pl022-v2"),
                "-j2",
                "SUPPORT_LINUX=FALSE",
                "TRANSLATION_ENABLED=FALSE",
            ]
        )
        if result == 0:
            harness = target / "headless-usb-pmu-pl022-v2" / "phoe-harness"
            result = subprocess.call(
                [sys.executable, "tools/test_cx_model.py", str(harness)], cwd=ROOT
            )
        return result


if __name__ == "__main__":
    raise SystemExit(main())
