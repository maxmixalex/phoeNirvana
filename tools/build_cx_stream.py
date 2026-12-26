"""Build a separate test-only streaming resident model from the stock source tree."""

import argparse
import shutil
import subprocess
from pathlib import Path


def build(source: Path, output: Path) -> Path:
    shutil.copytree(source, output, ignore=shutil.ignore_patterns("*.o", "phoe-harness"))
    home = output / "headless-usb-pmu-pl022-v2"
    main = home / "main.cpp"
    transport = Path(__file__).resolve().parents[1] / "tests/model/cx_stream.inc"
    shutil.copyfile(transport, home / transport.name)
    anchor = 'extern "C" bool pn_before_instruction(uint32_t pc, uint32_t insn, uint32_t width) {'
    original = main.read_text()
    if original.count(anchor) != 1:
        raise ValueError("unsupported observation frontend")
    action = """
    if (pc == 0x1330f000 && getenv("PN_CX_STREAM_FD") && !cx_stream_exchange()) {
        stop_reason = "cx-stream-failed";
        exiting = true;
        return false;
    }
"""
    main.write_text(original.replace(anchor, '#include "cx_stream.inc"\n' + anchor + action))
    subprocess.run(
        ["make", "-j4", "TRANSLATION_ENABLED=FALSE", "SUPPORT_LINUX=FALSE"], cwd=home, check=True
    )
    return home / "phoe-harness"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(build(args.source, args.output))
