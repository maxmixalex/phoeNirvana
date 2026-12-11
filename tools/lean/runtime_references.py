#!/usr/bin/env python3
"""Record exact native string references; absence is not dependency closure."""
import argparse
import json
from pathlib import Path
import re
import struct
from resource_profiles import regular_bytes, identity, require, canonical

RAW_SHA = "84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc"
TOKENS = (b"E:/", b"H:/", b"J:/", b"I:/", b"phoe-os.tcc2", b"phoe-embed.zip",
          b"samples.zip", b"resources.zip", b"TI-Nspire.img", b"TI-Nspire.hdr",
          b"TI-Nspire.rdh", b"osloader.dat", b"bootloader.img", b"installer.img")


def inspect(path):
    raw = regular_bytes(path)
    require(identity(raw)["sha256"] == RAW_SHA, "not the pinned CM24 runtime")
    rows = []
    for match in re.finditer(rb"[ -~]{5,}", raw):
        if not any(t in match.group() for t in TOKENS):
            continue
        address = 0x10000000 + match.start()
        literal = struct.pack("<I", address)
        references = [0x10000000 + m.start() for m in re.finditer(re.escape(literal), raw)]
        rows.append(dict(address=address, text=match.group().decode("ascii"),
                         literal_word_occurrences=references))
    return dict(schema="phoe-resource-runtime-string-audit/1", runtime=identity(raw),
                records=rows, complete_dependency_closure=False,
                absent_string_does_not_authorize_removal=True,
                known_nonresource_consumers="TI_NN_InstallOS and native image-loader strings remain in code; resource-only profiles do not support stock firmware installation",
                active_launcher="src/launcher_v2/resident_loader.c redirects legacy preparation to pnl_validate_container; resources must be preinstalled in fresh PNSC",
                hardware_tested=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--raw", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    result = inspect(a.raw)
    with a.output.open("xb") as f:
        f.write(canonical(result))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
