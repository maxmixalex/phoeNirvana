#!/usr/bin/env python3
"""Freeze actual launcher-mutated CM24 code from a completed common entry."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from history import ROOT, pin, exclusive


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--capture", default="common-entry-r3")
    args = ap.parse_args()
    d = ROOT / "runs" / args.capture
    result = json.loads((d / "result.json").read_text())
    assert result["complete"] and result["inputs_unchanged"]
    assert result["summary"]["pc"] == 0x10000000
    source = ROOT / "inputs/CM24.raw"
    assert pin(source)["sha256"] == "84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc"
    raw = source.read_bytes()
    window_path = d / "pre-entry-raw-window.bin"
    window = window_path.read_bytes()
    assert len(window) == 0x1600000
    observed = window[:len(raw)]
    changes = [{"offset": i, "address": hex(0x10000000 + i), "before": a, "after": b}
               for i, (a, b) in enumerate(zip(raw, observed)) if a != b]
    assert len(changes) == 25
    assert all(0x1536ee0 <= p["offset"] < 0x1536f00 for p in changes)
    output = ROOT / "inputs/CM24-launch-mutated.raw"
    with output.open("xb") as f:
        f.write(observed)
    output.chmod(0o444)
    report = {
        "schema": "si2-observed-launch-mutated-runtime/1", "fresh_evidence_after_tmp_reset": True,
        "capture": pin(d / "result.json"), "snapshot": pin(d / "pre-entry.snp"),
        "frozen_CM24_raw": pin(source), "captured_window": pin(window_path),
        "output": pin(output), "changes": changes, "changed_bytes": len(changes),
        "all_changes_inside_32_byte_binding": True,
        "binding_address": "0x11536ee0", "binding_bytes": 32,
        "before_binding_hex": raw[0x1536ee0:0x1536f00].hex(),
        "after_binding_hex": observed[0x1536ee0:0x1536f00].hex(),
        "observed_binding_u32_le": list(struct.unpack_from("<8I", observed, 0x1536ee0)),
        "captured_RAM_beyond_raw_remains_only_in_snapshot_and_full_window": True,
        "register_or_storage_intervention": False,
        "role": "Actual captured CM24 raw prefix. Preserve this observed binding when installing the separately declared native-storage or historical-code counterfactual.",
        "tool": pin(__file__),
    }
    exclusive(ROOT / "ENTRY-RUNTIME.json", report)
    print(json.dumps({k: report[k] for k in ("output", "changed_bytes", "after_binding_hex")}, indent=2))


if __name__ == "__main__":
    main()
