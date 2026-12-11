#!/usr/bin/env python3
"""Recover exact historical raw inputs into a new, private task directory.

CM24's temporary build cache is gone. Its surviving pinned component manifest
contains the exact 208-byte installation and two instruction replacements.
Apply these to exact CM23-r2 and require the prior complete CM24 raw SHA.
This does not rebuild, edit, or relabel any historical release directory.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
from history import decode, pin, exclusive


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--si1", type=Path, default=Path("/path/to/private-workspace"))
    ap.add_argument("--historical", type=Path, default=Path("/path/to/private-workspace"))
    args = ap.parse_args()
    root, si1, old = args.root.resolve(), args.si1.resolve(), args.historical.resolve()
    inputs = root / "inputs"
    inputs.mkdir(parents=True, exist_ok=True)
    lineage_path = si1 / "forensics/verified-lineage.json"
    line = json.loads(lineage_path.read_text())
    report = {"schema": "si2-history-input-map/1", "prior_lineage": pin(lineage_path),
              "new_reconstruction_after_tmp_reset": True, "versions": {}}
    receipts = []
    for name, v in line["versions"].items():
        if not name.startswith("CM"):
            continue
        target = inputs / (name + ".raw")
        assert not target.exists(), target
        payload = Path(v["artifacts"]["payload"]["path"])
        rawpath = Path(v["artifacts"]["raw"]["path"])
        if name != "CM24":
            pp = pin(payload)
            assert pp["sha256"] == v["artifacts"]["payload"]["sha256"]
            raw = decode(payload.read_bytes())
            assert hashlib.sha256(raw).hexdigest() == v["decoded_raw"]["sha256"]
            if rawpath.exists():
                assert pin(rawpath)["sha256"] == v["decoded_raw"]["sha256"]
                assert rawpath.read_bytes() == raw
            method = {"method": "strict original PNCZ decode", "payload": pp,
                      "integrity_checks": ["header CRC", "packed CRC/SHA", "raw CRC/SHA", "LZMA EOF"]}
        else:
            cm = old / "cm24-work"
            contract_path = cm / "READ-CONTRACT.json"
            contract = json.loads(contract_path.read_text())
            manifest_path = Path(contract["manifest"]["path"])
            mp = pin(manifest_path)
            assert mp == contract["manifest"]
            assert mp["sha256"] == "1205b56437bc99f0c55b556dbbd1ca4d55935235b7b21214de070312e55ca1e2"
            m = json.loads(manifest_path.read_text())
            parent = inputs / "CM23-r2.raw"
            pp = pin(parent)
            assert pp["sha256"] == m["input_sha256"] == "10df1e30cc7421800ef35c75f9bc41048ca446613d895d3f3e0d7c4e58bbde32"
            frozen_parent = parent.read_bytes()
            raw = bytearray(frozen_parent)
            assert m["schema"] == "cm24-read-protocol-component/1"
            patches = [*m["patches"], m["installation"]]
            ranges = []
            for p in patches:
                offset = int(p["address"], 16) - 0x10000000
                before, after = bytes.fromhex(p["before"]), bytes.fromhex(p["after"])
                assert len(before) == len(after) and 0 <= offset < offset + len(before) <= len(raw)
                assert bytes(raw[offset:offset + len(before)]) == before
                assert all(offset + len(before) <= lo or hi <= offset for lo, hi in ranges)
                ranges.append((offset, offset + len(before)))
                raw[offset:offset + len(after)] = after
            assert hashlib.sha256(raw).hexdigest() == contract["output_sha256"] == v["decoded_raw"]["sha256"]
            inverse = bytearray(raw)
            for p in reversed(patches):
                offset = int(p["address"], 16) - 0x10000000
                before = bytes.fromhex(p["before"])
                inverse[offset:offset + len(before)] = before
            assert bytes(inverse) == frozen_parent
            changed = sum(a != b for a, b in zip(raw, frozen_parent))
            assert changed == 181
            method = {"method": "exact component bytes applied to pinned CM23-r2, whole-image hash and inverse verified",
                      "parent": pp, "contract": pin(contract_path), "component_manifest": mp,
                      "changed_bytes": changed, "patches": patches,
                      "original_CM24_payload_missing": True,
                      "original_CM24_runtime_manifest_missing": True,
                      "not_a_new_firmware_revision": True}
        assert len(raw) == v["decoded_raw"]["bytes"]
        assert hashlib.sha256(raw).hexdigest() == v["decoded_raw"]["sha256"]
        with target.open("xb") as f:
            f.write(raw)
        target.chmod(0o444)
        report["versions"][name] = {
            "payload": v["artifacts"]["payload"], "raw": pin(target),
            "source_roots": v["sources"], "runtime_manifest": v["runtime_manifest"],
            "runtime_manifest_currently_present": Path(v["runtime_manifest"]["path"]).exists(),
            "recovery": method,
        }
        receipts.append({"version": name, "output": pin(target), **method})
        print(name, len(raw), hashlib.sha256(raw).hexdigest(), flush=True)
    work = old / "recovery/cm21-model-work/work"
    paths = {
        "snapshot": work / "phoe-cm-observed-identity-model-r1/runs/observed-cm-cas-20261205/cm24-select-launcher.snp",
        "synthetic_base": work / "phoe-cm-v15-native-nand-export-r1/native-os31-v15.bin",
        "boot1": work / "phoeNirvana-known05-v9-replay-r1/original-cm-baseline-r1/inputs/old-dump/boot1.img",
    }
    expected = {
        "snapshot": "7ff2213a62343abba69ed8d61e1a7476dbe58fcb8e1d84a44f565fe7c152a78e",
        "synthetic_base": "7e21d93b5306e212c015ca7a34ac2981c36673cfab1732d368d454cea5e20100",
        "boot1": "0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80",
    }
    report["common_start_source"] = {n: pin(p) for n, p in paths.items()}
    assert all(report["common_start_source"][n]["sha256"] == h for n, h in expected.items())
    report["prior_comparison_confounded"] = json.loads((si1 / "cm24_replay/INITIAL-SNAPSHOT-COMPARISON.json").read_text())
    exclusive(root / "INPUTS.json", report)
    exclusive(root / "INPUT-RECONSTRUCTION.json", {
        "schema": "si2-history-input-reconstruction/1", "lineage": pin(lineage_path),
        "tool": pin(__file__), "outputs": receipts, "physical_device_used": False,
        "historical_inputs_written": False, "not_prior_run_evidence": True,
    })


if __name__ == "__main__":
    main()
