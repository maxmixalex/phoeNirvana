#!/usr/bin/env python3
"""Bind a freshly observed entry to PN0106 without guessing missing state.

The previous /tmp capture is lost. This file produces NEW evidence and does
not claim to recreate its compressed bytes or to restore the old raw logs.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
from history import ROOT, pin, exclusive
from export_known_entry import digest_body, normalized_body


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--capture", default="common-entry-r3")
    args = ap.parse_args()
    d = ROOT / "runs" / args.capture
    result = d / "result.json"
    r = json.loads(result.read_text())
    s = r["summary"]
    assert r["complete"] and r["inputs_unchanged"]
    assert s["stop_reason"] == "stop-pc" and s["pc"] == 0x10000000
    assert s["instructions"] == 5525897378 and s["guest_elapsed_ns"] == 42564435287
    assert s["scheduler_phase"]["known"] and s["scheduler_phase"]["fault_count"] == 0
    with gzip.open(d / "history.jsonl.gz", "rt") as f:
        calls = [json.loads(line) for line in f]
    entries = [x for x in calls if x["kind"] == "runtime-entry"]
    assert len(entries) == 1
    entry = entries[0]
    assert entry["address_remainder"] == 0 and calls[-1]["address_remainder"] == 0
    with gzip.open(d / "nand.jsonl.gz", "rt") as f:
        events = [json.loads(line) for line in f]
    commands = [x for x in events if x["kind"] == "nand-command"]
    assert len(commands) == 1 and commands[0]["value"] == 0xff
    suspended = [x for x in events if x["kind"] == "snapshot-suspend"]
    assert len(suspended) == 1
    suspended = suspended[0]
    assert suspended["state"] == 0xff and suspended["row"] == suspended["column"] == 0
    assert len(r["endpoints"]) == 2
    effective = "3ffade78d99d5f13ab1f3a02666fd65842f243b422a5245c5bc9c9dbd250c547"
    assert all(x["sha256_raw"] == effective for x in r["endpoints"])
    assert r["footer"][0]["program_attempts"] == r["footer"][0]["erase_attempts"] == 0
    assert not any(x["kind"] == "mutation-committed" for x in events)
    capture = d / "pre-entry.snp"
    output = d / "pre-entry-known-PN0106.snp"
    extension = struct.pack("<4I", 0x31434e50, 1, entry["address_remainder"], 0)
    with gzip.open(capture, "rb") as f, output.open("xb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as g:
        header = bytearray(f.read(1064))
        assert struct.unpack_from("<II", header) == (0xcafebee0, 0x504e0105)
        struct.pack_into("<I", header, 4, 0x504e0106)
        g.write(header)
        state = f.read(4232)
        assert len(state) == 4232
        g.write(state)
        g.write(extension)
        for b in iter(lambda: f.read(1 << 20), b""):
            g.write(b)
    inverse = hashlib.sha256()
    total = 0
    with gzip.open(output, "rb") as f:
        header = bytearray(f.read(1064))
        assert struct.unpack_from("<I", header, 4)[0] == 0x504e0106
        struct.pack_into("<I", header, 4, 0x504e0105)
        inverse.update(header)
        total += len(header)
        state = f.read(4232)
        inverse.update(state)
        total += len(state)
        assert f.read(16) == extension
        for b in iter(lambda: f.read(1 << 20), b""):
            inverse.update(b)
            total += len(b)
    original = digest_body(capture)
    assert {"bytes": total, "sha256": inverse.hexdigest()} == original
    report = {
        "schema": "si2-known-controller-entry-sidecar/2", "host_only": True,
        "fresh_evidence_after_tmp_reset": True, "physical_equivalence_claimed": False,
        "capture": pin(capture), "converted_snapshot": pin(output),
        "effective_initial_NAND_sha256": effective, "effective_final_NAND_sha256": effective,
        "actual_runtime_entry": entry, "actual_last_reset_command": commands[0],
        "controller_at_suspend": suspended,
        "address_cycle_state": {"known": True, "remaining": 0,
            "basis": "Actual guest RESET FF observed, no subsequent NAND command, and actual function-static remainder observed through pointer at OS entry. No value is inferred from PN0105's omitted field."},
        "complete_capture": pin(result), "observer_trace": pin(d / "history.jsonl.gz"),
        "nand_trace": pin(d / "nand.jsonl.gz"),
        "source_flash": pin(ROOT / "model/core-usb-pmu-pl022-v2/flash.cpp"),
        "observer_source": pin(ROOT / "model/headless-usb-pmu-pl022-v2/history_observer.inc"),
        "model": r["inputs"][-1],
        "source_reconstruction": pin(ROOT / "model/SOURCE-RECONSTRUCTION.json"),
        "old_uninstrumented_capture_available": False,
        "equivalence_to_uninterrupted_reference": "Requires separate fresh CONTINUITY-v2.json; not asserted by this conversion.",
        "normalized_snapshot_body": normalized_body(capture), "snapshot_stream": original,
        "conversion": {"header_version_offset": 4, "from": "0x504e0105", "to": "0x504e0106",
            "insert_stream_offset": 5296, "insert_hex": extension.hex(),
            "all_remaining_bytes_unchanged": True, "inverse_decompressed_stream": original},
        "lost_previous_capture_sha256_for_identification_only": "daaa0d9e5c3fa40b4bbf8bd01138018ec6f0c8f51244ccf467aa598460fc1c70",
        "compressed_old_identity_not_claimed": "Serialized host function pointers depend on ASLR/link addresses. New output is pinned by its actual SHA.",
        "reproduction_tool": pin(__file__),
    }
    exclusive(ROOT / "KNOWN-ENTRY.json", report)
    print(json.dumps({k: report[k] for k in ("capture", "converted_snapshot", "address_cycle_state")}, indent=2))


if __name__ == "__main__":
    main()
