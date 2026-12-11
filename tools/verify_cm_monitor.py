#!/usr/bin/env python3
"""Replay the bounded synthetic CM monitor fixture on a private NAND copy."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binary", type=Path, required=True)
    ap.add_argument("--nand", type=Path, required=True)
    ap.add_argument("--boot1", type=Path, required=True)
    for name in ("monitor", "stub", "dtb", "guest"):
        ap.add_argument("--" + name, type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    pins = json.loads((ROOT / "evidence/cm-monitor-runtime-inputs.json").read_text())
    for name, item in pins.items():
        assert sha(getattr(args, name)) == item["sha256"], name
    assert sha(args.nand) == "0c0f70748af6d8f92c73033093231601301f46a1fed5588e71c070315de5787c"
    assert sha(args.boot1) == "0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80"
    build = json.loads((ROOT / "evidence/canonical-cm-monitor-v2-build.json").read_text())
    assert sha(args.binary) == build["binary"]["sha256"]
    output = args.output.resolve()
    with tempfile.TemporaryDirectory(prefix="phoe-cm-monitor-", dir="/tmp") as work:
        copy = Path(work) / "post-reinstall-copy.raw"
        shutil.copyfile(args.nand, copy)
        copy.chmod(0o444)
        original_hash = sha(args.nand)
        assert sha(copy) == original_hash
        command = [str(args.binary.resolve()), "--model", "cm-cas", "--cm-identity-profile",
                   "observed-cm-cas-20261205", "--boot1", str(args.boot1.resolve()),
                   "--flash", str(copy), "--payload", str(args.stub.resolve()),
                   "--entry", "0x10000000", "--load", "0x10010000", str(args.monitor.resolve()),
                   "--load", "0x11000000", str(args.dtb.resolve()),
                   "--load", "0x11800000", str(args.guest.resolve()),
                   "--max-guest-us", "5000000", "--max-wall-seconds", "30",
                   "--max-instructions", "20000000", "--stop-on-bad",
                   "--summary", str(output / "summary.json"), "--trace", str(output / "trace.jsonl"),
                   "--trace-limit", "0", "--io-trace-limit", "4096",
                   "--dump", "0x11800100", "16", str(output / "guest-words.bin")]
        env = dict(os.environ, PN_NAND_READONLY="1", PN_NAND_AUDIT=str(output / "nand.jsonl"),
                   PN_NAND_AUDIT_MAX_SITES="65536")
        with (output / "stdout.log").open("wb") as out, (output / "stderr.log").open("wb") as err:
            run = subprocess.run(command, env=env, stdout=out, stderr=err, timeout=35)
        summary = json.loads((output / "summary.json").read_text())
        events = [json.loads(x) for x in (output / "nand.jsonl").read_text().splitlines()]
        footer = [x for x in events if x["kind"] == "summary"]
        coverage = [x for x in events if x["kind"] == "audit-coverage"]
        words = list(struct.unpack("<4I", (output / "guest-words.bin").read_bytes()))
        checks = {
            "explicit_corrected_profile": summary.get("canonical_model_profile") == "cm-monitor-v2" and
                                         summary.get("cp15_user_privilege_enforced") is True and
                                         summary.get("uart_snapshot_supported") is False,
            "expected_instruction_stop": run.returncode == 0 and summary["stop_reason"] == "instruction-limit",
            "bounded_20M_instructions": summary["instructions"] == 20000000,
            "actual_user_mode": summary["cpsr"] & 31 == 16,
            "guest_completed": words == [0x800001D3, 0x80000010, 0x41069265, 42],
            "no_unknown_mmio": summary["unsupported_accesses"] == 0,
            "cp15_exception_observed": summary["exception_counts"][1] == 1,
            "initial_shadow_prefetch": summary["exception_counts"][3] == 1,
            "complete_audit": len(coverage) == 1 and coverage[0]["complete"] and not coverage[0]["overflow"],
            "no_nand_commands": len(footer) == 1 and not footer[0]["commands"] and
                                footer[0]["program_attempts"] == footer[0]["erase_attempts"] == 0,
            "original_and_copy_unchanged": sha(args.nand) == sha(copy) == original_hash,
        }
        result = {
            "schema": "root-cm-monitor-component-review/1", "pass": all(checks.values()),
            "checks": checks, "command": command, "binary": build["binary"],
            "profile": "cm-monitor-v2", "input_nand_sha256": original_hash,
            "input_nand_phase": "physical post-incident and post-stock-reinstall dump, private copy only",
            "guest_words": [hex(x) for x in words], "exception_counts": summary["exception_counts"],
            "source_sha256": sha(__file__), "monitor_inputs": pins,
            "limits": ["52-byte synthetic guest only", "No TI OS guest", "No DMA qualification",
                       "No physical execution", "Expected guest faults handled by monitor",
                       "No UART snapshot support in this explicit profile"],
            "hardware_admitted": False,
        }
        (ROOT / "evidence/root-cm-monitor-review.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps({"pass": result["pass"], "checks": checks, "guest_words": result["guest_words"]}))
        if not result["pass"]:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
