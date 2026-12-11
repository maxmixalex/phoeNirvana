#!/usr/bin/env python3
"""Replay the completed CM20 plan with only explicitly audited media replaced.

Separate experiment role: never weakens history.py's original-media assertions.
All model arguments, CPU/RAM snapshot, CM20 raw, clock and guards are inherited
from the completed baseline plan and checked before starting the new process.
"""
import argparse
import collections
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from history import ROOT, pin, exclusive

ORIGINAL = "0c0f70748af6d8f92c73033093231601301f46a1fed5588e71c070315de5787c"
DERIVED = "640c0431daaaa8c07d9f7698eaf6684b7c2ed0804ca50229234612e8fe4fdb12"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--intervention", type=Path, required=True)
    ap.add_argument("--name", default="resource-CM20")
    args = ap.parse_args()
    assert args.name.startswith("resource-CM20") and "/" not in args.name
    src = args.intervention.resolve()
    audit_path, export_path = src / "INDEPENDENT-AUDIT.json", src / "plan/EXPORT.json"
    audit, exported = [json.loads(p.read_text()) for p in (audit_path, export_path)]
    flat = src / "resource-intervention-flat.raw"
    assert pin(flat)["sha256"] == exported["sha256"] == audit["flat_sha256"] == DERIVED
    assert exported["source_backup_sha256"] == audit["source_backup_sha256"] == ORIGINAL
    assert exported["source_unchanged"] and exported["native_namespace_after_and_fresh_reopen_verified"]
    assert exported["only_requested_file_paths"] == ["A:\\phoe-os.tcc2"]
    assert audit["only_added_namespace_path"] == "A:\\phoe-os.tcc2"
    assert audit["new_file"] == {"path": "A:\\phoe-os.tcc2", "bytes": 14544630,
        "sha256": "7a7fea033432820d204d0daeec73fdbf64dfaed9e1d56bf55d47381e0d0d39a0"}
    assert audit["old_entries_unchanged"] == 348 and audit["old_files_unchanged"] == 62
    assert audit["after_and_fresh_all_file_hashes"] and audit["source_inputs_unchanged"]
    assert audit["model_only"] and audit["executed_component_version"] == "OS6.4"
    assert not audit["original_stock31_physical_backend"] and not audit["original_incident_causality"]
    create, verify = src / "plan/create/RESULT.json", src / "plan/verify/RESULT.json"
    assert pin(create)["sha256"] == exported["create_result_sha256"]
    assert pin(verify)["sha256"] == exported["verify_result_sha256"]
    baseline_dir = ROOT / "runs/real-CM20"
    baseline = json.loads((baseline_dir / "result.json").read_text())
    plan = json.loads((baseline_dir / "plan.json").read_text())
    assert baseline["complete"] and baseline["inputs_unchanged"]
    assert baseline["storage_role"] == "post-reinstall-counterfactual"
    assert baseline["endpoints"][0]["sha256_raw"] == ORIGINAL
    raw = ROOT / "variants/CM20.entry.bin"
    if not raw.exists():
        subprocess.run([sys.executable, str(ROOT / "prepare_variant.py"), "CM20"], check=True)
    intervention = json.loads((ROOT / "variants/CM20.intervention.json").read_text())
    assert pin(raw) == intervention["load_input"]
    assert pin(raw)["sha256"] == "a0c002f12b9f8065fc7d66e7c985102fe84a9a364fd1d599d8188fcfe2ae57e1"
    assert all(pin(x["path"]) == x for x in plan["inputs_before"])
    known = json.loads((ROOT / "KNOWN-ENTRY.json").read_text())
    real_entry = json.loads((ROOT / "REAL-ENTRY.json").read_text())
    assert known["address_cycle_state"] ["known"] and known["address_cycle_state"]["remaining"] == 0
    assert real_entry["known_address_remainder"] == 0
    copy = ROOT / "inputs/CM20-resource-only-private.raw"
    assert not copy.exists() and shutil.disk_usage(ROOT).free > 400 * 1024 * 1024
    with flat.open("rb") as f, copy.open("xb") as g:
        shutil.copyfileobj(f, g, 1 << 20)
    copy.chmod(0o444)
    assert pin(copy)["sha256"] == DERIVED and pin(copy)["bytes"] == 138412032
    d = ROOT / "runs" / args.name
    d.mkdir()
    argv = [v.replace(str(baseline_dir), str(d)) for v in plan["argv"]]
    assert argv[argv.index("--snapshot-in") + 1] == real_entry["outputs"][1]["path"]
    assert pin(argv[argv.index("--snapshot-in") + 1]) == real_entry["outputs"][1]
    assert argv[argv.index("--load") + 1:argv.index("--load") + 3] == ["0x10000000", str(raw)]
    assert argv[argv.index("--max-wall-seconds") + 1] == "240"
    assert argv[argv.index("--max-guest-us") + 1] == "150000000"
    assert argv[argv.index("--max-instructions") + 1] == "14000000000"
    selected_env = {k: v.replace(str(baseline_dir), str(d)) for k, v in plan["environment"].items()}
    selected_env["PN_AUDIT_SNAPSHOT_FLASH"] = str(copy)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PN_")}
    env.update(selected_env)
    assert selected_env["PN_NAND_READONLY"] == selected_env["PN_HISTORY_SPARSE_FLAGS"] == "1"
    assert [v.replace(str(d), str(baseline_dir)) for v in argv] == plan["argv"]
    recovered_env = {k: v.replace(str(d), str(baseline_dir)) for k, v in selected_env.items()}
    recovered_env["PN_AUDIT_SNAPSHOT_FLASH"] = plan["environment"]["PN_AUDIT_SNAPSHOT_FLASH"]
    assert recovered_env == plan["environment"]
    proof_paths = [audit_path, export_path, create, verify, ROOT / "KNOWN-ENTRY.json", ROOT / "REAL-ENTRY.json"]
    before = [pin(x["path"]) for x in plan["inputs_before"]] + [pin(p) for p in [flat, copy, *proof_paths]]
    scope = "Audited native OS6.4 REL/FFX addition of only A:/phoe-os.tcc2 to post-reinstall3.1 media. Same completed CM20 entry/CPU/RAM/code/clock/arguments; media and output paths alone replaced. Not historical incident replay."
    exclusive(d / "plan.json", {"argv": argv, "environment": selected_env, "inputs_before": before,
        "storage_role": "post-reinstall-single-resource-intervention", "scope": scope,
        "baseline_plan": pin(baseline_dir / "plan.json"), "baseline_result": pin(baseline_dir / "result.json"),
        "same_argv_except_output_paths": True, "same_environment_except_media_and_output_paths": True,
        "snapshot_CPU_RAM_controller_bytes_unchanged": True, "source_proofs": [pin(p) for p in proof_paths],
        "baseline_hash_provenance": audit["baseline_hash_provenance"], "unmeasured_metadata": audit["unmeasured_metadata"],
        "normal_allocation_and_metadata_changes_are_part_of_the_media_intervention": True,
        "guard_RSS_KiB": 900000, "guard_wall_seconds": 260, "tool": pin(__file__)})
    start, resources, forced = time.monotonic(), [], None
    with (d / "console.log").open("xb") as f:
        proc = subprocess.Popen(argv, env=env, stdout=f, stderr=subprocess.STDOUT)
        while proc.poll() is None:
            try:
                status = Path(f"/proc/{proc.pid}/status").read_text().splitlines()
                rss = next((int(x.split()[1]) for x in status if x.startswith("VmRSS:")), 0)
            except FileNotFoundError:
                rss = 0
            resources.append({"seconds": round(time.monotonic() - start, 3), "RSS_KiB": rss})
            if rss > 900000:
                forced = "RSS exceeded 900000 KiB bound"
            if time.monotonic() - start > 260:
                forced = "external 260s wall deadline"
            if forced:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                break
            time.sleep(.25)
        rc = proc.wait()
    events = []
    if (d / "nand.jsonl").exists():
        for line in (d / "nand.jsonl").read_text().splitlines():
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                events.append({"kind": "torn-final-line"})
    sm = json.loads((d / "summary.json").read_text()) if (d / "summary.json").exists() else None
    kinds = collections.Counter(x["kind"] for x in events)
    footer = [x for x in events if x["kind"] == "summary"]
    after = [pin(x["path"]) for x in before]
    report = {"schema": "si2-resource-intervention-run/1", "name": args.name, "returncode": rc,
        "forced_stop": forced, "wall_seconds": time.monotonic() - start,
        "peak_RSS_KiB": max((x["RSS_KiB"] for x in resources), default=0), "resources": resources,
        "inputs_unchanged": before == after, "summary": sm, "kinds": dict(kinds), "footer": footer,
        "inputs": before, "host_only": True, "storage_role": "post-reinstall-single-resource-intervention",
        "counterfactual": True, "baseline": pin(baseline_dir / "result.json"), "scope": scope,
        "complete": bool(rc == 0 and footer and not kinds["audit-capacity-exceeded"] and before == after and sm and sm["stop_reason"] in ("instruction-limit", "guest-time-limit")),
        "endpoints": [x for x in events if x["kind"] == "nand-endpoint-hash"], "outputs": []}
    for name in ("trace.jsonl", "nand.jsonl", "history.jsonl", "initial.pages", "final.pages", "before.delta", "after.delta"):
        p = d / name
        if p.exists():
            original = pin(p)
            with p.open("rb") as f, gzip.open(str(p) + ".gz", "xb") as g:
                shutil.copyfileobj(f, g, 1 << 20)
            report["outputs"].append({"raw": original, "compressed": pin(str(p) + ".gz")})
            p.unlink()
    exclusive(d / "result.json", report)
    print(json.dumps({k: report[k] for k in ("name", "returncode", "complete", "wall_seconds", "peak_RSS_KiB", "inputs_unchanged", "kinds")}, indent=2))
    if not report["complete"]:
        raise SystemExit("Incomplete resource intervention retained; not accepted")


if __name__ == "__main__":
    main()
