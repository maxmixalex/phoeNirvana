#!/usr/bin/env python3
"""Independently reconstruct every endpoint page from flat input plus full deltas."""
import argparse
import collections
import gzip
import hashlib
import json
from pathlib import Path
import struct
from history import ROOT, pin, exclusive
from compare_pair_effects import blocks, records


def page_table(path):
    with gzip.open(path, "rb") as f:
        raw = f.read()
    assert raw[:8] == b"PNPAGES1"
    assert struct.unpack_from("<4I", raw, 8) == (2112, 65536, 2048, 64)
    assert len(raw) == 24 + 64 * 65536
    return raw[24:]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run")
    ap.add_argument("--base", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    d = ROOT / "runs" / args.run
    r = json.loads((d / "result.json").read_text())
    assert r["complete"] and r["inputs_unchanged"]
    base = pin(args.base)
    assert base["bytes"] == 138412032
    assert base["sha256"] == r["endpoints"][0]["sha256_raw"]
    before, after = [blocks(d / (n + ".delta.gz")) for n in ("before", "after")]
    assert before.keys() == after.keys()
    initial, final = [page_table(d / (n + ".pages.gz")) for n in ("initial", "final")]
    events = records(d / "nand.jsonl.gz")
    intents = [x for x in events if x["kind"] == "mutation-intent"]
    commits = [x for x in events if x["kind"] == "mutation-committed"]
    footer = [x for x in events if x["kind"] == "summary"]
    coverage = [x for x in events if x["kind"] == "audit-coverage"]
    assert len(footer) == len(coverage) == 1 and coverage[0]["complete"] and not coverage[0]["overflow"]
    assert len(intents) == len(commits) == footer[0]["program_attempts"] + footer[0]["erase_attempts"]
    assert {x["block"] for x in intents} == set(after)
    assert all(a["seq"] < b["seq"] and a["row"] == b["row"] for a, b in zip(intents, commits))
    hashes = {s: {k: hashlib.sha256() for k in ("raw", "main", "oob")} for s in ("initial", "final")}
    counts = collections.Counter()
    with args.base.open("rb") as f:
        for block in range(1024):
            original = f.read(64 * 2112)
            assert len(original) == 64 * 2112
            if block in before:
                assert before[block] == original, ("preimage", block)
            modified = after.get(block, original)
            for stage, raw in (("initial", original), ("final", modified)):
                hashes[stage]["raw"].update(raw)
            for index in range(64):
                page = block * 64 + index
                left, right = [x[index * 2112:(index + 1) * 2112] for x in (original, modified)]
                for stage, raw, table in (("initial", left, initial), ("final", right, final)):
                    assert hashlib.sha256(raw[:2048]).digest() + hashlib.sha256(raw[2048:]).digest() == table[page * 64:(page + 1) * 64], (stage, page)
                    hashes[stage]["main"].update(raw[:2048])
                    hashes[stage]["oob"].update(raw[2048:])
                counts["pages_verified"] += 1
                if left != right:
                    counts["changed_pages"] += 1
                    counts["main_changed_bytes"] += sum(a != b for a, b in zip(left[:2048], right[:2048]))
                    counts["oob_changed_bytes"] += sum(a != b for a, b in zip(left[2048:], right[2048:]))
                else:
                    counts["unchanged_pages"] += 1
        assert not f.read(1)
    computed = {s: {k: h.hexdigest() for k, h in parts.items()} for s, parts in hashes.items()}
    assert computed["initial"]["raw"] == r["endpoints"][0]["sha256_raw"]
    assert computed["final"]["raw"] == r["endpoints"][1]["sha256_raw"]
    assert pin(args.base) == base
    report = {"schema": "si2-independent-all-page-endpoint-verification/1", "passed": True,
        "run": pin(d / "result.json"), "flat_base": base, "counts": dict(counts),
        "hashes": computed, "touched_blocks": sorted(after),
        "all_before_blocks_equal_flat_input": True, "all_65536_initial_and_final_main_OOB_pages_verified": True,
        "whole_final_NAND_reconstructible_without_emulator": True,
        "no_full_NAND_output_written": True, "source_unchanged": True,
        "inputs": [pin(d / n) for n in ("initial.pages.gz", "final.pages.gz", "before.delta.gz", "after.delta.gz", "nand.jsonl.gz")],
        "physical_incident_stage_proven": False, "tool": pin(__file__)}
    exclusive(args.output, report)
    print(json.dumps({"run": args.run, "passed": True, "counts": dict(counts), "final_raw": computed["final"]["raw"]}, indent=2))


if __name__ == "__main__":
    main()
