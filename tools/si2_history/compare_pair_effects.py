#!/usr/bin/env python3
"""Compare two completed counterfactual runs without equating counts to bytes."""
import argparse
import collections
import gzip
import json
from pathlib import Path
import struct
from history import ROOT, pin, exclusive


def records(path):
    with gzip.open(path, "rt") as f:
        return [json.loads(line) for line in f]


def blocks(path):
    with gzip.open(path, "rb") as f:
        b = f.read()
    assert b[:8] == b"PNDELTA1"
    page, pages, log, count = struct.unpack_from("<4I", b, 8)
    assert (page, pages, log) == (2112, 65536, 6)
    pos, out, size = 24, {}, page * (1 << log)
    for _ in range(count):
        block = struct.unpack_from("<I", b, pos)[0]
        pos += 4
        assert block not in out
        out[block] = b[pos:pos + size]
        assert len(out[block]) == size
        pos += size
    assert pos == len(b)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--left", default="real-CM23-r2")
    ap.add_argument("--right", default="real-CM24")
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    dirs = [ROOT / "runs" / n for n in (args.left, args.right)]
    runs = [json.loads((d / "result.json").read_text()) for d in dirs]
    assert all(r["complete"] for r in runs)
    ev = [records(d / "nand.jsonl.gz") for d in dirs]
    mutations = [[{k: v for k, v in x.items() if k != "seq"} for x in e
                  if x["kind"] in ("mutation-intent", "mutation-committed")] for e in ev]
    diffs, fields = [], collections.Counter()
    for i, (a, b) in enumerate(zip(*mutations)):
        changed = {k: [a.get(k), b.get(k)] for k in set(a) | set(b) if a.get(k) != b.get(k)}
        if changed:
            fields.update(changed.keys())
            diffs.append({"record_index": i, "kind": a["kind"], "row": a.get("row"), "fields": changed})
    bs = [blocks(d / "after.delta.gz") for d in dirs]
    shared_blocks = sorted(bs[0].keys() & bs[1].keys())
    changed_blocks = []
    for block in shared_blocks:
        a, b = bs[0][block], bs[1][block]
        offsets = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        if offsets:
            changed_blocks.append({
                "block": block, "changed_bytes": len(offsets),
                "main_bytes": sum(i % 2112 < 2048 for i in offsets),
                "oob_bytes": sum(i % 2112 >= 2048 for i in offsets),
                "physical_pages": sorted({block * 64 + i // 2112 for i in offsets}),
                "sample_differences": [{"raw_offset": block * 64 * 2112 + i,
                    "page": block * 64 + i // 2112, "column": i % 2112,
                    "left": a[i], "right": b[i]} for i in offsets[:64]],
            })
    operation_fields = ("kind", "operation", "row", "column", "block", "raw_offset", "bytes", "pc_raw", "write_enabled")
    report = {
        "schema": "si2-completed-pair-storage-difference/1", "runs": [pin(d / "result.json") for d in dirs],
        "mutation_record_counts": [len(x) for x in mutations],
        "same_ordered_operation_types_rows_columns_blocks": len(mutations[0]) == len(mutations[1]) and all(
            all(a.get(k) == b.get(k) for k in operation_fields) for a, b in zip(*mutations)),
        "ordered_records_equal_ignoring_sequence_only": mutations[0] == mutations[1],
        "differing_paired_mutation_record_count": len(diffs), "differing_fields": dict(fields),
        "first_20_differing_records": diffs[:20],
        "different_touched_block_sets": [sorted(bs[0].keys() - bs[1].keys()), sorted(bs[1].keys() - bs[0].keys())],
        "changed_final_shared_blocks": changed_blocks,
        "total_final_differing_bytes_in_shared_blocks": sum(x["changed_bytes"] for x in changed_blocks),
        "endpoints": [r["endpoints"] for r in runs], "frames": [pin(d / "frame.ppm") for d in dirs],
        "cause_of_content_difference_not_attributed_by_this_comparison": True,
        "physical_causality_claimed": False, "tool": pin(__file__),
    }
    exclusive(args.output, report)
    print(json.dumps({k: v for k, v in report.items() if k not in ("first_20_differing_records", "changed_final_shared_blocks", "endpoints")}, indent=2))
    print("changed blocks", [(x["block"], x["changed_bytes"], x["physical_pages"]) for x in changed_blocks])


if __name__ == "__main__":
    main()
