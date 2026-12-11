#!/usr/bin/env python3
"""Root review of all CM24 endpoint pages; does not execute the historical OS."""
import argparse
import collections
import ctypes as ct
import gzip
import hashlib
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
PAGE = 2112
BLOCK = PAGE * 64
PAGES = 65536


class Metrics(ct.LittleEndianStructure):
    _fields_ = [("manufacturer", ct.c_uint8), ("device", ct.c_uint8),
                ("page_size", ct.c_uint16), ("block_shift", ct.c_uint8), ("pages", ct.c_uint32)]


class Phx(ct.LittleEndianStructure):
    _fields_ = [("operation", ct.c_uint32), ("address", ct.c_uint8 * 7),
                ("size", ct.c_uint32), ("ram", ct.c_uint32), ("ecc", ct.c_uint32)]


class Spi(ct.LittleEndianStructure):
    _fields_ = [("command", ct.c_uint8), ("address", ct.c_uint32),
                ("cycles", ct.c_uint8), ("dummy", ct.c_uint8), ("parameters", ct.c_bool)]


class NandState(ct.LittleEndianStructure):
    # Reconstructed from the pinned C struct, including its natural padding.
    _fields_ = [("metrics", Metrics), ("phx", Phx), ("spi", Spi), ("writable", ct.c_bool),
                ("modified", ct.c_uint8 * 2048), ("row", ct.c_uint32), ("column", ct.c_uint32),
                ("address_state", ct.c_uint8), ("area", ct.c_uint8), ("buffer", ct.c_uint8 * 0x840),
                ("buffer_position", ct.c_int32), ("state", ct.c_int32)]


def file_sha(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def digest(data):
    return hashlib.sha256(data).digest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--replay-dir", type=Path, required=True)
    ap.add_argument("--snapshot", type=Path, required=True)
    ap.add_argument("--base", type=Path, required=True)
    args = ap.parse_args()
    assert ct.sizeof(NandState) == 4232 and NandState.modified.offset == 49
    assert file_sha(args.snapshot) == "7ff2213a62343abba69ed8d61e1a7476dbe58fcb8e1d84a44f565fe7c152a78e"
    assert file_sha(args.base) == "7e21d93b5306e212c015ca7a34ac2981c36673cfab1732d368d454cea5e20100"
    name = "cm24-full-r4-serialized-nowatch-endpoint"
    paths = []

    def inflate(suffix):
        p = args.replay_dir / (name + suffix + ".gz")
        paths.append({"path": str(p), "sha256": file_sha(p)})
        with gzip.open(p, "rb") as f:
            return f.read()

    def deltas(suffix):
        raw = inflate(suffix)
        assert raw[:8] == b"PNDELTA1"
        page, pages, shift, count = struct.unpack_from("<4I", raw, 8)
        assert (page, pages, shift) == (PAGE, PAGES, 6)
        assert len(raw) == 24 + count * (BLOCK + 4)
        result = {}
        for n in range(count):
            off = 24 + n * (BLOCK + 4)
            block = struct.unpack_from("<I", raw, off)[0]
            assert 0 <= block < 1024 and block not in result
            result[block] = raw[off + 4:off + 4 + BLOCK]
        return result

    def page_hashes(suffix):
        raw = inflate(suffix)
        assert raw[:8] == b"PNPAGES1"
        assert struct.unpack_from("<4I", raw, 8) == (PAGE, PAGES, 2048, 64)
        assert len(raw) == 24 + 64 * PAGES
        return raw[24:]

    before = deltas(".before.delta")
    after = deltas(".after.delta")
    initial_table = page_hashes(".initial.pages")
    final_table = page_hashes(".final.pages")
    assert before.keys() == after.keys()
    events = [json.loads(x) for x in inflate(".nand.jsonl").splitlines()]
    intents = [x for x in events if x["kind"] == "mutation-intent"]
    commits = [x for x in events if x["kind"] == "mutation-committed"]
    assert len(intents) == len(commits) == 729
    assert {x["block"] for x in intents} == set(after)
    for left, right in zip(intents, commits):
        assert left["seq"] < right["seq"] and left["row"] == right["row"]
    coverage = [x for x in events if x["kind"] == "audit-coverage"]
    assert len(coverage) == 1 and coverage[0]["complete"] and not coverage[0]["overflow"]
    counts = collections.Counter()
    hashes = {stage: {part: hashlib.sha256() for part in ("raw", "main", "oob", "first32_raw")}
              for stage in ("initial", "final")}
    with gzip.open(args.snapshot, "rb") as snap, args.base.open("rb") as base:
        # emu_snapshot.header = 2 uint32 + two 512-byte paths; separate identity tag = 32 bytes.
        header = snap.read(8 + 512 + 512)
        assert struct.unpack_from("<II", header) == (0xCAFEBEE0, 0x504E0105)
        assert len(snap.read(32)) == 32
        state = NandState.from_buffer_copy(snap.read(ct.sizeof(NandState)))
        assert (state.metrics.manufacturer, state.metrics.device, state.metrics.page_size,
                state.metrics.block_shift, state.metrics.pages) == (0xEC, 0xA1, PAGE, 6, PAGES)
        assert set(state.modified) <= {0, 1} and not any(state.modified[1024:])
        for block in range(1024):
            original = base.read(BLOCK)
            if state.modified[block]:
                original = snap.read(BLOCK)
            assert len(original) == BLOCK
            if block in before:
                assert original == before[block], ("snapshot preimage", block)
            final = after.get(block, original)
            for stage, raw in (("initial", original), ("final", final)):
                hashes[stage]["raw"].update(raw)
                if block < 32:
                    hashes[stage]["first32_raw"].update(raw)
            for index in range(64):
                page = block * 64 + index
                left = original[index * PAGE:(index + 1) * PAGE]
                right = final[index * PAGE:(index + 1) * PAGE]
                for stage, raw, table in (("initial", left, initial_table), ("final", right, final_table)):
                    assert digest(raw[:2048]) + digest(raw[2048:]) == table[page * 64:(page + 1) * 64], (stage, page)
                    hashes[stage]["main"].update(raw[:2048])
                    hashes[stage]["oob"].update(raw[2048:])
                counts["pages_compared"] += 1
                if left == right:
                    counts["identical_pages"] += 1
                else:
                    counts["changed_pages"] += 1
                    counts["main_changed_bytes"] += sum(a != b for a, b in zip(left[:2048], right[:2048]))
                    counts["oob_changed_bytes"] += sum(a != b for a, b in zip(left[2048:], right[2048:]))
    computed = {s: {p: v.hexdigest() for p, v in parts.items()} for s, parts in hashes.items()}
    reference = json.loads((args.replay_dir / (name + ".comparison.json")).read_text())
    assert dict(counts) == reference["counts"]
    for s, parts in computed.items():
        for p, v in parts.items():
            assert v == reference["hashes"][s][p]
    result = {"schema": "root-independent-cm24-endpoint-review/1", "pass": True,
              "counts": dict(counts), "hashes": computed, "changed_blocks": sorted(after),
              "input_pins": paths, "source_sha256": file_sha(__file__),
              "scope": "All initial/final main+OOB pages verified from compressed evidence and historical synthetic snapshot",
              "physical_incident_stage_proven": False, "legacy_missing_controller_state_remains_unknown": True}
    (ROOT / "evidence/root-cm24-endpoint-review.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"pass": True, "counts": dict(counts), "final_raw": computed["final"]["raw"]}))


if __name__ == "__main__":
    main()
