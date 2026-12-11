#!/usr/bin/env python3
"""Exercise host-only interrupted block recovery on a disposable real-dump copy."""
import argparse
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "host"))
from phoenand import VirtualNand
from phoenand.protocol import ERASE, request, decode_reply
from phoenand.recovery import restore_virtual_model

EXPECTED = "0c0f70748af6d8f92c73033093231601301f46a1fed5588e71c070315de5787c"


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while data := f.read(1 << 20):
            h.update(data)
    return h.hexdigest()


def interrupted(database, copy, image_id):
    with VirtualNand(database, base=copy, base_sha256=EXPECTED) as target:
        def event(kind, block, page):
            if kind == "after_program":
                os._exit(77)
        restore_virtual_model(target, copy, backup_sha256=EXPECTED,
                              image_id=image_id, event=event)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--nand", type=Path, required=True)
    ap.add_argument("--report", type=Path, required=True)
    args = ap.parse_args()
    if sha(args.nand) != EXPECTED or args.nand.stat().st_size != 138412032:
        raise SystemExit("Refused: exact pinned post-reinstall input required")
    with tempfile.TemporaryDirectory(prefix="phoe-recovery-model-", dir="/tmp") as tmp:
        copy = Path(tmp) / "immutable-copy.raw"
        with args.nand.open("rb") as f, copy.open("xb") as g:
            shutil.copyfileobj(f, g, 1 << 20)
        os.chmod(copy, 0o444)
        assert sha(copy) == EXPECTED
        database = Path(tmp) / "model-target.sqlite"
        with VirtualNand(database, base=copy, base_sha256=EXPECTED, create=True) as target:
            image_id = target.image_uuid
            ticket = bytes.fromhex("88112233445566778899aabbccddeeff")
            for seq, block in enumerate((1, 32, 144), 1):
                raw = request(ERASE, seq, ticket, image_id=bytes.fromhex(image_id), page=block*64)
                assert decode_reply(target.exchange(raw, ticket=ticket), raw).result == 0
        process = multiprocessing.get_context("fork").Process(
            target=interrupted, args=(database, copy, image_id))
        process.start(); process.join(60)
        if process.is_alive():
            process.terminate(); process.join()
            raise RuntimeError("bounded model recovery timeout")
        assert process.exitcode == 77, process.exitcode
        with VirtualNand(database, base=copy, base_sha256=EXPECTED) as target:
            result = restore_virtual_model(target, copy, backup_sha256=EXPECTED, image_id=image_id)
            repeated = restore_virtual_model(target, copy, backup_sha256=EXPECTED, image_id=image_id)
            assert repeated["successful_mutations"] == 0
        assert sha(copy) == sha(args.nand) == EXPECTED
        report = {"schema": "root-real-seed-model-recovery-verification/1", "status": "PASS",
                  "input_sha256": EXPECTED, "input_size": args.nand.stat().st_size,
                  "damage": "virtual erases of blocks1,32,144 in separate SQLite COW only",
                  "interruption": "actual child process os._exit(77) after first completed virtual program",
                  "interrupted_exitcode": process.exitcode, "recovery": result,
                  "repeat_without_mutations": repeated, "original_unchanged": True,
                  "source_hashes": {str(p.relative_to(ROOT)): sha(p) for p in (
                      ROOT / "host/phoenand/recovery.py", ROOT / "host/phoenand/store.py",
                      ROOT / "host/phoenand/protocol.py", Path(__file__))},
                  "limits": ["model completed-command semantics, not physical interrupted pulses",
                             "host recovery executor survives loss of guest Boot2; physical entry not built",
                             "unknown changed bad markers rejected; no physical BBM remapping",
                             "no raw writer, TNS, USB command, hardware experiment or physical recovery qualification"]}
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "pages_compared": result["pages_compared"],
                      "final_sha256": result["final_sha256"], "report": str(args.report)}))


if __name__ == "__main__":
    main()
