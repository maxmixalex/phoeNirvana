#!/usr/bin/env python3
"""Rebuild the frozen history source profile from surviving, pinned SI-1 files.

This prepares source only. Compilation is a separate explicitly scheduled step.
Never modifies the historical source, evidence, or the current canonical core.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


def pin(p):
    p = Path(p)
    return {"path": str(p.resolve()), "bytes": p.stat().st_size,
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}


def write_json(p, obj):
    with p.open("x") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--si1", type=Path, default=Path("/path/to/private-workspace"))
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    sources = Path(__file__).resolve().parent
    si1, out = args.si1.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    original = si1 / "emulator_audit/build"
    baseline = json.loads((si1 / "cm24_replay/BUILD.json").read_text())
    inputs = []
    for name, expected in baseline["source_pins"].items():
        p = original / name
        actual = pin(p)
        assert actual["sha256"] == expected, (name, actual)
        target = out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, target)
        inputs.append(actual)
    core = out / "core-usb-pmu-pl022-v2"
    headless = out / "headless-usb-pmu-pl022-v2"
    stages = []

    def apply(p, expected):
        actual = pin(p)
        assert actual["sha256"] == expected, actual
        proc = subprocess.run(["patch", "-p1", "--batch", "--fuzz=0", "--input", str(p)],
                              cwd=out, capture_output=True, text=True)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        stages.append({"input": actual, "stdout": proc.stdout, "stderr": proc.stderr})

    apply(si1 / "model_hardening/observer-cap-only.patch",
          "ea03b8d48c613048347aa8780e02047330ec2c53863e864e31fbb1136c31a9ab")
    assert pin(core / "nand_audit.inc")["sha256"] == "464c80a0976d8080cfb9b33b86e01f279d5c78105b5910b379ccb1ffe54ceaf2"
    apply(si1 / "cm24_replay/maintenance-aggregation.patch",
          "56415e3150a2c365eb3de98eb2260aec0fe420c03251fac6159a86f43d870d33")
    assert pin(core / "nand_audit.inc")["sha256"] == "dd43b508e64d6f92e10aed1a8b7e6e8599f87b92de70326e8ccf322a5b2ac9ea"
    apply(si1 / "cm24_replay/endpoint-observer.patch",
          "ab245d8eef0f5b4e433c078998b783f945c57244bc5afdcdf8a6a878ced0b71e")
    for name, expected in {
        "endpoint_observer.inc": "c4a5191740f82fcffde2373f07ff9a82b9143336ed3cbc63b0ed98d767abb443",
        "endpoint_residency.inc": "0d07effda48307bb086f02f0900b178cce7b9c8029566a395a903dea128a34ee",
    }.items():
        p = si1 / "cm24_replay" / name
        assert pin(p)["sha256"] == expected
        shutil.copyfile(p, core / name)
        inputs.append(pin(p))
    assert pin(core / "flash.cpp")["sha256"] == "7addc854223ca1f021861ada4694117682a28b011c82dde2135e52cfcd43f769"
    assert pin(core / "nand_audit.inc")["sha256"] == "29d30857d51b16aa7d49015c1c56d434deef30f70010f76472f3e41305b04e5d"
    endpoint_sources = {str(p.relative_to(out)): pin(p) for p in out.rglob("*") if p.is_file()}
    apply(sources / "history-observer.patch",
          "9647f24bcfbb1b88569db8b17c9fb97a9a5904dd56af56a0d162740518cf20db")
    for name, target, expected in [
        ("history_observer.inc", headless, "26886231a40f3684d8d598c0e23f15fdf36e51b734e03d39e0706384a5a7be2e"),
        ("endpoint_residency.inc", core, "65dcf0e1a22ec041262f53e8c0b5f175a9867924188c9fcffc7832803b201f41"),
        ("sparse_flags.inc", core, "227a618525ba6bdcd396341e793b10959b0b2c20c9c7d872bd74900e2fe6177e"),
    ]:
        p = sources / name
        assert pin(p)["sha256"] == expected
        shutil.copyfile(p, target / name)
        inputs.append(pin(p))
    p = core / "mem.c"
    text = p.read_text()
    assert hashlib.sha256(text.encode()).hexdigest() == "4412edea2c82e713a3055917eee1953231429dc61d291000beedf3577075cf74"
    text = "#define _GNU_SOURCE\n#include <sys/mman.h>\n" + text
    before = "&& memset(mem_and_flags + MEM_MAXSIZE, 0, MEM_MAXSIZE) // Set all flags to 0"
    assert text.count(before) == 1
    text = text.replace(before, "&& pn_history_zero_flags() // Exact same all-zero flags, sparse host backing when enabled")
    before = "bool memory_resume(const emu_snapshot *snapshot)"
    assert text.count(before) == 1
    text = text.replace(before, '\n#include "sparse_flags.inc"\n' + before)
    p.write_text(text)
    assert pin(p)["sha256"] == "3a94e2e42fc57c9adb328ac012f514b0175947a809b23b531b4ac1c3f8e9431a"
    assert pin(core / "flash.cpp")["sha256"] == "1f7104cd1fe306b657f766aae1e9ee7354ef6390f63682f755d8e577ee192677"
    final = {str(p.relative_to(out)): pin(p) for p in out.rglob("*") if p.is_file()}
    changed = sorted(n for n, x in final.items() if n not in endpoint_sources or x["sha256"] != endpoint_sources[n]["sha256"])
    assert changed == ["core-usb-pmu-pl022-v2/endpoint_residency.inc", "core-usb-pmu-pl022-v2/flash.cpp", "core-usb-pmu-pl022-v2/mem.c", "core-usb-pmu-pl022-v2/sparse_flags.inc", "headless-usb-pmu-pl022-v2/history_observer.inc", "headless-usb-pmu-pl022-v2/main.cpp"]
    assert all(pin(x["path"]) == x for x in inputs)
    report = {
        "schema": "si2-history-source-reconstruction/1", "new_observation_after_tmp_reset": True,
        "compiled": False, "emulator_executed": False, "historical_inputs_unchanged": True,
        "original_source_pins": inputs, "patch_steps": stages,
        "endpoint_profile_sources": endpoint_sources, "history_profile_sources": final,
        "changed_files_from_SI1_endpoint_profile": changed,
        "matches_prior_retained_source_hashes": True,
        "snapshot_protocol": "PN0105; actual entry remainder observed, then proven sidecar conversion only",
        "build_command": ["make", "-j1", "TRANSLATION_ENABLED=FALSE", "SUPPORT_LINUX=TRUE", "LFLAGS=-pie", "LIBS=-lz -lcrypto"],
        "old_binary_sha256_for_comparison_only": "38c5adc68b3cbedc3b7970de069380bdc06e1e61a41f003a7593a69303eb3977",
        "binary_reproducibility_limit": "Host compiler/build paths and debug info can change binary bytes. A new build must be hashed; never claim the old binary SHA without comparing.",
        "tool": pin(__file__),
    }
    write_json(out / "SOURCE-RECONSTRUCTION.json", report)
    print(json.dumps({"output": str(out), "source_files": len(final), "changed_files": changed}, indent=2))


if __name__ == "__main__":
    main()
