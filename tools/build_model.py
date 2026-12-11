#!/usr/bin/env python3
"""Build the canonical host model in a fresh temporary directory and verify it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", choices=["core", "cm-monitor-v2"], default="core")
    args = ap.parse_args()
    lock = json.loads((ROOT / "evidence/model-source-import.json").read_text())
    source = ROOT / "models/firebird"
    build = Path(tempfile.mkdtemp(prefix="phoe-si1-model-", dir="/tmp"))
    for item in lock["files"]:
        p = ROOT / item["path"]
        if sha(p) != item["sha256"]:
            raise RuntimeError("model input changed without reviewed lock update: " + str(p))
        out = build / p.relative_to(source)
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, out)
    commands = []
    profile_inputs = []
    helper_results = None
    if args.profile == "cm-monitor-v2":
        profile_lock = json.loads((ROOT / "evidence/cm-monitor-v2-profile-inputs.json").read_text())
        profile = ROOT / "models/profiles/cm-monitor-v2"
        for item in profile_lock["files"]:
            if sha(ROOT / item["path"]) != item["sha256"]:
                raise RuntimeError("unreviewed profile input: " + item["path"])
        profile_inputs = profile_lock["files"]
        for name in ("pl190-normal-mode-only.patch", "pl011-fifo-subset.patch", "pl011-apb-narrow-values.patch"):
            command = ["patch", "--batch", "--fuzz=0", "-p1", "-i", str(profile / name)]
            commands.append(list(command))
            subprocess.run(command, cwd=build / "core-usb-pmu-pl022-v2", check=True, capture_output=True)
        shutil.copyfile(profile / "pn_pl011_fifo.h", build / "core-usb-pmu-pl022-v2/pn_pl011_fifo.h")
        (build / "model_profile.h").write_text('#define PHOE_MODEL_PROFILE "cm-monitor-v2"\n#define PHOE_UART_SNAPSHOT_JSON "false"\n')
        # Independent literal expectations from DDI0183G; v1 must fail.
        helper_results = {}
        for revision, directory, sanitize in (("v1-negative-control", ROOT / "models/profiles/cm-monitor-v1", False),
                                               ("v2", profile, False), ("v2-ASan-UBSan", profile, True)):
            exe = build / ("fifo-" + revision)
            command = ["cc", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-I" + str(directory),
                       str(ROOT / "tests/model/pl011_r1p5.c"), "-o", str(exe)]
            if sanitize:
                command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            commands.append(list(command))
            subprocess.run(command, check=True, capture_output=True)
            test_run = subprocess.run([str(exe)], text=True, capture_output=True,
                                      env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"))
            assert test_run.returncode == (1 if revision == "v1-negative-control" else 0), test_run.stderr
            helper_results[revision] = {"exit": test_run.returncode, "stdout": test_run.stdout, "stderr": test_run.stderr}
    command = ["make", "-j2", "TRANSLATION_ENABLED=FALSE", "SUPPORT_LINUX=TRUE", "LFLAGS=-pie"]
    commands.append(list(command))
    with (build / "build.log").open("w") as log:
        subprocess.run(command, cwd=build / "headless-usb-pmu-pl022-v2",
                       stdout=log, stderr=subprocess.STDOUT, check=True)
    test = ROOT / "tests/model/backend_regression.cpp"
    exe = build / "backend-regression"
    command = ["g++", "-std=c++11", "-O2", "-g", "-ffunction-sections", "-fdata-sections",
               "-DNO_TRANSLATION", "-DSUPPORT_LINUX", "-I" + str(build), str(test),
               "-Wl,--gc-sections", "-Wl,--wrap=fseek", "-Wl,--wrap=fwrite",
               "-Wl,--wrap=fflush", "-Wl,--wrap=fsync", "-o", str(exe)]
    commands.append(list(command))
    subprocess.run(command, check=True, capture_output=True)
    readonly_run = subprocess.run([str(exe), "readonly-probe"], text=True, capture_output=True, check=True)
    readonly_binary_sha256 = sha(exe)
    # Only this separate test executable permits synthetic fixture writeback.
    exe = build / "backend-regression-synthetic"
    command[-1] = str(exe)
    command.insert(1, "-DPN_SYNTHETIC_WRITEBACK_TEST")
    commands.append(list(command))
    subprocess.run(command, check=True, capture_output=True)
    fixture = build / "synthetic-test.raw"
    run = subprocess.run([str(exe), str(fixture)], text=True, capture_output=True)
    fixture.unlink(missing_ok=True)
    if run.returncode:
        raise RuntimeError(run.stdout + run.stderr)
    audit = build / "observer-test.jsonl"
    cap = subprocess.run([str(exe), str(audit), "audit"], text=True, capture_output=True)
    events = [json.loads(line) for line in audit.read_text().splitlines()]
    assert cap.returncode == 93
    assert any(x["kind"] == "audit-coverage" and not x["complete"] for x in events)
    binary = build / "headless-usb-pmu-pl022-v2/phoe-harness"
    result = {"schema": "canonical-host-model-build/1", "status": "PASS", "profile": args.profile,
              "profile_inputs": profile_inputs,
              "generated_profile_header_sha256": sha(build / "model_profile.h"),
              "PL011_independent_expectations": helper_results,
              "build_directory": str(build), "commands": commands,
              "binary": {"path": str(binary), "sha256": sha(binary), "bytes": binary.stat().st_size},
              "source_lock_sha256": sha(ROOT / "evidence/model-source-import.json"),
              "test_source_sha256": sha(test), "backend_regression": run.stdout + run.stderr,
              "normal_model_readonly": readonly_run.stdout,
              "normal_backend_test_sha256": readonly_binary_sha256,
              "synthetic_backend_test_sha256": sha(exe),
              "observer_exit": cap.returncode, "observer_events": events,
              "snapshot_version": "PN0106" if args.profile == "core" else "UART snapshot intentionally refused",
              "legacy_snapshot": "PN0105 observe-only until actual modeled NAND/controller reset",
              "hardware_qualified": False, "whole_OS_execution_in_this_command": False}
    report = "canonical-model-build.json" if args.profile == "core" else "canonical-cm-monitor-v2-build.json"
    (ROOT / "evidence" / report).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"status": "PASS", "binary": result["binary"], "observer_exit": cap.returncode}))


if __name__ == "__main__":
    main()
