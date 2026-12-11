#!/usr/bin/env python3
"""Prepare a new-host ordinary UI request; never copy media or execute a model.

All historical records retain their original paths. The explicit resolver is
the only authority for mapping an original identity to recovered bytes. A
request remains non-executable: a separately reviewed executor must revalidate
it, create an independent child, enforce all budgets, and validate new results.
"""
import argparse
import copy
import gzip
import importlib
import math
import os
from pathlib import Path
import re
import shutil
import struct
import sys

from host_evidence_resolver import (EvidenceResolver, exact, file_read, identity,
                                    parse_json, require)

MIB = 1024 * 1024
NAND_BYTES = 138412032
ROOT = Path(__file__).resolve().parents[1]
UI_COMPILER = (5617, "a1b386a2e89dca632c4a97725ae1b7c55373d4fb1212a030eea72f976b05dc7d")
SPEC_SCHEMA = "si34-new-host-installed-UI-specification/1"
REQUEST_SCHEMA = "si34-new-host-installed-UI-request/1"
CONTINUATION_SCHEMA = "si34-new-host-installed-UI-specification/2"
SOURCE_SCHEMA = "si34-new-host-request-source-closure/1"
DERIVATION = ROOT / "tools/host_runtime_modules/DERIVATION.json"
DEPENDENCIES = ("pyelf_manifest", "pyelf_validated", "lz4_library", "lz4_validated")
BUDGETS = dict(copy_free_bytes_exclusive=1400*MIB,
               execute_free_bytes_exclusive=1200*MIB,
               running_free_bytes_minimum=1050*MIB,
               maximum_RSS_KiB=768*1024,
               model_max_instructions=12000000000,
               model_max_wall_seconds=330,
               historical_outer_wall_seconds=360,
               bridge_call_limit_seconds=300,
               new_host_supervision_deadline_seconds=270,
               new_host_child_stop_deadline_seconds=250,
               new_host_cleanup_reserve_seconds=20)


def number(value, label):
    require(type(value) in (int, float) and math.isfinite(value), label)
    return value


def compile_ui(ui):
    """Strict input shape plus the exact historical keyboard compiler."""
    require(type(ui) is dict and set(ui) <= {"seconds", "events", "touch", "frames"},
            "only ordinary keys, touch and frames are supported")
    seconds = ui.get("seconds")
    require(type(seconds) is int and 1 <= seconds <= 90, "UI seconds must be 1..90")
    events = ui.get("events", [])
    require(type(events) is list and len(events) <= 2048, "bounded key event list")
    text_characters = 0
    for event in events:
        require(type(event) is dict and "at" in event and
                (("keys" in event) != ("text" in event)), "one ordinary key event form")
        fields = {"at", "hold", "text", "interval"} if "text" in event else \
                 {"at", "hold", "keys", "modifier_lead"}
        require(set(event) <= fields, "unknown key event field")
        for key in set(event) & {"at", "hold", "interval", "modifier_lead"}:
            number(event[key], "finite event time")
        if "text" in event:
            require(type(event["text"]) is str and 0 < len(event["text"]) <= 2048,
                    "bounded nonempty text")
            require(event.get("interval", .18) > 0, "positive text interval")
            text_characters += len(event["text"])
            require(text_characters <= 4096, "bounded total text expansion")
        else:
            require(type(event["keys"]) is list and
                    all(type(x) is str for x in event["keys"]), "key names")
    compiler_path = ROOT / "tools/run_si2_ui_step.py"
    compiler_pin = dict(path=str(compiler_path), bytes=UI_COMPILER[0], sha256=UI_COMPILER[1])
    before = file_read(compiler_pin, MIB)[0]
    compiler = importlib.import_module("run_si2_ui_step")
    require(Path(compiler.__file__).resolve() == compiler_path, "UI compiler import location")
    keys = [list(row) for row in compiler.compile_plan(ui)]
    require(len(keys) <= 8192, "bounded expanded keys")
    require(exact(before, file_read(compiler_pin, MIB)[0]), "UI compiler drift")
    touches = ui.get("touch", [])
    require(type(touches) is list and len(touches) <= 2048, "bounded touch list")
    expanded = []
    for row in touches:
        require(type(row) is list and len(row) == 5, "touch requires time,x,y,contact,down")
        at, x, y, contact, down = row
        require(0 <= number(at, "touch time") < seconds and
                0 <= number(x, "touch x") <= 1 and 0 <= number(y, "touch y") <= 1 and
                type(contact) is int and contact in (0, 1) and
                type(down) is int and down in (0, 1), "touch bounds")
        t = round(at * 1000000)
        require(0 <= t < seconds * 1000000, "rounded touch time")
        expanded.append([t, x, y, contact, down])
    require(expanded == sorted(expanded, key=lambda x:x[0]), "touch chronology")
    frames = ui.get("frames", [])
    require(type(frames) is list and len(frames) <= 128, "bounded frame list")
    times = []
    for t in frames:
        require(0 < number(t, "frame time") <= seconds, "frame time bounds")
        us = round(t * 1000000)
        require(0 < us <= seconds * 1000000, "rounded frame time")
        times.append(us)
    require(times == sorted(set(times)), "ordered unique frame times")
    return dict(keys=keys, touch=expanded, frames_us=times, compiler=compiler_pin)


def future_paths(parent, name):
    p = Path(parent)
    require(type(parent) is str and str(p) == parent and p.is_absolute() and
            p.resolve(strict=True) == p and p.is_dir(), "existing canonical future parent")
    require(type(name) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", name),
            "single future directory name")
    future = p / name
    require(not os.path.lexists(future), "future directory already exists")
    return dict(root=str(future), run=str(future / "segment"), child=str(future / "media.child.raw"))


def input_bindings(resolver, parent, profile):
    plan = resolver.read_json(parent["plan"])
    inv = resolver.read_json(parent["invocation"])
    require(all(exact(plan["inputs"][k], inv["inputs"][k]) for k in
                ("model", "boot1", "fixed_time")), "parent host identity roles")
    bindings = {}
    for role, original in dict(model=plan["inputs"]["model"],
            boot1=plan["inputs"]["boot1"], fixed_time=plan["inputs"]["fixed_time"],
            snapshot=parent["paired_state"]["snapshot"], NAND=parent["paired_state"]["NAND"]).items():
        row = resolver.verify(original, NAND_BYTES)
        bindings[role] = row
        if role in ("model", "fixed_time"):
            expected = profile["snapshot"]["files"][role]
            require(all(row["actual"][k] == expected[k] for k in ("bytes", "sha256")),
                    "old host role differs from new profile: " + role)
    require(bindings["NAND"]["actual"]["bytes"] == NAND_BYTES and
            bindings["NAND"]["actual"]["stat"]["st_mode"] & 0o222 == 0,
            "exact readonly parent media")
    return bindings


def commands(profile, bindings, ui, compiled, future):
    out = Path(future["run"])
    require(all(len(os.fsencode(p)) < 512 for p in
                (future["child"], bindings["boot1"]["actual"]["path"])),
            "existing model snapshot path field is 512 bytes")
    argv = [profile["paths"]["model"], "--model", "cm-cas", "--cm-identity-profile",
            "observed-cm-cas-20261205", "--snapshot-in", bindings["snapshot"]["actual"]["path"],
            "--max-guest-us", str(ui["seconds"]*1000000), "--max-instructions", "12000000000",
            "--max-wall-seconds", "330", "--no-instruction-tail", "--stop-on-bad", "--stop-on-fault",
            "--trace-limit", "0", "--io-trace-limit", "0", "--summary", str(out/"summary.json"),
            "--trace", str(out/"trace.jsonl"), "--frame", str(out/"final.ppm"), "--frame-dir", str(out),
            "--snapshot-out", str(out/"final.snp")]
    for row in compiled["keys"]:
        argv += ["--key-at-us", *map(str, row)]
    for row in compiled["touch"]:
        argv += ["--touch-at-us", *map(str, row)]
    for time_us in compiled["frames_us"]:
        argv += ["--frame-at-us", str(time_us)]
    environment = dict(PATH="/usr/bin:/bin", LANG="C", LC_ALL="C", TZ="UTC",
        PN_HISTORY_SPARSE_FLAGS="1", PN_NAND_READONLY="1",
        PN_AUDIT_SNAPSHOT_FLASH=future["child"],
        PN_AUDIT_SNAPSHOT_BOOT1=bindings["boot1"]["actual"]["path"],
        PN_NAND_AUDIT=str(out/"nand.jsonl"), PN_NAND_AUDIT_MAX_SITES="65536",
        PN_NAND_DELTA=str(out/"media.delta"), LD_PRELOAD=profile["paths"]["fixed_time"])
    return dict(model_argv=argv, launch_argv=profile["prefix"][:-1]+argv, environment=environment,
                cwd="/tmp", expected_USB_actions=0, model_argv_max_wall_seconds=330,
                new_host_supervision=copy.deepcopy(BUDGETS), execution_allowed=False)


def snapshot_paths(bindings, serialized_expected=None):
    """Record old serialized names separately from new host-only overrides."""
    with gzip.open(bindings["snapshot"]["actual"]["path"], "rb") as stream:
        header = stream.read(1064)
    require(len(header) == 1064 and struct.unpack_from("<II", header) ==
            (0xcafebee0, 0x504e0106), "exact original PN0106 snapshot header")
    paths = {}
    for role, raw in (("boot1", header[8:520]), ("NAND", header[520:1032])):
        require(b"\0" in raw, "unterminated serialized snapshot path")
        value = raw.split(b"\0", 1)[0].decode("utf-8")
        require(value == (serialized_expected[role] if serialized_expected else bindings[role]["original"]["path"]), "snapshot original path role differs")
        paths[role] = value
    return dict(serialized_paths=paths, original_snapshot=bindings["snapshot"]["original"],
        physical_snapshot=bindings["snapshot"]["actual"],
        materialized_parent_NAND=bindings["NAND"]["actual"],
        original_compressed_snapshot_modified=False,
        inherited_overlay_is_not_a_new_guest_write=True,
        snapshot_layout_and_full_RAM_were_read_by_parent_observation=True,
        independent_CPU_CPSR_and_overlay_pair_proof_required=True)


def source_closure(pin):
    stat, data = file_read(pin, 2*MIB, True)
    manifest = parse_json(data)
    require(type(manifest) is dict and set(manifest) == {"schema", "files"} and
            manifest["schema"] == SOURCE_SCHEMA and type(manifest["files"]) is list,
            "source manifest shape")
    rows = {}
    for item in manifest["files"]:
        p = Path(identity(item)["path"])
        require(p.is_relative_to(ROOT) and (p.suffix == ".py" or p == DERIVATION) and str(p) not in rows,
                "source manifest path or duplicate")
        rows[str(p)] = file_read(item, MIB)[0]
    require(str(Path(__file__).resolve()) in rows and all(str(ROOT/"tools"/name) in rows for name in
        ("host_evidence_resolver.py", "host_runtime_profile.py", "host_installation_completion.py",
         "host_installed_parent_admission.py", "host_runtime_revision_admission.py",
         "host_runtime_evidence.py", "run_si2_ui_step.py", "host_execution_completion.py",
         "host_new_ui_parent_admission.py", "execute_host_installed_ui.py", "host_owned_model_process.py",
         "host_new_ui_outputs.py", "host_paired_snapshot.py")) and str(DERIVATION) in rows,
         "incomplete source manifest")
    return stat, rows


def implementation_bound(observation, sources):
    rows = observation["implementation_sources"]
    require(type(rows) is list and rows, "runtime implementation source list")
    seen = set()
    for item in rows:
        pin = identity(item)
        require(pin["path"] not in seen and pin["path"] in sources and
                exact(pin, identity(sources[pin["path"]])), "runtime source outside frozen caller closure")
        seen.add(pin["path"])
    require(str(DERIVATION) in seen, "runtime derivation control not bound by both source closures")


def source_finish(manifest_pin, original_manifest, sources):
    for name, mod in list(sys.modules.items()):
        filename = getattr(mod, "__file__", None)
        # Existing sys.modules entries can otherwise bypass import path search.
        # Project helpers may never resolve to an already-loaded foreign copy.
        if name.startswith("host_") or name in ("run_si2_ui_step",
                                                "si34_launcher_handoff.read_stock_vfs"):
            expected = ROOT / "tools" / (name.replace(".", "/") + ".py")
            if hasattr(mod, "__path__"):
                expected = expected.with_suffix("") / "__init__.py"
            require(filename is not None and Path(filename).resolve() == expected and
                    str(expected) in sources, "foreign or unmanifested project import: " + name)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT):
                require(str(path) in sources, "unmanifested imported source: " + str(path))
    for pin in sources.values():
        require(exact(file_read(pin, MIB)[0], pin), "source changed before publication")
    require(exact(file_read(manifest_pin, 2*MIB)[0], original_manifest), "source manifest changed")


def prepare(spec):
    require(type(spec) is dict, "new-host specification object")
    continuing = spec.get("schema") == CONTINUATION_SCHEMA
    fields = {"schema", "catalog", "parent", "host_profile", "ui", "sources",
              "runtime_dependencies", "future_parent", "future_name"}
    if continuing:
        fields.add("parent_command_completion")
    require(set(spec) == fields and spec["schema"] in (SPEC_SCHEMA, CONTINUATION_SCHEMA),
            "new-host specification fields")
    future = future_paths(spec["future_parent"], spec["future_name"])
    require(shutil.disk_usage(spec["future_parent"]).free > 1400*MIB, "copy resource window")
    source_manifest, sources = source_closure(spec["sources"])
    runtime = importlib.import_module("host_runtime_revision_admission")
    evidence = importlib.import_module("host_runtime_evidence")
    host = importlib.import_module("host_runtime_profile")
    installed = importlib.import_module("host_installed_parent_admission")
    completion = importlib.import_module("host_installation_completion")
    # No imported file from this checkout may evade the explicit source receipt.
    source_finish(spec["sources"], source_manifest, sources)
    profile_before, profile_bytes = file_read(spec["host_profile"], 2*MIB, True)
    profile = parse_json(profile_bytes); host.validate_profile(profile)
    ui_before, ui_bytes = file_read(spec["ui"], MIB, True)
    ui = parse_json(ui_bytes); compiled = compile_ui(ui)
    resolver = EvidenceResolver(spec["catalog"])
    dep = spec["runtime_dependencies"]
    require(type(dep) is dict and set(dep) == set(DEPENDENCIES), "runtime dependency roles")
    parent_admission = None
    if continuing:
        new_parent = importlib.import_module("host_new_ui_parent_admission")
        source_finish(spec["sources"], source_manifest, sources)
        parent_admission = new_parent.verify(resolver, spec["parent"], spec["parent_command_completion"],
                                             source_manifest, sources, profile)
        historical = parent_admission["historical_observation"]
        observed_parent = parent_admission
        observed_completion = parent_admission["completion_observation"]
        observed_revision = parent_admission["runtime_revision_observation"]
        bindings = copy.deepcopy(parent_admission["prior_bindings"])
        for role in ("snapshot", "NAND"):
            pin = parent_admission["paired_state"][role]
            bindings[role] = dict(original=identity(pin), actual=file_read(pin, NAND_BYTES)[0],
                evidence={"kind":"completed-new-host-pair", "result":parent_admission["parent"]})
        parent_result_actual = parent_admission["parent"]
        snapshot_binding = snapshot_paths(bindings, dict(boot1=bindings["boot1"]["actual"]["path"],
                                                        NAND=bindings["NAND"]["actual"]["path"]))
        require(exact(dep, parent_admission["runtime_dependencies"]), "runtime dependency migration requires new admission")
    else:
        parent = resolver.read_json(spec["parent"])
        parent_result_actual = resolver.verify(spec["parent"])["actual"]
        observed_parent = installed.parent_observation(resolver, spec["parent"])
        historical = observed_parent
        observed_completion = completion.complete(resolver, observed_parent["completion"])
        require(observed_completion["original_record_recomputed_equal"] is True,
                "full installation completion required")
        dependencies = evidence.HostDependencies(*(dep[k] for k in DEPENDENCIES))
        observed_revision = runtime.verify_revision(resolver, observed_parent["revision"], dependencies)
        require(observed_revision["schema"] == "si34-host-runtime-revision-observation/1" and
                observed_revision["original_record_fully_recomputed"] is True and
                exact(observed_revision["original_revision"], observed_parent["revision"]) and
                exact(observed_revision["revision_predicates"], resolver.read_json(observed_parent["revision"])),
                "full original runtime revision required")
        bindings = input_bindings(resolver, parent, profile)
        snapshot_binding = snapshot_paths(bindings)
    implementation_bound(observed_revision, sources)
    command = commands(profile, bindings, ui, compiled, future)
    dual = host.dual_argv(profile, command["model_argv"])
    require(exact(dual["launch_argv"], command["launch_argv"]), "loader prefix differs")
    require(exact(future, future_paths(spec["future_parent"], spec["future_name"])), "future path changed")
    read_set = resolver.finish()
    host.validate_profile(profile)
    require(exact(file_read(spec["ui"], MIB)[0], ui_before) and
            exact(file_read(spec["host_profile"], 2*MIB)[0], profile_before), "new input drift")
    source_finish(spec["sources"], source_manifest, sources)
    require(shutil.disk_usage(spec["future_parent"]).free > 1400*MIB, "final copy resource window")
    return dict(schema=REQUEST_SCHEMA, original_parent=spec["parent"], specification=spec,
        parent_observation=observed_parent, historical_parent_observation=historical,
        parent_admission=parent_admission, parent_result_actual=parent_result_actual,
        completion_observation=observed_completion,
        runtime_revision_observation=observed_revision, bindings=bindings, host_profile=profile,
        snapshot_host_binding=snapshot_binding,
        source_manifest=source_manifest, implementation_sources=list(sources.values()),
        UI=ui, expanded_inputs=compiled, future=future, proposed_execution=command,
        expected_child_content={k:bindings["NAND"]["actual"][k] for k in ("bytes", "sha256")},
        historical_snapshot_bytes_unchanged=True, host_path_override_uses_existing_model_environment=True,
        historical_receipts_modified=False, read_set=read_set,
        full_installed_predicates_recomputed=not continuing, cached_installed_predicates_verified=continuing,
        metadata_prepared=True,
        child_created=False, model_executed=False, ordinary_execution_admitted=False,
        executor_implemented=True, physical_execution_allowed=False,
        next_requirement="Reviewed new executor must revalidate this request, create its exclusive independent child, enforce both old gates and the new Bridge deadline, and validate all actual outputs.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--specification", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    # An output is only a new metadata file, never a run directory or media copy.
    out = args.output
    require(out.is_absolute() and out.parent.resolve(strict=True) == out.parent and
            not os.path.lexists(out), "new metadata output required")
    import host_runtime_profile as host
    spec_pin = host.pin(args.specification.resolve(strict=True))
    spec_stat, data = file_read(spec_pin, 2*MIB, True)
    record = prepare(parse_json(data))
    require(exact(file_read(spec_pin, 2*MIB)[0], spec_stat), "specification changed")
    require(not out.is_relative_to(Path(record["future"]["root"])), "metadata output may not create the future run")
    record["specification_file"] = spec_stat
    host.write_new(out, record)
    print(__import__("json").dumps(dict(request=host.pin(out), metadata_prepared=True,
                                      model_executed=False, execution_allowed=False)))


if __name__ == "__main__":
    main()
