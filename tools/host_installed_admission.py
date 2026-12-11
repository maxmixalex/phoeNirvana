#!/usr/bin/env python3
"""Resolver-aware historical input checks for a new host admission.

Each function takes an explicit EvidenceResolver. Original dictionaries and
historical paths remain unchanged. These checks do not grant run admission:
the complete installation/runtime/parent contract must finish before a separate
new-schema planner can exist. No model, subprocess, copy or restore is invoked.
"""
import gzip
import hashlib
from pathlib import PurePosixPath
import struct
from host_evidence_resolver import require, exact, identity

MIB = 1024 * 1024
OLD_MODEL = "c864383b6931e8dd4d10c6e1c62681fdfc4d1086f433ea68c03f895b99259787"
NEW_MODEL = "119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a"
NATIVE_MODEL = "ec55244f4a56abfab0b864c12d36474b5296e195e109a8780479fce9345d34e6"
STOCK31 = "c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d"
TRANSITION_REPORTS = {
    "build": "c11391bd2a3bcfa35dde4adc38b331d3c2687b0eb0d8b85d66dd36ac97660006",
    "tests": "b7e8062f6753f397b36cb087ae4ff09d2daa21e004d95fb1e396b8351207d4e1",
    "comparison": "017fcdb5dbabf4262af05ddca24cdee7a156ca94468d611a228d4f44d95f8cba",
}


def same_bytes(a, b):
    return all(a[k] == b[k] for k in ("bytes", "sha256"))


def joined(root, relative):
    require(type(relative) is str and not PurePosixPath(relative).is_absolute()
            and ".." not in PurePosixPath(relative).parts, "unsafe historical member")
    return str(PurePosixPath(root) / relative)


def json_lines(data):
    from host_evidence_resolver import parse_json
    return [parse_json(line) for line in data.splitlines() if line]


def bounded_gzip(data, limit):
    import io
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as f:
        result = f.read(limit + 1)
        require(len(result) <= limit and not f.read(1), "compressed evidence limit")
    return result


def model_transition(resolver, build_pin, tests_pin, comparison_pin, from_model, comparison_binary):
    """Port of live_model_profile.model_profile with explicit historical reads."""
    for role, p in (("build", build_pin), ("tests", tests_pin), ("comparison", comparison_pin)):
        require(p["sha256"] == TRANSITION_REPORTS[role], "unreviewed transition report")
    build = resolver.read_json(build_pin, MIB)
    tests = resolver.read_json(tests_pin, MIB)
    comp = resolver.read_json(comparison_pin, MIB)
    require(build["schema"] == "si34-reset-model-build/1" and
            build["binary"]["sha256"] == NEW_MODEL and build["binary"]["bytes"] == 3027552,
            "new model identity")
    resolver.verify(build["binary"], 8*MIB); resolver.verify(from_model, 8*MIB)
    require(from_model["sha256"] in (OLD_MODEL, NEW_MODEL), "prior model identity")
    p = build["host_CP15_audit_profile"]
    require(p["schema"] == "si34-host-cp15-mva-audit-profile/1" and
        p["encoding"] == "mva-u32-step1024-v1" and p["observation"] == "pre-effect-hook" and
        p["guest_CP15_code_changed"] is False and p["NAND_semantics_changed"] is False and
        p["snapshot_layout_changed"] is False and p["fallback_site_limit_unchanged"] is True and
        p["bounded_state_bytes"] == 56 and p["exact_opcode"] == "0xee080f37" and
        p["stride"] == 1024 and p["maximum_run_count"] == 4194304 and
        p["acceptance_requires_zero_process_exit_and_final_coverage"] is True,
        "CP15 profile semantics")
    for name in ("after", "helper", "tool"): resolver.verify(p[name], MIB)
    require(tests["schema"] == "si34-cp15-audit-encoding-verification/1" and
        tests["passed"] is True and exact(tests["build"], build_pin) and
        tests["guest_MCR_executed"] is False and tests["host_observation_tests_only"] is True and
        tests["whole_system_acceptance"] is False, "encoding evidence scope")
    require(exact([(x["name"], x["exit"], x["passed"]) for x in tests["cases"]],
        [("full",0,True),("mixed",0,True),("overflow",93,True),
         ("io-failure",91,True),("tail-failure",91,True)]), "encoding controls")
    for row in tests["cases"]: resolver.verify(row["audit"], MIB)
    for name in ("source", "executable", "tool"): resolver.verify(tests[name], MIB)
    require(comp["schema"] == "si34-host-audit-model-source-comparison/1" and
        comp["guest_CP15_implementation_identical"] is True and
        comp["NAND_device_implementation_identical"] is True and
        comp["guest_execution_performed"] is False, "source comparison scope")
    old_root, new_root = comp["old_build"], comp["new_build"]
    require(str(PurePosixPath(build_pin["path"]).parent) == new_root,
            "historical build namespace mismatch")
    require(identity(comparison_binary)["path"] ==
            joined(new_root, "headless-usb-pmu-pl022-v2/phoe-harness") and
            same_bytes(comparison_binary, build["binary"]), "comparison executable role mismatch")
    comparison_read = resolver.verify(comparison_binary, 8*MIB)
    build_read = resolver.verify(build["binary"], 8*MIB)
    require(exact(comparison_read["actual"], build_read["actual"]),
            "comparison and build executable roles do not resolve to one exact entity")
    old_binary = resolver.original_for_path(joined(old_root, "headless-usb-pmu-pl022-v2/phoe-harness"))
    require(old_binary["sha256"] == OLD_MODEL, "old comparison executable")
    resolver.verify(old_binary, 8*MIB)
    changed = {row["path"]: row for row in comp["changed"]}
    require(set(changed) == {"core-usb-pmu-pl022-v2/nand_audit.inc",
                            "core-usb-pmu-pl022-v2/mva_runs.inc"}, "changed source set")
    count = 0
    for rows, unchanged in ((comp["unchanged_code_files"], True), (comp["changed"], False)):
        for row in rows:
            new = resolver.original_for_path(joined(new_root, row["path"]))
            require(new["bytes"] == row["bytes"] and new["sha256"] == row["sha256"],
                    "new source identity")
            resolver.verify(new, MIB); count += 1
            old_path = joined(old_root, row["path"])
            if not unchanged and row["prior_sha256"] is None:
                # This immutable exact comparison recorded historical absence.
                # The closed resolver namespace must not admit an old helper.
                require(old_path not in resolver.by_path, "unexpected old helper mapping")
            else:
                old = resolver.original_for_path(old_path)
                require(old["sha256"] == (row["sha256"] if unchanged else row["prior_sha256"]),
                        "old source identity")
                resolver.verify(old, MIB); count += 1
    return dict(schema="si34-relocated-model-transition-check/1",
        historical_reports=dict(build=build_pin, tests=tests_pin, comparison=comparison_pin),
        model_from=from_model, model_to=build["binary"], source_files_checked=count,
        namespace="exact original identities resolved to recovered bytes",
        historical_absence_source=comparison_pin,
        executable_role_equivalence=dict(build_original=build["binary"],
            comparison_original=comparison_binary, actual=build_read["actual"],
            reason="explicit new-host content-equivalence of two fixed executable roles",
            arbitrary_prefix_rewrite=False, historical_symlink_restored=False),
        model_executed=False,
        ordinary_execution_admitted=False)


def require_complete_admission(*args, **kwargs):
    # Deliberately fail closed while remaining frozen predicates are ported and
    # the explicitly listed historical physical inputs are recovered.
    raise ValueError("ordinary host migration is not admitted: cold/storage/stock/runtime/parent checks pending")
