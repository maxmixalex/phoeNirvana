#!/usr/bin/env python3
"""Rebuild a private strict-schema REL resource volume from pinned PNRS bytes.

Reuses a hash-verified reference harness/ELF with explicit path/backend changes.
An optional verified resource profile replaces only the new-volume file inputs.
The reference files remain untouched. This is not a full OS or device test.
"""
import argparse
import difflib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_SHA = "8d4fae80b39a75e70b4cb935b4639c807239f6ac46b4f4c7514952744fc5d939"
RAW_SHA = "84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc"
J4_SHA = "a5acac25926f27f8ea01aab2ad941a9d5f09d5dbc05e219f4065c8b322cb9139"
PNRS_SHA = "d8d75feb8accbed263af3450f423205c267b300aef67387e4b18fb26755f64b8"
ELF_SHA = "87092f8485d8fcf2cae9120c96ebd5ced4726d2351d06346b77cfc047c543ee5"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def hash_stream(stream):
    h, n = hashlib.sha256(), 0
    for data in iter(lambda: stream.read(65536), b""):
        h.update(data)
        n += len(data)
    return n, h.hexdigest()


def pin(path):
    path = Path(path).resolve(strict=True)
    with path.open("rb") as f:
        n, sha = hash_stream(f)
    return dict(path=str(path), bytes=n, sha256=sha)


def write_json(path, value):
    with path.open("x") as f:
        json.dump(value, f, indent=2)
        f.write("\n")


def probe_backend(module_path, directory, sectors=15555):
    """Execute the exact injected API on a small sparse host fixture only."""
    spec = importlib.util.spec_from_file_location("si2_probe_strict_backend", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    keys = ("SI2_RESOURCE_CREATE", "SI2_RESOURCE_READONLY", "SI2_RESOURCE_UUID")
    saved = {k: os.environ.get(k) for k in keys}
    path = directory/"api-probe.sqlite"
    try:
        os.environ.update(SI2_RESOURCE_CREATE="1", SI2_RESOURCE_READONLY="0")
        os.environ.pop("SI2_RESOURCE_UUID", None)
        db = module.LogicalBlock(path, create=True)
        try:
            data = bytes((i*37+11) & 255 for i in range(8192))
            db.write(2, data)
            check(db.read(2, 4) == data, "injected API write/read mismatch")
            db.discard(3, 2)
            expected = data[:2048]+bytes(4096)+data[6144:]
            check(db.read(2, 4) == expected, "injected API discard mismatch")
            db.sync()
            state = db.state()
            json.dumps(list(db.trace))
            check(db.sectors == sectors and db.SECTOR == 2048 and db.trace, "injected API geometry/trace")
        finally:
            db.close()
        check(db.generation == state["generation"], "generation unavailable after close")
        before = pin(path)
        os.environ.update(SI2_RESOURCE_CREATE="0", SI2_RESOURCE_READONLY="1", SI2_RESOURCE_UUID=state["uuid"])
        db = module.LogicalBlock(path, create=False)
        try:
            check(db.read(2, 4) == expected, "readonly API read mismatch")
            db.sync()
            check(db.state() == state and db.trace, "readonly API state/sync mismatch")
            rejected = False
            try:
                db.write(0, bytes(2048))
            except module.DiskError:
                rejected = True
            check(rejected, "readonly API accepted a write")
        finally:
            db.close()
        check(pin(path) == before, "readonly API changed container bytes")
        path.unlink()
        return dict(passed=True, scope="Host API compatibility only; no ARM executed",
                    sectors=sectors, bytes_per_transfer=8192, readonly_bytes_unchanged=True,
                    checks=["write", "read", "discard", "sync", "state", "trace", "close generation", "readonly reopen", "readonly rejection"])
    finally:
        for k, value in saved.items():
            if value is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = value


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "reference", "python-deps", "raw", "j4", "resources", "directory"):
        ap.add_argument("--"+name, type=Path, required=True)
    ap.add_argument("--wall-seconds", type=int, default=90)
    ap.add_argument("--prepare-only", action="store_true")
    ap.add_argument("--resource-profile", type=Path,
                    help="explicit source-pinned resource profile; fresh volume only, default original Full")
    ap.add_argument("--experimental-empty-copy-list", action="store_true",
                    help="explicit exact sample-r1 H oracle; original PNRS remains J/embed/I oracle")
    ap.add_argument('--python-libraries', action='store_true',
                    help='v4 profile: original mkdir and seven exact file writes on a fresh volume')
    ap.add_argument('--python-libraries-samples-off', action='store_true',
                    help='separate v5 composition; requires the explicit experimental sample oracle')
    ap.add_argument("--model-sectors", type=int, default=15555,
                    help="fresh native format: legacy 1024..15555 or fixed 32/48/64 MiB; no implicit launcher qualification")
    a = ap.parse_args()
    check(a.python_libraries != a.python_libraries_samples_off,
          'select exactly one explicit Python libraries profile')
    check(a.experimental_empty_copy_list == a.python_libraries_samples_off,
          'samples-off libraries require the explicit experimental empty-copy-list option')
    SAMPLES_OFF_SCHEMA = 'phoe-resource-profile/5-python-libraries-samples-off'
    result_schema = ('si2-strict-resource-rebuild/3-python-libraries-samples-off'
                     if a.python_libraries_samples_off else 'si2-strict-resource-rebuild/2-python-libraries')
    check(a.wall_seconds > 0, "wall timeout must be positive")
    check(1024 <= a.model_sectors <= 15555 or a.model_sectors in (16384,24576,32768),
          "model sector count must be legacy geometry or a fixed 16/32/48/64 MiB capacity")
    check(a.model_sectors == 15555 or a.resource_profile is not None,
          "nondefault geometry requires an explicit resource profile")
    for name in ("archive", "reference", "python_deps", "raw", "j4", "resources"):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    for p, sha in ((a.archive, ARCHIVE_SHA), (a.raw, RAW_SHA), (a.j4, J4_SHA), (a.resources, PNRS_SHA)):
        check(pin(p)["sha256"] == sha, "unexpected input hash: "+str(p))
    profile = None
    profile_specs = []
    oracle_proof = None
    check(not a.experimental_empty_copy_list or a.resource_profile is not None,
          "experimental sample oracle requires explicit resource profile")
    check(a.resource_profile is not None, 'Python-libraries candidate requires its explicit profile')
    oracle_manifest = None
    if a.resource_profile:
        from lean.python_library_profiles import verify, import_specs
        if a.python_libraries_samples_off:
            from lean.python_samples_off_profiles import verify, import_specs
        a.resource_profile = a.resource_profile.resolve(strict=True)
        profile = verify(a.resource_profile, source=a.resources)
        profile_specs = import_specs(a.resource_profile)
        if a.python_libraries:
            from lean.python_library_profiles import PYTHON_SCHEMA
            check(profile['schema'] == PYTHON_SCHEMA and profile['samples_retained'],
                  'explicit Python-libraries v4 profile required')
        else:
            from lean.runtime_oracles import load as load_runtime_oracles
            check(profile['schema'] == SAMPLES_OFF_SCHEMA and not profile['samples_retained'],
                  'explicit samples-off Python libraries v5 profile required')
            oracle_manifest = Path(profile['base_profile']['path'])
            oracle_profile, _, oracle_proof = load_runtime_oracles(a.resources, oracle_manifest,
                experimental_empty_copy_list=True)
            check(oracle_profile['contract_sha256'] == profile['base_resource_contract_sha256'] and
                  oracle_profile['files'] == profile['files'][:2], 'combined base oracle differs')
    with tarfile.open(a.archive) as archive:
        manifest_bytes = archive.extractfile("phoe-si2-logical-block-evidence/ARCHIVE-MANIFEST.json").read()
    check((a.reference/"ARCHIVE-MANIFEST.json").read_bytes() == manifest_bytes, "reference manifest differs from archive")
    entries = {x["path"]: x for x in json.loads(manifest_bytes)["files"]}
    reference_source = a.reference/"verify_logical_resources.py"
    elf = a.reference/"logical_adapter.elf"
    for name in ("verify_logical_resources.py", "logical_adapter.c", "logical_adapter.elf", "logical_block.py"):
        actual = pin(a.reference/name)
        check(all(actual[k] == entries[name][k] for k in ("bytes", "sha256")), "reference file changed: "+name)
    check(pin(elf)["sha256"] == ELF_SHA, "unrecognized reference adapter ELF")
    sys.path[:0] = [str(a.python_deps), str(ROOT/"host")]
    import unicorn
    import elftools
    from phoedisk import VirtualDisk

    output = a.directory.resolve()
    output.mkdir(parents=True, exist_ok=False)
    original = reference_source.read_text()
    replacements = [
        ("sys.path[:0]=[str(R/'recovery/review-python-deps')]", "sys.path[:0]=["+repr(str(a.python_deps))+"]"),
        ("RAW=R/'cm24-work/build/runtime-r1/decoded-raw.bin'", "RAW=Path("+repr(str(a.raw))+")"),
        ("old=(R/'cm23-work/inputs/j4-decoded-raw.bin').read_bytes()", "old=Path("+repr(str(a.j4))+").read_bytes()"),
        ("from logical_block import LogicalBlock", "from si2_strict_backend import LogicalBlock"),
    ]
    if profile:
        old_files = "  files=[('A:\\\\phoe-embed.zip',ORACLES['embedresources.zip']),('A:\\\\phoe-os.tcc2',cli.resources.read_bytes()[1024:])]"
        new_files = "\n".join([
            "  # Explicit profile-v2 fresh-volume input; original PNRS remains the resource oracle.",
            "  sys.path.insert(0,"+repr(str(ROOT/"tools"))+")",
            "  from lean."+('python_samples_off_profiles' if a.python_libraries_samples_off else 'python_library_profiles')+" import import_specs",
            "  files=[(s['target'],s['path'].read_bytes()) for s in import_specs(Path("+repr(str(a.resource_profile))+"))]",
        ])
        replacements.append((old_files, new_files))
    derived = original
    for old, new in replacements:
        check(derived.count(old) == 1, "reference edit anchor not unique: "+old)
        derived = derived.replace(old, new)
    if a.python_libraries or a.python_libraries_samples_off:
        from lean.python_library_import import derive_harness
        derived = derive_harness(derived, a.raw.read_bytes(), profile, ROOT/'tools')
    if a.experimental_empty_copy_list:
        from lean.runtime_oracles import derive_experimental_harness
        derived = derive_experimental_harness(derived, oracle_manifest, ROOT/"tools")
    harness = output/"strict-resource-harness.py"
    harness.write_text(derived)
    (output/"reference-to-strict.diff").write_text("".join(difflib.unified_diff(original.splitlines(True), derived.splitlines(True),
        fromfile="frozen-reference/verify_logical_resources.py", tofile="derived/strict-resource-harness.py")))
    backend = output/"si2_strict_backend.py"
    backend.write_text("\n".join([
        '"""Explicit host-backend substitution for the frozen resource harness."""',
        "import os,sys", "sys.path.insert(0,"+repr(str(ROOT/"host"))+")",
        "from phoedisk import VirtualDisk, DiskError", "class LogicalBlock(VirtualDisk):",
        "    def __init__(self,path,*,create=False,sectors="+str(a.model_sectors)+"):",
        "        expected_create=os.environ['SI2_RESOURCE_CREATE']=='1'",
        "        readonly=os.environ['SI2_RESOURCE_READONLY']=='1'",
        "        if create!=expected_create or (create and readonly): raise DiskError('worker mode mismatch')",
        "        super().__init__(path,create=create,sectors=sectors,readonly=readonly,expected_uuid=os.environ.get('SI2_RESOURCE_UUID'))", ""]))
    compatibility = probe_backend(backend, output, a.model_sectors)
    write_json(output/"API-COMPATIBILITY.json", compatibility)
    expected_files = []
    with zipfile.ZipFile(a.resources) as package:
        with package.open("embedresources.zip") as f:
            n, sha = hash_stream(f)
        expected_files.append(dict(path="A:\\phoe-embed.zip", bytes=n, sha256=sha))
    with a.resources.open("rb") as f:
        f.seek(1024)
        n, sha = hash_stream(f)
    expected_files.append(dict(path="A:\\phoe-os.tcc2", bytes=n, sha256=sha))
    if profile:
        expected_files = [dict(path=s["target"], bytes=s["bytes"], sha256=s["sha256"]) for s in profile_specs]
    inputs = [pin(p) for p in (a.archive, a.raw, a.j4, a.resources, reference_source, elf,
              a.reference/"logical_adapter.c", ROOT/"host/phoedisk/store.py", ROOT/"host/phoedisk/__init__.py", Path(__file__))]
    if profile:
        inputs += [pin(p) for p in [a.resource_profile, a.resource_profile.parent/"INVENTORY.json",
                   ROOT/"tools/lean/python_library_profiles.py", ROOT/"tools/lean/sample_optional.py",
                   ROOT/"legacy/CM24/source/boot/tools/resource_payload.py",
                   *(s["path"] for s in profile_specs)]]
        if a.python_libraries or a.python_libraries_samples_off:
            inputs += [pin(ROOT/'tools/lean/python_library_import.py'), pin(ROOT/'tools/si34_inner_capacity.py')]
        if a.python_libraries_samples_off:
            inputs.append(pin(ROOT/'tools/lean/python_samples_off_profiles.py'))
        if profile.get('copy_code_source'):
            inputs.append(profile['copy_code_source'])
    if oracle_proof:
        from lean.runtime_oracles import check_proof as check_runtime_oracles
        check_runtime_oracles(oracle_proof)
        inputs += [item for item in oracle_proof["protected_inputs"]+oracle_proof["sources"]
                   if item["path"] not in {entry["path"] for entry in inputs}]
        write_json(output/"RUNTIME-ORACLES.json", oracle_proof)
    derived_pins = [pin(harness), pin(backend), pin(output/"reference-to-strict.diff")]
    if oracle_proof:
        derived_pins.append(pin(output/"RUNTIME-ORACLES.json"))
    volume = output/"resources.sqlite"
    plan = dict(schema=result_schema.replace('rebuild/', 'rebuild-plan/'), inputs=inputs, derived_files=derived_pins,
        reference_evidence_is_not_this_run=True, expected_files=expected_files, volume=str(volume),
        dependency_versions=dict(unicorn=unicorn.__version__, pyelftools=elftools.__version__),
        backend="phoedisk.VirtualDisk", create_geometry=dict(sectors=a.model_sectors, sector_bytes=2048),
        changed_geometry_model_only=a.model_sectors != 15555, launcher_geometry_qualified=False,
        API_compatibility=compatibility, fresh_reopen_readonly=True,
        resource_profile=profile, resource_profile_manifest=pin(a.resource_profile) if profile else None,
        intentional_differences=["Three explicit filesystem path replacements", "Strict VirtualDisk backend instead of legacy SQLite model", "Fresh ARM reopen enforced readonly with UUID pin", "Backend trace events use current VirtualDisk schema"],
        scope="Original REL and ZIPFS in the frozen single-task ARM fixture; not complete generic registration/full OS/hardware acceptance")
    if profile:
        plan["intentional_differences"].append("Explicit verified profile-v2 selects fresh-volume E and I file bytes; original PNRS remains nested-resource oracle")
    if oracle_proof:
        plan["runtime_oracle_proof"] = oracle_proof
        plan["intentional_differences"].append("Explicit sample-r1 changes only the verified H oracle; J/embed/direct I stay original")
    if a.model_sectors != 15555:
        plan["intentional_differences"].append("Explicit model-only fresh format with a different logical sector count; no resizing or launcher admission")
    write_json(output/"PLAN.json", plan)
    write_json(output/"CHECKPOINT-PLAN.json", dict(schema="si2-resource-checkpoint-plan/1",
        primary_unique_media=str(volume), retain_directory=str(output), exclude_duplicate_input_copies=True,
        existing_inputs_referenced_by_SHA=inputs, wrapper=pin(Path(__file__)),
        reference_archive=pin(a.archive), run_reports=["RUN-RESULT.json", "create/RESULT.json", "reopen/RESULT.json"],
        note="Archive one strict disk plus new reports/traces/derived-source diff; do not copy PNRS/raw inputs or claim prior reference results as new evidence."))
    if a.prepare_only:
        print(json.dumps(dict(prepared=True, directory=str(output), ARM_executed=False)))
        return

    started = time.monotonic()
    deadline = started+a.wall_seconds
    report = dict(schema=result_schema, passed=False, phases={}, volume=str(volume),
                  original_inputs=inputs, derived_files=derived_pins, physical_execution=False,
                  resource_profile=profile, resource_profile_manifest=pin(a.resource_profile) if profile else None,
                  changed_geometry_model_only=a.model_sectors != 15555, launcher_geometry_qualified=False,
                  historical_reference_results_reused=False, error=None)
    if oracle_proof:
        report['runtime_oracle_proof'] = oracle_proof
    try:
        uuid = None
        for phase in ("create", "reopen"):
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", SI2_RESOURCE_CREATE="1" if phase == "create" else "0",
                       SI2_RESOURCE_READONLY="0" if phase == "create" else "1")
            env.pop("SI2_RESOURCE_UUID", None)
            if uuid:
                env["SI2_RESOURCE_UUID"] = uuid
            command = [sys.executable, str(harness), "--historical-root", str(a.raw.parent), "--elf", str(elf),
                       "--logical-volume", str(volume), "--resources", str(a.resources),
                       "--output", str(output/phase), "--run-dir", str(output/(phase+"-arm-work"))]
            if phase == "create":
                command.append("--create")
            before_read = pin(volume) if phase == "reopen" else None
            remaining = deadline-time.monotonic()
            check(remaining > 0, "total run time limit")
            with (output/(phase+".log")).open("x") as log:
                result = subprocess.run(command, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=remaining)
            phase_result = json.loads((output/phase/"RESULT.json").read_text())
            report["phases"][phase] = dict(command=command, returncode=result.returncode,
                result=pin(output/phase/"RESULT.json"), passed=phase_result.get("pass", False))
            check(result.returncode == 0 and phase_result.get("pass"), "reference ARM phase failed: "+phase)
            if oracle_proof:
                check(phase_result.get("runtime_oracle_proof") == oracle_proof and
                      phase_result.get("runtime_oracle_inputs_unchanged") is True,
                      "complete experimental oracle evidence required")
            actual_files = [{k: x[k] for k in ("path", "bytes", "sha256")} for x in phase_result["files"]]
            check(actual_files == expected_files, "complete resource file hashes differ: "+phase)
            if a.python_libraries or a.python_libraries_samples_off:
                from lean.python_library_import import validate_phase
                validate_phase(phase_result, profile, phase, a.model_sectors)
            with_disk = VirtualDisk(volume, readonly=True, expected_uuid=uuid)
            try:
                state = with_disk.state()
                check(with_disk.db.execute("PRAGMA application_id").fetchone()[0] == VirtualDisk.APPLICATION_ID, "strict application id")
                check(with_disk.db.execute("PRAGMA user_version").fetchone()[0] == VirtualDisk.VERSION, "strict version")
            finally:
                with_disk.close()
            uuid = state["uuid"]
            report["phases"][phase]["strict_state"] = state
            if phase == "reopen":
                check(pin(volume) == before_read, "fresh ARM readonly reopen changed volume bytes")
                report["native_members"] = phase_result["native_members"]
                report["readonly_reopen_volume_unchanged"] = True
        check(report["phases"]["create"]["strict_state"] == report["phases"]["reopen"]["strict_state"], "reopen changed semantic state")
        check(all(pin(x["path"]) == x for x in inputs+derived_pins), "protected input/source changed")
        report.update(passed=True, files=expected_files, final_volume=pin(volume), final_state=state,
                      original_inputs_unchanged=True, complete_file_readback=True, fresh_ARM_instance=True)
        if a.python_libraries or a.python_libraries_samples_off:
            report.update(python_libraries=profile['python_libraries'],
                native_directories_and_all_five_documents_verified=True,
                installed_file_payload_bytes=sum(row['bytes'] for row in expected_files),
                native_capacity={phase: json.loads((output/phase/'RESULT.json').read_text())['library_capacity']
                    for phase in ('create', 'reopen')}, ordinary_import_qualified=False)
    except Exception as error:
        report["error"] = repr(error)
    report["seconds"] = time.monotonic()-started
    write_json(output/"RUN-RESULT.json", report)
    print(json.dumps({k: report.get(k) for k in ("passed", "volume", "seconds", "error", "final_volume", "final_state")}))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
