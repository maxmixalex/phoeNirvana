#!/usr/bin/env python3
"""Build and consume explicit resource profiles from the pinned 6.40.74 input.

This is a host-side fresh-volume input, never a TI update file or PNRS v1.
The existing runtime consumes E/H/J and direct I through ordinary ZIPFS.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT / "tools"))
SCHEMA = "phoe-resource-profile/2"
PYTHON_SCHEMA = "phoe-resource-profile/4-python-libraries"
PYTHON_LIBRARIES = {
    "ti_hub.tns": (13845, "e1200c343ffd03f45695637b9d8239f85c70c8e3b27625603e900d3a085243e0"),
    "ti_image.tns": (2925, "144823f745f689fa33753619d9510216e6bf1af4237e1ba5c051975122053e8d"),
    "ti_plotlib.tns": (6331, "4dcc9b53857412652d973273df0056778198e80474df5fee939ccbe094163857"),
    "ti_rover.tns": (8159, "66eb56db36212805f4d4a40ab5ff31b119999989b1ce7599dac008c52e3b1fe8"),
    "ti_system.tns": (2416, "ef5345b8073d94e4566688141e3630da68cbf8cccd135b100168fdab9a71a1e4"),
}
PROFILES = ("Full", "Standard", "Compact")
SAMPLE_POLICIES = ("retain", "experimental-empty-copy-list")
PNRS_SHA = "d8d75feb8accbed263af3450f423205c267b300aef67387e4b18fb26755f64b8"
RAW_SHA = "7a7fea033432820d204d0daeec73fdbf64dfaed9e1d56bf55d47381e0d0d39a0"
RAW_BYTES = 14_544_630
# These identities are in the exact source manifest, independently measured
# from the pinned bytes; names alone never authorize selection or removal.
RUNTIME_MEMBERS = {
    "samples.zip": (1_883_680, "73554a6ee211d36c888116769c07d8eafd475435908d141ef5883adb0b860448"),
    "resources.zip": (487_006, "e95f34d0093cc7e2b9a393cfe0197dfe2be824c4cf5c0dfc92e7053427ccddfd"),
    "embedresources.zip": (1_728_059, "1a2749d4e6fa9467ea5f5ee6927a8dc31575bea766e2e7ddd955a31b6b04c00f"),
}
CONSUMERS = {
    "E": {"backing": "A:/phoe-os.tcc2", "kind": "ZIPFS", "entry": "0x1007d244"},
    "H": {"backing": "E:/samples.zip", "kind": "ZIPFS", "entry": "0x1007d244"},
    "J": {"backing": "E:/resources.zip", "kind": "ZIPFS", "entry": "0x1007d244"},
    "I": {"backing": "A:/phoe-embed.zip", "kind": "direct-resource", "entry": "0x10a0db44"},
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def regular_bytes(path, maximum=64 << 20):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_size <= maximum,
                "bounded regular file required: " + str(path))
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) and
                len(data) == before.st_size, "input changed during read")
    return data


def identity(data):
    return dict(bytes=len(data), sha256=digest(data))


def source_payload(data):
    """Reuse the historical envelope validator; do not widen PNRS v1 admission."""
    if len(data) == RAW_BYTES and digest(data) == RAW_SHA:
        return data
    require(digest(data) == PNRS_SHA, "not the pinned user-provided 6.40.74 source")
    path = ROOT / "legacy/CM24/source/boot/tools/resource_payload.py"
    spec = importlib.util.spec_from_file_location("lean_pnrs_v1", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.unpack_resource(data)


def member_name(name):
    require(isinstance(name, str) and name and "\\" not in name and "\x00" not in name,
            "unsafe ZIP member name")
    path = PurePosixPath(name)
    require(not path.is_absolute() and all(x not in ("", ".", "..") for x in name.rstrip("/").split("/"))
            and ":" not in name, "unsafe ZIP member path")
    return name


def read_members(data):
    """CRC checked, bounded, unambiguous ZIP content; no filesystem extraction."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = archive.infolist()
        require(len(infos) <= 8192 and sum(x.file_size for x in infos) <= 64 << 20,
                "ZIP expansion limit")
        seen = set()
        for item in infos:
            member_name(item.filename)
            require(item.filename not in seen, "ambiguous duplicate ZIP member")
            seen.add(item.filename)
            require(not item.flag_bits & 1 and item.compress_type in (0, 8),
                    "unsupported ZIP encryption/compression")
            mode = item.external_attr >> 16
            require(not stat.S_ISLNK(mode), "ZIP symlink is not a resource")
            require(item.file_size <= 32 << 20, "ZIP member expansion limit")
            with archive.open(item) as stream:
                body = stream.read(item.file_size + 1)
            require(len(body) == item.file_size, "ZIP length mismatch")
            yield item, body


def content_kind(data):
    if data.startswith(b"*TIMLP"):
        return "TI-document"
    if data.startswith((b"\x00\x01\x00\x00", b"OTTO", b"ttcf", b"wOFF")):
        return "font-signature"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if not data:
        return "empty"
    try:
        text = data.decode("utf-8")
        if all(ord(c) >= 32 or c in "\n\r\t" for c in text):
            return "UTF8-text"
    except UnicodeDecodeError:
        pass
    return "opaque-binary"


def inventory_zip(raw):
    rows, budget = [], [0]

    def visit(data, parent, depth):
        require(depth <= 4, "nested ZIP depth limit")
        for item, body in read_members(data):
            budget[0] += len(body)
            require(budget[0] <= 128 << 20 and len(rows) < 16384, "aggregate ZIP expansion limit")
            location = parent + [item.filename]
            kind = content_kind(body)
            nested = kind != "TI-document" and zipfile.is_zipfile(io.BytesIO(body))
            if nested:
                kind = "ZIP-container"
            row = dict(location=location, **identity(body), compressed_bytes=item.compress_size,
                       method=item.compress_type, crc32=f"{item.CRC:08x}",
                       directory=item.is_dir(), content_kind=kind,
                       default_decision="retain", optionality_proven=False)
            rows.append(row)
            if nested:
                visit(body, location, depth + 1)
    visit(raw, [], 0)
    duplicates = collections.defaultdict(list)
    for row in rows:
        if row["bytes"]:
            duplicates[row["sha256"]].append(row["location"])
    return dict(schema="phoe-resource-content-inventory/1", source_payload=identity(raw),
                members=rows, duplicate_content=[dict(sha256=h, locations=paths)
                    for h, paths in sorted(duplicates.items()) if len(paths) > 1],
                nested_accounting="nested decoded totals overlap their parent ZIPs; do not add to installed bytes",
                semantic_classification_complete=False, deletion_authorized_by_filename=False)


def validated_members(raw):
    require(len(raw) == RAW_BYTES and digest(raw) == RAW_SHA, "resource source identity")
    members = {item.filename: body for item, body in read_members(raw)}
    require(len(members) == 14, "unexpected source directory")
    # Verify the manifest's named hashes, without claiming signature validation.
    manifest = members["manifest.txt"].decode("ascii").replace("\\r\\n", "\n")
    lines = [x.strip() for x in manifest.splitlines() if x.strip()]
    pairs = {}
    for i, line in enumerate(lines[:-1]):
        if re.fullmatch(r"[A-Fa-f0-9]{64}", lines[i + 1]):
            require(line not in pairs, "duplicate source manifest record")
            pairs[line] = lines[i + 1].lower()
    require(len(pairs) == 12, "unexpected source manifest record count")
    for name, sha in pairs.items():
        require(name in members and digest(members[name]) == sha, "source manifest content mismatch")
    for name, (size, sha) in RUNTIME_MEMBERS.items():
        require(len(members[name]) == size and digest(members[name]) == sha,
                "runtime member content identity mismatch")
    return members


def sample_dependencies(members):
    samples = {item.filename: body for item, body in read_members(members["samples.zip"])}
    lines = samples["copysamples"].decode("utf-8").splitlines()
    require(len(lines) == 32, "unexpected sample copy manifest")
    edges = []
    for source, target in zip(lines[0::2], lines[1::2]):
        member_name(source)
        require("/" not in target and "\\" not in target and target.endswith(".tns"), "sample destination")
        body = samples["locales/" + source]
        require(body.startswith(b"*TIMLP"), "sample content is not a TI document")
        edges.append(dict(consumer=["samples.zip", "copysamples"],
                          resource=["samples.zip", "locales/" + source],
                          target_name=target, **identity(body), decision="retain"))
    return edges


def derived_outer(members):
    """Plain ZIP for phoe-owned E only; preserve each nested ZIP byte exactly."""
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in RUNTIME_MEMBERS:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100444 << 16
            archive.writestr(info, members[name], compress_type=zipfile.ZIP_STORED)
    return stream.getvalue()


def python_library_data(members):
    """Exact vendor documents, separate from the resource ZIP that contains them."""
    resources = {info.filename: body for info, body in read_members(members['resources.zip'])}
    names = {name for name in resources if name.startswith('documents/PyLib/') and not name.endswith('/')}
    require(names == {'documents/PyLib/' + name for name in PYTHON_LIBRARIES},
            'complete original Python library member set required')
    files = {}
    for name, (size, sha) in PYTHON_LIBRARIES.items():
        body = resources['documents/PyLib/' + name]
        require(len(body) == size and digest(body) == sha, 'original Python library identity differs')
        envelope = b'*TIMLP0905' if name == 'ti_hub.tns' else b'*TIMLP0901'
        require(body.startswith(envelope) and body[-22:-18] == b'TIPD',
                'original binary Python document envelope differs')
        files[name] = body
    return files


def profile_data(raw, profile, sample_policy="retain", *, python_libraries=False):
    require(profile in PROFILES, "unknown resource profile")
    require(sample_policy in SAMPLE_POLICIES, "unknown sample policy")
    require(sample_policy == "retain" or profile == "Standard",
            "experimental sample policy requires explicit Standard base")
    require(type(python_libraries) is bool, 'explicit Python library selection required')
    require(not python_libraries or (profile == 'Standard' and sample_policy == 'retain'),
            'Python-libraries v4 requires explicit Standard retain base')
    members = validated_members(raw)
    selected = members
    if sample_policy != "retain":
        from lean.sample_optional import transform
        selected, _ = transform(members)
    outer = raw if profile == "Full" else derived_outer(selected)
    embedded = members["embedresources.zip"]
    files = {"phoe-os.tcc2": outer, "phoe-embed.zip": embedded}
    if python_libraries:
        files.update(python_library_data(members))
    return files, members


def profile_contract(raw, profile, sample_policy="retain", copy_code=None, *, python_libraries=False):
    files, members = profile_data(raw, profile, sample_policy, python_libraries=python_libraries)
    baseline = RAW_BYTES + RUNTIME_MEMBERS["embedresources.zip"][0]
    removed = [] if profile == "Full" else [dict(member=name, **identity(body),
        reason="outside the explicit resource-only E/H/J/I contract; retained in immutable source")
        for name, body in members.items() if name not in RUNTIME_MEMBERS]
    record = dict(schema=SCHEMA, profile=profile, source_payload=identity(raw),
        install_scope="fresh-offline-phoe-volume", stock_update_compatible=False,
        PNRS_v1_compatible=False, physical_execution_allowed=False,
        consumers=CONSUMERS, files=[dict(path=name, target="A:/" +
            ('documents/PyLib/' if name in PYTHON_LIBRARIES else '') + name, **identity(body))
                                   for name, body in files.items()],
        retained_runtime_archives=[dict(member=name, bytes=size, sha256=sha)
                                   for name, (size, sha) in RUNTIME_MEMBERS.items()],
        excluded_source_members=removed,
        sample_dependency_edges=sample_dependencies(members),
        samples_retained=True, all_runtime_nested_bytes_identical=True,
        compact_equals_standard=profile == "Compact",
        compact_reason="sample-copy dependency is live; no sample/language/font removal admitted",
        measurements=dict(full_resource_logical_bytes=baseline,
            selected_resource_logical_bytes=sum(len(x) for x in files.values()),
            resource_logical_bytes_saved=baseline - sum(len(x) for x in files.values()),
            source_PNRS_bytes=RAW_BYTES + 1024,
            duplicate_direct_I_bytes_retained=len(files["phoe-embed.zip"]),
            PNSC_logical_capacity_bytes=15555 * 2048, PNSC_format3_fixed_overhead_bytes=22528,
            PNSC_capacity_bytes_recovered=0, measured_physical_NAND_bytes_saved=None,
            measured_filesystem_allocation_bytes_saved=None),
        qualification=dict(host_content_verified=True, native_ZIPFS_verified=False,
            whole_system_UI_verified=False, hardware_verified=False,
            static_string_search_is_complete_dependency_proof=False))
    if sample_policy != "retain":
        from lean.sample_optional import SCHEMA as SAMPLE_SCHEMA, transform, code_contract
        require(copy_code is not None, "experimental sample policy requires original copy-code image")
        selected, metadata = transform(members)
        metadata['copy_code_contract'] = code_contract(copy_code)
        record.update(schema=SAMPLE_SCHEMA, sample_policy=sample_policy,
            sample_optional=metadata, samples_retained=False,
            all_runtime_nested_bytes_identical=False,
            compact_equals_standard=False,
            compact_reason="separate experimental Standard sample policy; legacy Compact unchanged",
            retained_runtime_archives=[dict(member=name, **identity(selected[name]))
                                       for name in RUNTIME_MEMBERS],
            sample_dependency_edges=[dict(e, decision="optional-original-source-only")
                                     for e in record['sample_dependency_edges']])
        m = record['measurements']
        m.update(standard_resource_logical_bytes=5_827_138,
            PNSC_logical_capacity_bytes=None, PNSC_geometry_selected=False,
            sample_archive_bytes_saved=len(members['samples.zip'])-len(selected['samples.zip']),
            additional_resource_logical_bytes_saved=5_827_138-m['selected_resource_logical_bytes'],
            excluded_sample_document_bytes=sum(e['bytes'] for e in metadata['excluded_documents']),
            sample_copy_list_bytes_saved=metadata['original_copy_list']['bytes']-len(b'\n'),
            fixed_capacity_container_file_bytes_saved=0)
    else:
        require(copy_code is None, "retain policy does not consume a copy-code image")
    if python_libraries:
        base = profile_contract(raw, profile, sample_policy)
        record['measurements'].update(PNSC_logical_capacity_bytes=None, PNSC_geometry_selected=False)
        record.update(schema=PYTHON_SCHEMA, base_resource_contract_sha256=digest(canonical(base)),
            python_libraries=dict(source_archive='resources.zip',
                source_archive_identity=identity(members['resources.zip']),
                directories=['A:/documents', 'A:/documents/PyLib'],
                documents=[dict(source_member='documents/PyLib/'+name,
                    path=name, target='A:/documents/PyLib/'+name, **identity(files[name]))
                    for name in PYTHON_LIBRARIES],
                installed_document_bytes=sum(len(files[name]) for name in PYTHON_LIBRARIES),
                ordinary_import_qualified=False, existing_user_files_overwritten=False,
                fresh_volume_import_required=True))
    return record


def build(source, directory, profile="Full", *, sample_policy=None, copy_code_source=None,
          python_libraries=False):
    # Keep historical retained manifests verifiable. New Standard builds select
    # the existing exact empty-list contract unless samples are explicitly kept.
    if sample_policy is None:
        sample_policy = "experimental-empty-copy-list" if profile == "Standard" else "retain"
    source = Path(os.path.abspath(source))
    original = regular_bytes(source)
    raw = source_payload(original)
    copy_code = regular_bytes(copy_code_source) if copy_code_source is not None else None
    files, _ = profile_data(raw, profile, sample_policy, python_libraries=python_libraries)
    contract = profile_contract(raw, profile, sample_policy, copy_code, python_libraries=python_libraries)
    inventory = inventory_zip(raw)
    out = Path(os.path.abspath(directory))
    out.mkdir(parents=True, exist_ok=False)
    try:
        for name, body in files.items():
            with (out / name).open("xb") as stream:
                stream.write(body)
        manifest = dict(contract, source_file=dict(path=str(source), **identity(original)),
                        contract_sha256=digest(canonical(contract)),
                        inventory_sha256=digest(canonical(inventory)))
        if copy_code is not None:
            manifest['copy_code_source'] = dict(path=os.path.abspath(copy_code_source), **identity(copy_code))
        (out / "INVENTORY.json").write_bytes(canonical(inventory))
        (out / "PROFILE.json").write_bytes(canonical(manifest))
        require(regular_bytes(source) == original, "source changed during build")
        if copy_code is not None:
            require(regular_bytes(copy_code_source) == copy_code, "copy-code source changed during build")
        verify(out / "PROFILE.json")
    except BaseException:
        # Only files created inside this new directory are ours.
        for name in (*files, "INVENTORY.json", "PROFILE.json"):
            (out / name).unlink(missing_ok=True)
        out.rmdir()
        raise
    return manifest


def verify(manifest_path, source=None):
    path = Path(manifest_path).absolute()
    record = json.loads(regular_bytes(path, 2 << 20))
    from lean.sample_optional import SCHEMA as SAMPLE_SCHEMA, POLICY
    require(record.get("schema") in (SCHEMA, SAMPLE_SCHEMA, PYTHON_SCHEMA), "explicit resource profile manifest required")
    python_libraries = record.get('schema') == PYTHON_SCHEMA
    policy, copy_code = "retain", None
    if record['schema'] == SAMPLE_SCHEMA:
        require(record.get('sample_policy') == POLICY, 'experimental sample policy marker required')
        policy = POLICY
        code_ref = record['copy_code_source']
        require(set(code_ref) == set(record['source_file']) == {'path','bytes','sha256'},
                'experimental source pin fields differ')
        copy_code = regular_bytes(code_ref['path'])
        require(identity(copy_code) == {k:code_ref[k] for k in ('bytes','sha256')}, 'copy-code image changed')
    source_path = Path(source) if source is not None else Path(record["source_file"]["path"])
    original = regular_bytes(source_path)
    require(identity(original) == {k: record["source_file"][k] for k in ("bytes", "sha256")},
            "profile source file changed")
    raw = source_payload(original)
    contract = profile_contract(raw, record["profile"], policy, copy_code, python_libraries=python_libraries)
    expected = dict(contract, source_file=record["source_file"],
                    contract_sha256=digest(canonical(contract)),
                    inventory_sha256=digest(canonical(inventory_zip(raw))))
    if copy_code is not None:
        expected['copy_code_source'] = record['copy_code_source']
    require(record == expected, "profile differs from source-derived contract")
    require(digest(regular_bytes(path.parent / "INVENTORY.json", 8 << 20)) == record["inventory_sha256"],
            "profile inventory changed")
    files, _ = profile_data(raw, record["profile"], policy, python_libraries=python_libraries)
    for name, body in files.items():
        require(regular_bytes(path.parent / name) == body, "profile payload changed: " + name)
    return record


def import_specs(manifest_path):
    """Validated input for the existing original-ARM REL importer, not a report-only API."""
    record = verify(manifest_path)
    return [dict(path=Path(manifest_path).absolute().parent / row["path"],
                 target=row["target"].replace("/", "\\"), offset=0,
                 bytes=row["bytes"], sha256=row["sha256"]) for row in record["files"]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("build", "verify"))
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--profile", choices=PROFILES, default="Standard")
    parser.add_argument("--sample-policy", choices=SAMPLE_POLICIES,
                        help="Standard defaults to samples off; retain explicitly includes examples")
    parser.add_argument("--sample-code-image", type=Path,
                        help="exact CM24 original code; required only by experimental sample policy")
    parser.add_argument('--python-libraries', action='store_true',
                        help='new v4 Standard retain configuration with five exact vendor PyLib documents')
    args = parser.parse_args()
    if args.operation == "build":
        if args.output is None:
            parser.error("build requires --output")
        record = build(args.input, args.output, args.profile,
                       sample_policy=args.sample_policy, copy_code_source=args.sample_code_image,
                       python_libraries=args.python_libraries)
    else:
        if args.output is not None or args.sample_policy is not None or args.sample_code_image is not None or args.python_libraries:
            parser.error("verify consumes only the explicit manifest and does not write output")
        record = verify(args.input)
    summary = dict(profile=record["profile"], contract_sha256=record["contract_sha256"],
                   measurements=record["measurements"], qualification=record["qualification"])
    if record['schema'] == PYTHON_SCHEMA:
        summary.update(schema=PYTHON_SCHEMA, python_libraries=record['python_libraries'], release_default=False)
    elif record['schema'] != SCHEMA:
        summary.update(schema=record['schema'], sample_policy=record['sample_policy'],
                       experimental=True, release_default=False)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
