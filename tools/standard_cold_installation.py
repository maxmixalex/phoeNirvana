"""Exact r6 installation identity for an independent committed-media control.

The frozen roundtrip reader revalidates completion, revision and first PUT/GET.
It grants no cold or log-interruption qualification. No firmware is executed.
"""
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys

BUILD_SHA = '03c24ba2c2eeb9c6e8eff9596cce366f5b560f8cee0ed3d36ec5e7fe66585662'
REVISION_SHA = 'f835d62e42a3a2c8c574af3584772be6e0dd094677b021f62fa26a6c1bbc38a0'
FROZEN_READER_SHA = '7a19f06ee3ed27c1c50354979dfd8f850924fa464ac62ca9de330e5ebc35e74d'
MODEL_SHA = '119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a'
NATIVE_MODEL_SHA = 'ec55244f4a56abfab0b864c12d36474b5296e195e109a8780479fce9345d34e6'
BOOT1_SHA = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
MEDIA_BYTES = 138412032
CONTAINER = 'A:\\phoe-os.pnsc'
MANAGED = {'candidate':'A:\\documents\\si34-live-v2.tns',
           'payload':'A:\\documents\\payload.pncz.tns'}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def pin(path, limit=MEDIA_BYTES):
    p = Path(path).absolute()
    check(not any(x.is_symlink() for x in (p, *p.parents)), 'symlink source')
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        check(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= limit, 'input type/size')
        digest = hashlib.sha256()
        while block := os.read(fd, 65536):
            digest.update(block)
        after = os.fstat(fd)
        stamp = lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        check(stamp(before) == stamp(after) == stamp(p.stat()), 'input changed during read')
        return dict(path=str(p), bytes=after.st_size, sha256=digest.hexdigest())
    finally:
        os.close(fd)


def checked(ref, limit=MEDIA_BYTES):
    check(set(ref) == {'path','bytes','sha256'} and pin(ref['path'], limit) == ref, 'input pin changed')
    return Path(ref['path'])


def read(path):
    before = pin(path, 2 << 20)
    value = json.loads(Path(path).read_text())
    check(pin(path, 2 << 20) == before, 'JSON source changed')
    return value


def same_content(a, b):
    return all(a[k] == b[k] for k in ('bytes', 'sha256'))


def no_foreign_modules(root):
    """Do not import a frozen validator through a previous foreign module cache."""
    expected = {}
    for directory in ('tools', 'tools/si34_launcher_handoff'):
        for path in (root / directory).glob('*.py'):
            expected[path.stem] = path
    for name, module in list(sys.modules.items()):
        if name in expected and name not in ('__main__', '__init__'):
            actual = getattr(module, '__file__', None)
            check(actual is not None and Path(actual).resolve() == expected[name].resolve(),
                  'foreign cached frozen helper: '+name)


def installation(session_path):
    reference = pin(session_path, 2 << 20)
    record = read(session_path)
    check(record['schema'] == 'si34-standard-roundtrip-session/1' and
          record['build']['sha256'] == BUILD_SHA and record['revision']['sha256'] == REVISION_SHA and
          record['tool']['sha256'] == FROZEN_READER_SHA, 'only frozen current r6 installation family')
    helper = checked(record['tool'], 1 << 20)
    root = Path(record['tool_tree']['root'])
    no_foreign_modules(root)
    spec = importlib.util.spec_from_file_location('_standard_cold_frozen_roundtrip', helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    value, loaded = module.verify_session(Path(session_path))
    check(value == record, 'frozen session changed')
    no_foreign_modules(root)
    build = read(checked(record['build'], 1 << 20))
    candidate = next(x for x in build['artifacts'] if Path(x['path']).name == 'launcher-live-vfs-experimental.tns')
    for ref in (candidate, build['paired_payload']):
        checked(ref, 8 << 20)
    revision = read(checked(record['revision'], 1 << 20))
    storage = revision['new_candidate_contract']['storage']['storage']
    check(storage['format'] == 3 and storage['sectors'] == 8192 and storage['sector_bytes'] == 2048 and
          storage['profile'] == 'Standard', 'wrong installed container profile')
    check(pin(session_path, 2 << 20) == reference, 'session changed during full validation')
    identity = dict(schema='si34-standard-cold-installation/1', session=reference,
        build=record['build'], revision=record['revision'], completion=record['installation_completion'],
        first_upload=record['first_upload'], candidate=candidate, payload=build['paired_payload'],
        container_path=CONTAINER, container_bytes=storage['file_bytes'], container_UUID=storage['uuid'],
        model_evidence=record['model_evidence'], frozen_tool_tree=record['tool_tree'],
        log_interruption=False, first_format_cut_qualified=False, cold_endpoint_qualified=False,
        physical_execution_allowed=False)
    return identity, record, module, loaded


def inventory_shape(rows, identity):
    """Pure identity checks after native full-file inventory has been verified."""
    check(isinstance(rows, list) and rows, 'empty native inventory')
    by = {r['path'].casefold(): r for r in rows}
    check(len(by) == len(rows), 'case-insensitive native file collision')
    for name, path in MANAGED.items():
        row = by.get(path.casefold())
        check(row is not None and row['attr'] & 16 == 0 and same_content(row, identity[name]),
              'installed r6 native file differs: '+path)
    container = by.get(CONTAINER.casefold())
    check(container is not None and container['attr'] & 16 == 0 and
          container['bytes'] == identity['container_bytes'], 'canonical container absent or wrong size')
    check('A:\\documents\\phoe-os.pnsc.tns'.casefold() not in by, 'staged container alias still present')
    # This is a full file pin at the current source, not the pre-initialization
    # completion hash and not proof of its internal UUID/LOGFS semantics.
    return dict(canonical=container, candidate=by[MANAGED['candidate'].casefold()],
                payload=by[MANAGED['payload'].casefold()], inner_container_parsed=False)


def native_inventory(path, media, identity, frozen_root):
    no_foreign_modules(Path(frozen_root))
    native = importlib.import_module('si34_reset_inventory_compare')
    no_foreign_modules(Path(frozen_root))
    result = read(path)
    models = [p for p in result['source_pins'] if p['sha256'] == NATIVE_MODEL_SHA]
    check(len(models) == 1, 'exact independent CM native inventory model required')
    rows, receipt = native.inventory(Path(path), media, models[0])
    events = [json.loads(x) for x in (Path(path).parent/'nand.jsonl').read_text().splitlines()]
    check(not any(x['kind'] in ('mutation-intent','mutation-committed','invalid-mutation-range') for x in events),
          'native inventory is not read-only')
    check(sum(x['kind'] == 'audit-coverage' and x.get('complete') is True and
              x.get('overflow') is False for x in events) == 1, 'native inventory coverage differs')
    return rows, dict(receipt=receipt, managed=inventory_shape(rows, identity),
                      reader=pin(native.__file__, 1 << 20), independent_component_not_UI=True)


def ordinary_source(session_path, parent_path, inventory_path, purpose='ordinary-committed-control'):
    check(purpose == 'ordinary-committed-control',
          'first-prefill-cut requires a real boundary reader and remains disabled')
    identity, session, reader, loaded = installation(session_path)
    parent, plan = reader.parent_contract(Path(parent_path), session, loaded)
    check(parent['summary']['machine_resets'] == 0 and parent['summary']['halted_exception'] == -1,
          'control source includes an unreviewed reset/exception')
    media = parent['paired_state']['NAND']
    check(media['bytes'] == MEDIA_BYTES, 'source media geometry')
    rows, native = native_inventory(inventory_path, media, identity, session['tool_tree']['root'])
    roles = {k:plan['inputs'][k] for k in ('model','boot1','fixed_time')}
    check(roles['model']['sha256'] == MODEL_SHA and roles['boot1']['sha256'] == BOOT1_SHA,
          'cold control preserves exact original hardware/model family')
    return dict(schema='si34-standard-committed-control-source/1', installation=identity,
        parent=pin(parent_path, 2 << 20), parent_plan=parent['plan'], source_media=media,
        before_inventory=pin(inventory_path, 2 << 20), native_inventory=native, roles=roles,
        purpose=purpose, log_interruption=False, first_format_cut_qualified=False,
        source_CPU_RAM_controller_inherited=False, physical_execution_allowed=False), rows
