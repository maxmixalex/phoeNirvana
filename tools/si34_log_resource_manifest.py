"""Exact host admission for LOGFS proof or known two/seven resource files."""
import hashlib
import json
import os
from pathlib import Path
import stat

LIBRARIES = {
    'ti_hub.tns': (13845, 'e1200c343ffd03f45695637b9d8239f85c70c8e3b27625603e900d3a085243e0'),
    'ti_image.tns': (2925, '144823f745f689fa33753619d9510216e6bf1af4237e1ba5c051975122053e8d'),
    'ti_plotlib.tns': (6331, '4dcc9b53857412652d973273df0056778198e80474df5fee939ccbe094163857'),
    'ti_rover.tns': (8159, '66eb56db36212805f4d4a40ab5ff31b119999989b1ce7599dac008c52e3b1fe8'),
    'ti_system.tns': (2416, 'ef5345b8073d94e4566688141e3630da68cbf8cccd135b100168fdab9a71a1e4'),
}
OUTER = {
    'retain': (4099079, '48d39eca0067e9abf053b98e19af4e12592d646f7c79328ae41b7689baa03d18'),
    'samples-off': (2217106, '678040a103dfe5f7163b66c5a2fef7f7665bc9114b232a8dd6d41e2d57f8e192'),
}
EMBED = (1728059, '1a2749d4e6fa9467ea5f5ee6927a8dc31575bea766e2e7ddd955a31b6b04c00f')
PHASES = ('empty-create', 'empty-reopen', 'write', 'written-reopen', 'seed-import')


def require(value, message):
    if not value:
        raise ValueError(message)


def expected_files(policy, libraries=False):
    require(policy in OUTER and type(libraries) is bool, 'exact resource mode required')
    row = lambda path, value: dict(path=path, bytes=value[0], sha256=value[1])
    result = [row('A:\\phoe-os.tcc2', OUTER[policy]), row('A:\\phoe-embed.zip', EMBED)]
    if libraries:
        result += [row('A:\\documents\\PyLib\\'+name, value) for name, value in LIBRARIES.items()]
    return result


def validate_rows(rows, phase):
    require(phase in PHASES and type(rows) is list, 'exact seed phase/list required')
    for item in rows:
        require(type(item) is dict and set(item) == {'path', 'bytes', 'sha256'} and
                type(item['path']) is str and type(item['bytes']) is int and
                type(item['sha256']) is str, 'exact resource record fields/types required')
    if not rows:
        require(phase != 'seed-import', 'seed import requires exact resource files')
        return 'proof-empty'
    require(phase in ('seed-import', 'empty-reopen'), 'proof phase requires empty resources')
    for policy in OUTER:
        for libraries in (False, True):
            if rows == expected_files(policy, libraries):
                return ('libraries-' if libraries else 'legacy-')+policy
    raise ValueError('resource paths, order, sizes or hashes differ from exact two/seven file set')


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON resource field')
        result[key] = value
    return result


def load_manifest(path, phase):
    path = Path(path).absolute()
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'unmapped resource manifest required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_size <= 4096, 'bounded regular resource manifest required')
        body = stream.read(4097)
        after = os.fstat(stream.fileno())
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_mtime_ns', 'st_ctime_ns')
    named = path.stat()
    require(len(body) == before.st_size and
            all(getattr(before, k) == getattr(after, k) == getattr(named, k) for k in fields),
            'resource manifest changed while reading')
    rows = json.loads(body, object_pairs_hook=unique_object)
    mode = validate_rows(rows, phase)
    receipt = dict(schema='si34-log-resource-manifest-admission/1', phase=phase, mode=mode,
        manifest=dict(path=str(path), bytes=len(body), sha256=hashlib.sha256(body).hexdigest()),
        resource_count=len(rows), native_actions_started=False)
    return rows, receipt
