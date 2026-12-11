#!/usr/bin/env python3
"""Content-addressed checkpoints. Standard library only; never extractall.

pack --plan plan.json --output new.tar.xz --manifest new.manifest.json
verify --archive new.tar.xz
restore --archive new.tar.xz --dest new-directory

Hashes establish consistency, not publisher authenticity. Pin the archive hash
through an independently trusted channel. Filesystem access assumes no hostile
process modifying owned output directories; source changes are checked twice.
"""
import argparse
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile
import tempfile

SCHEMA = 'phoe-content-checkpoint/1'
CHUNK = 1024 * 1024
HEX = re.compile(r'[0-9a-f]{64}\Z')


class CheckpointError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise CheckpointError(message)


def relative_name(name):
    require(isinstance(name, str) and name and '\\' not in name and '\x00' not in name,
            'invalid relative path')
    require(not name.startswith('/') and not re.match(r'^[A-Za-z]:', name),
            'absolute path forbidden')
    require(all(p not in ('', '.', '..') for p in name.split('/')), 'unsafe path component')
    return name


def signature(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_mtime_ns, s.st_ctime_ns)


def regular_open(path):
    """Open a regular absolute input, rejecting symlinks in every component."""
    path = os.fspath(path)
    require(os.path.isabs(path), 'input source must be absolute')
    parts = path.split('/')[1:]
    require(parts and all(p not in ('', '.', '..') for p in parts), 'invalid source path')
    require(hasattr(os, 'O_NOFOLLOW'), 'O_NOFOLLOW is required for source safety')
    d = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            n = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=d)
            os.close(d)
            d = n
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
    finally:
        os.close(d)
    f = os.fdopen(fd, 'rb')
    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
        f.close()
        raise CheckpointError('input is not a regular file')
    return f


def inspect_source(path):
    with regular_open(path) as f:
        before = signature(os.fstat(f.fileno()))
        mode = stat.S_IMODE(before[3])
        require(not mode & 0o7000, 'special permission bits are not supported')
        h, size = hashlib.sha256(), 0
        for b in iter(lambda: f.read(CHUNK), b''):
            h.update(b)
            size += len(b)
        require(before == signature(os.fstat(f.fileno())) and size == before[2],
                'source changed while hashing')
    return {'sha256': h.hexdigest(), 'bytes': size, 'mode': mode}, before


def json_load(data):
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, 'duplicate JSON key')
            out[k] = v
        return out
    try:
        return json.loads(data, object_pairs_hook=pairs)
    except (UnicodeError, json.JSONDecodeError) as e:
        raise CheckpointError('invalid JSON') from e


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()


def integer(value, maximum=None):
    return type(value) is int and value >= 0 and (maximum is None or value <= maximum)


def validate_manifest(m):
    require(isinstance(m, dict) and set(m) == {'schema', 'files', 'objects', 'restore'},
            'unknown manifest structure')
    require(m['schema'] == SCHEMA and isinstance(m['files'], list)
            and isinstance(m['objects'], dict), 'unsupported manifest schema')
    r = m['restore']
    require(isinstance(r, dict) and set(r) == {'sha256', 'bytes', 'mode'} and
            isinstance(r['sha256'], str) and HEX.fullmatch(r['sha256']) and
            integer(r['bytes']) and r['mode'] == 0o755, 'invalid restore helper identity')
    names, used = set(), set()
    for f in m['files']:
        require(isinstance(f, dict) and set(f) == {'path', 'sha256', 'bytes', 'mode', 'classification'},
                'invalid logical file record')
        name = relative_name(f['path'])
        require(name not in names, 'duplicate logical path')
        names.add(name)
        require(isinstance(f['sha256'], str) and HEX.fullmatch(f['sha256']) and
                integer(f['bytes']) and integer(f['mode'], 0o777) and
                isinstance(f['classification'], str) and f['classification'], 'invalid file metadata')
        require(m['objects'].get(f['sha256']) == f['bytes'] and integer(m['objects'].get(f['sha256'])),
                'missing or mismatched object')
        used.add(f['sha256'])
    for name in names:
        parts = name.split('/')
        require(all('/'.join(parts[:i]) not in names for i in range(1, len(parts))),
                'logical file/directory conflict')
    require(set(m['objects']) == used, 'unreferenced or unknown manifest object')
    if r['sha256'] in used:
        require(m['objects'][r['sha256']] == r['bytes'], 'helper/object size mismatch')
    return m


def member_names(m):
    return {'manifest.json', 'restore.py'} | {
        'objects/' + h for h in m['objects'] if h != m['restore']['sha256']}


def summary(m):
    return {'schema': SCHEMA, 'files': len(m['files']),
            'logical_bytes': sum(f['bytes'] for f in m['files']),
            'unique_objects': len(m['objects']), 'unique_bytes': sum(m['objects'].values())}


def info(name, size, mode=0o644):
    t = tarfile.TarInfo(name)
    t.size, t.mode, t.mtime = size, mode, 0
    t.uid = t.gid = 0
    t.uname = t.gname = ''
    return t


class HashReader:
    def __init__(self, f):
        self.f, self.hash, self.count = f, hashlib.sha256(), 0

    def read(self, n=-1):
        b = self.f.read(n)
        self.hash.update(b)
        self.count += len(b)
        return b


def pack(plan, output, manifest_path):
    output, manifest_path = Path(output).absolute(), Path(manifest_path).absolute()
    require(output != manifest_path, 'archive and manifest outputs must differ')
    require(not os.path.lexists(output) and not os.path.lexists(manifest_path), 'output already exists')
    with regular_open(Path(plan).absolute()) as f:
        p = json_load(f.read())
    require(isinstance(p, dict) and set(p) == {'files'} and isinstance(p['files'], list), 'invalid plan')
    records, sources, objects = [], [], {}
    for item in p['files']:
        require(isinstance(item, dict) and set(item) == {'source', 'path', 'classification'}, 'invalid plan file')
        relative_name(item['path'])
        metadata, sig = inspect_source(item['source'])
        records.append(dict(path=item['path'], classification=item['classification'], **metadata))
        sources.append((item['source'], metadata, sig))
        objects.setdefault(metadata['sha256'], (item['source'], metadata, sig))
    self_path = Path(__file__).absolute()
    helper_meta, helper_sig = inspect_source(self_path)
    with regular_open(self_path) as f:
        helper = f.read()
    require(hashlib.sha256(helper).hexdigest() == helper_meta['sha256'], 'restore helper changed')
    m = validate_manifest({'schema': SCHEMA, 'files': sorted(records, key=lambda x: x['path']),
                           'objects': {h: v[1]['bytes'] for h, v in sorted(objects.items())},
                           'restore': {**helper_meta, 'mode': 0o755}})
    encoded = encode(m)
    temps, published = [], []
    try:
        fd, temp = tempfile.mkstemp(prefix='.checkpoint-', dir=output.parent)
        os.close(fd)
        temps.append(Path(temp))
        with tarfile.open(temp, 'w:xz', format=tarfile.USTAR_FORMAT) as tar:
            tar.addfile(info('manifest.json', len(encoded)), io.BytesIO(encoded))
            tar.addfile(info('restore.py', len(helper), 0o755), io.BytesIO(helper))
            for digest, (source, metadata, sig) in sorted(objects.items()):
                if digest == helper_meta['sha256']:
                    continue  # top-level helper also serves this logical object
                with regular_open(source) as f:
                    require(signature(os.fstat(f.fileno())) == sig, 'source changed before archive copy')
                    reader = HashReader(f)
                    tar.addfile(info('objects/' + digest, metadata['bytes']), reader)
                    require(not f.read(1) and reader.count == metadata['bytes'] and
                            reader.hash.hexdigest() == digest and signature(os.fstat(f.fileno())) == sig,
                            'source changed during archive copy')
        for source, metadata, sig in sources + [(self_path, helper_meta, helper_sig)]:
            now, current = inspect_source(source)
            require(now == metadata and current == sig, 'source changed during pack')
        fd, temp_manifest = tempfile.mkstemp(prefix='.checkpoint-', dir=manifest_path.parent)
        temps.append(Path(temp_manifest))
        with os.fdopen(fd, 'wb') as f:
            f.write(encoded)
            f.flush()
            os.fsync(f.fileno())
        with open(temp, 'rb') as f:
            os.fsync(f.fileno())
        # Hard-link publication is atomic and refuses an existing destination.
        # Publishing the pair is not a single cross-directory transaction.
        for src, dst in [(Path(temp_manifest), manifest_path), (Path(temp), output)]:
            os.link(src, dst)
            published.append((dst, os.stat(dst).st_ino))
        return summary(m)
    except BaseException:
        for path, inode in published:
            if os.path.lexists(path) and os.lstat(path).st_ino == inode:
                path.unlink()
        raise
    finally:
        for path in temps:
            path.unlink(missing_ok=True)


def inspect_archive(f, restore_to=None, expected=None):
    f.seek(0)
    seen, hashes, actual_sizes = set(), {}, {}
    with tarfile.open(fileobj=f, mode='r:xz') as tar:
        first = tar.next()
        require(first is not None and first.name == 'manifest.json' and first.type == tarfile.REGTYPE
                and not first.pax_headers and first.size <= 64 * CHUNK, 'manifest must be first regular member')
        m = validate_manifest(json_load(tar.extractfile(first).read()))
        require(expected is None or m == expected, 'archive manifest changed')
        allowed = member_names(m)
        seen.add(first.name)
        by_object = {}
        for row in m['files']:
            by_object.setdefault(row['sha256'], []).append(row)
        for t in tar:
            if t is first:  # tarfile iterator also returns the already-read first entry
                continue
            relative_name(t.name)
            require(t.type == tarfile.REGTYPE and not t.pax_headers, 'tar links, special or extended members forbidden')
            require(t.name in allowed and t.name not in seen, 'duplicate or unknown archive member')
            seen.add(t.name)
            digest = m['restore']['sha256'] if t.name == 'restore.py' else t.name[8:]
            size = m['restore']['bytes'] if t.name == 'restore.py' else m['objects'][digest]
            require(t.size == size, 'archive object size mismatch')
            stream = tar.extractfile(t)
            outs = []
            try:
                if restore_to is not None:
                    for row in by_object.get(digest, []):
                        dest = restore_to / row['path']
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        outs.append((dest.open('xb'), row))
                h, count = hashlib.sha256(), 0
                for b in iter(lambda: stream.read(CHUNK), b''):
                    h.update(b)
                    count += len(b)
                    for out, row in outs:
                        out.write(b)
                require(count == size and h.hexdigest() == digest, 'archive object hash mismatch')
                hashes[t.name], actual_sizes[t.name] = h.hexdigest(), count
                for out, row in outs:
                    os.fchmod(out.fileno(), row['mode'])
                    out.flush()
                    os.fsync(out.fileno())
            finally:
                for out, row in outs:
                    out.close()
        require(seen == allowed, 'missing archive object/helper')
        # tarfile normally ignores everything after the first zero end block.
        # A checkpoint may only have zero padding there, not a second archive.
        tar.fileobj.seek(tar.offset)
        for padding in iter(lambda: tar.fileobj.read(CHUNK), b''):
            require(not any(padding), 'nonzero data after tar end marker')
    return m


def verify(archive, dest=None):
    if dest is not None:
        dest = Path(dest).absolute()
        require(not os.path.lexists(dest), 'restore destination must not exist')
    with regular_open(Path(archive).absolute()) as f:
        before = signature(os.fstat(f.fileno()))
        m = inspect_archive(f)  # validate every object before making any logical output
        require(signature(os.fstat(f.fileno())) == before, 'archive changed during verification')
        if dest is not None:
            dest.mkdir(mode=0o700)
            try:
                inspect_archive(f, dest, m)  # rehash while writing; never extractall
                require(signature(os.fstat(f.fileno())) == before, 'archive changed during restore')
            except BaseException:
                shutil.rmtree(dest)
                raise
        return summary(m)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    q = sub.add_parser('pack')
    q.add_argument('--plan', required=True)
    q.add_argument('--output', required=True)
    q.add_argument('--manifest', required=True)
    q = sub.add_parser('verify')
    q.add_argument('--archive', required=True)
    q = sub.add_parser('restore')
    q.add_argument('--archive', required=True)
    q.add_argument('--dest', required=True)
    a = p.parse_args()
    try:
        result = pack(a.plan, a.output, a.manifest) if a.command == 'pack' else verify(a.archive, getattr(a, 'dest', None))
        print(json.dumps(dict(ok=True, command=a.command, **result), sort_keys=True))
        return 0
    except (CheckpointError, OSError, tarfile.TarError, EOFError, ValueError,
            TypeError, lzma.LZMAError) as e:
        print(json.dumps({'ok': False, 'error': str(e)}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
