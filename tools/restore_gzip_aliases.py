#!/usr/bin/env python3
"""Restore exact historical gzip encodings sharing one verified compressed body."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath


def safe(root, name):
    p = PurePosixPath(name)
    if p.is_absolute() or '..' in p.parts or str(p) != name or '\\' in name:
        raise ValueError('Unsafe relative path')
    result = root / name
    if not result.resolve().is_relative_to(root.resolve()):
        raise ValueError('Path leaves restored tree')
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, required=True)
    args = ap.parse_args()
    root = args.root.resolve(strict=True)
    recipe = root / 'phoeNirvana/evidence/model-gzip-aliases.json'
    data = json.loads(recipe.read_text())
    assert data['schema'] == 'phoe-lossless-gzip-header-aliases/1'
    ref = data['reference']
    compressed = safe(root, ref['path']).read_bytes()
    assert len(compressed) == ref['bytes'] and hashlib.sha256(compressed).hexdigest() == ref['sha256']
    restored = []
    for row in data['aliases']:
        payload = bytes.fromhex(row['header_hex']) + compressed[ref['body_offset']:]
        assert len(payload) == row['bytes'] and hashlib.sha256(payload).hexdigest() == row['sha256']
        target = safe(root, row['path'])
        if os.path.lexists(target):
            assert target.is_file() and not target.is_symlink() and target.read_bytes() == payload
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            target.chmod(row['mode'])
        restored.append(row['path'])
    print(json.dumps({'pass': True, 'exact_encodings_restored': restored}))


if __name__ == '__main__':
    main()
