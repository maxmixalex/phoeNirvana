#!/usr/bin/env python3
"""Save an immutable incremental Git checkpoint with a complete tree inventory.

This packages source and already committed evidence. It grants no test, device,
or deployment admission. Verify/restore the resulting CAS archive separately.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def run(args, cwd=None):
    p = subprocess.run(args, cwd=cwd, capture_output=True, check=True)
    return p.stdout


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', type=Path, required=True)
    p.add_argument('--base', required=True)
    p.add_argument('--commit', default='HEAD')
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    repo, out = a.repo.resolve(), a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    def git(*args):
        return run(['git', '-C', str(repo), *args])
    head = git('rev-parse', a.commit + '^{commit}').decode().strip()
    base = git('rev-parse', a.base + '^{commit}').decode().strip()
    git('merge-base', '--is-ancestor', base, head)
    tree = git('rev-parse', head + '^{tree}').decode().strip()
    changed = set(git('diff', '--name-only', '-z', base, head).split(b'\0'))
    deleted = [x.decode() for x in git('diff', '--name-only', '--diff-filter=D',
                                      '-z', base, head).split(b'\0') if x]
    files, plan = [], []
    for entry in git('ls-tree', '-r', '-z', head).split(b'\0'):
        if not entry:
            continue
        meta, name = entry.split(b'\t', 1)
        mode, kind, oid = meta.split()
        if kind != b'blob' or mode not in (b'100644', b'100755'):
            raise ValueError('Unsupported source entry: ' + repr(entry))
        data = git('cat-file', 'blob', oid.decode())
        logical = name.decode()
        record = {'path': logical, 'bytes': len(data),
                  'sha256': hashlib.sha256(data).hexdigest(),
                  'mode': int(mode, 8) & 0o777}
        files.append(record)
        if name in changed:
            dest = out / 'source-delta' / logical
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(record['mode'])
            plan.append({'source': str(dest), 'path': 'source-delta/' + logical,
                         'classification': 'immutable-git-source-or-committed-evidence'})
    ref = 'refs/checkpoints/si34-' + head[:12]
    git('update-ref', ref, head)
    bundle = out / 'source.bundle'
    git('bundle', 'create', str(bundle), ref, '^' + base)
    git('bundle', 'verify', str(bundle))
    commits = git('rev-list', '--reverse', base + '..' + head).decode().splitlines()
    cp = {'schema': 'phoe-si34-development-checkpoint/4',
          'status': 'DEVELOPMENT_NOT_STAGE_ACCEPTED',
          'branch': git('branch', '--show-current').decode().strip(),
          'commit': head, 'base_commit': base, 'tree': tree, 'bundle_ref': ref,
          'included_commits': commits,
          'direct_parent_edges': [git('rev-list', '--parents', '-n', '1', x).decode().strip()
                                  for x in commits],
          'source_from_immutable_Git_objects': True,
          'all_tracked_files': files, 'tracked_file_count': len(files),
          'changed_files': len(plan), 'deleted_paths': deleted,
          'complete_system_acceptance': False, 'hardware_execution_allowed': False,
          'mirrored_draft_included': False}
    (out / 'CHECKPOINT.json').write_text(json.dumps(cp, indent=2, ensure_ascii=False) + '\n')
    for name in ('CHECKPOINT.json', 'source.bundle'):
        plan.append({'source': str(out / name), 'path': name,
                     'classification': 'source-restoration-metadata'})
    (out / 'PLAN.json').write_text(json.dumps({'files': plan}, indent=2) + '\n')
    print(json.dumps({'commit': head, 'tree': tree, 'base': base,
                      'tracked_files': len(files), 'changed_files': cp['changed_files'],
                      'plan': str(out / 'PLAN.json')}, indent=2))


if __name__ == '__main__':
    main()
