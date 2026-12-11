#!/usr/bin/env python3
"""Explicit, Git-proven builder alias for offline capacity binding /2.

Only the builder path is mapped. Other historical inputs still have to exist at
their exact recorded paths. Current validator helpers are a separately pinned
source revision; they are never described as the original ARM execution source.
No original receipt is edited and no ARM/model execution is authorized here.
"""
import argparse
import copy
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from host_evidence_resolver import exact, file_read, identity, parse_json, require

ROOT = Path(__file__).resolve().parents[1]
BUILDER = 'tools/rebuild_si2_resource_volume.py'
SOURCE_ROLES = (
    BUILDER, 'host/phoedisk/store.py', 'host/phoedisk/__init__.py',
    'tools/lean/resource_profiles.py', 'tools/lean/sample_optional.py',
    'tools/lean/runtime_oracles.py',
    'legacy/CM24/source/boot/tools/resource_payload.py',
)
CURRENT_ROLES = SOURCE_ROLES + ('tools/si34_manage.py', 'tools/pnst_file.c',
    'src/stock_container/pnsc_transaction.c', 'src/stock_container/pnsc_transaction.h')
IMPORTED_ROLES = {
    'rebuild_si2_resource_volume': BUILDER,
    'lean.resource_profiles': 'tools/lean/resource_profiles.py',
    'phoedisk': 'host/phoedisk/__init__.py',
    'phoedisk.store': 'host/phoedisk/store.py',
    'si34_manage': 'tools/si34_manage.py',
}
SCHEMA = 'si34-capacity-source-relocation/1'


def pin(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path and path.is_file(), 'canonical source file required')
    result = dict(path=str(path), bytes=path.stat().st_size,
                  sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    file_read(result, 16 << 20)
    return result


def git(repo, *args):
    env = dict(PATH=os.environ.get('PATH', '/usr/bin:/bin'), LANG='C', LC_ALL='C',
               GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
               GIT_NO_REPLACE_OBJECTS='1', GIT_TERMINAL_PROMPT='0')
    return subprocess.run(['git', '--no-pager', '-C', str(repo), *args], env=env,
                          check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=20).stdout


def source_tree(repo, spec, roles=SOURCE_ROLES):
    require(type(spec) is dict and set(spec) == {'root', 'commit', 'tree'}, 'source anchor fields')
    root = Path(spec['root'])
    require(root.is_absolute() and str(root) == spec['root'] and '..' not in root.parts,
            'canonical source root required')
    for name in ('commit', 'tree'):
        require(type(spec[name]) is str and re.fullmatch('[0-9a-f]{40}', spec[name]),
                'full source object identity required')
    require(git(repo, 'cat-file', '-t', spec['commit']).strip() == b'commit', 'source commit required')
    require(git(repo, 'rev-parse', spec['commit'] + '^{tree}').decode().strip() == spec['tree'],
            'source tree differs from commit')
    rows = {}
    for relative in roles:
        line = git(repo, 'ls-tree', spec['tree'], '--', relative).decode().rstrip('\n')
        meta, separator, name = line.partition('\t')
        require(separator and name == relative, 'missing exact source role')
        mode, kind, blob = meta.split()
        require(kind == 'blob' and mode in ('100644', '100755'), 'regular source blob required')
        data = git(repo, 'cat-file', 'blob', blob)
        rows[relative] = dict(path=str(root / relative), bytes=len(data),
                              sha256=hashlib.sha256(data).hexdigest(), mode=mode, blob=blob)
    return rows


class CapacitySourceRelocation:
    def __init__(self, mapping_pin):
        self.mapping_pin = identity(mapping_pin)
        self.mapping_stat, data = file_read(self.mapping_pin, 1 << 20, True)
        self.record = parse_json(data)
        r = self.record
        require(type(r) is dict and set(r) == {
            'schema', 'historical_source', 'current_source', 'original_builder', 'logical_proofs'},
            'capacity relocation fields')
        require(r['schema'] == SCHEMA, 'capacity relocation schema')
        self.repo = Path(r['current_source']['root'])
        require(self.repo.resolve(strict=True) == self.repo, 'current repository must be canonical')
        self.old = source_tree(self.repo, r['historical_source'])
        self.current = source_tree(self.repo, r['current_source'], CURRENT_ROLES)
        self.original_builder = identity(r['original_builder'])
        require(set(r['original_builder']) == {'path', 'bytes', 'sha256'} and
                exact(self.original_builder, self.identity(self.old[BUILDER])),
                'original builder is not the exact historical Git role')
        require(all(self.old[BUILDER][key] == self.current[BUILDER][key]
                    for key in ('bytes', 'sha256', 'mode', 'blob')),
                'builder versions differ; path relocation cannot replace code')
        require(type(r['logical_proofs']) is list and r['logical_proofs'], 'explicit original proofs required')
        self.proofs = [identity(p) for p in r['logical_proofs']]
        require(all(set(p) == {'path', 'bytes', 'sha256'} for p in r['logical_proofs']) and
                len({p['path'] for p in self.proofs}) == len(self.proofs), 'duplicate or malformed proof role')
        self.current_stats = self.read_current()
        self.used = {}

    @staticmethod
    def identity(row):
        return {key: row[key] for key in ('path', 'bytes', 'sha256')}

    def read_current(self):
        rows = {}
        for relative, row in self.current.items():
            actual = file_read(self.identity(row), 16 << 20)[0]
            mode = 0o755 if row['mode'] == '100755' else 0o644
            require(stat.S_IMODE(actual['stat']['st_mode']) == mode, 'current source mode differs from Git')
            rows[relative] = actual
        return rows

    def imported_sources(self):
        for name, relative in IMPORTED_ROLES.items():
            module = sys.modules.get(name)
            require(module is not None and getattr(module, '__file__', None) is not None and
                    Path(module.__file__).resolve(strict=True) == self.repo / relative,
                    'foreign or missing imported capacity helper: ' + name)
        for name in ('lean.sample_optional', 'lean.runtime_oracles'):
            module = sys.modules.get(name)
            if module is not None:
                require(Path(module.__file__).resolve(strict=True) == self.repo / ('tools/' + name.replace('.', '/') + '.py'),
                        'foreign optional capacity helper: ' + name)

    def bind(self, proof, proof_pin, root):
        require(Path(root) == self.repo, 'relocation is for a different current source tree')
        require(any(exact(proof_pin, p) for p in self.proofs), 'unlisted historical proof')
        actual, data = file_read(proof_pin, 16 << 20, True)
        require(exact(parse_json(data), proof), 'proof changed or in-memory proof substituted')
        originals = proof.get('original_inputs')
        require(type(originals) is list, 'original source list required')
        historical = {}
        for relative, row in self.old.items():
            expected = self.identity(row)
            require(sum(exact(p, expected) for p in originals) == 1,
                    'missing, duplicate or mixed historical source role: ' + relative)
            # Only this one explicit alias may replace an absent old pathname.
            source = self.identity(self.current[relative]) if relative == BUILDER else expected
            historical[relative] = file_read(source, 16 << 20)[0]
        self.imported_sources()
        self.used[proof_pin['path']] = dict(proof=actual, historical_source_reads=historical)
        self.finish()

    def builder_path(self):
        file_read(self.identity(self.current[BUILDER]), 16 << 20)
        return self.repo / BUILDER

    def finish(self):
        require(exact(self.read_current(), self.current_stats), 'current source drift during verification')
        require(exact(source_tree(self.repo, self.record['historical_source']), self.old) and
                exact(source_tree(self.repo, self.record['current_source'], CURRENT_ROLES), self.current),
                'Git source anchor changed')
        for row in self.used.values():
            for before in [row['proof'], *row['historical_source_reads'].values()]:
                require(exact(file_read(before, 16 << 20)[0], before), 'historical source or proof drift')
        require(exact(file_read(self.mapping_pin, 1 << 20)[0], self.mapping_stat), 'mapping drift')
        if self.used: self.imported_sources()
        return dict(schema='si34-capacity-source-relocation-observation/1', mapping=self.mapping_pin,
                    historical_source=self.record['historical_source'],
                    current_source=self.record['current_source'], original_builder=self.original_builder,
                    actual_builder=self.identity(self.current[BUILDER]),
                    historical_sources=self.old, current_validation_sources=self.current_stats,
                    verified_proofs=copy.deepcopy(list(self.used.values())),
                    historical_proofs_modified=False, arbitrary_prefix_mapping=False,
                    ARM_executed=False, model_execution_authorized=False, physical_launch_allowed=False)


def verify_relocated(binding, mapping):
    sys.path.insert(0, str(ROOT / 'host'))
    from phoeplatform.storage import verify_binding
    relocation = CapacitySourceRelocation(pin(mapping))
    observed = verify_binding(binding, source_relocation=relocation)
    return dict(schema='si34-relocated-capacity-binding-verification/1',
                binding=observed, source_relocation=relocation.finish(),
                original_proof_modified=False, ARM_executed=False,
                model_execution_authorized=False, physical_launch_allowed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binding', type=Path, required=True)
    parser.add_argument('--source-mapping', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists(), 'output already exists')
    result = verify_relocated(args.binding, args.source_mapping)
    import json
    with args.output.open('x') as out:
        json.dump(result, out, indent=2, allow_nan=False)
        out.write('\n')


if __name__ == '__main__':
    sys.modules.setdefault('si34_capacity_binding_relocation', sys.modules[__name__])
    main()
