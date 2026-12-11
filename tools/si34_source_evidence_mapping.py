#!/usr/bin/env python3
"""Explicit source-only aliases for historical capacity and LOGFS seed proofs.

This never maps artifacts, media, profiles or proof paths. Historical source
bytes are proved against one Git tree; the executing validators have separate
explicit file pins, including any declared changes from their base Git tree.
No original receipt is edited, and this reader grants no execution permission.
"""
import copy
import contextlib
from pathlib import Path
import stat
import sys
import types

from host_evidence_resolver import exact, file_read, identity, parse_json, require
from si34_capacity_binding_relocation import (
    BUILDER, SOURCE_ROLES as CAPACITY_ROLES, git, pin, source_tree)

SCHEMA = 'si34-source-evidence-mapping/1'
SEED_ROLES = {
    'worker': 'tools/si34_log_seed_worker.py',
    'rtc_support': 'tools/si34_log_seed_rtc.py',
    'manager': 'tools/si34_log_seed.py',
    'logical_backend': 'host/phoedisk/store.py',
}
SOURCE_ROLES = tuple(sorted(set(CAPACITY_ROLES) | set(SEED_ROLES.values())))
VALIDATOR_MODULES = {
    'host_evidence_resolver': 'tools/host_evidence_resolver.py',
    'si34_capacity_binding_relocation': 'tools/si34_capacity_binding_relocation.py',
    'si34_source_evidence_mapping': 'tools/si34_source_evidence_mapping.py',
    'phoeplatform': 'host/phoeplatform/__init__.py',
    'phoeplatform.storage': 'host/phoeplatform/storage.py',
    'phoedisk': 'host/phoedisk/__init__.py',
    'phoedisk.store': 'host/phoedisk/store.py',
    'lean': 'tools/lean/__init__.py',
    'lean.resource_profiles': 'tools/lean/resource_profiles.py',
    'lean.sample_optional': 'tools/lean/sample_optional.py',
    'lean.runtime_oracles': 'tools/lean/runtime_oracles.py',
    'rebuild_si2_resource_volume': BUILDER,
    'si34_manage': 'tools/si34_manage.py',
    'si34_log_seed': 'tools/si34_log_seed.py',
    'si34_capacity_family': 'tools/si34_capacity_family.py',
    'si34_cm24_outer_return': 'tools/si34_cm24_outer_return.py',
    'si34_cm24_inner_return': 'tools/si34_cm24_inner_return.py',
    'si34_cm24_return': 'tools/si34_cm24_return.py',
    'si34_launcher_manifest': 'tools/si34_launcher_manifest.py',
    'build_si3_runtime': 'tools/build_si3_runtime.py',
    'collect_static_closure': 'tools/si34_launcher_handoff/collect_static_closure.py',
    'read_stock_vfs': 'tools/si34_launcher_handoff/read_stock_vfs.py',
}
VALIDATOR_ROLES = tuple(sorted(set(SOURCE_ROLES) | set(VALIDATOR_MODULES.values()) | {
    'tools/si34_launcher_handoff/build_candidate_v2.py', 'tools/pnst_file.c',
    'src/stock_container/pnsc_transaction.c', 'src/stock_container/pnsc_transaction.h',
}))
VALIDATOR_ENTRYPOINTS = {
    'host_evidence_resolver': ('file_read', 'parse_json'),
    'si34_capacity_binding_relocation': ('source_tree', 'git', 'pin'),
    'phoeplatform.storage': ('verify_binding', '_capacity_inputs', '_seeded_inputs', 'checked'),
    'lean.resource_profiles': ('verify', 'import_specs'),
    'si34_manage': ('inspect',),
    'si34_log_seed': ('verify_application', 'fresh_binding', 'verify_seed_proof', 'check_sources'),
    'si34_capacity_family': ('runtime_layout', 'create', 'verify'),
    'si34_launcher_manifest': ('verify_source_admission', 'verify_runtime'),
}


def _pin(record):
    require(type(record) is dict and set(record) == {'path', 'bytes', 'sha256'},
            'exact source or proof pin required')
    return identity(record)


def _under(path, root):
    return Path(path).is_relative_to(root)


class SourceEvidenceMapping:
    def __init__(self, mapping_pin):
        self.mapping_pin = _pin(mapping_pin)
        self.mapping_stat, data = file_read(self.mapping_pin, 1 << 20, True)
        self.contextlib_source = file_read(pin(contextlib.__file__), 16 << 20)[0]
        self.record = parse_json(data)
        r = self.record
        require(type(r) is dict and set(r) == {'schema', 'historical_source',
            'validation_source', 'sources', 'validation_files', 'proofs'}, 'source mapping fields')
        require(r['schema'] == SCHEMA, 'source mapping schema')
        self.repo = Path(r['validation_source']['root'])
        require(self.repo.resolve(strict=True) == self.repo, 'canonical validator repository required')
        self.old = source_tree(self.repo, r['historical_source'], SOURCE_ROLES)
        # Validate both anchors, including a real commit-to-tree relationship.
        source_tree(self.repo, r['validation_source'], ())
        require(type(r['sources']) is dict and set(r['sources']) == set(SOURCE_ROLES),
                'exact ten historical source roles required; media and artifacts are not source roles')
        self.sources = {}
        for relative in SOURCE_ROLES:
            row = r['sources'][relative]
            require(type(row) is dict and set(row) == {'original', 'actual', 'blob'}, 'source role fields')
            old = self.old[relative]
            original, actual = _pin(row['original']), _pin(row['actual'])
            require(exact(original, identity(old)) and row['blob'] == old['blob'],
                    'source role differs from historical Git blob: ' + relative)
            require((actual['bytes'], actual['sha256']) == (old['bytes'], old['sha256']),
                    'source alias cannot replace historical bytes: ' + relative)
            observed, _ = file_read(actual, 16 << 20)
            require(stat.S_IMODE(observed['stat']['st_mode']) == (int(old['mode'], 8) & 0o777),
                    'historical source mode differs from Git: ' + relative)
            self.sources[relative] = dict(original=original, actual=observed, blob=row['blob'])
        require(len({r['original']['path'] for r in self.sources.values()}) == len(SOURCE_ROLES) and
                len({r['actual']['path'] for r in self.sources.values()}) == len(SOURCE_ROLES),
                'duplicate source path or cross-role alias')
        require(type(r['validation_files']) is dict and set(r['validation_files']) == set(VALIDATOR_ROLES),
                'exact current validation source roles required')
        self.validation, self.base_blobs = {}, {}
        for relative in VALIDATOR_ROLES:
            row = r['validation_files'][relative]
            require(type(row) is dict and set(row) == {'file', 'base_blob'}, 'validator source fields')
            actual = _pin(row['file'])
            require(actual['path'] == str(self.repo / relative), 'validator role path differs')
            line = git(self.repo, 'ls-tree', r['validation_source']['tree'], '--', relative).decode().strip()
            if line:
                base = source_tree(self.repo, r['validation_source'], (relative,))[relative]
                require(row['base_blob'] == base['blob'], 'validator base blob differs')
                self.base_blobs[relative] = base
            else:
                require(relative == 'tools/si34_source_evidence_mapping.py' and row['base_blob'] is None,
                        'only the explicitly new mapping module may lack a base blob')
                self.base_blobs[relative] = None
            self.validation[relative] = file_read(actual, 16 << 20)[0]
        require(all(self.validation[BUILDER][key] == self.old[BUILDER][key]
                    for key in ('bytes', 'sha256')), 'historical builder differs from executing builder')
        self.original_builder = identity(self.old[BUILDER])
        require(type(r['proofs']) is dict and set(r['proofs']) == {'capacity', 'seed'}, 'proof role fields')
        self.proofs = {}
        for kind, rows in r['proofs'].items():
            require(type(rows) is list and rows, 'explicit capacity and seed proof pins required')
            self.proofs[kind] = [_pin(row) for row in rows]
        all_proofs = [p for rows in self.proofs.values() for p in rows]
        require(len({p['path'] for p in all_proofs}) == len(all_proofs), 'duplicate proof path or role')
        self.used = {}

    def imported_sources(self, required=()):
        """Pin known repository validators without importing historical code."""
        observed = {}
        for name, relative in VALIDATOR_MODULES.items():
            module = sys.modules.get(name)
            require(module is not None or name not in required, 'missing current validator: ' + name)
            if module is None:
                continue
            expected = self.repo / relative
            require(getattr(module, '__file__', None) is not None and
                    Path(module.__file__).resolve(strict=True) == expected,
                    'foreign imported validator: ' + name)
            for entry in VALIDATOR_ENTRYPOINTS.get(name, ()):
                function = getattr(module, entry, None)
                require(isinstance(function, types.FunctionType) and
                        function.__module__ == name and
                        Path(function.__code__.co_filename).resolve(strict=True) == expected,
                        'foreign or missing validator entrypoint: ' + name + '.' + entry)
            # __file__ alone must not conceal a function loaded from another tree.
            for key, value in vars(module).items():
                if isinstance(value, types.FunctionType) and value.__module__ == name:
                    implementation = value
                    if name == 'si34_manage' and key in ('native_tool', 'package'):
                        implementation = getattr(value, '__wrapped__', None)
                        require(isinstance(implementation, types.FunctionType) and
                                implementation.__module__ == name and
                                value.__code__ is contextlib.contextmanager(implementation).__code__ and
                                value.__globals__ is contextlib.__dict__ and
                                len(value.__closure__ or ()) == 1 and value.__closure__[0].cell_contents is implementation,
                                'foreign validator contextmanager wrapper')
                    require(Path(implementation.__code__.co_filename).resolve(strict=True) == expected,
                            'foreign executing validator code: ' + name)
                elif isinstance(value, type) and value.__module__ == name:
                    for member in vars(value).values():
                        if isinstance(member, (staticmethod, classmethod)):
                            member = member.__func__
                        if isinstance(member, types.FunctionType):
                            require(Path(member.__code__.co_filename).resolve(strict=True) == expected,
                                    'foreign executing validator method: ' + name)
            observed[name] = identity(self.validation[relative])
        return observed

    def _proof(self, kind, proof, proof_pin, root):
        require(Path(root) == self.repo, 'mapping is for a different validator tree')
        require(any(exact(proof_pin, p) for p in self.proofs[kind]), 'unlisted historical ' + kind + ' proof')
        actual, data = file_read(proof_pin, 16 << 20, True)
        require(exact(parse_json(data), proof), 'historical proof changed or in-memory proof substituted')
        previous = self.used.get(proof_pin['path'])
        require(previous is None or (previous['kind'] == kind and exact(previous['proof'], actual)),
                'historical proof replaced during repeated binding')
        return actual

    def bind(self, proof, proof_pin, root):
        actual = self._proof('capacity', proof, proof_pin, root)
        originals = proof.get('original_inputs')
        require(type(originals) is list, 'capacity original inputs required')
        expected = [self.sources[role]['original'] for role in CAPACITY_ROLES]
        source_rows = [row for row in originals if _under(row['path'], self.record['historical_source']['root'])]
        require(len(source_rows) == len(expected) and
                all(sum(exact(p, row) for p in source_rows) == 1 for row in expected),
                'missing, extra, duplicate or wrong capacity source role')
        require(not any(_under(row['path'], self.record['historical_source']['root'])
                        for row in proof.get('derived_files', [])),
                'derived artifacts cannot acquire a source role')
        self.imported_sources(('rebuild_si2_resource_volume', 'lean.resource_profiles',
                               'phoedisk', 'phoedisk.store', 'si34_manage', 'phoeplatform.storage'))
        self.used[proof_pin['path']] = dict(kind='capacity', proof=actual)
        self.finish()

    def capacity_path(self, record):
        """Return an alias only for an already-bound exact capacity source role."""
        require(any(row['kind'] == 'capacity' for row in self.used.values()), 'capacity proof is not bound')
        for role in CAPACITY_ROLES:
            row = self.sources[role]
            if record.get('path') == row['original']['path']:
                require(exact(record, row['original']), 'capacity source tuple differs')
                file_read(identity(row['actual']), 16 << 20)
                return Path(row['actual']['path'])
        return None

    def bind_seed(self, proof, proof_pin, inputs, root):
        actual = self._proof('seed', proof, proof_pin, root)
        require(exact(proof.get('inputs'), inputs), 'seed source dict differs from bound proof')
        require(type(inputs) is dict and set(inputs) == set(SEED_ROLES) | {
            'raw', 'j4', 'adapter', 'legacy_log_source', 'rtc_model_source'}, 'seed input role set differs')
        for key, role in SEED_ROLES.items():
            require(exact(inputs.get(key), self.sources[role]['original']), 'wrong historical seed source role: ' + key)
        self.imported_sources(('si34_log_seed', 'phoedisk', 'phoedisk.store', 'phoeplatform.storage'))
        self.used[proof_pin['path']] = dict(kind='seed', proof=actual)
        self.finish()

    def seed_path(self, key, record):
        require(key in SEED_ROLES and any(row['kind'] == 'seed' for row in self.used.values()),
                'unbound or non-source seed role')
        row = self.sources[SEED_ROLES[key]]
        require(exact(record, row['original']), 'seed source tuple differs')
        file_read(identity(row['actual']), 16 << 20)
        return Path(row['actual']['path'])

    def finish(self):
        require(exact(parse_json(file_read(self.mapping_pin, 1 << 20, True)[1]), self.record),
                'in-memory source mapping substituted')
        for row in [self.mapping_stat, self.contextlib_source, *self.validation.values(),
                    *(r['actual'] for r in self.sources.values()), *(r['proof'] for r in self.used.values())]:
            require(exact(file_read(identity(row), 16 << 20)[0], row), 'source mapping transaction drift')
        require(exact(source_tree(self.repo, self.record['historical_source'], SOURCE_ROLES), self.old),
                'historical Git source anchor changed')
        source_tree(self.repo, self.record['validation_source'], ())
        loaded = self.imported_sources()
        changed = [role for role, base in self.base_blobs.items() if base is None or
                   any(base[k] != self.validation[role][k] for k in ('bytes', 'sha256'))]
        return dict(schema='si34-source-evidence-mapping-observation/1', mapping=self.mapping_pin,
            historical_source=self.record['historical_source'], historical_sources=copy.deepcopy(self.sources),
            validation_source=self.record['validation_source'], current_validation_sources=copy.deepcopy(self.validation),
            validator_changes_from_base=changed, imported_validation_sources=loaded,
            interpreter_contextmanager_source=self.contextlib_source,
            verified_source_proofs=copy.deepcopy(list(self.used.values())),
            input_artifact_paths_mapped=False, historical_proofs_modified=False,
            historical_code_executed=False, ARM_executed=False, model_execution_authorized=False,
            physical_launch_allowed=False, complete_storage_verification_claimed=False)
