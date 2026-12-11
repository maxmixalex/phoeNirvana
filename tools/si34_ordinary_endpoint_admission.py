"""Read-only /2 endpoint provenance, never historical replay or execution admission.

Only the direct parent JSON is read. Historical parent media and old /dev/shm
locators are not opened. The current complete pair is always hashed, and callers
must finish() after all of their existing runtime/RAM observations.
"""
import hashlib
import json
import math
from pathlib import Path
import sys

import run_si34_ordinary_lifecycle as ordinary

ROOT = Path(__file__).resolve().parents[1]
FROZEN_HELPERS = {
    'run_si34_ordinary_lifecycle.py': '63a7518a365fee33a9b5aa8261347169e0ea01818aa5fa69313de65d2d9e8d30',
    'si34_lifecycle_stock.py': '1a807c7929c2e25e08827e5338bb1644786d84e69b9ee8527adcd8c7d7001bf8',
}
SOURCES = {'run_si34_ordinary_lifecycle.py', 'si34_lifecycle_stock.py',
           'si34_stdio_owned_monitor.py', 'si34_ordinary_owned.py',
           'host_owned_model_process.py', 'host_evidence_resolver.py'}
MODEL = (ordinary.MODEL_SHA, ordinary.BOOT_SHA, ordinary.TIME_SHA)
CM_MEDIA_BYTES = 138412032


def need(ok, message):
    if not ok:
        raise ValueError(message)


def tuple_pin(value):
    need(type(value) is dict and set(value) in ({'path', 'bytes', 'sha256'},
         {'path', 'bytes', 'sha256', 'stat'}), 'endpoint identity fields')
    row = {k: value[k] for k in ('path', 'bytes', 'sha256')}
    ordinary.paired_exact_tuple(row)
    return row


def same_content(left, right):
    a, b = tuple_pin(left), tuple_pin(right)
    return all(a[k] == b[k] for k in ('bytes', 'sha256'))


class Admission:
    def __init__(self):
        self.inputs = {}
        self.result = None

    def capture(self, path, expected=None):
        actual = ordinary.paired_own_pin(str(Path(path).absolute()))
        if expected is not None:
            need(tuple_pin(actual) == tuple_pin(expected), 'endpoint input content differs: '+str(path))
        previous = self.inputs.get(actual['path'])
        need(previous is None or previous == actual, 'endpoint identity changed between reads')
        self.inputs[actual['path']] = actual
        return actual

    def read(self, expected, maximum=2*1024*1024):
        row = tuple_pin(expected)
        # Refuse oversized control records before the full hash/read.
        need(Path(row['path']).lstat().st_size <= maximum, 'endpoint control record bound')
        before = self.capture(row['path'], row)
        def pairs(items):
            result = {}
            for key, value in items:
                need(key not in result, 'duplicate endpoint control field')
                result[key] = value
            return result
        def number(text):
            value = float(text)
            need(math.isfinite(value), 'nonfinite endpoint number')
            return value
        raw = Path(row['path']).read_bytes()
        need(len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256'],
             'endpoint decoded bytes differ from fixed identity')
        value = json.loads(raw, object_pairs_hook=pairs,
            parse_float=number, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite endpoint JSON')))
        need(self.capture(row['path']) == before, 'endpoint control changed during read')
        return value

    def finish(self):
        for row in self.inputs.values():
            need(ordinary.paired_own_pin(row['path']) == row, 'endpoint input changed before publication')
        return dict(self.result, inputs=list(self.inputs.values()), inputs_rechecked=True)


def admit_schema2(run_path, parsed_run):
    """Validate current /2 metadata and complete pair, not OS6.4 RAM semantics."""
    a = Admission()
    for name, digest in FROZEN_HELPERS.items():
        module = ordinary if name.startswith('run_') else sys.modules['si34_lifecycle_stock']
        path = ROOT/'tools'/name
        need(Path(module.__file__).resolve() == path, 'foreign paired helper import')
        need(a.capture(path)['sha256'] == digest, 'paired helper source changed')
    a.capture(__file__)
    run_path = Path(run_path).absolute()
    need(run_path.lstat().st_size <= 2*1024*1024, 'endpoint RESULT bound')
    run_pin = a.capture(run_path)
    run = a.read(run_pin)
    need(run == parsed_run and run.get('schema') == 'si34-ordinary-lifecycle-segment/2', 'exact schema2 RESULT required')
    ordinary.paired_parent_schema(run)
    need(all(run.get(k) is True for k in ('accepted', 'clean', 'NAND_audit_complete',
        'input_bytes_unchanged', 'media_unchanged_during_guest', 'ordered', 'usb_complete')) and
        type(run.get('returncode')) is int and run['returncode'] == 0 and
        run.get('forced_stop') is None and run.get('physical_execution') is False,
        'completed clean schema2 endpoint required')
    plan = a.read(run['plan'])
    need(plan.get('schema') == 'si34-ordinary-lifecycle-plan/2' and
        all(plan.get(k) == run[k] for k in ('inputs', 'parent_schema', 'paired_state_relocation')),
        'PLAN/RESULT schema2 provenance differs')
    need(all(plan.get(k) is False for k in ('physical_execution', 'snapshot_modified', 'RAM_or_register_injection')),
        'endpoint plan intervention scope')
    inputs = run['inputs']
    need(tuple(tuple_pin(inputs[k])['sha256'] for k in ('binary', 'boot1', 'fixed_time')) == MODEL,
        'fixed CM model tuple differs')
    parent = a.read(inputs['parent'])
    ordinary.paired_parent_schema(parent)
    need(parent['schema'] == run['parent_schema'] and parent.get('accepted') is True and
        parent.get('clean') is True and type(parent.get('returncode')) is int and parent['returncode'] == 0,
        'direct accepted parent edge differs')
    for role in ('binary', 'boot1', 'fixed_time'):
        need(tuple_pin(inputs[role]) == tuple_pin(parent['inputs'][role]), 'direct parent fixture identity differs')
    relocation = run['paired_state_relocation']
    if relocation is not None:
        need(relocation['original'] == parent['paired_state'], 'relocation original parent pair differs')
        mapping = a.read(relocation['map'], 16384)
        expected = dict(schema='si34-ordinary-paired-state-map/1', parent=inputs['parent'],
            **{k: dict(original=relocation['original'][k], current=relocation['current'][k])
               for k in ('snapshot', 'media')})
        need(mapping == expected, 'actual map differs from RESULT provenance')
    else:
        need('paired_state_map' not in inputs, 'unmapped successor has hidden map')
        for current, prior in (('snapshot', 'snapshot'), ('nand', 'media')):
            need(tuple_pin(inputs[current]) == tuple_pin(parent['paired_state'][prior]), 'unmapped direct parent pair differs')
    # Only current output pair is read: no historical raw/SNP reopening here.
    need(type(run['paired_state']) is dict and set(run['paired_state']) == {'snapshot', 'media'}, 'current pair roles')
    current_pair = {k: a.capture(v['path'], v) for k, v in run['paired_state'].items()}
    need(current_pair['media']['bytes'] == CM_MEDIA_BYTES, 'current CM NAND geometry')
    need((current_pair['snapshot']['stat']['st_dev'], current_pair['snapshot']['stat']['st_ino']) !=
         (current_pair['media']['stat']['st_dev'], current_pair['media']['stat']['st_ino']), 'current pair inode conflict')
    root = run_path.parent.parent
    completion_path = root/'COMPLETION.json'
    need(completion_path.lstat().st_size <= 2*1024*1024, 'completion bound')
    completion = a.read(a.capture(completion_path))
    need(completion.get('schema') == 'si34-owned-ordinary-completion/1' and
         tuple_pin(completion['actual_result']) == tuple_pin(run_pin) and
         completion.get('error') is None and completion.get('bounded_process_completed') is True and
         completion.get('source_and_inputs_rechecked') is True and completion.get('physical_execution') is False,
         'owned completion missing, mismatched or failed')
    process = completion['process']; cleanup = process['cleanup']
    need(process.get('passed') is True and process.get('error') is None and
         type(process.get('returncode')) is int and process['returncode'] == 0 and
         type(process.get('observed_exit')) is int and process['observed_exit'] == 0 and
         cleanup.get('leader_reaped') is True and cleanup.get('errors') == [] and cleanup.get('remaining') == [],
         'owned process is not fully closed')
    request = a.read(completion['request']); review = a.read(completion['root_review'])
    need(request.get('schema') == 'si34-owned-ordinary-request/2' and
         request['segment'] == str(run_path.parent) and request['output_root'] == str(root) and
         tuple_pin(request['parent']) == inputs['parent'] and tuple_pin(request['actions']) == inputs['actions'] and
         request['parent_schema'] == run['parent_schema'] and request['paired_state_relocation'] == relocation,
         'completed request differs from actual segment')
    need(review.get('schema') == 'si34-root-reviewed-owned-ordinary/1' and
         tuple_pin(review['request']) == tuple_pin(completion['request']) and
         review['parent_evidence'] == request['independent_parent_evidence'] and
         review.get('physical_execution') is False, 'completed root review differs')
    need(set(request['source']) == set(request['frozen_source']) == SOURCES, 'completed source closure')
    for name in SOURCES:
        original, frozen = request['source'][name], request['frozen_source'][name]
        need(same_content(original, frozen), 'frozen executed source differs')
        a.capture(frozen['path'], frozen)
    for row in (plan['runner'], plan['executed_source']):
        need(same_content(row, request['source']['run_si34_ordinary_lifecycle.py']), 'actual runner source differs')
        a.capture(row['path'], row)
    need(request['source']['run_si34_ordinary_lifecycle.py']['sha256'] == FROZEN_HELPERS['run_si34_ordinary_lifecycle.py'] and
         request['source']['si34_lifecycle_stock.py']['sha256'] == FROZEN_HELPERS['si34_lifecycle_stock.py'],
         'completed paired helper version differs')
    a.result = dict(schema='si34-schema2-readonly-endpoint-admission/1', result=tuple_pin(run_pin),
        direct_parent=inputs['parent'], parent_schema=run['parent_schema'], relocation=relocation,
        current_pair_content_checked=True, PLAN_RESULT_and_owned_completion_checked=True,
        direct_parent_edge_only=True, historical_media_reopened=False, historical_semantics_replayed=False,
        external_tool_terminal_attested=False, OS64_memory_semantics_checked=False,
        guest_executed=False, runtime_qualification_inherited=False)
    a.finish()
    return a
