#!/usr/bin/env python3
"""Freeze and supervise one explicitly reviewed ordinary CM model segment.

The whole historical runner, native child and postprocessing share one owned
session. This adds host supervision; it does not change the emulated hardware,
guest memory, parent evidence, storage rules or ordinary UI implementation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import time

import si34_stdio_owned_monitor as owned
import host_owned_model_process as execution_guard
import run_si34_ordinary_lifecycle as ordinary

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024 * 1024
MODEL = ('7c5bf98787eb91aba39dc672d95f33d0537c48d0309fea2e172e726002733867',
         '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80',
         '4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428')
SOURCES = ('run_si34_ordinary_lifecycle.py', 'si34_lifecycle_stock.py',
           'si34_stdio_owned_monitor.py', 'si34_ordinary_owned.py',
           'host_owned_model_process.py', 'host_evidence_resolver.py')
BOOTSTRAP = "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));sys.argv=sys.argv[1:];runpy.run_path(sys.argv[0],run_name='__main__')"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def load(path, maximum=2*MIB):
    p = Path(path)
    identity = owned.pin(p)
    need(identity['bytes'] <= maximum, 'bounded control record required')
    def pairs(rows):
        result = {}
        for key, value in rows:
            need(key not in result, 'duplicate JSON field')
            result[key] = value
        return result
    value = json.loads(p.read_bytes(), object_pairs_hook=pairs,
                       parse_constant=lambda value: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
    need(owned.pin(p) == identity, 'control record changed while reading')
    return value, identity


def recheck(rows):
    for row in rows:
        need(owned.pin(row['path']) == row, 'protected identity changed: '+row['path'])


def original_pin(row):
    need(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'original exact file tuple required')
    actual = owned.pin(row['path'])
    need(all(actual[k] == row[k] for k in row), 'original input bytes differ')
    return actual


def actions_checked(actions):
    allowed = {'seconds', 'wall_seconds', 'keys', 'touches', 'send', 'get', 'list', 'mkdir',
               'usb_after_us', 'stop_after_usb', 'frames_us', 'watch_pc', 'label', 'usb_protocol'}
    need(type(actions) is dict and set(actions) <= allowed, 'unknown action/intervention')
    seconds, wall = actions.get('seconds', 30), actions.get('wall_seconds', 180)
    need(type(seconds) is int and 1 <= seconds <= 90, 'one segment is limited to 90 guest seconds')
    need(type(wall) is int and 1 <= wall <= 210, 'one native segment is limited to 210 host seconds')
    need(len(actions.get('keys', [])) <= 4096 and len(actions.get('touches', [])) <= 1024 and
         len(actions.get('frames_us', [])) <= 128 and len(actions.get('watch_pc', [])) <= 32,
         'bounded ordinary observation/event lists required')
    # Remaining event and USB argument checks stay in the exact ordinary runner.


def command(python, root, parent, actions, paired_state_map=None):
    source_dir = Path(root)/'source'
    result = [python, '-I', '-B', '-c', BOOTSTRAP, str(source_dir),
            str(source_dir/'run_si34_ordinary_lifecycle.py'), '--parent', parent,
            '--actions', actions, '--output', str(Path(root)/'segment')]
    if paired_state_map is not None:
        result += ['--paired-state-map', str(paired_state_map)]
    return result


def prepare(parent_path, actions_path, evidence_path, output, paired_state_map=None):
    parent, parent_pin = load(parent_path)
    actions, action_pin = load(actions_path)
    _, evidence_pin = load(evidence_path)
    actions_checked(actions)
    need(parent.get('schema') in ('si34-ordinary-lifecycle-segment/1', 'si34-ordinary-lifecycle-segment/2') and
         parent.get('accepted') is True and type(parent.get('paired_state')) is dict,
         'ordinary parent metadata required; independent review is separate')
    roles = {name: original_pin(parent['inputs'][name]) for name in ('binary', 'boot1', 'fixed_time')}
    need(tuple(roles[name]['sha256'] for name in roles) == MODEL, 'exact observed CM WFI model required')
    need(Path(ordinary.__file__).resolve() == ROOT/'tools/run_si34_ordinary_lifecycle.py' and
         Path(sys.modules['si34_lifecycle_stock'].__file__).resolve() == ROOT/'tools/si34_lifecycle_stock.py',
         'paired helper imports must be from this exact source root')
    pair_roles, relocation = ordinary.paired_state_inputs(parent,
        {k:parent_pin[k] for k in ('path','bytes','sha256')}, paired_state_map)
    version = ordinary.paired_version(parent, relocation)
    roles.update(snapshot=original_pin(pair_roles['snapshot']), nand=original_pin(pair_roles['nand']))
    need(roles['nand']['bytes'] == 138412032, 'exact CM media geometry required')
    sources = {name: owned.pin(ROOT/'tools'/name) for name in SOURCES}
    python = owned.pin(Path(sys.executable).resolve(strict=True))
    protected = [parent_pin, action_pin, evidence_pin, python, *roles.values(), *sources.values()]
    if relocation is not None:
        protected.extend(row for row in relocation['protected_inputs'] if row not in protected)
    for item in actions.get('send', []):
        protected.append(owned.pin(item['local']))
    for item in actions.get('get', []):
        if 'expected' in item:
            protected.append(original_pin(item['expected']))
    output = Path(output).absolute()
    need(output.parent.resolve(strict=True) == output.parent and not output.exists(),
         'fresh canonical output root required')
    need(shutil.disk_usage(output.parent).free >= 1400*MIB, 'initial 1400MiB free-space floor')
    recheck(protected)
    output.mkdir(mode=0o700)
    source_dir = output/'source'; source_dir.mkdir()
    frozen = {}
    for name in SOURCES:
        source = Path(sources[name]['path'])
        destination = source_dir/name
        with source.open('rb') as a, destination.open('xb') as b:
            shutil.copyfileobj(a, b, 1 << 20)
        frozen[name] = owned.pin(destination)
        need(all(frozen[name][k] == sources[name][k] for k in ('bytes','sha256')), 'frozen source copy differs')
    recheck(protected)
    # -I excludes inherited PYTHONPATH/user site. Only our two exact copied runner
    # sources are added for project imports; no external working tree is executed.
    argv = command(python['path'], output, parent_pin['path'], action_pin['path'],
                   relocation['map']['path'] if relocation else None)
    record = dict(schema='si34-owned-ordinary-request/'+str(version), parent=parent_pin, actions=action_pin,
        independent_parent_evidence=evidence_pin, actual_actions=actions, source=sources, frozen_source=frozen,
        protected_inputs=protected, python=python, model_roles=roles, command=argv,
        output_root=str(output), segment=str(output/'segment'),
        budgets=dict(child_and_postprocessing_wall_seconds=240, supervisor_stop_seconds=250, absolute_execute_seconds=270,
                     RSS_bytes=768*MIB, output_bytes=768*MIB, minimum_free_bytes=1200*MIB),
        inherits_parent_qualification=False, physical_execution=False,
        memory_or_register_intervention=False, prepared_not_executed=True)
    if version == 2:
        record.update(parent_schema=parent['schema'],paired_state_relocation=relocation)
    ordinary.recheck_paired_state(relocation)
    recheck(protected)
    owned.publish(output/'REQUEST.json', record)
    return record


def execute_body(request_path, review_path, deadline):
    started = deadline.started
    request, request_pin = load(request_path)
    review, review_pin = load(review_path)
    need(request.get('schema') in ('si34-owned-ordinary-request/1','si34-owned-ordinary-request/2'), 'request schema')
    need(set(review) == {'schema','request','parent_evidence','root_review','physical_execution'} and
         review['schema'] == 'si34-root-reviewed-owned-ordinary/1' and
         review['request'] == request_pin and review['parent_evidence'] == request['independent_parent_evidence'] and
         type(review['root_review']) is str and 30 <= len(review['root_review']) <= 8000 and
         review['physical_execution'] is False, 'explicit exact root request review required')
    need(request['budgets'] == dict(child_and_postprocessing_wall_seconds=240, supervisor_stop_seconds=250, absolute_execute_seconds=270,
        RSS_bytes=768*MIB,output_bytes=768*MIB,minimum_free_bytes=1200*MIB), 'fixed supervision budgets')
    need(request['physical_execution'] is False and request['memory_or_register_intervention'] is False and
         request['prepared_not_executed'] is True and request['inherits_parent_qualification'] is False,
         'ordinary offline scope required')
    need(owned.pin(__file__) == request['source']['si34_ordinary_owned.py'] and
         owned.pin(owned.__file__) == request['source']['si34_stdio_owned_monitor.py'] and
         owned.pin(execution_guard.__file__) == request['source']['host_owned_model_process.py'] and
         owned.pin(sys.modules['host_evidence_resolver'].__file__) == request['source']['host_evidence_resolver.py'] and
         owned.pin(ordinary.__file__) == request['source']['run_si34_ordinary_lifecycle.py'] and
         owned.pin(sys.modules['si34_lifecycle_stock'].__file__) == request['source']['si34_lifecycle_stock.py'],
         'executing supervisor source differs')
    need(owned.pin(Path(sys.executable).resolve(strict=True)) == request['python'], 'executing Python differs')
    protected = [request_pin, review_pin, *request['protected_inputs'], *request['frozen_source'].values()]
    recheck(protected)
    root = Path(request['output_root'])
    need(root == Path(request_path).absolute().parent and root.resolve(strict=True) == root,
         'request/output identity')
    need(not Path(request['segment']).exists() and request['segment'] == str(root/'segment'),
         'segment already exists or differs')
    need(set(request['source']) == set(request['frozen_source']) == set(SOURCES), 'complete source roles')
    for name in SOURCES:
        need(request['source'][name]['path'] == str(ROOT/'tools'/name) and
             request['frozen_source'][name]['path'] == str(root/'source'/name) and
             all(request['frozen_source'][name][k] == request['source'][name][k] for k in ('bytes','sha256')),
             'fixed source role differs')
    need(set(request['model_roles']) == {'binary','boot1','fixed_time','snapshot','nand'} and
         tuple(request['model_roles'][name]['sha256']for name in ('binary','boot1','fixed_time')) == MODEL,
         'model role closure differs')
    need(all(row in request['protected_inputs']for row in
         [request['parent'],request['actions'],request['independent_parent_evidence'],request['python'],
          *request['model_roles'].values(),*request['source'].values()]), 'incomplete protected input set')
    actions_checked(request['actual_actions'])
    need(load(request['actions']['path'])[0] == request['actual_actions'], 'actual actions differ')
    current_parent, actual_parent_pin = load(request['parent']['path'])
    need(actual_parent_pin == request['parent'], 'request parent changed')
    relocation = request.get('paired_state_relocation')
    map_path = relocation['map']['path'] if relocation else None
    pair_roles, actual_relocation = ordinary.paired_state_inputs(current_parent,
        {k:request['parent'][k] for k in ('path','bytes','sha256')}, map_path)
    version = ordinary.paired_version(current_parent, actual_relocation)
    need(request['schema'] == 'si34-owned-ordinary-request/'+str(version), 'mapped request version')
    if version == 2:
        need(request['parent_schema'] == current_parent['schema'] and
             relocation == actual_relocation, 'exact request relocation changed')
    else:
        need('paired_state_relocation' not in request and 'parent_schema' not in request,
             'legacy request cannot carry hidden relocation')
    for key in ('snapshot','nand'):
        need(original_pin(pair_roles[key]) == request['model_roles'][key], 'request mapped pair differs')
    if relocation:
        need(all(row in request['protected_inputs'] for row in relocation['protected_inputs']),
             'mapped roles missing from protected inputs')
    need(request['command'] == command(request['python']['path'], root,
         request['parent']['path'], request['actions']['path'], map_path), 'closed ordinary command differs')
    # Do not copy credentials or unrelated account environment into a durable
    # process receipt. The runner adds only the explicitly recorded PN audit env.
    environment = dict(PATH='/usr/bin:/bin',LANG='C.UTF-8',LC_ALL='C.UTF-8',TZ='UTC',PYTHONNOUSERSITE='1')
    deadline.check()
    process = owned.run_owned(request['command'], str(root), root/'supervision', environment,
        wall=240, overall_deadline=deadline.stop, rss_limit=768*MIB,
        output_limit=768*MIB, free_floor=1200*MIB, cleanup_deadline=deadline)
    error = None; actual = None; result_pin = None
    try:
        recheck(protected)
        need(process['passed'], 'owned ordinary runner did not complete cleanly')
        actual, result_pin = load(root/'segment/RESULT.json')
        need(actual.get('schema') == 'si34-ordinary-lifecycle-segment/'+str(version) and actual.get('accepted') is True,
             'ordinary segment rejected')
        need(actual['inputs']['parent'] == {k:request['parent'][k] for k in ('path','bytes','sha256')},
             'actual parent differs')
        need(actual['inputs']['actions'] == {k:request['actions'][k] for k in ('path','bytes','sha256')},
             'actual actions differ')
        for key in ('snapshot','nand'):
            need(actual['inputs'][key] == pair_roles[key], 'actual mapped input differs')
        plan, plan_pin = load(root/'segment/PLAN.json')
        need({k:plan_pin[k] for k in ('path','bytes','sha256')} == actual['plan'] and
             plan['schema'] == 'si34-ordinary-lifecycle-plan/'+str(version), 'actual closed plan differs')
        need(plan['inputs'] == actual['inputs'], 'actual PLAN/RESULT input roles differ')
        if version == 2:
            need(actual['parent_schema'] == plan['parent_schema'] == current_parent['schema'] and
                 actual['paired_state_relocation'] == plan['paired_state_relocation'] == relocation,
                 'actual mapping provenance differs')
            if relocation:
                need(actual['inputs']['paired_state_map'] == plan['inputs']['paired_state_map'] == relocation['map'],
                     'actual protected map differs')
        original_pin(actual['paired_state']['snapshot']);original_pin(actual['paired_state']['media'])
        ordinary.recheck_paired_state(relocation)
        recheck(protected)
        deadline.check(post=True)
    except BaseException as exc:
        # The end timer is one-shot: after it expires, no fallback reads or
        # success-shaped receipts may start. Unknown result identity stays None.
        deadline.check(post=True)
        error = (type(exc).__name__+': '+str(exc))[:4096]
    final = dict(schema='si34-owned-ordinary-completion/1',request=request_pin,root_review=review_pin,
        process=process,actual_result=result_pin,error=error,
        bounded_process_completed=error is None,source_and_inputs_rechecked=error is None,
        whole_system_accepted=False,UI_and_storage_independent_review_required=True,
        physical_execution=False,host_seconds=time.monotonic()-started)
    deadline.check(post=True)
    owned.publish(root/'COMPLETION.json', final)
    deadline.check(post=True)
    return final


def execute(request_path, review_path):
    # The already reviewed foreground Deadline keeps a live timer across input
    # verification, the owned process and postprocessing. CreationSignals defers
    # that signal only until ownership is registered; the cleanup window ends270.
    with execution_guard.Deadline() as deadline:
        return execute_body(request_path, review_path, deadline)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='operation',required=True)
    p=sub.add_parser('prepare')
    for name in ('parent','actions','parent-evidence','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--paired-state-map',type=Path)
    p=sub.add_parser('execute')
    for name in ('request','review'):
        p.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    if args.operation=='prepare':
        prepare(args.parent,args.actions,args.parent_evidence,args.output,args.paired_state_map)
        print(json.dumps(dict(prepared=True,request=str(args.output/'REQUEST.json'),model_executed=False)))
        return 0
    result=execute(args.request,args.review)
    print(json.dumps({k:result[k]for k in ('bounded_process_completed','error','host_seconds')}))
    return 0 if result['bounded_process_completed']else 1


if __name__=='__main__':
    raise SystemExit(main())
