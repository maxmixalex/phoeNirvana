#!/usr/bin/env python3
"""Two fixed 6c Nest passive stops on a strict ordinary CM32 parent.

Default is preparation only. --execute uses the unchanged pinned model and
existing --stop-pc. No arbitrary PC, RAM/register operation, USB transfer,
device control, reset or cut-snapshot resume is exposed. All failures retain
evidence and remain not-qualified; no automatic retry follows an unrelated hit.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from si34_lifecycle_stock import apply_delta
from si34_nest_cut_6c import (require, pin, read_json, checked, validate_case,
    ordinary_parent, ordinary_inputs, invocation, model_summary, scan_export,
    input_failures, PLAN_SCHEMA, RESULT_SCHEMA, READ_SCHEMA, BUDGET, MIB)


def save_new(path, value):
    with Path(path).open('x') as f:
        json.dump(value, f, indent=2); f.write('\n')
        f.flush(); os.fsync(f.fileno())


def mem_available():
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('MemAvailable:'):
            return int(line.split()[1])*1024
    raise ValueError('host MemAvailable unavailable')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', type=Path, required=True)
    parser.add_argument('--parent', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--key', type=int, nargs=4, action='append', default=[], metavar=('US', 'ROW', 'COL', 'DOWN'))
    parser.add_argument('--touch', nargs=5, action='append', default=[], metavar=('US', 'X', 'Y', 'CONTACT', 'DOWN'))
    parser.add_argument('--execute', action='store_true', help='run this prepared, bounded offline observation')
    args = parser.parse_args()
    from read_si34_nest_cut_6c import source_pins, read_cut, previous_cut_proof
    sources = source_pins()
    case_pin, parent_pin = pin(args.case), pin(args.parent)
    case = read_json(checked(case_pin, 32768))
    contract = validate_case(case)
    touches = [[int(us), float(x), float(y), int(contact), int(down)]
               for us, x, y, contact, down in args.touch]
    keys, touches = ordinary_inputs(args.key, touches)
    parent, parent_plan, parent_proof = ordinary_parent(checked(parent_pin, MIB), case)
    prior_proof = previous_cut_proof(case, parent_pin['path'])
    inputs = dict(contract['inputs'], case=case_pin, parent=parent_pin,
        **{k:parent['inputs'][k] for k in ('binary', 'boot1', 'fixed_time')},
        nand=parent['paired_state']['media'], snapshot=parent['paired_state']['snapshot'])
    out = args.output.resolve()
    require(not out.exists() and not any(p.is_symlink() for p in (args.output.absolute(), *args.output.absolute().parents)),
        'fresh non-symlink output directory required')
    existing = next(p for p in out.parents if p.exists())
    require(shutil.disk_usage(existing).free >= BUDGET['minimum_free_mib']*MIB and
        mem_available() >= BUDGET['minimum_mem_available_mib']*MIB,
        'insufficient existing disk/RAM observation budget')
    out.mkdir(parents=True, exist_ok=False)
    (out/'sources').mkdir()
    preserved = {}
    for name, record in sources.items():
        target = out/'sources'/name
        shutil.copy2(checked(record, 2*MIB), target)
        preserved[name] = pin(target)
    argv, environment = invocation(inputs, case, out, keys, touches)
    # Preparation does not copy NAND or call the model. Execution always uses
    # a new plan/output and redoes the exact parent check above.
    common = dict(schema=PLAN_SCHEMA, case=case, inputs=inputs, tool_sources=sources,
        preserved_sources=preserved, preserved_runner=preserved[Path(__file__).name],
        parent_observation=parent_proof, prior_cut_cold_ancestry=prior_proof,
        stop_pc=contract['stop_pc'], budget=dict(BUDGET),
        argv=argv, environment=environment, ordinary_key_events=keys, ordinary_touch_events=touches,
        ordinary_USB_actions=None, ordinary_VBUS_events=[], CPU_only_reset=None, cold_boot1=False,
        clean=False, ordinary_clean=False, snapshot_resume_permitted=False,
        RAM_or_register_injection=False, snapshot_rewritten=False,
        device_controls_modified=False, physical_execution=False)
    if not args.execute:
        save_new(out/'PREPARED.json', dict(common, executed=False, NAND_copied=False))
        print(json.dumps(dict(prepared=pin(out/'PREPARED.json'), executed=False,
            ordinary_clean=False, snapshot_resume_permitted=False)))
        return
    media = out/'media.raw'
    with checked(inputs['nand']).open('rb') as src, media.open('xb') as dst:
        shutil.copyfileobj(src, dst, 1 << 20); dst.flush(); os.fsync(dst.fileno())
    preimage = pin(media)
    require(all(preimage[k] == inputs['nand'][k] for k in ('bytes', 'sha256')) and
        not os.path.samefile(media, inputs['nand']['path']), 'independent exact NAND copy required')
    media.chmod(0o444)
    save_new(out/'PLAN.json', dict(common, media_preimage=preimage))
    failures = input_failures(inputs)
    try:
        require(source_pins() == sources, 'tool sources changed')
    except (OSError, ValueError) as error:
        failures['tool_sources'] = str(error)
    if failures:
        failure = dict(schema=RESULT_SCHEMA, plan=pin(out/'PLAN.json'), inputs=inputs,
            clean=False, ordinary_clean=False, snapshot_resume_permitted=False,
            returncode=None, forced_stop='input changed before execution', inputs_unchanged=False,
            input_failures=failures, physical_execution=False, model_executed=False)
        save_new(out/'RESULT.json', failure)
        save_new(out/'VALIDATION.json', dict(schema=READ_SCHEMA, boundary_observed=False,
            not_qualified='input changed before execution', input_failures=failures,
            ordinary_clean=False, snapshot_resume_permitted=False, physical_execution=False))
        print(json.dumps(dict(result=pin(out/'RESULT.json'), boundary_observed=False,
            not_qualified='input changed before execution', model_executed=False)))
        raise SystemExit(2)
    env = {k:v for k,v in os.environ.items() if not k.startswith(('PN_', 'PNR_')) and k != 'LD_PRELOAD'}
    env.update(environment)
    started = time.monotonic()
    peak, forced = 0, None
    with (out/'console.log').open('xb') as log, (out/'HOST-OBSERVATIONS.jsonl').open('x') as hostlog:
        proc = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
        next_sample = 0
        while proc.poll() is None:
            try:
                rows = Path('/proc/'+str(proc.pid)+'/status').read_text().splitlines()
                peak = max(peak, next((int(x.split()[1]) for x in rows if x.startswith('VmRSS:')), 0))
            except FileNotFoundError:
                pass
            elapsed = time.monotonic()-started
            available, free = mem_available(), shutil.disk_usage(out).free
            if elapsed >= next_sample:
                hostlog.write(json.dumps(dict(seconds=elapsed, peak_RSS_KiB=peak,
                    MemAvailable=available, disk_free=free))+'\n')
                hostlog.flush(); next_sample = elapsed+1
            if peak > BUDGET['rss_mib']*1024: forced = 'RSS bound exceeded'
            if elapsed > BUDGET['wall_seconds']+30: forced = 'external wall bound exceeded'
            if free < BUDGET['disk_floor_mib']*MIB: forced = 'disk floor crossed'
            if available < BUDGET['runtime_mem_floor_mib']*MIB: forced = 'host memory floor crossed'
            for name, maximum in (('nand.jsonl', BUDGET['nand_audit_bytes']),
                                  ('trace.jsonl', BUDGET['log_bytes']), ('console.log', BUDGET['log_bytes'])):
                p = out/name
                if p.exists() and p.stat().st_size > maximum: forced = name+' byte bound exceeded'
            if forced:
                proc.terminate()
                try: proc.wait(timeout=3)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
                break
            time.sleep(.1)
        rc = proc.wait()
    failures = input_failures(inputs)
    try:
        require(source_pins() == sources, 'tool sources changed')
    except (OSError, ValueError) as error:
        failures['tool_sources'] = str(error)
    unchanged = not failures
    try:
        media_unchanged = pin(media) == preimage
    except (OSError, ValueError):
        media_unchanged = False
    def emitted(name):
        p = out/name
        try:
            return pin(p) if p.is_file() and not p.is_symlink() else None
        except OSError:
            return None
    summary_pin = emitted('summary.json')
    try:
        summary = read_json(summary_pin['path']) if summary_pin else None
    except (OSError, ValueError):
        summary = None
    audit = materialized = paired = None
    not_qualified = None
    try:
        require(rc == 0 and forced is None and unchanged and media_unchanged, 'observation process did not exit normally')
        model_summary(summary, case['boundary'])
        audit = scan_export(out/'nand.jsonl', out/'final.delta')
        require(emitted('stop-readonly.snp') is not None, 'full stop snapshot missing')
        (out/'stop-readonly.snp').chmod(0o444)
        media.chmod(0o644)
        try:
            materialized = apply_delta(media, out/'final.delta')
        finally:
            media.chmod(0o444)
        paired = dict(snapshot=pin(out/'stop-readonly.snp'), media=pin(media))
    except (ValueError, AssertionError, OSError, KeyError, TypeError, IndexError) as error:
        not_qualified = str(error)
    result = dict(schema=RESULT_SCHEMA, plan=pin(out/'PLAN.json'), inputs=inputs,
        clean=False, ordinary_clean=False, snapshot_resume_permitted=False,
        returncode=rc, forced_stop=forced, inputs_unchanged=unchanged, input_failures=failures,
        media_unchanged_during_guest=media_unchanged, summary=summary, summary_file=summary_pin,
        audit=emitted('nand.jsonl'), delta=emitted('final.delta'), trace=emitted('trace.jsonl'),
        console=emitted('console.log'), host_observations=emitted('HOST-OBSERVATIONS.jsonl'),
        export_audit=audit, NAND_audit_complete=bool(audit),
        commits=audit['commits'] if audit else 0, mutation_intents=audit['mutation_intents'] if audit else 0,
        paired_state=paired, materialized_media=materialized,
        peak_RSS_KiB=peak, wall_seconds=time.monotonic()-started,
        RAM_or_register_injection=False, snapshot_rewritten=False,
        device_controls_modified=False, physical_execution=False,
        preliminary_failure=not_qualified, qualification='independent-reader-required')
    save_new(out/'RESULT.json', result)
    try:
        validation = read_cut(out/'RESULT.json')
    except (ValueError, AssertionError, OSError, KeyError, TypeError, IndexError) as error:
        validation = dict(schema=READ_SCHEMA, result=pin(out/'RESULT.json'), boundary_observed=False,
            not_qualified=str(error), ordinary_clean=False, snapshot_resume_permitted=False,
            physical_execution=False, whole_system_recovery_qualified=False)
    save_new(out/'VALIDATION.json', validation)
    print(json.dumps(dict(result=pin(out/'RESULT.json'), validation=pin(out/'VALIDATION.json'),
        boundary_observed=validation['boundary_observed'], not_qualified=validation.get('not_qualified'),
        ordinary_clean=False, snapshot_resume_permitted=False)))
    if not validation['boundary_observed']:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
