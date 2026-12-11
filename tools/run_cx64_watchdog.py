#!/usr/bin/env python3
"""Independent PN0406 ordinary installation and native Return observations.

The old PN0206 runner is unchanged. Only a freshly cold-booted PN0406 chain is
accepted. Return is split at a read-only stop before the original native restart
adapter: its exact ordinary shutdown evidence must precede one watchdog reset.
No command requests reset, converts an SNP, or writes guest CPU/RAM/device state.
"""
import argparse
import json
from pathlib import Path
import sys

import cx64_watchdog_evidence as e
import cx64_cold_evidence as old
import cx64_public_abi
import cx64_stock_observer
import execute_cx64_cold as controlled
import run_cx64_ordinary_sdk as sdk
import run_cx64_runtime as ordinary
from verify_cx64_original_baseline import pin, require

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'host'))
SCHEMA = 'cx64-watchdog-ordinary-segment/1'


def save(path, value):
    with Path(path).open('x') as stream:
        stream.write(json.dumps(value, indent=2)+'\n')


def source_pins():
    modules = (e, old, cx64_public_abi, cx64_stock_observer, controlled, sdk, ordinary)
    extra = ('build_cx64_return_runtime.py', 'build_cx64_return_components.py', 'build_cx64_outer_return.py',
             'cx64_compressed_payload.py', 'verify_cx64_original_baseline.py', 'si34_lifecycle_stock.py')
    return [pin(p) for p in (Path(__file__), *(Path(m.__file__) for m in modules),
                            *(ROOT/'tools'/name for name in extra))]


def asset_pair(a, roles):
    from cx64_compressed_payload import inspect, unpack
    from phoeplatform.storage import verify_binding
    from si34_source_evidence_mapping import SourceEvidenceMapping
    runtime = json.loads(a.runtime.read_text()); e.candidate(runtime)
    launcher = json.loads(a.launcher.read_text()); promoter = json.loads(a.promoter_build.read_text())
    mapping = SourceEvidenceMapping(pin(a.source_mapping)) if a.source_mapping else None
    storage = verify_binding(runtime['storage_binding']['path'], source_relocation=mapping)
    require(launcher['schema'] == 'cx64-ordinary-runtime-Launcher-build/1' and
            launcher['runtime'] == roles['runtime'] and
            launcher['storage_binding'] == runtime['storage_binding'] == storage['manifest'] and
            launcher['storage_identity'] == runtime['storage_identity'] == storage['storage'],
            'paired CX candidate/Launcher/storage required')
    require(promoter['schema'] == 'cx64-ordinary-container-promoter-build/1' and
            promoter['inputs'] == dict(binding=storage['manifest'], launcher_build=roles['launcher'],
                runtime=roles['runtime'], container=storage['inputs']['container']), 'unpaired CX promoter')
    require(launcher.get('source_mapping') == promoter.get('source_mapping') == roles.get('source_mapping'),
            'Launcher/promoter source mapping differs')
    for row in (launcher['artifact'], launcher['elf'], launcher['payload'], *launcher['sources'],
                promoter['artifact'], promoter['elf'], *promoter['sources'].values(),
                promoter['immutable_intent'], promoter['expected_header'], promoter['pic_audit']):
        e.checked(row)
    payload = e.checked(launcher['payload']).read_bytes()
    require(inspect(payload) == launcher['payload_layout'] and
            unpack(payload) == e.checked(runtime['model_image']).read_bytes(), 'payload differs from restart candidate')
    allowed = {'/cx-readonly.tns': launcher['artifact'], '/payload.pncz.tns': launcher['payload'],
               '/phoe-os.pnsc.tns': storage['inputs']['container'], '/cx-promote.tns': promoter['artifact']}
    if mapping: mapping.finish()
    return runtime, launcher, allowed


def parent_state(a, roles, current_sources):
    p = json.loads(a.parent.read_text())
    require(p['schema'] == SCHEMA and p['accepted'] is True and
            p['source_pins'] == current_sources and p['physical_execution'] is False and
            p['CPU_RAM_or_device_injection'] is False, 'independent accepted PN0406 parent required')
    for key in ('model_build', 'components', 'model', 'boot1', 'fixed_time', 'raw', 'runtime', 'launcher', 'promoter_build'):
        require(p['inputs'][key] == roles[key], 'PN0406 parent identity differs: '+key)
    require(p['inputs'].get('source_mapping') == roles.get('source_mapping'), 'parent source mapping differs')
    pair = p['paired_state']; base = pair['media_base']
    require(base['sha256'] == e.MEDIA_SHA and base['bytes'] == old.MEDIA_BYTES,
            'PN0406 immutable original-media base differs')
    for row in (base, pair['snapshot'], *p['endpoint_evidence'].values()): e.checked(row)
    require(p['endpoint_evidence']['final.snp'] == pair['snapshot'], 'parent snapshot pair differs')
    delta = old.delta_identity(base['path'], e.checked(p['endpoint_evidence']['media.delta']))
    require(delta == p['delta'] and pair['reconstructed_media_sha256'] == delta['final_sha256'],
            'parent cumulative complete media differs')
    summary = json.loads(e.checked(p['endpoint_evidence']['summary.json']).read_text())
    require(summary == p['summary'], 'parent summary changed')
    expected_stop = 'stop-pc' if p['phase'] == 'return-ready' else (
        'usb-actions-complete' if p.get('asset_transfer') else 'guest-time-limit')
    e.clean_summary(summary, cold=p['phase']=='cold', resets=int(p['phase']=='return'), stop=expected_stop)
    observed_trace = e.trace(e.checked(p['endpoint_evidence']['trace.jsonl']),
        reset=p['phase']=='return', cold=p['phase']=='cold')
    require(observed_trace == p['trace_observation'], 'parent trace differs')
    audit_fn = old.audit if p['phase'] == 'cold' else sdk.audit
    require(audit_fn(e.checked(p['endpoint_evidence']['nand.jsonl']), delta) == p['NAND_audit'],
            'parent native NAND audit differs')
    memory, layout = e.snapshot(pair['snapshot']['path'], base['path'], roles['boot1']['path'], summary, delta)
    require(layout == p['snapshot_layout'], 'parent complete PN0406 snapshot differs')
    roles.update(parent=pin(a.parent), snapshot=pair['snapshot'], media_base=base,
                 parent_frame=p['endpoint_evidence']['final.ppm'])
    return p, memory


def actions(a, roles, allowed, parent):
    if a.phase == 'cold':
        require(a.actions is None and a.parent is None and a.media is not None,
                'cold starts Boot1 without old snapshot or UI intervention')
        return dict(seconds=60, purpose='Fresh PN0406 original CX3.1 Boot1 cold observation'), None
    require(a.media is None and a.actions is not None, 'resumed phase uses only its exact parent media')
    act = json.loads(a.actions.read_text()); roles['actions'] = pin(a.actions)
    require(type(act) is dict and set(act) <= {'seconds', 'keys', 'touches', 'frames_us',
        'purpose', 'parent_frame_sha256', 'asset'}, 'unknown PN0406 intervention')
    require(act['parent_frame_sha256'] == roles['parent_frame']['sha256'] and
            type(act['purpose']) is str and len(act['purpose']) >= 20, 'parent frame review required')
    seconds = act['seconds']; require(type(seconds) is int and 1 <= seconds <= 90, 'guest budget')
    require(len(act.get('keys', []))+len(act.get('touches', [])) <= 64 and
            len(act.get('frames_us', [])) <= 16, 'ordinary event count bound')
    for us, row, col, down in act.get('keys', []):
        require(all(type(x) is int for x in (us, row, col, down)) and
                0 <= us < seconds*1000000 and 0 <= row < 8 and 0 <= col < 11 and down in (0, 1), 'key bounds')
    for us, x, y, contact, down in act.get('touches', []):
        require(type(us) is int and 0 <= us < seconds*1000000 and
                type(x) in (int, float) and type(y) in (int, float) and 0 <= x <= 1 and 0 <= y <= 1 and
                type(contact) is int and type(down) is int and contact in (0, 1) and down in (0, 1), 'touch bounds')
    for us in act.get('frames_us', []): require(type(us) is int and 0 <= us < seconds*1000000, 'frame bounds')
    transfer = None
    if 'asset' in act:
        require(a.phase == 'ordinary' and not any(act.get(k) for k in ('keys', 'touches', 'frames_us')),
                'USB transfer is a separate ordinary phase')
        transfer = act['asset']
        require(set(transfer) == {'remote', 'file', 'operation'} and
                transfer['remote'] in allowed and transfer['file'] == allowed[transfer['remote']] and
                transfer['operation'] in ('put', 'get', 'put-get'), 'unpaired ordinary asset')
        roles['asset'] = transfer['file']
        if transfer['operation'] == 'get':
            require(parent.get('asset_transfer') == dict(transfer, operation='put'), 'GET requires its immediate exact PUT')
    if parent.get('asset_transfer', {}).get('operation') == 'put':
        require(transfer is not None and transfer['operation'] == 'get', 'pending PUT requires exact GET')
    if a.phase == 'return-ready':
        require(parent['phase'] in ('ordinary', 'cold') and any(act.get(k) for k in ('keys', 'touches')),
                'Return boundary requires normal UI input')
    if a.phase == 'return':
        require(parent['phase'] == 'return-ready' and not any(act.get(k) for k in ('keys', 'touches', 'asset')),
                'Return resumes the observed shutdown boundary without interventions')
    if a.phase == 'ordinary': require(parent['phase'] != 'return-ready', 'shutdown boundary permits Return only')
    return act, transfer


def watch_addresses(runtime, phase):
    modules = {r['kind']: r for r in runtime['native_return']['modules']}
    ms, ins, osym = (modules[k]['symbols'] for k in ('menu', 'inner', 'outer'))
    if phase == 'return-ready':
        return [ms['pnret_cx64_activate'], ms['pnret_cx64_confirm'], ms['pnret_cx64_close_documents'],
                ins['pnret_cx64_inner_probe'], osym['pnret_cx64_outer_entry']]
    if phase == 'return':
        return [osym[k] for k in ('pnret_cx64_native_restart', 'pnret_cx64_watchdog_terminate',
            'pnret_cx64_watchdog_delete', 'pnret_cx64_watchdog_free')] + [0x10339074]
    return []


def transfer_completed(summary, transfer):
    operation = transfer['operation']
    kinds = {'put':['put-file'], 'get':['get-file'], 'put-get':['put-file','get-file']}[operation]
    observed = summary['usb_actions']
    expected = [dict(action=i, kind=kind, remote=transfer['remote'], progress=100, finished=True, entries=[])
                for i, kind in enumerate(kinds)]
    require(observed == expected, 'ordinary USB sequence/remote/completion differs')


def record_execution(result, argv, environment, out):
    result['guest_execution_attempted'] = True
    result.update(controlled.run_process(argv, controlled.sanitized_environment(environment), out))
    # A failed exit or resource stop may follow real guest instructions. Preserve
    # that observation before any acceptance gate; no summary means unknown.
    result['guest_executed'] = None
    summary = json.loads((out/'summary.json').read_text()) if (out/'summary.json').exists() else None
    if summary is not None:
        result['summary'] = summary
        result['guest_executed'] = type(summary.get('instructions')) is int and summary['instructions'] > 0
    require(result['returncode'] == 0 and not result['forced_stop'], 'model process/budget failure')
    require(summary is not None, 'actual model summary absent')
    return summary


def execute(a):
    roles = {k: pin(getattr(a, k)) for k in ('model_build', 'components', 'boot1', 'fixed_time',
        'raw', 'runtime', 'launcher', 'promoter_build')}
    build = e.model(a.model_build, a.components); roles['model'] = build['binary']
    require([roles[k]['sha256'] for k in ('boot1', 'fixed_time', 'raw')] == [sdk.BOOT, sdk.TIME, old.RAW_SHA],
            'independent original CX inputs differ')
    if a.source_mapping: roles['source_mapping'] = pin(a.source_mapping)
    runtime, launcher, allowed = asset_pair(a, roles); sources = source_pins()
    parent = None; before = None
    if a.phase == 'cold':
        require(a.media is not None, 'exact original CX media required')
        roles['media_base'] = pin(a.media)
        require(roles['media_base']['sha256'] == e.MEDIA_SHA and
                roles['media_base']['bytes'] == old.MEDIA_BYTES, 'original CX media differs')
    else:
        require(a.parent is not None, 'accepted PN0406 parent required')
        parent, memory = parent_state(a, roles, sources)
        if a.phase == 'return':
            before = e.return_boundary(memory, parent['summary'], runtime)
            require(before == parent['return_boundary'], 'native shutdown boundary changed')
        del memory
    act, transfer = actions(a, roles, allowed, parent)
    require(not Path(roles['media_base']['path']).stat().st_mode & 0o222, 'immutable media must be read-only')
    for row in roles.values(): e.checked(row)
    out = a.output.resolve(); require(not out.exists() and out.parent.is_dir(), 'fresh output required')
    argv = [roles['model']['path'], '--model', 'cx', '--cx-mode', 'cold' if a.phase=='cold' else 'ordinary']
    if a.phase == 'cold': argv += ['--boot1', roles['boot1']['path'], '--flash', roles['media_base']['path'], '--entry', '0']
    else: argv += ['--snapshot-in', roles['snapshot']['path']]
    argv += ['--snapshot-out', str(out/'final.snp'), '--max-instructions', '12000000000',
        '--max-guest-us', str(act['seconds']*1000000), '--max-wall-seconds', '330', '--stop-on-bad', '--stop-on-fault',
        '--trace', str(out/'trace.jsonl'), '--summary', str(out/'summary.json'), '--frame', str(out/'final.ppm'),
        '--trace-limit', '0', '--io-trace-limit', '10000', '--no-instruction-tail']
    for address in watch_addresses(runtime, a.phase): argv += ['--watch-pc', str(address)]
    if a.phase == 'return-ready':
        outer = next(r for r in runtime['native_return']['modules'] if r['kind']=='outer')
        argv += ['--stop-pc', str(outer['symbols']['pnret_cx64_native_restart'])]
    for event in act.get('keys', []): argv += ['--key-at-us', *map(str, event)]
    for event in act.get('touches', []): argv += ['--touch-at-us', *map(str, event)]
    if act.get('frames_us'):
        argv += ['--frame-dir', str(out/'frames')]
        for us in act['frames_us']: argv += ['--frame-at-us', str(us)]
    if transfer:
        argv += ['--usb-protocol', 'native', '--usb-after-us', '1000000', '--stop-after-usb']
        if transfer['operation'] != 'get': argv += ['--send-file', roles['asset']['path'], transfer['remote']]
        if transfer['operation'] != 'put': argv += ['--get-file', transfer['remote'], str(out/'asset.readback')]
    environment = dict(PN_NAND_READONLY='1', PN_NAND_AUDIT=str(out/'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(out/'media.delta'), LD_PRELOAD=roles['fixed_time']['path'])
    if a.phase != 'cold': environment.update(PN_AUDIT_SNAPSHOT_FLASH=roles['media_base']['path'],
                                           PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'])
    out.mkdir()
    if act.get('frames_us'): (out/'frames').mkdir()
    save(out/'PLAN.json', dict(phase=a.phase, inputs=roles, source_pins=sources, argv=argv, environment=environment,
        actions=act, limits=controlled.LIMITS, before_return=before, CPU_RAM_or_device_injection=False,
        physical_execution=False, full_NAND_copy_created=False, old_snapshot_converted=False))
    if a.prepare_only:
        return dict(prepared=True, accepted=False, phase=a.phase, guest_executed=False, plan=pin(out/'PLAN.json'))
    result = dict(schema=SCHEMA, phase=a.phase, accepted=False, inputs=roles, source_pins=sources,
        plan=pin(out/'PLAN.json'), paired_state=None, physical_execution=False, CPU_RAM_or_device_injection=False,
        original_stock_return_observed=False, saved_document_reopen_verified=False,
        ordinary_return_cycle_completed=False, guest_executed=False,
        guest_execution_attempted=False, model_process_started=False)
    try:
        controlled.check_space(out, controlled.LIMITS['initial_free_bytes'], 'initial')
        controlled.check_space(out, controlled.LIMITS['before_guest_free_bytes'], 'before guest')
        summary = record_execution(result, argv, environment, out)
        require(source_pins() == sources and all(pin(r['path']) == r for r in roles.values()), 'inputs changed')
        stop = 'stop-pc' if a.phase=='return-ready' else 'usb-actions-complete' if transfer else 'guest-time-limit'
        e.clean_summary(summary, cold=a.phase=='cold', resets=int(a.phase=='return'), stop=stop)
        if stop == 'guest-time-limit':
            require(act['seconds']*1000000000 <= summary['guest_elapsed_ns'] <= act['seconds']*1000000000+10000000,
                    'requested guest interval not completed')
        require(summary['timed_key_events'] == [dict(requested_ns=t*1000, row=r, col=c, pressed=bool(d), applied=True)
            for t,r,c,d in act.get('keys', [])], 'ordinary key effects differ')
        require(summary['timed_touch_events'] == [dict(requested_ns=t*1000, x=sdk.touch_coordinate(x),
            y=sdk.touch_coordinate(y), contact=bool(c), down=bool(d), applied=True)
            for t,x,y,c,d in act.get('touches', [])], 'ordinary touch effects differ')
        if transfer:
            transfer_completed(summary, transfer)
            if transfer['operation'] != 'put':
                require(ordinary.exact_file_equal(out/'asset.readback', roles['asset']['path']), 'USB full readback differs')
        else: require(not summary['usb_actions'], 'unexpected USB transfer')
        delta = old.delta_identity(roles['media_base']['path'], out/'media.delta')
        audit = (old.audit if a.phase=='cold' else sdk.audit)(out/'nand.jsonl', delta)
        trace = e.trace(out/'trace.jsonl', reset=a.phase=='return', cold=a.phase=='cold')
        memory, layout = e.snapshot(out/'final.snp', roles['media_base']['path'], roles['boot1']['path'], summary, delta)
        if a.phase == 'return-ready': result['return_boundary'] = e.return_boundary(memory, summary, runtime)
        if a.phase == 'return':
            require(trace['reset_events'][1]['media_sha256'] == parent['delta']['final_sha256'],
                    'NAND changed between observed shutdown and reset')
            counts = {r['pc']:r['hits'] for r in summary['pc_watches']}
            require(all(counts.get(address)==1 for address in watch_addresses(runtime, a.phase)),
                    'native restart and cleanup chain not observed once')
        if a.phase in ('cold', 'return'):
            result['stock_observation'] = e.stock(memory, a.raw.read_bytes())
            result['original_stock_return_observed'] = a.phase == 'return'
        del memory
        frame = (out/'final.ppm').read_bytes()
        require(frame.startswith(b'P6\n320 240\n255\n') and len(frame)==230415, 'complete frame required')
        result.update(accepted=True, summary=summary, delta=delta, NAND_audit=audit, trace_observation=trace,
            snapshot_layout=layout, inputs_unchanged=True, paired_state=dict(snapshot=pin(out/'final.snp'),
                media_base=roles['media_base'], reconstructed_media_sha256=delta['final_sha256']),
            full_NAND_copy_created=False, immutable_base_unchanged=True,
            endpoint_evidence={name:pin(out/name) for name in ('final.snp', 'summary.json', 'trace.jsonl',
                'nand.jsonl', 'media.delta', 'final.ppm', 'model.log')})
        if transfer: result['asset_transfer'] = transfer
    except (ValueError, OSError, KeyError, TypeError, EOFError) as error:
        result.update(accepted=False, paired_state=None, failure=str(error))
    save(out/'RESULT.json', result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase', required=True, choices=('cold', 'ordinary', 'return-ready', 'return'))
    for name in ('model-build', 'components', 'boot1', 'fixed-time', 'raw', 'runtime', 'launcher', 'promoter-build', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    for name in ('parent', 'media', 'actions', 'source-mapping'): parser.add_argument('--'+name, type=Path)
    parser.add_argument('--prepare-only', action='store_true')
    result = execute(parser.parse_args())
    print(json.dumps({key:result[key] for key in ('accepted', 'phase')}))
    raise SystemExit(0 if result['accepted'] or result.get('prepared') else 1)
