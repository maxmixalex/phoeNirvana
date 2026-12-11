#!/usr/bin/env python3
"""Read an actual Standard r6 confirmation cancellation; never execute a guest."""
import argparse
import json
from pathlib import Path
import struct

from si34_cm24_outer_return import load_outer, pin, checked_pin, check
from si34_cm24_inner_return import load_inner
from si34_cm24_return import load_module, SITE, LOG_SITE
from si34_native_return_observe import ordinary, fields
from read_stock_vfs import read_ram, Memory

RUNTIME_SHA = '063a171dbdca824ea74ab5d2e4e1578a76dec00d465c00bc996194ad21c22ca4'
BUILD_SHA = '03c24ba2c2eeb9c6e8eff9596cce366f5b560f8cee0ed3d36ec5e7fe66585662'
REVISION_SHA = 'f835d62e42a3a2c8c574af3584772be6e0dd094677b021f62fa26a6c1bbc38a0'


def observe(runtime_path, before_path, after_path, output):
    check(pin(runtime_path)['sha256'] == RUNTIME_SHA, 'exact Standard r6 runtime required')
    runtime = json.loads(Path(runtime_path).read_text())
    native = {x['id']: x for x in runtime['native_modules']}
    outer_pin = native['native-outer-return-cm24-v1']['manifest']
    outer, opage, osym = load_outer(checked_pin(outer_pin))
    inner, ipage, isym = load_inner(checked_pin(outer['inner_module']))
    menu, mpage, msym = load_module(checked_pin(inner['return_module']))
    check(outer['bindings']['macros']['PNOUT_SECTORS'] == 8192, 'old Full outer module')
    before, bp = ordinary(before_path)
    after, ap = ordinary(after_path)
    check(ap['source_result'] == pin(before_path), 'not the immediate actual confirmation parent')
    for result, plan in ((before, bp), (after, ap)):
        check(plan['build']['sha256'] == BUILD_SHA and
              result['installed_launcher']['runtime_revision']['sha256'] == REVISION_SHA,
              'another installed build/revision')
        check(result['summary']['machine_resets'] == result['summary']['scheduler_resets'] == 0 and
              result['summary']['ttbr'] == 0xa4004000, 'reset or different address space')
    watched = [msym['pnret_cm24_close_documents'], isym['pnret_cm24_inner_probe'],
               osym['pnret_cm24_outer_entry'], osym['pnret_cm24_native_restart']]
    ui = ap['UI']
    check(ui == dict(seconds=4, events=[dict(at=1, keys=['esc'])], frames=[2, 3.8],
                     watch_pc=watched), 'not the reviewed ordinary Esc cancellation')
    check(all(x['applied'] for x in after['summary']['timed_key_events']) and
          not after['summary']['timed_touch_events'], 'pending or unexpected input')
    counts = {x['pc']: x['hits'] for x in after['summary']['pc_watches']}
    check(all(counts.get(pc) == 0 for pc in watched), 'close/shutdown/restart entered or unwatched')
    observations = []
    for result in (before, after):
        ram, _ = read_ram(result['paired_state']['snapshot']['path'], result['summary'])
        mem = Memory(ram, result['summary']['ttbr'])
        for manifest, page, base in ((menu, mpage, 0x116c2000),
                                     (inner, ipage, 0x116ca000), (outer, opage, 0x116c3000)):
            for load in manifest['loads']:
                if load['flags'] == 5:
                    a, n = load['address'], load['bytes']
                    check(mem.physical(a, n) == page[a-base:a-base+n], 'actual return RX differs')
        for site, name in ((SITE, 'pnret_cm24_settings'), (LOG_SITE, 'pnlog_cm24_close_stream')):
            check(mem.physical(site, 8) == struct.pack('<II', 0xe51ff004, msym[name]),
                  'actual menu/logger hook differs')
        receipt = fields(mem, msym['pnret_cm24_receipt'], '<5I2i3I',
            'magic version attempt state failed_stage result native_result completed_stages proof restart_calls')
        row = dict(menu_receipt=receipt, activations=mem.p32(msym['pnret_cm24_activations']),
            dialog_result=mem.p32(msym['pnret_cm24_dialog_result']),
            close_result=mem.p32(msym['pnret_cm24_close_result']),
            inner_header=mem.physical(isym['pnret_cm24_inner_receipt'], 36).hex(),
            outer_receipt=mem.physical(osym['pnret_cm24_outer_receipt'], 80).hex(),
            gateway={k:mem.p32(runtime['symbols'][k]) for k in
                     ('pnsg_ready','pnsg_busy','pnsg_fault','pnsg_closed')})
        observations.append(row)
    prior, final = observations
    check(prior['menu_receipt']['magic'] == final['menu_receipt']['magic'] == 0x34545250 and
          prior['menu_receipt']['state'] == 1 and final['menu_receipt']['state'] == 0,
          'not confirming-to-idle transition')
    check(prior['activations'] == final['activations'] and final['activations'] > 0 and
          final['dialog_result'] != 0x13ef, 'cancellation was accepted or activation changed')
    check(prior['close_result'] == final['close_result'] and
          prior['inner_header'] == final['inner_header'] == bytes(36).hex() and
          prior['outer_receipt'] == final['outer_receipt'] == bytes(80).hex(),
          'shutdown receipt changed')
    check(final['menu_receipt']['restart_calls'] == 0 and
          final['gateway'] == dict(pnsg_ready=1,pnsg_busy=0,pnsg_fault=0,pnsg_closed=0),
          'runtime not available after cancel')
    report = dict(schema='si34-standard-return-confirmation-cancel/1', runtime=pin(runtime_path),
        module=outer_pin, before=pin(before_path), after=pin(after_path),
        paired_before=before['paired_state'], paired_after=after['paired_state'],
        actual_menu_inner_outer_RX_and_UI_hooks_equal=True, observations=observations,
        ordinary_Esc_applied=True, original_confirmation_cancelled=True,
        document_close_calls=0, inner_calls=0, outer_calls=0, restart_calls=0,
        whole_NAND_bytes_equal=before['paired_state']['NAND']['sha256']==after['paired_state']['NAND']['sha256'],
        actual_no_document_Home_case_only=True, dirty_document_cancellation_tested=False,
        actual_final_frame_requires_root_review=True, guest_executed_by_reader=False,
        whole_system_accepted=False, physical_execution=False)
    out=Path(output); source=out.with_suffix('.tool.py')
    check(not out.exists() and not source.exists(), 'new output required')
    with source.open('xb') as f:f.write(Path(__file__).read_bytes())
    report['tool']=pin(source)
    with out.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
    return pin(out)


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','before','after','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(observe(a.runtime,a.before,a.after,a.output)))
