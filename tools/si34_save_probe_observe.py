#!/usr/bin/env python3
"""Observe the actual single-CPU native rename probe, including retained bytes."""
import argparse
import gzip
import json
from pathlib import Path
import struct
from verify_si2_runtime_state import pin, require, same_pin


def inspect(run):
    r=json.loads((run/'result.json').read_text());v=json.loads((run/'invocation.json').read_text())
    require(same_pin(pin(run/'invocation.json'),r['invocation']),'invocation differs')
    runtime_pin=v['input_roles']['runtime'];require(same_pin(pin(runtime_pin['path']),runtime_pin),'runtime differs')
    runtime=json.loads(Path(runtime_pin['path']).read_text())
    probe=next(p for p in runtime['compatibility_patches'] if p.get('mode')=='rename-probe')
    artifacts={Path(p['path']).name:p for p in r['artifacts']}
    module=run/'module.ram.bin';require(same_pin(pin(module),artifacts[module.name]),'module dump differs')
    values=struct.unpack_from('<13I',module.read_bytes(),probe['symbols']['pn34_save_probe_result']-0x11538000)
    keys=('magic','version','calls','stage','complete','rename_return','a_read','b_read',
          'a_word','b_word','a_exists_after','replacement_observed','failed')
    observed=dict(zip(keys,values));require(observed['magic']==0x3452504e and observed['version']==1,'probe record identity')
    require(observed['calls']==observed['complete']==1 and observed['stage']==6 and not observed['failed'],
            'probe did not complete its native readback')
    events=[]
    with gzip.open(run/'trace.jsonl.gz','rt') as f:
        for line in f:
            d=json.loads(line)
            if d.get('kind')=='pc-watch':events.append(d)
    entry=next(e for e in events if e['pc']==probe['symbols']['pn34_save_probe'])
    path=(0x1049420c,0x10496f44,0x104cbea0,0x104cdce8,0x104d3768)
    counts={x['pc']:x for x in r['summary']['pc_watches']}
    for pc in path:require(counts[pc]['hits']==counts[pc]['records']==1,'rename path is incomplete')
    unlinks=[e for e in events if e['pc'] in (0x104cbfdc,0x104969f0,0x104948cc) and e['step']>=entry['step']]
    require(not unlinks,'an observed unlink ran during/after the qualification probe')
    require(observed['rename_return']==0xffffffff and observed['a_exists_after']==1 and
        observed['a_read']==observed['b_read']==4 and observed['a_word']==0x41414141 and
        observed['b_word']==0x42424242 and observed['replacement_observed']==0,
        'not the observed existing-target rejection result')
    return dict(schema='si34-native-existing-target-rename-qualification/1',
        qualification_completed=True,existing_target_replacement_supported=False,
        observed_return_signed=-1,actual_native_file_readback=dict(source_hex='41414141',target_hex='42424242'),
        actual_record=observed,native_call_path=[e for e in events if e['pc'] in path],
        unlink_records_during_or_after_probe=unlinks,
        earlier_unlinks_are_unrelated_boot_activity=True,
        run=pin(run/'result.json'),runtime=runtime_pin,trace=pin(run/'trace.jsonl.gz'),
        trace_pinned_by_original_run=False,module=pin(module),volume=pin(run/'disk.img'),
        snapshot=pin(run/'final.snp'),reviewed_UI_frame=pin(run/'final.ppm'),
        reviewed_UI_text='Save: Could not save the document.',
        guest_nanoseconds=r['summary']['guest_elapsed_ns'],guest_instructions=r['summary']['instructions'],
        host_wall_seconds=r['seconds'],peak_RSS_KiB=r['peak_RSS_KiB'],
        actual_native_execution=True,native_file_APIs_are_host_stubs=False,
        original_document_serializer_called=False,full_save_fix_completed=False,
        hardware_or_power_loss_atomicity_proven=False,observer=pin(__file__))


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args();r=inspect(a.run.resolve(strict=True))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:json.dump(r,f,indent=2);f.write('\n')
    print(json.dumps(dict(qualification_completed=True,existing_target_replacement_supported=False,output=str(a.output))))


if __name__=='__main__':main()
