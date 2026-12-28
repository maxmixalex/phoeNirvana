#!/usr/bin/env python3
"""Reproducible timed keypad plans over a verified SI-2 snapshot/disk pair.

This helper only invokes the offline model runner. It does not infer UI success.
Key rows below are the Touchpad mapping in the retained Ndless r2023 keys.h:
row=(register_offset-0x10)/2 and column=log2(bitmask).
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
KEYS = {
    'enter':(0,1),'space':(0,4),'z':(0,5),'y':(0,6),'0':(0,7),
    'x':(1,0),'w':(1,1),'v':(1,2),'3':(1,3),'u':(1,4),'t':(1,5),'s':(1,6),'1':(1,7),
    'r':(2,0),'q':(2,1),'p':(2,2),'6':(2,3),'o':(2,4),'n':(2,5),'m':(2,6),'4':(2,7),'ee':(2,8),
    'l':(3,0),'k':(3,1),'j':(3,2),'9':(3,3),'i':(3,4),'h':(3,5),'g':(3,6),'7':(3,7),
    'f':(4,0),'e':(4,1),'d':(4,2),'c':(4,4),'b':(4,5),'a':(4,6),
    '=':(4,7),'*':(4,8),'^':(4,9),'/' :(3,8),
    '-':(5,2),')':(5,3),'.':(5,4),'(':(5,5),'5':(5,6),'delete':(5,9),'scratchpad':(5,10),
    '+':(6,2),'doc':(6,3),'2':(6,4),'menu':(6,5),'8':(6,6),'esc':(6,7),'tab':(6,9),
    'shift':(7,8),'ctrl':(7,9),',':(7,10),'home':(0,9),
}

def compile_plan(plan: dict[str, Any]) -> list[tuple[int, int, int, int]]:
    seconds=plan['seconds']
    if type(seconds) is not int or not 1 <= seconds <= 3600:
        raise ValueError('seconds must be an integer from 1 to 3600')
    events: list[tuple[int, int, int, int]] = []
    for event in plan.get('events',[]):
        t=round(event['at']*1000000)
        duration=round(event.get('hold',0.09)*1000000)
        if duration <= 0: raise ValueError('positive key hold required')
        if 'text' in event:
            for c in event['text']:
                if c.isupper(): raise ValueError('use explicit shift chords for uppercase')
                name='space' if c==' ' else c
                row,col=KEYS[name]
                events.extend(((t,row,col,1),(t+duration,row,col,0)))
                t+=round(event.get('interval',0.18)*1000000)
        else:
            keys=event['keys']
            if not keys or len(set(keys)) != len(keys): raise ValueError('unique nonempty chord required')
            modifiers=[k for k in keys if k in ('ctrl','shift')]
            normal=[k for k in keys if k not in modifiers]
            # The native scanner may see an earlier matrix row before Ctrl's
            # row. Establish modifier state before pressing the target key.
            lead=round(event.get('modifier_lead',0.08)*1000000) if modifiers and normal else 0
            if lead < 0: raise ValueError('modifier lead must be nonnegative')
            for k in modifiers:
                row,col=KEYS[k];events.append((t,row,col,1))
            for k in normal:
                row,col=KEYS[k];events.append((t+lead,row,col,1))
            for k in reversed(normal):
                row,col=KEYS[k];events.append((t+lead+duration,row,col,0))
            for k in reversed(modifiers):
                row,col=KEYS[k];events.append((t+2*lead+duration,row,col,0))
    events.sort(key=lambda e:e[0])
    held=set()
    for t,row,col,on in events:
        if not 0<=t<seconds*1000000: raise ValueError('key event outside run')
        key=(row,col)
        if on:
            if key in held: raise ValueError('overlapping key press')
            held.add(key)
        else:
            if key not in held: raise ValueError('unmatched key release')
            held.remove(key)
    if held: raise ValueError('held keys at end')
    return events

def main() -> None:
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('config','previous','plan','output'):ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--dry-run',action='store_true')
    a=ap.parse_args();config=json.loads(a.config.read_text());plan=json.loads(a.plan.read_text())
    events=compile_plan(plan)
    argv=[sys.executable,str(ROOT/'tools/run_si2_full_system.py')]
    for key in ('binary','runtime','nand','boot1','fixed_time'):
        if key in config:argv+=['--'+key.replace('_','-'),config[key]]
    argv+=['--snapshot',str(a.previous/'final.snp'),'--volume',str(a.previous/'disk.img'),
           '--resume','--resume-manifest',str(a.previous/'result.json'),
           '--output',str(a.output),'--guest-seconds',str(plan['seconds']),
           '--wall-seconds',str(plan.get('wall_seconds',180)),'--save-state','--sparse-host-flags']
    for e in events:argv+=['--key',','.join(map(str,e))]
    for t in plan.get('frames',[]):argv+=['--frame-at-us',str(round(t*1000000))]
    for e in plan.get('touch',[]):argv+=['--touch',','.join(map(str,[round(e[0]*1000000),*e[1:]]))]
    if a.dry_run:
        print(json.dumps({'argv':argv,'events':events,'ui_success_asserted':False},indent=2));return
    if a.output.exists():raise FileExistsError(a.output)
    completed=subprocess.run(argv,check=False)
    # Preflight rejections intentionally leave no output directory. Preserve
    # their original failure instead of masking it while writing this plan.
    if not a.output.exists():completed.check_returncode()
    (a.output/'ui-plan.json').write_text(json.dumps({'plan':plan,'expanded_keys':events,
        'config':config,'source_plan':str(a.plan.resolve()),'ui_success_asserted':False},indent=2)+'\n')
    completed.check_returncode()
    result=json.loads((a.output/'result.json').read_text())
    if result['returncode'] or result['server_returncode'] or not result['nand_audit_complete']:
        raise RuntimeError('step has no successful fully audited final state')
    if result['nand_mutation_intents'] or not result['inputs_unchanged']:
        raise RuntimeError('logical-disk-only UI step crossed the storage isolation contract')

if __name__=='__main__':main()
