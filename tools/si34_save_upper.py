#!/usr/bin/env python3
"""Read passive in-call path samples and original native save caller returns."""
import argparse
import gzip
import json
from pathlib import Path
import struct
from verify_si2_runtime_state import Snapshot, pin, require, same_pin

PCS=(0x1005bbe0,0x1005beb8,0x10055a7c,0x10055abc,0x10055b1c,
     0x10028cf0,0x10028d74,0x1005bd50,0x1005be00,0x1005bd84,0x1005be50)


def inspect(run):
    r=json.loads((run/'result.json').read_text());s=json.loads((run/'summary.json').read_text())
    require(r['summary']==s and same_pin(pin(run/'invocation.json'),r['invocation']), 'run metadata differs')
    counts={x['pc']:x for x in s['pc_watches']}
    require(all(pc in counts and counts[pc]['hits']==counts[pc]['records'] for pc in PCS),
            'incomplete caller watches')
    events=[]
    with gzip.open(run/'trace.jsonl.gz','rt') as f:
        for line in f:
            x=json.loads(line)
            if x.get('kind')=='pc-watch' and x['pc'] in PCS:
                require(x['ttbr']==0xa4004000,'not native TTBR')
                events.append(x)
    bypc={pc:[x for x in events if x['pc']==pc] for pc in PCS}
    require(all(len(bypc[pc])==counts[pc]['records'] for pc in PCS),'trace/summary watch counts differ')
    require(all(len(bypc[pc])==1 for pc in (0x1005bbe0,0x10055abc,0x10055b1c,0x10028cf0)),
            'expected one native save/caller return')
    require(not bypc[0x10028d74],'failure branch was unexpectedly taken')
    entry=bypc[0x1005bbe0][0];returned=bypc[0x10055abc][0]
    va=entry['registers'][1];artifacts={Path(x['path']).name:x for x in r['artifacts']}
    observed=[]
    for index in (0,1):
        stem=run/f'sample-{index:03d}'
        paths=[Path(str(stem)+suffix) for suffix in ('.json','.ram.bin','.snp')]
        for p in paths:require(same_pin(pin(p),artifacts[p.name]),'sample artifact differs')
        m=json.loads(paths[0].read_text())
        require(entry['step']<m['instructions']<returned['step'],'sample is not inside writer call')
        data=paths[1].read_bytes()
        snapshot=Snapshot(paths[2],{'nand':4232,'arm':204,'cpu_events':4})
        snapshot.f.seek(snapshot.memory_offset+0x80000+(32<<20))
        sram=snapshot.exact(65536)+snapshot.exact(65536);snapshot.finish()
        def word(address):
            region,off=(sram,address-0xa4000000) if 0xa4000000<=address<0xa4020000 else (data,address-0x10000000)
            require(0<=off<=len(region)-4,'page-table read outside known RAM')
            return struct.unpack_from('<I',region,off)[0]
        l1=word(0xa4004000+(va>>20)*4);require(l1&3==1,'coarse page table expected')
        l2=word((l1&~1023)+((va>>12)&255)*4);require(l2&3 in (1,2,3),'unmapped path')
        pa=(l2&~65535)|(va&65535) if l2&3==1 else (l2&~4095)|(va&4095)
        path=data[pa-0x10000000:pa-0x10000000+256].split(b'\0')[0].decode('ascii')
        require(path=='si34persist.tns','different writer filename')
        observed.append(dict(pins=[pin(p) for p in paths],instructions=m['instructions'],
            applied_ns=m['applied_ns'],path_va=va,path_pa=pa,path=path,inside_native_writer_call=True,
            page_table_descriptors=[l1,l2]))
    return dict(schema='si34-CM24-save-caller-path-observation/1',run=pin(run/'result.json'),
        trace=pin(run/'trace.jsonl.gz'),trace_pinned_by_original_run=False,tool=pin(__file__),
        complete_selected_pc_observations=events,path_samples=observed,
        original_upper_writer_result=returned['registers'][0],
        original_outer_save_result=bypc[0x10055b1c][0]['registers'][5],
        original_usb_save_result=bypc[0x10028cf0][0]['registers'][0],
        original_usb_error_branch_taken=False,
        conclusions=['Actual in-call samples contain the final document filename, not a temporary name.',
                     'The immediate caller and USB caller both receive the erroneous success result.',
                     'The existing USB false-return branch is not exercised in this uncorrected save.'],
        fix_completed=False,hardware_or_power_loss_semantics_proven=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=inspect(a.run.resolve(strict=True));a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:json.dump(r,f,indent=2);f.write('\n')
    print(json.dumps(dict(output=str(a.output),samples=len(r['path_samples']),fix_completed=False)))


if __name__=='__main__':main()
