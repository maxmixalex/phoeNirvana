#!/usr/bin/env python3
"""Add native allocator failure PC observations to the unchanged SI3 binary.

The existing runner's exact binary/snapshot/volume resume checks remain intact.
Only its ordinary --watch-pc arguments are extended. Records are limited to the
runner's four records per PC; hit counts remain exact. No allocation is replaced.
"""
import json,sys
from pathlib import Path
import run_si3_resident_system as runner

WATCHES=[0x103a9404,0x103a947c,0x103a9480,0x103a9488]

def main():
    # No model replacement and no alteration of verify_resume or acceptance.
    runtime_path=Path(sys.argv[sys.argv.index('--runtime')+1])
    runtime=json.loads(runtime_path.read_text())
    raw=runtime.get('stock_raw',{})
    if raw.get('sha256')!='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc' or not runner.same_content(runner.pin(Path(raw['path'])),raw):
        raise ValueError('native allocator watch requires the exact CM24 input')
    runner.WATCHES=runner.WATCHES+WATCHES
    output=Path(sys.argv[sys.argv.index('--output')+1]).resolve()
    runner.main()
    report={'schema':'si34-native-allocator-PC-observer/1','wrapper':runner.pin(Path(__file__)),
        'runner':runner.pin(Path(runner.__file__)),'invocation':runner.pin(output/'invocation.json'),
        'result':runner.pin(output/'result.json'),'extra_watch_PCs':[hex(x) for x in WATCHES],
        'unchanged_model_binary':True,'resume_validation_unchanged':True,'guest_state_modified_by_observer':False,
        'scope':'Pinned CM24 native DMC allocation entry and no-fitting-block branch; r8 is rounded request bytes, r4 is pool before 0x103a9480, r6 is suspend flag; 0x103a9488 shows r4=-32 for non-suspending failure.',
        'records_per_PC_limit':4,'physical_execution':False}
    (output/'memory-observer.json').write_text(json.dumps(report,indent=2)+'\n')

if __name__=='__main__':main()
