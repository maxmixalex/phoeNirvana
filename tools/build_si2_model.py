#!/usr/bin/env python3
"""Add an explicitly model-only storage RPC to the hash-locked SI-1 model."""
import argparse,hashlib,json,shutil,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--sparse-host-flags',action='store_true',
        help='use verified sparse zeroing of host-only instruction flags, with memset fallback')
    a=ap.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    lock=json.loads((ROOT/'evidence/model-source-import.json').read_text())
    for f in lock['files']:
        source=ROOT/f['path'];assert sha(source)==f['sha256']
        dest=out/source.relative_to(ROOT/'models/firebird');dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(source,dest)
    hook=ROOT/'models/profiles/si2-native-disk/disk_rpc.inc';shutil.copyfile(hook,out/'disk_rpc.inc')
    main=out/'headless-usb-pmu-pl022-v2/main.cpp';text=main.read_text()
    anchor='extern "C" bool pn_before_instruction(uint32_t pc, uint32_t insn, uint32_t width) {'
    assert text.count(anchor)==1
    text=text.replace(anchor,'#include "../disk_rpc.inc"\n'+anchor+'\n    if (pnsi_storage_instruction(pc)) return false;')
    # Restored after the environment reset. Snapshot resumes use the core
    # throttle/gui path, so observe through poll_timed_inputs, not only the
    # fresh-boot io_timer_event callback.
    heap=ROOT/'models/profiles/si2-native-disk/heap_observe.inc'
    shutil.copyfile(heap,out/'heap_observe.inc')
    poll='static void poll_timed_inputs() {'
    clock='    const uint64_t now = guest_now_ns();\n'
    assert text.count(poll)==1
    before,after=text.split(poll,1)
    assert after.startswith('\n    if (!observing) return;\n'+clock)
    after=after.replace(clock,clock+'    pnsi_observe_heap(now);\n',1)
    text=before+'#include "../heap_observe.inc"\n'+poll+after
    main.write_text(text)
    memory_change=None
    if a.sparse_host_flags:
        helper=ROOT/'models/profiles/si2-native-disk/sparse_flags.inc'
        shutil.copyfile(helper,out/'core-usb-pmu-pl022-v2/sparse_flags.inc')
        memory=out/'core-usb-pmu-pl022-v2/mem.c';before=sha(memory)
        body=memory.read_text();anchor='bool memory_resume(const emu_snapshot *snapshot)'
        old='&& memset(mem_and_flags + MEM_MAXSIZE, 0, MEM_MAXSIZE)'
        assert body.count(anchor)==1 and body.count(old)==1
        body='#ifndef _GNU_SOURCE\n#define _GNU_SOURCE\n#endif\n#include <sys/mman.h>\n'+body
        body=body.replace(anchor,'#include "sparse_flags.inc"\n'+anchor)
        body=body.replace(old,'&& pn_history_zero_flags()')
        memory.write_text(body)
        memory_change=dict(before_sha256=before,after_sha256=sha(memory),helper_sha256=sha(helper),
            guest_bytes_changed=False,environment='PN_HISTORY_SPARSE_FLAGS=1')
    command=['make','-j1','TRANSLATION_ENABLED=FALSE','SUPPORT_LINUX=TRUE','LFLAGS=-pie']
    with (out/'build.log').open('w') as log:
        subprocess.run(command,cwd=main.parent,stdout=log,stderr=subprocess.STDOUT,check=True)
    exe=main.parent/'phoe-harness'
    report=dict(schema='si2-full-os-storage-model/1',base_lock_sha256=sha(ROOT/'evidence/model-source-import.json'),
        hook_sha256=sha(hook),frontend_sha256=sha(main),binary=dict(path=str(exe),sha256=sha(exe),bytes=exe.stat().st_size),
        command=command,host_flags_sparse_zero=memory_change,
        heap_observer_sha256=sha(heap),heap_observer_callback='poll_timed_inputs',
        physical_backend=False,guest_storage_callback_only=True,
        limits=['host RPC time is not guest instruction timing','32MiB CM mapping only',
                'model storage callbacks are not a hardware isolation boundary'])
    (out/'build.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
