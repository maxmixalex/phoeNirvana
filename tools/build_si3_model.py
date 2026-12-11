#!/usr/bin/env python3
"""Build one-CPU resident models with explicit logical or physical backends."""
import argparse,hashlib,json,os,shlex,shutil,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def reproducible_environment(out, inherited):
    """Keep debug information while assigning one explicit virtual build path."""
    environment=dict(inherited);flag='-fdebug-prefix-map='+str(Path(out).resolve())+'=/phoeNirvana/si34-model'
    before={key:environment.get(key,'') for key in ('CFLAGS','CXXFLAGS')}
    for key,value in before.items():environment[key]=(value+' '+shlex.quote(flag)).strip()
    return environment,dict(schema='si34-debug-path-map/1',enabled=True,debug_information_retained=True,
        original_prefix=str(Path(out).resolve()),mapped_prefix='/phoeNirvana/si34-model',
        compiler_flag=flag,previous_flags=before,effective_flags={key:environment[key] for key in before},
        full_output_identity_requires_two_independent_builds=True,stage_acceptance=False)
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--sparse-host-flags',action='store_true',
        help='use verified sparse zeroing of host-only instruction flags, with memset fallback')
    ap.add_argument('--physical-backend',action='store_true',
        help='original physical controller profile; no host storage transport')
    ap.add_argument('--reproducible',action='store_true',
        help='retain debug data with an explicit stable model compilation-directory mapping')
    a=ap.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    lock=json.loads((ROOT/'evidence/model-source-import.json').read_text())
    for f in lock['files']:
        source=ROOT/f['path'];assert sha(source)==f['sha256']
        dest=out/source.relative_to(ROOT/'models/firebird');dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(source,dest)
    hook=ROOT/('models/profiles/si3-resident/physical_observe.inc' if a.physical_backend else
               'models/profiles/si3-resident/lower_rpc.inc')
    shutil.copyfile(hook,out/'disk_rpc.inc')
    observer=ROOT/'models/profiles/si3-resident/gateway_observe.inc'
    shutil.copyfile(observer,out/'gateway_observe.inc')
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
    mutation_guard=None
    if a.physical_backend:
        flash=out/'core-usb-pmu-pl022-v2/flash.cpp';body=flash.read_text();before=sha(flash)
        media_check=ROOT/'models/profiles/si3-resident/physical_media_check.inc'
        shutil.copyfile(media_check,out/'core-usb-pmu-pl022-v2/physical_media_check.inc')
        declaration='extern "C" bool pnsi_physical_nand_write_allowed();\n'
        anchor='#include "nand_audit.inc"'
        assert body.count(anchor)==1
        body=body.replace(anchor,declaration+anchor)
        for operation in ('program','erase'):
            marker='                pn_audit_mutation("'+operation+'",'
            assert body.count(marker)==1
            body=body.replace(marker,'                if (!pnsi_physical_nand_write_allowed()) return;\n'+marker)
        body+='\n#include "physical_media_check.inc"\n'
        flash.write_text(body)
        mutation_guard=dict(before_sha256=before,after_sha256=sha(flash),
            scope='model assertion before program/erase; no hardware isolation claim',
            initial_media_byte_comparison=sha(media_check))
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
    environment=None;reproducibility=None
    if a.reproducible:environment,reproducibility=reproducible_environment(out,os.environ)
    with (out/'build.log').open('w') as log:
        subprocess.run(command,cwd=main.parent,stdout=log,stderr=subprocess.STDOUT,check=True,env=environment)
    exe=main.parent/'phoe-harness'
    report=dict(schema='si3-one-cpu-resident-model/1',base_lock_sha256=sha(ROOT/'evidence/model-source-import.json'),
        hook_sha256=sha(hook),frontend_sha256=sha(main),binary=dict(path=str(exe),sha256=sha(exe),bytes=exe.stat().st_size),
        command=command,host_flags_sparse_zero=memory_change,
        heap_observer_sha256=sha(heap),heap_observer_callback='poll_timed_inputs',
        physical_backend=a.physical_backend,guest_storage_callback_only=not a.physical_backend,
        host_storage_transport_compiled=not a.physical_backend,mutation_owner_guard=mutation_guard,
        cpu_instances=1,host_file_implementation=False,host_heap_implementation=False,host_lock_implementation=False,
        gateway_observer_sha256=sha(observer),
        limits=['model time is not physical hardware timing','32MiB CM mapping only',
                'model storage callbacks are not a hardware isolation boundary'])
    if reproducibility is not None:report['reproducibility']=reproducibility
    (out/'build.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
