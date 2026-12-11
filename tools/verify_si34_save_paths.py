#!/usr/bin/env python3
"""Run actual CM24 Documents/cwd/drive getters plus compiled ARM path logic.

Only read-only original getters run on captured real GUI task RAM. Path cases
after that use explicit string arguments, not fabricated OS contexts or media.
This is not execution of a document save or a filesystem publication.
"""
import argparse
import json
from pathlib import Path
import subprocess
from verify_si2_runtime_state import Snapshot,pin,same_pin
from verify_si34_namespace_primitives import Machine,RECEIPT,check
from verify_si34_native_heap_probe import RAW_SHA,BASE,RAM_BYTES,MemoryView,pools,fixed_pools

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('manifest','snapshot','summary','parent-result','raw','output'):
        p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    inputs=[pin(q) for q in (a.manifest,a.snapshot,a.summary,a.parent_result,a.raw)]
    manifest=json.loads(a.manifest.read_text());parent=json.loads(a.parent_result.read_text());summary=json.loads(a.summary.read_text())
    check(parent.get('model_segment_accepted') is True and parent['returncode']==0 and
          same_pin(inputs[1],parent['paired_state']['snapshot']) and summary==parent['summary'],'paired actual GUI snapshot')
    check(inputs[-1]['sha256']==RAW_SHA,'exact original CM24')
    for spec in manifest['sources']:check(pin(spec['path'])==spec,'compiled source changed')
    command=list(manifest['command']);i=next(i for i,x in enumerate(command) if x.startswith('-Wl,-T,'))
    linker=out/'caller.ld';linker.write_text(Path(command[i][7:]).read_text().replace('0x116c3000','0x20000000').replace('0x116cc000','0x20000000').replace('0x116d0000','0x20010000'))
    command[i]='-Wl,-T,'+str(linker);command[-1]=str(out/'caller.elf')
    build=subprocess.run(command,capture_output=True);(out/'build.stdout').write_bytes(build.stdout);(out/'build.stderr').write_bytes(build.stderr)
    check(build.returncode==0,'compiled ARM path caller')
    snap=Snapshot(a.snapshot,{'nand':4232,'arm':204,'cpu_events':4})
    ram=b''.join(snap.physical(BASE+i,65536) for i in range(0,RAM_BYTES,65536))
    snap.f.seek(snap.memory_offset+0x80000+RAM_BYTES);sram=snap.exact(65536)+snap.exact(65536);snap.finish()
    m=Machine(ram,sram,summary,a.raw.read_bytes(),out/'caller.elf');view=MemoryView(m.u)
    before_pools,before_fixed=pools(view),fixed_pools(view)
    docs_ptr=m.call(0x100219c0);docs=bytes(m.u.mem_read(docs_ptr,256)).split(b'\0')[0].decode()
    check(m.call(0x10492718,[RECEIPT+0x2000,256])==RECEIPT+0x2000,'actual getcwd output')
    cwd=bytes(m.u.mem_read(RECEIPT+0x2000,256)).split(b'\0')[0].decode()
    drive=m.call(0x104952e4);check(drive==0 and docs=='/documents/' and cwd=='/phoenix/syst/','observed exact Documents/cwd/drive')
    cases=[]
    rows=[('actual_Home_relative_name_refused',docs,cwd,'probe.tns',False),
          ('actual_Home_absolute_Documents_name',docs,cwd,'/documents/probe.tns',True),
          ('Documents_relative_name',docs,docs,'probe.tns',True),
          ('Documents_subdirectory',docs,'/documents/sub/','probe.tns',True),
          ('wrong_Documents_prefix',docs,cwd,'/documents-other/probe.tns',False),
          ('parent_alias',docs,docs,'../probe.tns',False),
          ('dot_alias',docs,docs,'./probe.tns',False),
          ('empty_component',docs,docs,'sub//probe.tns',False),
          ('drive_alias',docs,docs,'A:\\probe.tns',False),
          ('journal_collision',docs,docs,'.pn34-save.intent',False),
          ('reserved_temporary_target',docs,docs,'user.pn34tmp.tns',False),
          ('reserved_backup_target',docs,docs,'user.pn34bak.tns',False),
          ('reserved_absolute_target',docs,docs,'/documents/\u4e2d\u6587.pn34tmp.tns',False),
          ('reserved_text_not_at_end',docs,docs,'user.pn34tmp.tns.copy',True),
          ('journal_text_in_basename',docs,docs,'prefix.pn34-save.intent',True),
          ('newline_name',docs,docs,'bad\nname.tns',False),
          ('bounded_target',docs,docs,'a'*220+'.tns',True),
          ('native_maximum_temporary',docs,docs,'a'*230,True),
          ('native_temporary_254_bytes',docs,docs,'a'*231,False),
          ('native_temporary_255_bytes',docs,docs,'a'*232,False),
          ('oversized_target',docs,docs,'a'*230+'.tns',False)]
    for label,d,c,n,ok in rows:
        pointers=[RECEIPT+0x2200,RECEIPT+0x2400,RECEIPT+0x2600]
        for addr,value in zip(pointers,[d,c,n]):m.u.mem_write(addr,value.encode()+b'\0')
        rc=m.call('pnsp_resolve_paths',[RECEIPT+0x1000,*pointers]);check((rc==0)==ok,'path outcome: '+label)
        names=('documents','cwd','target','directory','temporary','journal')
        result={name:bytes(m.u.mem_read(RECEIPT+0x1000+256*i,256)).split(b'\0')[0].decode() for i,name in enumerate(names)}
        if ok:check(result['temporary']==result['target']+'.pn34tmp.tns' and
                    result['journal']==result['directory']+'/.pn34-save.intent','same-directory publication names')
        cases.append(dict(name=label,accepted=ok,status=rc,paths=result))
    check(m.state()==m.initial and pools(view)==before_pools and fixed_pools(view)==before_fixed,'getter resource restoration')
    check(inputs==[pin(q) for q in (a.manifest,a.snapshot,a.summary,a.parent_result,a.raw)],'original input changed')
    report=dict(schema='si34-save-native-path-getters-and-ARM-resolution/1',passed=True,inputs=inputs,
        native_documents_address=hex(docs_ptr),native_documents=docs,native_cwd=cwd,native_current_drive=drive,
        cases=cases,calls=m.calls,original_instruction_hits={hex(k):v for k,v in m.hits.items() if BASE<=k<BASE+len(m.raw)},
        original_OS_services_replaced=0,native_task_manufactured=False,all_native_locks_and_pools_restored=True,
        caller_elf=pin(out/'caller.elf'),command=command,document_save_executed=False,NAND_access=False,
        whole_OS_namespace_qualification=False,tool=pin(__file__),sources_unchanged=True)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=len(cases),Documents=docs,cwd=cwd)))

if __name__=='__main__':main()
