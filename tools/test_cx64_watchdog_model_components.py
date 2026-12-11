#!/usr/bin/env python3
"""Test host guards and actual private NAND audit; no machine/guest execution."""
import argparse,ctypes,hashlib,json,resource,subprocess,time
from pathlib import Path
from verify_cx64_original_baseline import pin,require
ROOT=Path(__file__).resolve().parents[1]

def main():
    started=time.monotonic()
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('model-build','nand-base','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();m=json.loads(a.model_build.read_text());build=a.model_build.parent;out=a.output;out.mkdir(parents=True,exist_ok=False)
    require(m['schema']=='cx64-watchdog-functional-model-build/1'and not m['guest_executed'],'independent unqualified model required')
    base_before=pin(a.nand_base)
    require(base_before['bytes']==138412032 and base_before['sha256']=='d187f8a6fa2ccf79ebc0d1febd8d684ea0c8fe8a686cfadeae306636f8d5288a','exact immutable original CX NAND required')
    for row in m['derived_sources']:require(pin(row['path'])==row,'derived source changed')
    source=ROOT/'tests/model/cx64_watchdog_reset_policy.cpp';target=out/'policy'
    commands=[['g++','-O2','-std=c++11','-I'+str(build),str(source),str(build/'reset_hash/Sha256.o'),'-o',str(target)],
              ['cc','-O2','-shared','-fPIC',str(build/'reset_hash/Sha256.c'),'-o',str(out/'hash.so')],
              ['g++','-O2','-std=c++11','-DPNCX_REAL_NAND_AUDIT','-I'+str(build),str(source),str(build/'reset_hash/Sha256.o'),'-o',str(out/'policy-real-nand')]]
    for command in commands:subprocess.run(command,check=True,capture_output=True,text=True)
    cases=[]
    for name,code in [('valid',0),('cold',0),('formats',0),('snapshot-pending',0),('snapshot-idle',0),('snapshot-event',0),('snapshot-source',0),('unknown',96),('ASIC',96),('prior-pending',96),
        ('control',96),('control-reserved',96),('interrupt-clear',96),('zero-load',96),('repeated-source',96),('watchdog-then-ASIC',96),
        ('pending-nand',96),('wrong-RAM',96),('wrong-product',96),('media',97),('controller',97),
        ('dirty',97),('CPU',97),('IRQ',97),('SDRAM',97),('Boot1',97),('SRAM',97),('phase',97)]:
        r=subprocess.run([str(target),name],capture_output=True,text=True,timeout=10)
        require(r.returncode==code,name+' '+r.stderr)
        events=[json.loads(s)for s in r.stdout.splitlines()]
        if code==96:require(any(e.get('effect_executed')is False for e in events),'pre-effect refusal absent')
        if code==97:require(any(e.get('effect_executed')is True and e['kind']=='rejected-cx-watchdog-reset'for e in events),'post-effect audit failure absent')
        cases.append(dict(name=name,returncode=r.returncode,events=events,passed=True))
    actual_nand=[]
    for name,code in [('valid',0),('media',97),('controller',97),('dirty',97),('pending-nand',96),
        ('pending-erase',96),('pending-address',96),('controller-unknown',96),('mutation-in-progress',96)]:
        r=subprocess.run([str(out/'policy-real-nand'),name,str(a.nand_base)],capture_output=True,text=True,timeout=20)
        require(r.returncode==code,'actual NAND '+name+' '+r.stderr)
        events=[json.loads(s)for s in r.stdout.splitlines()]
        before=[e for e in events if e['kind']=='cx-watchdog-reset-before']
        after=[e for e in events if e['kind']=='cx-watchdog-reset-after']
        if code==0:
            require(len(before)==len(after)==1 and before[0]['media_sha256']==base_before['sha256']==after[0]['media_sha256'],'complete real NAND hash differs')
        elif code==96:
            require(not before and not after and any(e.get('effect_executed')is False for e in events),'pending NAND reached reset')
        else:
            require(len(before)==1 and before[0]['media_sha256']==base_before['sha256'] and not after and
                any(e.get('effect_executed')is True and e['reason']=='NAND-content-controller-or-dirty-bitmap-changed'for e in events),'real NAND change not stopped before CPU continuation')
        actual_nand.append(dict(name=name,returncode=r.returncode,events=events,passed=True))
    require(pin(a.nand_base)==base_before,'immutable base changed during private audit tests')
    lib=ctypes.CDLL(str((out/'hash.so').resolve()))
    for n in ('Sha256_Init','Sha256_Update','Sha256_Final'):getattr(lib,n).restype=None
    lib.Sha256_Init.argtypes=[ctypes.c_void_p];lib.Sha256_Update.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t];lib.Sha256_Final.argtypes=[ctypes.c_void_p,ctypes.c_void_p]
    hashes=[]
    for size in (0,3,55,56,63,64,65,4096,1048576):
        b=bytes((i*17+3)&255 for i in range(size));state=ctypes.create_string_buffer(128);digest=ctypes.create_string_buffer(32);lib.Sha256_Init(state)
        for at in range(0,len(b),4093):part=b[at:at+4093];lib.Sha256_Update(state,part,len(part))
        lib.Sha256_Final(state,digest);actual=digest.raw.hex();require(actual==hashlib.sha256(b).hexdigest(),'audit SHA256 differs')
        hashes.append(dict(bytes=size,sha256=actual,passed=True))
    refusals=[]
    for args in (['--model','cm'],['--cx-mode','ordinary','--load','anything'],['--set-register','pc','0']):
        r=subprocess.run([m['binary']['path'],*args],capture_output=True,text=True,timeout=5)
        require(r.returncode==2 and 'before input open'in r.stderr,'CLI refusal changed')
        refusals.append(dict(arguments=args,returncode=2,stderr=r.stderr.strip()))
    core=build/'core-usb-pmu-pl022-v2';flash=(core/'flash.cpp').read_text();emu=(core/'emu.cpp').read_text();audit=(core/'nand_audit.inc').read_text()
    for operation,marker,next_case in [('program','case 0x10:','case 0x30:'),('erase','case 0xD0:','case 0xFF:')]:
        section=flash.split(marker,1)[1].split(next_case,1)[0]
        anchors=['pncx_nand_mutation_in_progress=true;', 'pn_audit_mutation("'+operation+'"',
            'pagedata[i] &=' if operation=='program' else 'memset(&nand_data[',
            'nand.nand_block_modified[','pn_audit_event("mutation-committed", command);',
            'pncx_nand_mutation_in_progress=false;','nand.state = 0xFF;']
        require([section.index(s)for s in anchors]==sorted(section.index(s)for s in anchors),'mutation bracket/order changed')
        require(not any(s in section for s in ('sched_','cpu_execute','std::thread','pthread_','async(','fwrite(','msync(')),'asynchronous mutation or backing write present')
    require(emu.index('if(!pncx_reset_snapshot_ready())')<emu.index('FILE *fp = fopen_utf8(file, "wbx");'),'snapshot opens before pending-reset check')
    require('return true;' in audit.split('static bool pn_audit_readonly()',1)[1].split('static uint32_t pn_audit_dirty',1)[0],'readonly policy differs')
    atomicity=dict(source_pins=[pin(core/n)for n in ('flash.cpp','nand_audit.inc','emu.cpp')],
        mutation_order=['set observer in-progress','synchronous intent audit','mutate private COW bytes','set dirty block','synchronous commit audit','clear observer in-progress','set NAND state 0xff'],
        pending_guards=['in-progress observer','NAND state 0x80','NAND state 0x60','remaining address bytes','unknown controller'],
        no_scheduler_or_async_work_in_mutation_blocks=True,base_writeback_compile_time_blocked=True,
        snapshot_guard_precedes_exclusive_file_open=True,
        qualification='Pinned source contract only: audit lines are observations; they do not represent asynchronous media writes or physical flash durability.')
    report=dict(schema='cx64-watchdog-reset-host-components/1',passed=True,model_build=pin(a.model_build),fixture=pin(source),tool=pin(__file__),
        commands=commands,cases=cases,actual_NAND_cases=actual_nand,NAND_base=base_before,NAND_base_unchanged=True,
        NAND_mapping='O_RDONLY fd; PROT_READ|PROT_WRITE MAP_PRIVATE; test mutations touch only anonymous COW pages',
        hashes=hashes,CLI_refusals=refusals,NAND_atomicity_source_review=atomicity,
        wall_seconds=time.monotonic()-started,host_peak_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        child_max_RSS_KiB=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        mocked=['NAND evidence in cases only','native CPU/IRQ reset effects','scheduler phase'],
        actual_native_watchdog_event_executed=False,whole_machine_reset_executed=False,original_OS_reset_qualified=False,
        modern_Return_qualified=False,physical_execution=False)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(dict(result=pin(out/'RESULT.json'),cases=len(cases),actual_NAND_cases=len(actual_nand),hashes=len(hashes),passed=True)))
if __name__=='__main__':main()
