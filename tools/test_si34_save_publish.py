#!/usr/bin/env python3
"""Compiled ARM publication coordinator/error-ordering component fixtures.

The actual coordinator, path logic, file adapter, SHA-256 and pnsv protocol run
as ARM instructions. OS calls, logger/lease/sync and document serialization are
explicit deterministic host substitutes. No fixture is a native OS, media,
concurrency, ordinary GUI, or power-loss qualification result.
"""
import argparse
import copy
import ctypes as C
import hashlib
import io
import json
from pathlib import Path
import struct
import zlib
from elftools.elf.elffile import ELFFile
from build_si34_save_publish import load_module,pin,START,END

U=C.c_uint32;I=C.c_int32
class Paths(C.Structure):_fields_=[(n,C.c_char*256) for n in ('documents','cwd','target','directory','temporary','journal')]
class Logger(C.Structure):_fields_=[(n,U) for n in ('state','task','close_before','close_after','paused_events','paused_task_state','pause_status','resume_status','result')]
class Lease(C.Structure):_fields_=[(n,U) for n in ('active task old_preemption old_if mount drive volume table list_mutex serial_mutex drive_mutex table_mutex handle drive_acquired owner_entered list_acquired preemption_changed open_files release_fault stage native_status result readonly_entry readonly_owner observed_readonly_entries log_entry log_owner log_backing_file paused_events paused_task_state teardown_transferred').split()]
class Sync(C.Structure):_fields_=[(n,U) for n in ('task mount drive volume handle lock_status list_lock drive_lock list_release commit_status drive_release vfs_release result commit_called release_fault').split()]
class Files(C.Structure):_fields_=[('api',U),('durable_sync',U),('sync_owner',U),('directory',C.c_char*256)]+[(n,U) for n in ('faulted open_descriptors opened closed last_native_status last_errno').split()]
class Receipt(C.Structure):
    _fields_=[(n,U) for n in ('magic attempt busy faulted stage task document previous_modified native_error_bits temp_reserved serialization_called publication_complete').split()]+[(n,I) for n in ('result native_last_status serializer_status recovery_status publication_status lease_status release_status pause_status resume_status terminal_preemption_before').split()]+[('terminal_irq_masks',U),('paths',Paths),('logger',Logger),('lease',Lease),('sync',Sync),('files',Files)]

TASK,DOC,NAME,DOCS,CWD,ERRNO,STACK,STOP=0x114aefbc,0x18000200,0x18000300,0x18000500,0x18000700,0x114af2e0,0x1800f000,0x20000000
OLD=b'*TIMLP0900-original-document';NEW=b'*TIMLP0900-new-serialized-document'
TARGET='/documents/probe.tns';TEMP=TARGET+'.pn34tmp.tns';JOURNAL='/documents/.pn34-save.intent';BACKUP=TARGET+'.pn34bak.tns'

def require(ok,message):
    if not ok:raise AssertionError(message)

def exercise(manifest,case,initial=None):
    import unicorn as uc
    import unicorn.arm_const as ar
    m,blob,symbols=load_module(manifest);elf=ELFFile(io.BytesIO(Path(m['elf']['path']).read_bytes()))
    record=next(x for x in elf.get_section_by_name('.symtab').iter_symbols() if x.name=='pnsp_cm24')
    require(record['st_size']==C.sizeof(Receipt)==2140,'fixture receipt must match linked native ABI')
    u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    u.mem_map(0x10000000,0x2000000);u.mem_map(0x18000000,0x10000);u.mem_map(STOP,4096);u.mem_write(START,blob)
    rx=[(x['address'],x['address']+x['bytes']) for x in m['loads'] if x['flags']==5]
    rp=symbols['pnsp_cm24'];events=[];calls=[];terminal=False;invalid=[];ticks=0
    narrow=m.get('staging_strategy')=='serialize-without-drive-serial-lease-v1'
    retained='pnft_cm24' in symbols
    retry=m.get('retry_cleanup_strategy')=='checked-native-early-allocator-failure-cleanup-v1'
    retry_case=case.startswith('retry-')
    eligible_names=('retry-archive-oom','retry-xml-object-oom','retry-xml-buffer-oom','retry-page-object-oom','retry-new-file-oom')
    first_cleanup_retry=case in eligible_names
    state=dict(paused=False,leased=False,preemption=10,syncs=0,fdnext=3,ino=50,serializers=0,bookkeeping=0,pauses=0,leases=0)
    files={} if case in ('new-file','retry-new-file-oom') else {TARGET:dict(data=OLD,ino=1,mtime=1)}
    if case=='save-as':files={'/documents/source.tns':dict(data=OLD,ino=1,mtime=1)}
    if initial is not None:files=copy.deepcopy(initial)
    if case=='temp-collision':files[TEMP]=dict(data=b'foreign temporary',ino=2,mtime=1)
    if case=='foreign-backup':files[BACKUP]=dict(data=b'foreign backup',ino=2,mtime=1)
    if case=='corrupt-intent' and initial is None:files[JOURNAL]=dict(data=b'corrupt',ino=2,mtime=1)
    original=copy.deepcopy(files);fds={}
    def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
    def cstr(a):return bytes(u.mem_read(a,256)).split(b'\0')[0].decode()
    def error(number):put(ERRNO,number);return -1
    def ret(value):u.reg_write(ar.UC_ARM_REG_R0,value&0xffffffff);u.reg_write(ar.UC_ARM_REG_PC,u.reg_read(ar.UC_ARM_REG_LR))
    def receipt():return Receipt.from_buffer_copy(bytes(u.mem_read(rp,C.sizeof(Receipt))))
    def file_call(name):
        if narrow and not state['leased']:
            require(receipt().stage==4 and not state['paused'] and state['preemption']==10 and
                    name in ('serialize','stat','open','read','close'),name+' outside bounded serialization/read-only phase')
        else:require(state['leased'] and state['paused'],name+' outside protocol lease/pause')
        require(receipt().stage!=255,name+' after terminal');calls.append(name)
    put(DOC+16,5);u.mem_write(NAME,b'probe.tns\0');u.mem_write(DOCS,b'/documents/\0');u.mem_write(CWD,b'/documents/\0')
    if case=='outside-Documents':u.mem_write(CWD,b'/phoenix/syst/\0')
    if case=='reserved-temporary-target':u.mem_write(NAME,b'probe.pn34tmp.tns\0')
    if case=='reserved-backup-target':u.mem_write(NAME,b'/documents/probe.pn34bak.tns\0')
    if case=='reserved-journal-target':u.mem_write(NAME,b'.pn34-save.intent\0')
    if case=='overlong-native-temporary':u.mem_write(NAME,b'x'*231+b'\0')
    hooks={0x10429b58:'task',0x100219c0:'documents',0x10492718:'getcwd',0x104952e4:'drive',0x1048e0e0:'errno',
        0x104945f0:'stat',0x10492c18:'open',0x10493df0:'read',0x10494b54:'write',0x10491ca8:'close',
        0x1049420c:'rename',0x104948cc:'unlink',0x1005b668:'bookkeeping',0x103a84a0:'preemption',
        STOP+0x100:'serializer_error_return'}
    for sym,label in [('pnlog_cm24_pause','pause'),('pnlog_cm24_resume','resume'),('pnfs_cm24_sync','sync'),
        ('pnns_cm24_acquire','lease'),('pnns_cm24_release','release'),('pn34_original_save','serialize')]:hooks[symbols[sym]]=label
    if retained:
        for sym,label in [('pnft_cm24_arm','temp-arm'),('pnft_cm24_bind','temp-bind'),
                          ('pnft_cm24_drop_descriptor','temp-drop'),('pnft_cm24_disarm','temp-disarm')]:
            hooks[symbols[sym]]=label
        ftp=symbols['pnft_cm24']
    terminal_pc=symbols['pnsp_cm24_terminal'];terminal_visits=0
    def code(cpu,pc,size,unused):
        nonlocal terminal,ticks,terminal_visits
        ticks+=1
        if receipt().stage==255:
            terminal_visits+=1
            if terminal_visits>24:terminal=True;cpu.emu_stop();return
        if pc not in hooks:
            require(any(a<=pc<pc+size<=b for a,b in rx),'unexpected non-component instruction '+hex(pc));return
        label=hooks[pc];r=[cpu.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i))) for i in range(4)]
        require(cpu.reg_read(ar.UC_ARM_REG_SP)%8==0,'native service ABI stack alignment')
        events.append(dict(service=label,args=[hex(x) for x in r]));value=0
        if label=='task':value=TASK
        elif label=='documents':value=DOCS
        elif label=='drive':value=0
        elif label=='errno':value=ERRNO
        elif label=='getcwd':
            data=cstr(CWD).encode()+b'\0';require(len(data)<=r[1],'cwd buffer');u.mem_write(r[0],data);value=r[0]
        elif label=='preemption':value=state['preemption'];state['preemption']=r[0]
        elif label=='pause':
            state['pauses']+=1
            if narrow and state['pauses']==2:
                if case=='foreign-old-between-leases':files[TARGET]['data']=b'foreign update'
                if case=='foreign-temp-after-observation':files[TEMP]['data']=b'foreign replacement'
                if case=='temp-missing-before-publication':del files[TEMP]
                if case=='retry-cleanup-target-changed':files[TARGET]['data']=b'foreign update'
            put(r[0]+4,TASK);put(r[0],1 if case=='pause-error' else 2)
            state['paused']=True;value=-5604 if case=='pause-error' else 0
        elif label=='lease':
            state['leases']+=1
            if case=='lease-busy' or case in ('second-lease-busy','retry-cleanup-lease-busy') and state['leases']==2:value=-5704
            else:put(r[0],1);put(r[0]+4,TASK);state['leased']=True;state['preemption']=8
        elif label=='release':
            allowed=({state['reservation']} if retained and word(ftp) and word(ftp+4)==2 else set())
            require(state['leased'] and set(fds)==allowed,'release with leaked fixture fd')
            if case=='release-error' or case=='retry-cleanup-release-error' and state['leases']==2:value=-5706
            else:put(r[0],0);state['leased']=False;state['preemption']=10
        elif label=='resume':
            require(not state['leased'],'logger resumed while lease held')
            if case=='resume-error' or case=='retry-cleanup-resume-error' and state['pauses']==2:put(r[0],3);value=-5606
            else:put(r[0],4);state['paused']=False
        elif label=='serialize':
            file_call(label);state['serializers']+=1;path=cstr(r[1]);require(path==TEMP and path in files,'serializer must use reserved temp')
            if narrow:require(not state['leased'] and not state['paused'],'renderer serialized inside namespace lease')
            files[path]['data']=b'partial serialization' if case in ('serializer-error','serializer-io-error') else NEW
            files[path]['mtime']+=1;put(DOC+16,0);value=0 if case=='serializer-error' else 1
            if case=='serializer-io-error':
                state['serializer_return']=cpu.reg_read(ar.UC_ARM_REG_LR)
                cpu.reg_write(ar.UC_ARM_REG_R0,8);cpu.reg_write(ar.UC_ARM_REG_R1,0xffffffff)
                cpu.reg_write(ar.UC_ARM_REG_LR,STOP+0x100);cpu.reg_write(ar.UC_ARM_REG_PC,symbols['pn34_save_note_error']);return
            if retry_case and state['serializers']==1:
                # Explicit failed-serializer contract fixture. Its allocation,
                # FILE and constructor returns are not native OOM evidence.
                source={'retry-xml-object-oom':2,'retry-xml-buffer-oom':4,'retry-page-object-oom':8,
                        'retry-file-open':1024,'retry-init-error':16,'retry-mixed-sources':3,
                        'retry-unknown-failure':0}.get(case,1)
                if case in ('retry-missing-close','retry-flush-error','retry-close-error'):source=2
                opened=source not in (1,1024)
                t=[receipt().attempt,source,1,int(opened),0x11908000 if opened or source==1024 else 0,
                   0x11909000 if opened else 0,1,int(opened),0,0,0,0,
                   int(opened),int(opened),int(opened or source==1024),int(opened),0,0,0,0,0]
                if case=='retry-missing-close':t[13]=0
                if case=='retry-flush-error':t[9]=0xffffffff
                if case=='retry-close-error':t[11]=0xffffffff
                u.mem_write(symbols['pnsp_serializer'],struct.pack('<21I',*t))
                files[path]['data']=b'' if source==1 else b'partial serialization';value=0
                if case=='retry-cwd-changed':u.mem_write(CWD,b'/documents/changed\0')
        elif label=='temp-arm':
            require(state['leased'] and not word(ftp) and cstr(r[1])==TEMP,'temp arm scope')
            for off,v in ((0,1),(4,1),(8,TASK),(28,0xffffffff),(32,0)):put(ftp+off,v)
        elif label=='temp-bind':
            require(state['leased'] and r[1] in fds and fds[r[1]]['flags']==0x32,'temp bind created fd')
            state['reservation']=r[1];put(ftp+28,r[1]);put(ftp+4,2)
        elif label=='temp-drop':
            require(state['leased'] and word(ftp+4)==2 and state['reservation'] in fds,'temp drop ownership')
            if case=='retry-cleanup-close-error':value=-5904
            else:
                del fds[state['reservation']];put(ftp+28,0xffffffff);put(ftp+4,4)
        elif label=='temp-disarm':
            require(state['leased'] and word(ftp+4) in (1,4),'temp disarm phase')
            put(ftp,0);put(ftp+4,5)
        elif label=='serializer_error_return':cpu.reg_write(ar.UC_ARM_REG_LR,state['serializer_return']);value=0
        elif label=='bookkeeping':
            require(receipt().publication_complete==1 and not state['leased'] and not state['paused'],'early MRU update')
            require(cstr(r[0])=='probe.tns','MRU request spelling changed');state['bookkeeping']+=1
        elif label=='sync':
            file_call(label);state['syncs']+=1
            value=-5507 if case=='sync-second-error' and state['syncs']==2 or case=='retry-cleanup-sync-error' else 0
        elif label=='stat':
            file_call(label);path=cstr(r[0])
            if case=='stat-error' and path==JOURNAL or case=='retry-cleanup-absence-error' and path==TEMP and receipt().stage==8:value=error(13)
            elif path not in files:value=error(2)
            else:
                f=files[path];mode=0x4000 if case=='target-is-directory' and path==TARGET else 0x8000|0o600
                data=struct.pack('<H2xIIHHHHIIII',1,f['ino'],mode,1,0,0,0,len(f['data']),3,f['mtime'],1)
                u.mem_write(r[1],data)
        elif label=='open':
            file_call(label);path=cstr(r[0]);flags=r[1]
            if flags==0x32 and path in files:value=error(17)
            elif case=='temp-open-error' and path==TEMP:value=error(5)
            elif flags==1 and path not in files:value=error(2)
            else:
                require(flags in (1,0x32),'unsupported native flags')
                if narrow and not state['leased']:require(flags==1,'mutation outside namespace lease')
                if flags==0x32:state['ino']+=1;files[path]=dict(data=b'',ino=state['ino'],mtime=1)
                value=state['fdnext'];state['fdnext']+=1;fds[value]=dict(path=path,offset=0,flags=flags)
        elif label=='read':
            file_call(label);f=fds[r[0]]
            if case=='read-error' and f['path']==TEMP:value=error(5)
            else:
                data=files[f['path']]['data'][f['offset']:f['offset']+r[2]]
                if case=='short-read' and f['path']==TEMP and data:data=data[:-1]
                if data:u.mem_write(r[1],data)
                f['offset']+=len(data);value=len(data)
        elif label=='write':
            file_call(label);f=fds[r[0]];require(f['flags']==0x32 and f['path']==JOURNAL,'only exclusive intent writes are expected')
            data=bytes(u.mem_read(r[1],r[2]));require(len(data)==348,'intent size')
            require(data[56:88]==hashlib.sha256(files[TEMP]['data']).digest(),'ARM intent new SHA256 differs from hashlib')
            old=files.get(TARGET)
            require(data[24:56]==(hashlib.sha256(old['data']).digest() if old else bytes(32)),'ARM intent old SHA256 differs from hashlib')
            require(int.from_bytes(data[344:348],'little')==zlib.crc32(data[:344]),'ARM intent CRC differs from zlib')
            if case=='short-intent':data=data[:173]
            files[f['path']]['data']=data;files[f['path']]['mtime']+=1;value=len(data)
        elif label=='close':
            file_call(label);f=fds.pop(r[0]);bad=f['path']==TEMP and (case=='close-error' or (case=='fingerprint-close-error' and f['flags']==1))
            value=error(5) if bad else 0
        elif label=='rename':
            file_call(label);old,new=cstr(r[0]),cstr(r[1]);require(old in files,'rename source absent')
            if new in files:value=error(17)
            elif case=='rename-before-error' and old==TARGET:value=error(5)
            else:
                files[new]=files.pop(old)
                if case=='rename-after-error' and old==TARGET:value=error(5)
        elif label=='unlink':
            file_call(label);path=cstr(r[0]);require(path!=TARGET,'publication attempted target unlink')
            require(path in files,'unlink missing fixture')
            if case!='retry-cleanup-unlink-error-before':del files[path]
            if case in ('retry-cleanup-unlink-error-before','retry-cleanup-unlink-error-after'):value=error(5)
        else:raise AssertionError(label)
        ret(value)
    u.hook_add(uc.UC_HOOK_CODE,code)
    def run():
        for i in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,STACK);u.reg_write(ar.UC_ARM_REG_LR,STOP)
        u.reg_write(ar.UC_ARM_REG_R0,DOC);u.reg_write(ar.UC_ARM_REG_R1,NAME)
        u.emu_start(symbols['pn34_save_guard'],STOP,count=1000000,timeout=3000000)
        returned=u.reg_read(ar.UC_ARM_REG_PC)==STOP
        if returned:require(u.reg_read(ar.UC_ARM_REG_SP)==STACK and all(u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0xabc00000+i for i in range(4,12)),'coordinator ABI return')
        else:require(terminal,'coordinator did not return or reach named terminal')
        return returned,u.reg_read(ar.UC_ARM_REG_R0)
    returned,value=run();r=receipt();success=case in ('new-file','overwrite','save-as','healthy-recovery')
    require((returned and value==1)==success,'success result mismatch: '+case)
    require(word(DOC+16)==(0 if success else 5),'dirty state mismatch')
    if success:
        require(files[TARGET]['data']==NEW and TEMP not in files and JOURNAL not in files and BACKUP not in files,'published state')
        require(not fds and not state['leased'] and not state['paused'] and state['preemption']==10 and state['bookkeeping']==1,'success resource restoration')
        if narrow:require(state['pauses']==state['leases']==2,'short lease phases missing')
        if case=='save-as':require(files['/documents/source.tns']['data']==OLD,'Save As changed original')
    elif terminal:require(r.faulted==1 and r.stage==255 and state['preemption']==8 and state['bookkeeping']==0,'terminal containment')
    else:
        require(not fds and not state['leased'] and not state['paused'],'returned failure resource restoration')
        if r.faulted:
            count=len(events);require(run()==(True,0) and len(events)==count,'sticky write failure retried native services')
    retry_result=None
    collision_result=None
    if case=='temp-collision':
        require(returned and value==0 and not r.faulted and not r.busy and not r.temp_reserved and
                r.result==-5807 and files==original and not state['serializers'],
                'known exclusive-name collision must preserve both files and permit a different Save As')
        first_attempt=r.attempt
        require(run()==(True,0),'repeated Save into the pending name must still refuse publication')
        final=receipt()
        require(final.attempt==first_attempt+1 and not final.faulted and files==original and
                not fds and not state['leased'] and not state['paused'] and word(DOC+16)==5 and
                not state['serializers'] and not state['bookkeeping'],
                'collision retry changed content, retained ownership or cleared dirty state')
        collision_result=dict(preserved_original_and_temporary=True,second_same_name_refused=True,
                              sticky_failure=False,different_name_GUI_SaveAs_not_inferred=True)
    if case.startswith('reserved-') or case=='overlong-native-temporary':
        require(returned and value==0 and r.result==-5801 and not r.faulted and not r.busy,
                'reserved target must return an ordinary path error')
        require(not calls and not state['pauses'] and not state['leases'] and files==original,
                'reserved target touched file state or acquired publication ownership')
    if retry_case:
        if case=='retry-cleanup-target-changed':require(files[TARGET]['data']==b'foreign update','foreign content changed by cleanup')
        elif TARGET in original:require(files[TARGET]['data']==OLD,'failed cleanup changed original target')
        else:require(TARGET not in files,'failed new-file attempt published a target')
        if first_cleanup_retry:
            require(returned and value==0 and r.stage==9 and not r.busy and not r.faulted and r.result==-5808,
                    'eligible failure did not return retryable ordinary failure')
            first_telemetry=list(struct.unpack('<21I',u.mem_read(symbols['pnsp_serializer'],84)))
            require(first_telemetry[18:]==[1,1,0] and TEMP not in files and not fds and not word(ftp),
                    'retry granted before checked cleanup')
            first_events=len(events);first_receipt=r;first_dirty=word(DOC+16)
            require(run()==(True,1),'cleaned ordinary failure cannot retry successfully')
            final=receipt();require(final.attempt==first_receipt.attempt+1 and final.stage==7 and
                not final.faulted and files[TARGET]['data']==NEW and not fds and not state['leased'] and
                not state['paused'] and word(DOC+16)==0,'second attempt resource or document state')
            retry_result=dict(first_serializer_telemetry=first_telemetry,second_result=1,
                second_attempt=final.attempt,second_stage=final.stage,first_attempt_service_calls=first_events,
                first_failure_dirty_value=first_dirty,first_failure_stage=first_receipt.stage,
                returned_receipt_is_first_failure=True,final_file_state_is_successful_second_attempt=True,
                original_preserved_until_retry=True,partial_temp_removed_before_retry=True)
        else:require(terminal,'uncertain serializer/cleanup result did not fail closed')
    if case in ('serializer-error','serializer-io-error','temp-collision','corrupt-intent','temp-open-error','close-error','fingerprint-close-error','short-intent','read-error','short-read','stat-error','target-is-directory','foreign-backup','rename-before-error'):
        require(files[TARGET]['data']==OLD,'old target changed before checked publication')
    if case=='foreign-old-between-leases':require(files[TARGET]['data']==b'foreign update','foreign target update overwritten')
    if case in ('foreign-temp-after-observation','temp-missing-before-publication','second-lease-busy'):
        require(files[TARGET]['data']==OLD,'target changed on staging conflict')
    return dict(case=case,returned=returned,result=int(value) if returned else None,terminal=terminal,
        receipt={n:getattr(r,n) for n,_ in Receipt._fields_ if n not in ('paths','logger','lease','sync','files')},
        initial_names=sorted(original),final_files={p:dict(bytes=len(f['data']),hex=f['data'].hex()) for p,f in files.items()},
        service_calls=events,source_API_stack_aligned=True,dirty_value=word(DOC+16),
        instructions=ticks,fixture_state=state,open_fixture_descriptors=len(fds),
        retained_descriptor_helpers_are_host_substitutes=retained,retry_validation=retry_result,
        collision_validation=collision_result),files

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--manifest',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();cases=[]
    names=('new-file','overwrite','save-as','outside-Documents',
           'reserved-temporary-target','reserved-backup-target','reserved-journal-target','overlong-native-temporary',
           'lease-busy','pause-error','temp-collision',
           'temp-open-error','close-error','fingerprint-close-error','serializer-error','serializer-io-error','read-error','short-read','stat-error','target-is-directory','short-intent','foreign-backup',
           'corrupt-intent','rename-before-error','rename-after-error','sync-second-error','release-error','resume-error')
    if load_module(a.manifest)[0].get('staging_strategy'):
        names+=('foreign-old-between-leases','foreign-temp-after-observation','temp-missing-before-publication','second-lease-busy')
    if load_module(a.manifest)[0].get('retry_cleanup_strategy'):
        names+=('retry-archive-oom','retry-xml-object-oom','retry-xml-buffer-oom','retry-page-object-oom','retry-new-file-oom',
                'retry-file-open','retry-init-error','retry-mixed-sources','retry-unknown-failure',
                'retry-missing-close','retry-flush-error','retry-close-error','retry-cwd-changed',
                'retry-cleanup-lease-busy','retry-cleanup-close-error','retry-cleanup-unlink-error-before',
                'retry-cleanup-unlink-error-after','retry-cleanup-sync-error','retry-cleanup-absence-error',
                'retry-cleanup-target-changed','retry-cleanup-release-error','retry-cleanup-resume-error')
    for name in names:
        row,files=exercise(a.manifest,name);cases.append(row)
        if name in ('rename-before-error','rename-after-error','sync-second-error'):
            recovered,_=exercise(a.manifest,'healthy-recovery',files);recovered['case']='fresh_healthy_recovery_after_'+name;cases.append(recovered)
        if name=='short-intent':
            rejected,_=exercise(a.manifest,'corrupt-intent',files);rejected['case']='fresh_healthy_rejects_torn_intent';cases.append(rejected)
    report=dict(schema='si34-save-publication-compiled-ARM-protocol-fixtures/1',passed=True,cases=cases,
        manifest=pin(a.manifest),tool=pin(__file__),actual_compiled_coordinator_file_adapter_SHA256_pnsv=True,
        OS_logger_lease_sync_and_serializer_are_explicit_host_substitutes=True,
        actual_native_filesystem_executed=False,ordinary_UI_save_tested=False,
        NAND_access=False,power_loss_qualified=False,whole_OS_namespace_qualification=False)
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=len(cases),actual_native_filesystem_executed=False)))

if __name__=='__main__':main()
