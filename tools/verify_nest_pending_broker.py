#!/usr/bin/env python3
"""Execute the exact resident pending-metadata broker and journal composition.

Original file calls and qualified physical barriers are explicit fixtures.
The compiled broker, lease checks, journal discovery, checksums, fresh adoption,
authorization scope, and cleanup order execute as actual ARM/Thumb code. This
does not simulate a UI confirmation, whole system, NAND, or power failure.
"""
import argparse,hashlib,io,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
import unicorn as uc
import unicorn.arm_const as ar
from verify_nest_resident_authorization import pin

STACK,STOP,SCRATCH=0x1800f000,0x19000000,0x18000000

def execute(build,name,direction,phase,gap=False,route=0):
    b=json.loads(build.read_text());assert pin(b['elf']['path'])==b['elf']
    e=ELFFile(io.BytesIO(Path(b['elf']['path']).read_bytes()));s=b['symbols']
    u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    u.mem_map(0x10000000,0x2000000);u.mem_map(SCRATCH,0x10000);u.mem_map(STOP,4096)
    for seg in e.iter_segments():
        if seg['p_type']=='PT_LOAD':u.mem_write(seg['p_vaddr'],seg.data())
    def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
    def text(a):return bytes(u.mem_read(a,256)).split(b'\0')[0].decode('utf-8')
    def ret(v):u.reg_write(ar.UC_ARM_REG_R0,v&0xffffffff);u.reg_write(ar.UC_ARM_REG_PC,u.reg_read(ar.UC_ARM_REG_LR))
    journal=s['pnr_nest_journal'];journal_bytes=word(s['pnr_nest_journal_bytes'])
    assert journal_bytes==(2488 if 'pnnj31_select_route'in s else 2452)
    assert word(s['pnr_nest_commit_protocol'])==3
    epoch=word(s['pnr_configuration']+20);api=SCRATCH;root=SCRATCH+256
    leaf=SCRATCH+544;digest=SCRATCH+832;stamp=SCRATCH+896;q=SCRATCH+4096
    native_root='A:\\documents\\nest\\';docs_root='A:\\documents\\'
    host=(docs_root if direction==2 and route else native_root)+'recover.tns'
    u.mem_write(root,native_root.encode()+b'\0');u.mem_write(leaf,b'recover.tns\0')
    content=hashlib.sha256(b'complete target validated by paired consumer').digest()
    u.mem_write(digest,content);u.mem_write(stamp,struct.pack('<4I',epoch,7,2,0))
    version=2 if 'pnr_ndless_resource_protocol' in s else 1
    u.mem_write(s['pnr_nest_authority'],struct.pack('<4I',0x414e4e50,version,epoch,528))
    u.mem_write(s['pnr_nest_authority']+16,native_root.encode()+b'\0')
    u.mem_write(s['pnr_nest_authority']+272,docs_root.encode()+b'\0')
    put(s['lifecycle'],1);put(s['pnr_stats']+4,1);put(s['pnr_stats']+8,1)
    put(s['pnr_format3']+b['format3_layout']['state_offset'],2)
    callbacks={k:STOP+0x100+i*0x10 for i,k in enumerate(('open','read','write','seek','flush','close','rename','mkdir','first','end','attributes','capacity','commit','unlink','transaction'))}
    for i,k in enumerate(callbacks):put(api+4*i,0 if k in ('capacity','commit','transaction')else callbacks[k])
    protected={'UNRELATED':b'user bytes','GUEST_TARGET':b'complete target'}
    files=dict(protected);attributes={}
    if direction==2:files[host]=b'published';attributes[host]=0
    protected=dict(files);fds={};serial=[100];testing=[False];events=[];barriers=[0]
    def event(kind,**extra):
        if testing[0]:events.append(dict(kind=kind,active=word(journal+28),scope=word(s['nest_authorization_commit']),**extra))
    def hook(cpu,pc,size,unused):
        r=[cpu.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))for i in range(4)]
        if pc==(s['pnns_cm31_api']&~1):ret(api);return
        if pc==(s['nest_commit']&~1):
            event('qualified_writer_commit_fixture',fd=r[0])
            if testing[0]:assert word(s['nest_authorization_commit'])==1 or word(journal+28)==1
            ret(-6102 if testing[0]and name=='commit_error'else 0);return
        if pc==(s['nest_journal_finish_barrier']&~1):
            barriers[0]+=1;event('qualified_volume_barrier_fixture',index=barriers[0]);ret(-6102 if name=='barrier_error'else 0);return
        action=next((k for k,v in callbacks.items()if pc==v),None)
        if not action:return
        if action=='attributes':
            p=text(r[1]);event('attributes',path=p)
            if testing[0]and p==host and name=='native_io':ret(-1);return
            if testing[0]and p==host and name=='lease_lost':put(s['pnr_stats']+8,0)
            u.mem_write(r[0],bytes([attributes.get(p,0)]));ret(0 if p in files else -3024);return
        if action=='open':
            p=text(r[1]);writer=r[2]==0x502
            if writer:
                if p in files:ret(-3025);return
                files[p]=b''
            elif p not in files:ret(-3024);return
            serial[0]+=1;fds[serial[0]]=[p,0,writer];event('open_writer'if writer else'open_reader',path=p);ret(serial[0]);return
        if action in ('read','write'):
            p,off,writer=fds[r[0]]
            if action=='write':
                assert writer;data=bytes(cpu.mem_read(r[1],r[2]));files[p]=data;fds[r[0]][1]+=len(data);event('write_record',path=p);ret(len(data));return
            data=files[p][off:off+r[2]]
            if data:cpu.mem_write(r[1],data)
            fds[r[0]][1]+=len(data);ret(len(data));return
        if action=='close':
            p,off,writer=fds[r[0]];event('close_writer'if writer else'close_reader',path=p)
            if testing[0]and writer and name=='close_error':ret(-1);return
            del fds[r[0]];ret(0);return
        if action=='unlink':
            p=text(r[0]);assert p not in protected and p.startswith('A:\\documents\\.pnnest-'),('source/target unlink',p)
            event('unlink_metadata',path=p);assert p in files;del files[p];ret(0);return
        raise AssertionError('Unexpected original API '+action)
    # Intercept only the explicitly declared API fixtures. Compiled broker,
    # SHA and journal instructions run unmodified between these boundaries.
    for pc in [*callbacks.values(),*(s[n]&~1 for n in ('pnns_cm31_api','nest_commit','nest_journal_finish_barrier'))]:
        u.hook_add(uc.UC_HOOK_CODE,hook,begin=pc,end=pc)
    def call(symbol,args=()):
        u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,STACK);u.reg_write(ar.UC_ARM_REG_LR,STOP)
        for i in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0x69000000+i)
        for i,v in enumerate(args):
            if i<4:u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),v)
            else:put(STACK+4*(i-4),v)
        u.emu_start(s[symbol],STOP,count=2000000,timeout=10000000)
        assert u.reg_read(ar.UC_ARM_REG_PC)==STOP and u.reg_read(ar.UC_ARM_REG_SP)==STACK
        assert all(u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0x69000000+i for i in range(4,12))
        return struct.unpack('<i',struct.pack('<I',u.reg_read(ar.UC_ARM_REG_R0)))[0]
    assert call('pnns_bind',(s['pnr_nest_destination'],api,root,epoch,s['nest_lease'],0))==0
    assert call('pnnj31_bind',(journal,api,root,s['pnr_configuration']+24,epoch,s['nest_lease'],s['nest_journal_commit'],s['nest_journal_finish_barrier'],0))==0
    if route:assert call('pnnj31_select_route',(journal,route,s['pnr_nest_authority']+272))==0
    assert call('pnnj31_begin',(journal,leaf,direction,1,8192,1,7,stamp))==0
    for n in range(2,phase+1):assert call('pnnj31_phase',(journal,n,digest))==0
    if gap:
        for p in list(files):
            if p.endswith(('-0.jrn','-1.jrn','-2.jrn')):del files[p]
    slot='3'if phase==4 else'0';path=next(p for p in files if p.endswith('-'+slot+'.jrn'))
    initial=dict(files);u.mem_write(journal,bytes(journal_bytes));testing[0]=True
    def request(op,sequence,name_bytes,d=b'',offset=direction):
        u.mem_write(q,bytes(1324));u.mem_write(q,struct.pack('<5I',op,sequence,offset,0,0));u.mem_write(q+20,name_bytes+b'\0');u.mem_write(q+276,d)
        return call('nest_inbound',(q,))
    if route:assert request(38,7,b'',offset=route)==0 and word(q+1316)==route
    if name=='initial_unmounted':put(s['pnr_stats']+4,0)
    if name=='source_present' and direction==1:files[host]=b'current new source'
    if name=='target_kind':attributes[host]=16
    if name=='corrupt_marker':files[path]=files[path][:-1]+bytes([files[path][-1]^1])
    inspect=request(36,8,path.rsplit('\\',1)[1].encode())
    finish=None
    if inspect==2:
        assert word(journal+28)==0 and word(q+1320)==0
        returned_name=bytes(u.mem_read(q+20,256)).split(b'\0')[0]
        returned_digest=bytes(u.mem_read(q+276,32))
        if name=='source_appeared':files[host]=b'new current source'
        if name=='wrong_name':returned_name=b'other.tns'
        if name=='wrong_digest':returned_digest=bytes(32)
        if name=='active_source':put(s['nest_source_hold'],1)
        if name=='wrong_epoch':put(journal+20,epoch+1)
        finish=request(37,8 if name=='stale_sequence'else 9,returned_name,returned_digest)
    good=name=='normal'
    if good:
        assert inspect==2 and finish==0 and word(q+1308)==5,(inspect,finish)
        assert not any('.pnnest-'in p for p in files)
        assert barriers[0]==2 and word(journal+28)==0 and word(s['nest_authorization_commit'])==0
    else:
        assert finish!=0 or inspect!=2,(name,inspect,finish)
        if name=='source_present':assert inspect==0 and finish is None
        if name=='barrier_error':assert path in files and barriers[0]==1
        else:assert not any(x['kind']=='unlink_metadata'for x in events),(name,events)
        assert all(files.get(p)==data for p,data in initial.items() if name!='corrupt_marker' or p!=path) or name=='barrier_error'
    assert all(files[p]==data for p,data in protected.items())
    assert word(q+1320)==0
    return dict(name=name,direction=direction,phase=phase,route=route,completed_gap=gap,passed=True,
        inspect_result=inspect,finish_result=finish,source_delete_allowed=0,
        protected_source_target_unchanged=True,events=events,
        original_files_and_qualified_commits_are_fixtures=True)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();assert not a.output.exists()
    cases=[]
    for direction in (1,2):
        for phase,gap in ((3,False),(4,False),(4,True)):cases.append(execute(a.build,'normal',direction,phase,gap))
    if json.loads(a.build.read_text()).get('nest_routes',{}).get('policy')==2:
        for route in(1,2):
            for phase,gap in((3,False),(4,False),(4,True)):
                cases.append(execute(a.build,'normal',2,phase,gap,route))
    for name in ('initial_unmounted','source_present','native_io','lease_lost','corrupt_marker','source_appeared','wrong_name','wrong_digest','active_source','wrong_epoch','stale_sequence','commit_error','close_error','barrier_error'):
        cases.append(execute(a.build,name,1,4,True))
    cases.append(execute(a.build,'target_kind',2,4,True))
    cases.append(execute(a.build,'early_phase',1,2))
    report=dict(schema='nest-pending-resident-broker-component/1',passed=True,build=pin(a.build),tool=pin(__file__),cases=cases,
        actual_compiled_broker_and_journal=True,native_media=False,whole_system=False,UI_consent_executed=False)
    a.output.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(dict(report=pin(a.output),cases=len(cases),passed=True)))
if __name__=='__main__':main()
