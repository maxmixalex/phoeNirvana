#!/usr/bin/env python3
"""Execute the pinned resident's real authorization callback composition.

The original file API and the final qualified commit are explicit fixtures.
The resident transaction entry, adoption scope, journal core, immutable record
readback, commit callback, active-state transition and error propagation all
execute their compiled ARM/Thumb instructions. No whole-OS claim is made.
"""
import argparse,hashlib,io,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
import unicorn as uc
import unicorn.arm_const as ar

STACK,STOP,SCRATCH=0x1800f000,0x19000000,0x18000000
def pin(path):
    p=Path(path);return dict(path=str(p.resolve()),bytes=p.stat().st_size,
        sha256=hashlib.sha256(p.read_bytes()).hexdigest())

def execute(build,name,blocked):
    b=json.loads(build.read_text());elfpin=b['elf'];assert pin(elfpin['path'])==elfpin
    elf=ELFFile(io.BytesIO(Path(elfpin['path']).read_bytes()));s=b['symbols']
    u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    u.mem_map(0x10000000,0x2000000);u.mem_map(SCRATCH,0x10000);u.mem_map(STOP,4096)
    for seg in elf.iter_segments():
        if seg['p_type']=='PT_LOAD':u.mem_write(seg['p_vaddr'],seg.data())
    def put(p,v):u.mem_write(p,struct.pack('<I',v&0xffffffff))
    def word(p):return struct.unpack('<I',u.mem_read(p,4))[0]
    def cstr(p):return bytes(u.mem_read(p,256)).split(b'\0')[0].decode('ascii')
    def ret(cpu,v):
        cpu.reg_write(ar.UC_ARM_REG_R0,v&0xffffffff)
        cpu.reg_write(ar.UC_ARM_REG_PC,cpu.reg_read(ar.UC_ARM_REG_LR))
    journal=s['pnr_nest_journal'];journal_bytes=word(s['pnr_nest_journal_bytes'])
    assert journal_bytes==(2488 if 'pnnj31_select_route'in s else 2452 if 'pnnj31_inspect_completed'in s else 2448)
    # Versioned 32-bit pnnj31 layout, additionally checked against its pinned
    # compiled sizeof marker. The scope is a symbol, never a guessed offset.
    active=lambda:word(journal+28)
    scope=lambda:word(s['nest_authorization_commit'])if 'nest_authorization_commit'in s else 0
    epoch=word(s['pnr_configuration']+20);assert epoch
    put(s['lifecycle'],1);put(s['pnr_stats']+4,1);put(s['pnr_stats']+8,1)
    put(s['pnr_nest_destination']+24,91)
    api,root,uuid,leaf,digest,stamp=SCRATCH,SCRATCH+256,SCRATCH+544,SCRATCH+576,SCRATCH+864,SCRATCH+928
    u.mem_write(root,b'A:\\documents\\nest\\\0');u.mem_write(uuid,bytes(range(1,17)))
    u.mem_write(leaf,b'recover.tns\0');u.mem_write(digest,hashlib.sha256(b'complete current source').digest())
    u.mem_write(stamp,struct.pack('<4I',epoch,7,2,0))
    callbacks={k:STOP+0x100+i*0x10 for i,k in enumerate(('open','read','write','seek','flush','close','rename','mkdir','first','end','attributes','capacity','commit','unlink','transaction'))}
    for i,k in enumerate(callbacks):put(api+4*i,0 if k in ('capacity','commit','transaction')else callbacks[k])
    files={'SOURCE':b'unchanged current source','TARGET':b'unchanged complete target'}
    descriptors={};serial=[100];testing=[False];events=[];commit_active=[];writer_closed=[]
    def event(kind,**extra):
        if testing[0]:events.append(dict(kind=kind,active=active(),scope=scope(),**extra))
    def hook(cpu,pc,size,unused):
        r=[cpu.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))for i in range(4)]
        if pc==(s['nest_journal_commit']&~1):
            event('resident_commit_callback',descriptor=r[1])
            if testing[0]and name=='wrong_writer':cpu.reg_write(ar.UC_ARM_REG_R1,r[1]+1000)
        if pc==(s['pnnest_stock31_commit_file']&~1):event('resident_writer_guard',descriptor=r[0])
        if pc==(s['nest_commit']&~1):
            event('qualified_commit_fixture',descriptor=r[0]);commit_active.append(active())
            if testing[0]:assert active()==0 and scope()==1 and r[0]==word(journal+2424)
            ret(cpu,-6102 if testing[0]and name=='commit_error'else 0);return
        action=next((k for k,v in callbacks.items()if pc==v),None)
        if not action:return
        if action=='attributes':
            path=cstr(r[1]);u.mem_write(r[0],b'\0');ret(cpu,0 if path in files else -3024);return
        if action=='open':
            path=cstr(r[1]);writer=r[2]==0x502
            if writer:
                if path in files:ret(cpu,-3025);return
                files[path]=b''
            elif path not in files:ret(cpu,-3024);return
            serial[0]+=1;descriptors[serial[0]]=[path,0,writer]
            event('open_writer'if writer else'open_reader',path=path);ret(cpu,serial[0]);return
        if action in ('read','write'):
            path,offset,writer=descriptors[r[0]]
            if action=='write':
                assert writer;data=bytes(cpu.mem_read(r[1],r[2]));event('write_authorization',bytes=r[2])
                if testing[0]and name=='write_error':data=data[:-1]
                files[path]=data;descriptors[r[0]][1]+=len(data);ret(cpu,len(data));return
            data=files[path][offset:offset+r[2]]
            if testing[0]and name=='readback_error'and r[2]==544:data=data[:-1]
            if data:cpu.mem_write(r[1],data)
            descriptors[r[0]][1]+=len(data);event('read_authorization',bytes=len(data));ret(cpu,len(data));return
        if action=='close':
            path,offset,writer=descriptors[r[0]];event('close_writer'if writer else'close_reader')
            if testing[0]and writer:writer_closed.append(active())
            if testing[0]and writer and name=='close_error':ret(cpu,-1);return
            del descriptors[r[0]];ret(cpu,0);return
        if action=='unlink':raise AssertionError('Authorization attempted source/journal deletion')
        raise AssertionError('Unexpected fixture operation '+action)
    u.hook_add(uc.UC_HOOK_CODE,hook)
    def call(symbol,args=()):
        address=s[symbol]if isinstance(symbol,str)else symbol
        u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,STACK);u.reg_write(ar.UC_ARM_REG_LR,STOP)
        for i in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0x69000000+i)
        for i,v in enumerate(args):
            if i<4:u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),v)
            else:put(STACK+4*(i-4),v)
        u.emu_start(address,STOP,count=500000,timeout=5000000)
        assert u.reg_read(ar.UC_ARM_REG_PC)==STOP and u.reg_read(ar.UC_ARM_REG_SP)==STACK
        assert all(u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0x69000000+i for i in range(4,12))
        return struct.unpack('<i',struct.pack('<I',u.reg_read(ar.UC_ARM_REG_R0)))[0]
    def bind():
        return call('pnnj31_bind',(journal,api,root,uuid,epoch,s['nest_lease'],s['nest_journal_commit'],callbacks['flush'],0))
    assert bind()==0
    assert call('pnnj31_begin',(journal,leaf,1,1,8192,1,7,stamp))==0
    assert call('pnnj31_phase',(journal,2,digest))==0
    assert call('pnnj31_phase',(journal,3,digest))==0
    initial=dict(files);u.mem_write(journal,bytes(journal_bytes));assert bind()==0
    assert call('pnnj31_begin',(journal,leaf,1,1,8192,1,0,stamp))==2 and not active()
    testing[0]=True;commit_active.clear()
    if name=='wrong_epoch':put(journal+20,epoch+1)
    if name=='unmounted':put(s['pnr_stats']+4,0)
    if name=='reentrant':put(s['nest_authorization_commit'],1)
    if name=='outside_scope':
        put(journal+2424,99);result=call('pnnest_stock31_commit_file',(99,))
    else:result=call('pnnest_stock31_transaction',(8,leaf,1,8192,1,digest))
    expected=-6103 if name in ('outside_scope','wrong_writer','unmounted','reentrant')or blocked else -6101 if name=='wrong_epoch'else -6105 if name=='readback_error'else -6102 if name in ('write_error','commit_error','close_error')else 0
    assert result==expected,(name,result,expected,events)
    assert scope()==int(name=='reentrant') and active()==int(result==0)
    assert all(files[k]==v for k,v in initial.items()),'Changed source, target or old immutable chain'
    assert all(v==0 for v in commit_active+writer_closed)
    if result==0:
        kinds=[e['kind']for e in events]
        assert kinds.index('resident_commit_callback')<kinds.index('resident_writer_guard')<kinds.index('qualified_commit_fixture')<kinds.index('close_writer')
    if name in ('outside_scope','unmounted','reentrant','wrong_epoch'):assert not any(e['kind']=='open_writer'for e in events)
    return dict(name=name,passed=True,result=result,active_after=active(),scope_after=scope(),events=events,
        source_target_and_prior_chain_unchanged=True,active_during_commit_and_close=commit_active+writer_closed)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);p.add_argument('--expect-blocked',action='store_true')
    a=p.parse_args();assert not a.output.exists()
    names=('blocked_old_callback',)if a.expect_blocked else('normal','write_error','readback_error','commit_error','close_error','wrong_writer','outside_scope','wrong_epoch','unmounted','reentrant')
    rows=[execute(a.build,name,a.expect_blocked)for name in names]
    report=dict(schema='nest-resident-authorization-callback/1',passed=True,build=pin(a.build),tool=pin(__file__),
        cases=rows,regression_reproduced=a.expect_blocked,exact_compiled_resident_callbacks=True,
        actual_compiled_journal_core=True,original_storage_and_qualified_commit_are_explicit_fixtures=True,
        native_media=False,whole_system=False)
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),cases=len(rows),passed=True)))
if __name__=='__main__':main()
