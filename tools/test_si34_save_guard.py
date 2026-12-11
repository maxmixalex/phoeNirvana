#!/usr/bin/env python3
"""Run actual patched CM24 writer/guard ARM control flow with explicit API stubs.

This verifies ABI, error exits and owned cleanup. It does not qualify real
filesystem persistence, UI behavior, or actual compression implementations.
"""
import argparse
import json
from pathlib import Path
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import *
from si34_cm24_save_guard import apply_guard_patch, load_elf
from verify_si2_runtime_state import pin

REGS=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
CALLEE=(UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,
        UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11)
DOC,LIST,PAGE,ARCHIVE,FILE=0x11900000,0x11900100,0x11900200,0x11901000,0x11901100
XML,CONTENT=0x11904000,0x11904100
NAME='existing.tns';TEMP=NAME+'.pn34tmp.tns'


def exercise(image,symbols,case,publication=False):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.mem_map(0x10000000,32<<20);u.mem_write(0x10000000,image)
    u.mem_map(0x18000000,65536);u.mem_map(0x20000000,4096)
    stack,sentinel=0x1800f000,0x20000000
    files={NAME:b'PREVIOUS-VALID-DOCUMENT'} if case=='existing-target' else {}
    if case=='temp-collision':files[TEMP]=b'UNRELATED-EXISTING-FILE'
    if publication:files[TEMP]=b''
    before=dict(files);calls=[];owned=set();freed=[];state={'serializers':0,'ctx':0,'active_file':None}
    def put(address,value):u.mem_write(address,struct.pack('<I',value&0xffffffff))
    def word(address):return struct.unpack('<I',bytes(u.mem_read(address,4)))[0]
    def string(address):return bytes(u.mem_read(address,257)).split(b'\0')[0].decode('ascii')
    put(DOC+8,LIST);put(DOC+0x10,5);put(LIST+8,PAGE);put(PAGE+0x10,0)
    put(ARCHIVE,FILE);u.mem_write(ARCHIVE+0x30,b'\0');put(FILE+0xc,0)
    u.mem_write(0x18000100,NAME.encode()+b'\0')
    if publication:
        rp=symbols['pnsp_cm24'];tp=symbols['pnsp_serializer']
        put(rp,0x34565350);put(rp+4,1);put(rp+8,1);put(rp+16,4);put(rp+20,0x114aefbc)
        put(rp+0x24,1);put(rp+0x28,1);put(tp,1)
        u.mem_write(rp+0x45c,TEMP.encode()+b'\0')
    functions={0x10492c18,0x10491ca8,0x104948cc,0x1049420c,0x1005b668,
        0x1008f9e0,0x10041efc,0x10361c98,0x1019ea9c,0x101a0728,0x1005e22c,
        0x1019e51c,0x1019e964,0x103619e4,0x1032905c,0x1005bae8,
        0x1036b480,0x10265f2c,0x103677ac,0x1019e0f0,0x10265d1c,
        0x10424bf4,0x1005e894,0x1019e100,0x1005b8a8,0x10368b80,
        0x10265eb4,0x103676c8,0x1005aea4,0x10656e1c,0x1005bb54,
        0x10366efc,0x104240d8,0x10424170,0x1042403c,0x10361940}
    if publication:
        functions|={0x10429b58,0x103292e0,0x10020f50}
        functions.remove(0x10361940) # actual native archive destructor executes
        if 'pnft_cm24_archive_ready' in symbols:
            functions.add(symbols['pnft_cm24_archive_ready'])
    def hook(cpu,address,size,user):
        if address==sentinel:cpu.emu_stop();return
        if address==0x20000100:
            cpu.reg_write(UC_ARM_REG_PC,state['callback_return']);return
        if address not in functions:return
        assert cpu.reg_read(UC_ARM_REG_SP)%8==0, ('native-call stack',hex(address))
        r=[cpu.reg_read(reg) for reg in REGS];calls.append((address,r[:]))
        value=0
        if address==symbols.get('pnft_cm24_archive_ready'):
            assert publication and string(r[0])==TEMP
            value=1 # explicit retained-descriptor readiness fixture, not native ownership proof
        elif address==0x10429b58:value=0x114aefbc
        elif address==0x103292e0:
            assert publication and r[0]==0x34
            value=0 if case=='archive-allocation' else ARCHIVE
            if value:owned.add(value)
        elif address==0x10020f50:
            assert publication and string(r[0])==TEMP and string(r[1])==('r+b' if 'pnft_cm24' in symbols else 'wb')
            value=0 if case=='archive-file-open' else FILE
            if value:state['active_file']=TEMP
        elif address==0x10492c18:
            assert string(r[0])==TEMP and r[1]==0x32 and r[2]==0x180
            if TEMP in files:value=0xffffffff
            else:files[TEMP]=b'';value=7
        elif address==0x10491ca8:assert r[0]==7
        elif address==0x104948cc:
            assert string(r[0])==TEMP;files.pop(TEMP,None)
        elif address==0x1049420c:
            assert string(r[0])==TEMP and string(r[1])==NAME
            if NAME in files:value=0xffffffff
            else:files[NAME]=files.pop(TEMP)
        elif address==0x1005b668:assert string(r[0])==NAME
        elif address==0x1008f9e0:value=1
        elif address==0x10041efc:assert r[0]==DOC
        elif address==0x10361c98:
            assert string(r[0])==TEMP and string(r[1])=='wb'
            state['active_file']=TEMP;value=ARCHIVE
        elif address==0x1019ea9c:
            state['serializers']+=1
            failed=(case=='xml-object' and state['serializers']==1) or (case=='page-object' and state['serializers']==2)
            value=0 if failed else 0x11902000+0x100*state['serializers']
            if value:put(value,1165)
        elif address in (0x101a0728,0x1005e22c):pass
        elif address==0x1019e51c:
            value=0 if case=='xml-buffer' else XML
            if value:owned.add(value)
        elif address==0x1019e964:put(r[0],0)
        elif address==0x103619e4:
            value=0 if case=='xml-write' else r[2]
            if value:files[TEMP]+=b'XML'
        elif address==0x1032905c:
            if r[0]:assert r[0] in owned, ('double/unowned free',hex(r[0]),case);owned.remove(r[0]);freed.append(r[0])
        elif address==0x1005bae8:
            state['ctx']=r[0]
            for i,field in enumerate((0x1c,0x20,0x24,0x28,0x2c)):
                pointer=0xdead0000+i*4 if case=='buffers-init' else 0x11905000+i*0x100
                put(r[0]+field,pointer)
                if case!='buffers-init':owned.add(pointer)
            value=0 if case=='buffers-init' else 1
        elif address==0x1036b480:value=0xfffffffc if case=='deflate-init' else 0
        elif address==0x10265f2c:value=0xfffffffc if case=='crypto-init' else 0
        elif address==0x103677ac:value=0 if case=='member-init' else 1
        elif address==0x1019e0f0:
            assert r[1]==symbols['pn34_checked_content'];state['callback']=r[1];state['callback_context']=r[2]
        elif address==0x10265d1c:cpu.mem_write(r[1],bytes(40))
        elif address==0x10424bf4:
            assert r[3]==FILE
            value=r[2]-1 if case=='short-write' and r[2]==40 else r[2]
            files[TEMP]+=bytes(value*r[1])
        elif address==0x1005e894 and case=='callback-error':
            state['callback_return']=cpu.reg_read(UC_ARM_REG_LR)
            for reg,val in zip(REGS,(state['callback_context'],CONTENT,8,0)):cpu.reg_write(reg,val)
            cpu.reg_write(UC_ARM_REG_LR,0x20000100);cpu.reg_write(UC_ARM_REG_PC,state['callback']);return
        elif address==0x1019e100:put(r[2],8);value=CONTENT
        elif address==0x1005b8a8:
            if case=='content-final' or (case=='callback-error' and r[3]==0):
                # Model the observed original callback cleaning its resources
                # before returning failure. The actual patched cleanup later
                # executes and must not free these pointers a second time.
                for field in (0x1c,0x20,0x24,0x28,0x2c):
                    p=word(state['ctx']+field)
                    if p:assert p in owned;owned.remove(p);freed.append(p);put(state['ctx']+field,0)
                value=0xffffffff
        elif address in (0x10368b80,0x10265eb4,0x103676c8,0x1005aea4,0x1005bb54,0x10366efc,0x10361940):pass
        elif address==0x10656e1c:value=1
        elif address==0x104240d8:value=word(FILE+0xc)&0x200
        elif address==0x10424170:value=0xffffffff if case=='flush-error' else 0
        elif address==0x1042403c:value=0xffffffff if case=='close-error' else 0
        cpu.reg_write(UC_ARM_REG_R0,value)
        cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
    u.hook_add(UC_HOOK_CODE,hook)
    seeds=[0x55000000+i for i in range(8)]
    for reg,value in zip(CALLEE,seeds):u.reg_write(reg,value)
    u.reg_write(UC_ARM_REG_SP,stack);u.reg_write(UC_ARM_REG_LR,sentinel)
    u.reg_write(UC_ARM_REG_R0,DOC);u.reg_write(UC_ARM_REG_R1,rp+0x45c if publication else 0x18000100)
    u.emu_start(symbols['pn34_original_save'] if publication else 0x1005bbe0,sentinel,count=100000)
    assert u.reg_read(UC_ARM_REG_PC)==sentinel, ('did not return',case,hex(u.reg_read(UC_ARM_REG_PC)))
    assert u.reg_read(UC_ARM_REG_SP)==stack and [u.reg_read(r) for r in CALLEE]==seeds
    success=case=='new-file';assert u.reg_read(UC_ARM_REG_R0)==int(success)
    assert not owned, ('allocation leak in covered native context',case,owned)
    if publication:
        telemetry=list(struct.unpack('<21I',bytes(u.mem_read(tp,84))))
        failures={'archive-allocation':1,'archive-file-open':1024,'xml-object':2,'xml-buffer':4,
                  'xml-write':512,'page-object':8,'buffers-init':16,'deflate-init':32,
                  'crypto-init':64,'member-init':128,'content-final':256,'callback-error':256}
        assert telemetry[1]==failures.get(case,0),(case,'source',telemetry)
        assert telemetry[2]==1 and telemetry[6]==1,(case,'open provenance',telemetry)
        if case in ('archive-allocation','archive-file-open'):
            assert telemetry[3]==telemetry[7]==telemetry[12]==telemetry[13]==telemetry[15]==0
            assert telemetry[14]==int(case=='archive-file-open')
        else:
            assert all(telemetry[i]==1 for i in (3,7,12,13,14,15)),(case,'close counts',telemetry)
            assert telemetry[9]==(0xffffffff if case=='flush-error' else 0)
            assert telemetry[11]==(0xffffffff if case=='close-error' else 0)
        assert NAME not in files or files[NAME]==before[NAME], 'original target modified'
        assert TEMP in files,'failed or complete staging file disappeared'
        return dict(case=case,passed=True,result=int(success),telemetry_words=telemetry,
            native_dirty_before_coordinator_restore=word(DOC+16),owned_allocations_remaining=len(owned),
            actual_original_writer_and_archive_destructor_executed=True,
            native_API_calls_are_explicit_host_stubs=True,normal_UI_or_native_IO_proved=False,
            observed_native_API_stub_calls=len(calls),preserved_stack=True,preserved_r4_r11=True)
    assert word(DOC+0x10)==(0 if success else 5), ('modified state lost',case)
    if case=='existing-target':
        assert files[NAME]==before[NAME] and TEMP in files
        count=len(calls);serializers=state['serializers']
        u.reg_write(UC_ARM_REG_R0,DOC);u.reg_write(UC_ARM_REG_R1,0x18000100)
        u.reg_write(UC_ARM_REG_SP,stack);u.reg_write(UC_ARM_REG_LR,sentinel)
        u.emu_start(0x1005bbe0,sentinel,count=100000)
        assert len(calls)==count+1 and state['serializers']==serializers and u.reg_read(UC_ARM_REG_R0)==0
    elif case=='temp-collision':assert files==before
    elif success:assert NAME in files and TEMP not in files
    else:assert files==before
    return dict(case=case,passed=True,result=int(success),preserved_r4_r11=True,preserved_stack=True,
        native_call_stack_aligned=True,owned_context_free_count=len(freed),
        target_unlink_calls=0,temporary_names=[x for x in files if x==TEMP],
        observed_native_API_stub_calls=len(calls))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('manifest','runtime','raw','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();runtime=json.loads(a.runtime.read_text());m=json.loads(a.manifest.read_text())
    original=a.raw.read_bytes();image=bytearray(Path(runtime['model_image']['path']).read_bytes())
    apply_guard_patch(image,original,a.manifest,runtime['symbols']['__pnsi_end'])
    _,symbols,_=load_elf(Path(m['elf']['path']))
    cases=[exercise(bytes(image),symbols,c) for c in ('new-file','existing-target','temp-collision',
        'xml-object','xml-buffer','xml-write','page-object','buffers-init','deflate-init','crypto-init',
        'member-init','content-final','callback-error','short-write','flush-error','close-error')]
    r=dict(schema='si34-CM24-staged-save-native-ARM-control-flow-test/1',passed=True,cases=cases,
        actual_CM24_writer_and_cleanup_instructions_executed=True,
        native_filesystem_compression_and_serialization_APIs_are_explicit_host_stubs=True,
        full_model_or_UI_pass=False,actual_media_persistence_proven=False,
        original=pin(a.raw),runtime=pin(a.runtime),manifest=pin(a.manifest),test=pin(__file__))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:json.dump(r,f,indent=2);f.write('\n')
    print(json.dumps(dict(passed=True,cases=len(cases))))


if __name__=='__main__':main()
