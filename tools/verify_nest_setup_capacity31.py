#!/usr/bin/env python3
"""Launcher-only queue capacity gate against a fresh original31 REL volume.

The compiled wrapper, attributes, capacity query and mkdir execute as ARM.
The POSIX-to-mount resolver/current-drive are explicitly scoped namespace
fixtures; the drive record/handle are from the real mounted synthetic REL.
No original input, existing media, resident capsule or runtime is modified.
"""
from pathlib import Path
import argparse
import io
import json
import struct
import subprocess
import sys
import zlib

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'host')]
from si2_stock31_service import OuterBackend,ServiceMachine,pin
import verify_si2_stock31_container as native
from elftools.elf.elffile import ELFFile

def signed(n):return n if n<0x80000000 else n-0x100000000

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','stock-service-elf','compiler','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    raw=a.raw.resolve(strict=True);assert pin(raw)['sha256']==native.RAW_SHA
    sources=[ROOT/'src/nest'/name for name in ('pn_nest_setup31.c','pn_nest_handoff.c','pn_nest_capacity.c')]
    sources += [ROOT/'src/launcher_v2/pn_nest_setup_capacity31.c',ROOT/'legacy/CM24/source/boot/compressed/memory.c']
    linker=ROOT/'tests/model/nest_setup31.ld';elf=out/'setup-capacity.elf'
    command=[str(a.compiler.resolve(strict=True)),'-std=c11','-mcpu=arm926ej-s','-marm','-Os',
        '-ffreestanding','-fno-builtin','-fno-stack-protector','-fstack-usage',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
        '-nostdlib','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
        '-Wl,-u,pnnest_setup_capacity31','-Wl,-T,'+str(linker),*map(str,sources),'-o',str(elf)]
    built=subprocess.run(command,text=True,capture_output=True,timeout=60)
    (out/'build.log').write_text(built.stdout+built.stderr);built.check_returncode()
    history=out/'history';where=history/'cm21-work/review/nand-physical-model-r1'
    where.mkdir(parents=True);(where/'cm31-snapshot107-main.bin').symlink_to(raw)
    backend=OuterBackend(out/'fresh.sqlite',create=True)
    m=ServiceMachine(history,a.stock_service_elf.resolve(strict=True),backend,out,format_new=True)
    e=ELFFile(io.BytesIO(elf.read_bytes()))
    symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
    for segment in e.iter_segments():
        if segment['p_type']=='PT_LOAD':
            m.u.mem_write(segment['p_vaddr'],segment.data()+bytes(segment['p_memsz']-segment['p_filesz']))
    m.mount()
    for path in ('A:\\documents','A:\\documents\\phoeNirvana','A:\\documents\\failure'):
        m.call(0x10396518,m.path(path),expected=0)
    drive=m.word(0x10b22ed0);handle=struct.unpack('<H',m.u.mem_read(drive+0x21c,2))[0]
    mount,table,replacement=0x1100c000,0x1100c100,0x1100c200
    m.u.mem_write(mount,bytes(32));m.put(mount,table)
    m.u.mem_write(mount+22,struct.pack('<H',handle));m.put(table+0x10,0x10395630);m.put(table+0x5c,0x10395410)
    m.u.mem_write(replacement,bytes(m.u.mem_read(mount,32)))
    control=dict(mode=None,queries=0,mkdirs=0,attrs=0,return_=0,pointers=[],geometry=[],resolved=mount)
    def observe(uc,pc,size,unused):
        if pc==0x1036a0e8:m.ret(0)
        elif pc==0x1036d4bc:m.ret(control['resolved'])
        elif pc==0x10396518:control['mkdirs']+=1
        elif pc==0x10396fa8:
            control['attrs']+=1
            if control['mode']=='existing-disappears' and control['attrs']==4:m.ret(-3024)
        elif pc==0x10395410:
            assert uc.reg_read(m.regs[0])==handle,'query did not use actual REL handle'
            control['queries']+=1
            control['return_']=uc.reg_read(m.ar.UC_ARM_REG_LR)
            control['pointers']=[uc.reg_read(x)for x in m.regs[1:]]+[m.word(uc.reg_read(m.ar.UC_ARM_REG_SP))]
            if control['mode']=='query-error':m.ret(-1)
        elif pc==control['return_']:
            p=control['pointers']
            geometry=[bytes(uc.mem_read(p[0],1))[0],struct.unpack('<H',uc.mem_read(p[1],2))[0],m.word(p[2]),m.word(p[3])]
            control['geometry'].append(dict(return_=signed(uc.reg_read(m.regs[0])),geometry=geometry))
            if control['mode']=='no-space':m.put(p[2],0)
            elif control['mode']=='bad-geometry':m.put(p[3],0)
            elif control['mode']=='replace-mount':control['resolved']=replacement
            elif control['mode']=='replace-table':m.put(table+0x5c,0)
            elif control['mode']=='change-drive':m.u.mem_write(mount+22,struct.pack('<H',handle+1))
            control['return_']=0
    for pc in (0x1036a0e8,0x1036d4bc,0x10396518,0x10396fa8,0x10395410):
        m.u.hook_add(m.un.UC_HOOK_CODE,observe,begin=pc,end=pc)
    m.u.hook_add(m.un.UC_HOOK_CODE,observe,begin=0x11e08000,end=0x11e10000)
    record=0x1100b000;rows=[]
    def run(name,queue,expected,*,mode=None,mkdirs=0,queries=0,corrupt=False):
        value=bytearray(544);struct.pack_into('<8I',value,0,0x524e4e50,1,544,0x700,0x102dc6b0,1,0,0)
        for at,text in ((32,queue),(288,'A:\\documents\\')):
            data=text.encode();value[at:at+len(data)]=data
        crc=zlib.crc32(value);struct.pack_into('<2I',value,24,crc,0x524e4e50^crc)
        if corrupt:value[24]^=1
        m.u.mem_write(record,bytes(value));m.put(table+0x5c,0x10395410)
        m.u.mem_write(mount+22,struct.pack('<H',handle))
        control.update(mode=mode,queries=0,mkdirs=0,attrs=0,return_=0,pointers=[],geometry=[],resolved=mount)
        if mode=='wrong-slot':m.put(table+0x5c,0)
        if mode=='wrong-handle':m.u.mem_write(mount+22,struct.pack('<H',handle+1))
        before=dict(backend.counts);rc=signed(m.call(symbols['pnnest_setup_capacity31'],record))
        delta={k:backend.counts[k]-before.get(k,0)for k in ('read','write','sync')}
        row=dict(case=name,return_=rc,mkdir_calls=control['mkdirs'],capacity_calls=control['queries'],
            capacity_receipts=control['geometry'],backend_delta=delta,boundary_injection=mode)
        rows.append(row);(out/'PARTIAL.json').write_text(json.dumps(rows,indent=2)+'\n')
        assert rc==expected and control['mkdirs']==mkdirs and control['queries']==queries,row
        if not mkdirs:assert delta['write']==delta['sync']==0,row
    queue='A:\\documents\\phoeNirvana\\nest\\'
    failure='A:\\documents\\failure\\nest\\'
    run('invalid-authority',queue,-6101,corrupt=True)
    run('outside-documents','A:\\outside\\nest\\',-6101)
    run('wrong-capacity-slot',queue,-6102,mode='wrong-slot')
    run('wrong-rel-handle',queue,-6102,mode='wrong-handle')
    run('no-space-zero-mkdir',failure,-6107,mode='no-space',queries=1)
    run('query-error-zero-mkdir',failure,-6102,mode='query-error',queries=1)
    run('bad-geometry-zero-mkdir',failure,-6105,mode='bad-geometry',queries=1)
    for mode in ('replace-mount','replace-table','change-drive'):
        run(mode+'-zero-mkdir',failure,-6102,mode=mode,queries=1)
    run('actual-capacity-new-queue',queue,0,mkdirs=1,queries=1)
    run('existing-queue-no-query-no-write',queue,0,mode='query-error')
    run('existing-disappears-never-creates',queue,-6102,mode='existing-disappears')
    m.create_stream('A:\\documents\\phoeNirvana\\nest\\KEEP.tns',4,[b'KEEP'])
    run('populated-queue-no-query-no-write',queue,0,mode='no-space')
    run('case-equivalent-no-query-no-write','A:\\DOCUMENTS\\PHOENIRVANA\\nest\\',0)
    m.call(0x10397130,m.path('A:\\documents\\phoeNirvana'),2,expected=0)
    run('existing-queue-hidden-parent-refused',queue,-6104)
    m.call(0x10397130,m.path('A:\\documents\\phoeNirvana'),0,expected=0)
    m.create_stream('A:\\documents\\failure\\nest',4,[b'KEEP'])
    run('file-conflict-no-query-no-write',failure,-6104)
    headers=[ROOT/'src/nest'/n for n in ('pn_nest_handoff.h','pn_nest_setup31.h','pn_nest_capacity.h','pn_nest.h')]
    headers.append(ROOT/'src/launcher_v2/pn_nest_setup_capacity31.h')
    report=dict(schema='phoe-nest-launcher-setup-capacity/1',passed=True,cases=rows,
        raw=pin(raw),stock_service=pin(a.stock_service_elf),component=pin(elf),command=command,
        source_files=[pin(p)for p in sources+headers+[linker,Path(__file__)]],
        namespace_resolver_is_explicit_fixture=True,actual_rel_handle=handle,
        actual_original_attributes_capacity_mkdir=True,native=m.finish(),backend=backend.finish(),
        original_instructions_patched=False,existing_input_media_modified=False,
        full_Launcher_executed=False,full_OS=False,hardware=False,lower_durability_qualified=False)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=len(rows),result=str(out/'RESULT.json'))))

if __name__=='__main__':main()
