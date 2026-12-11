#!/usr/bin/env python3
"""Verify launcher-only stock31 queue setup in a new synthetic REL volume.

Requires exact privately supplied stock31 firmware and original project service
ELF. Executes the new ARM setup function and real original attributes/mkdir.
Failure cases explicitly replace only a failing lower call's return boundary.
No existing user media, physical controller, complete Launcher or guest run.
"""
from pathlib import Path
import argparse
import hashlib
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

def signed(value):return value if value<0x80000000 else value-0x100000000

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','stock-service-elf','compiler','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    raw=a.raw.resolve(strict=True);assert pin(raw)['sha256']==native.RAW_SHA
    sources=[ROOT/'src/nest'/name for name in ('pn_nest_setup31.c','pn_nest_handoff.c')]
    sources.append(ROOT/'legacy/CM24/source/boot/compressed/memory.c')
    linker=ROOT/'tests/model/nest_setup31.ld';elf=out/'setup.elf'
    command=[str(a.compiler.resolve(strict=True)),'-std=c11','-mcpu=arm926ej-s','-marm','-Os',
        '-ffreestanding','-fno-builtin','-fno-stack-protector','-fstack-usage',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
        '-nostdlib','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
        '-Wl,-T,'+str(linker),*map(str,sources),'-o',str(elf)]
    result=subprocess.run(command,text=True,capture_output=True,timeout=60)
    (out/'build.log').write_text(result.stdout+result.stderr);result.check_returncode()
    history=out/'history';where=history/'cm21-work/review/nand-physical-model-r1'
    where.mkdir(parents=True);(where/'cm31-snapshot107-main.bin').symlink_to(raw)
    backend=OuterBackend(out/'fresh.sqlite',create=True)
    m=ServiceMachine(history,a.stock_service_elf.resolve(strict=True),backend,out,format_new=True)
    executable=ELFFile(io.BytesIO(elf.read_bytes()))
    symbols={s.name:s['st_value'] for s in executable.get_section_by_name('.symtab').iter_symbols()}
    for segment in executable.iter_segments():
        if segment['p_type']=='PT_LOAD':
            m.u.mem_write(segment['p_vaddr'],segment.data()+bytes(segment['p_memsz']-segment['p_filesz']))
    control=dict(attrs=0,mkdirs=0,inject_at=0,lower_status=None,mkdir_status=None,lower=[])
    def observe(uc,pc,size,unused):
        if pc==0x10396fa8:control['attrs']+=1
        elif pc==0x10396518:
            control['mkdirs']+=1
            if control['mkdir_status'] is not None:m.ret(control['mkdir_status']&0xffffffff)
        elif pc==0x1039e9b4 and control['lower_status'] is not None and control['attrs']==control['inject_at']:
            m.ret(control['lower_status']&0xffffffff)
        elif pc==0x103970b0:control['lower'].append(signed(uc.reg_read(m.regs[0])))
    for pc in (0x10396fa8,0x10396518,0x1039e9b4,0x103970b0):
        m.u.hook_add(m.un.UC_HOOK_CODE,observe,begin=pc,end=pc)
    def directory(path):m.call(0x10396518,m.path(path),expected=0)
    m.mount();directory('A:\\documents');directory('A:\\documents\\phoeNirvana')
    directory('A:\\documents\\file-parent');directory('A:\\documents\\文件夹 A')
    directory('A:\\documents\\fault-parent');directory('A:\\documents\\post-parent')
    directory('A:\\documents\\hidden-parent');directory('A:\\documents\\hidden-target')
    directory('A:\\documents\\hidden-target\\nest')
    m.call(0x10397130,m.path('A:\\documents\\hidden-parent'),2,expected=0)
    m.call(0x10397130,m.path('A:\\documents\\hidden-target\\nest'),2,expected=0)
    m.create_stream('A:\\documents\\parent-file',4,[b'KEEP'])
    m.create_stream('A:\\documents\\file-parent\\nest',4,[b'KEEP'])
    rows=[];record=0x1100b000
    def run(name,queue,expected,*,docs='A:\\documents\\',fault=None,mkdir_fault=None,corrupt=False,mkdirs=0):
        value=bytearray(544);struct.pack_into('<8I',value,0,0x524e4e50,1,544,0x700,0x102dc6b0,1,0,0)
        for at,text in ((32,queue),(288,docs)):
            encoded=text.encode('utf-8');assert len(encoded)<256;value[at:at+len(encoded)]=encoded
        crc=zlib.crc32(value);struct.pack_into('<2I',value,24,crc,0x524e4e50^crc)
        if corrupt:value[24]^=1
        m.u.mem_write(record,bytes(value))
        control.update(attrs=0,mkdirs=0,inject_at=fault[0]if fault else 0,
            lower_status=fault[1]if fault else None,mkdir_status=mkdir_fault,lower=[])
        before=dict(backend.counts);rc=signed(m.call(symbols['pnnest_setup31'],record))
        delta={k:backend.counts[k]-before.get(k,0)for k in ('read','write','sync')}
        row=dict(case=name,return_=rc,attribute_calls=control['attrs'],mkdir_calls=control['mkdirs'],
            lower_statuses=control['lower'][:],backend_delta=delta,
            injected_lower_failure=fault,injected_mkdir_failure=mkdir_fault)
        rows.append(row);(out/'PARTIAL.json').write_text(json.dumps(rows,indent=2)+'\n')
        assert rc==expected and control['mkdirs']==mkdirs,row
        if not mkdirs or mkdir_fault is not None:assert delta['write']==delta['sync']==0,row
    queue='A:\\documents\\phoeNirvana\\nest\\'
    run('corrupt-authority',queue,-6101,corrupt=True)
    run('outside-documents','A:\\outside\\nest\\',-6101)
    run('prefix-lookalike','A:\\documents2\\nest\\',-6101)
    run('missing-parent','A:\\documents\\absent\\nest\\',-6102)
    run('file-parent','A:\\documents\\parent-file\\nest\\',-6104)
    run('file-target','A:\\documents\\file-parent\\nest\\',-6104)
    run('hidden-parent','A:\\documents\\hidden-parent\\nest\\',-6104)
    run('hidden-target','A:\\documents\\hidden-target\\nest\\',-6104)
    for status in (4,6,10,18,19,21,24,25,30,34,49,100,-1):
        run('lower-target-failure-'+str(status),'A:\\documents\\fault-parent\\nest\\',-6102,fault=(3,status))
    run('mkdir-failure','A:\\documents\\fault-parent\\nest\\',-6102,mkdir_fault=-3003,mkdirs=1)
    run('new-directory',queue,0,mkdirs=1)
    run('existing-directory-zero-write',queue,0)
    m.create_stream('A:\\documents\\phoeNirvana\\nest\\user.tns',4,[b'KEEP'])
    run('populated-directory-zero-write',queue,0)
    run('case-equivalent-existing','A:\\DOCUMENTS\\PHOENIRVANA\\nest\\',0)
    run('unicode-parent','A:\\documents\\文件夹 A\\nest\\',0,mkdirs=1)
    run('unicode-parent-idempotent','A:\\documents\\文件夹 A\\nest\\',0)
    run('post-create-query-failure','A:\\documents\\post-parent\\nest\\',-6102,fault=(4,6),mkdirs=1)
    run('retained-directory-after-error','A:\\documents\\post-parent\\nest\\',0)
    control.update(inject_at=0,mkdir_status=None)
    expected_hash=hashlib.sha256(b'KEEP').hexdigest()
    for path in ('A:\\documents\\parent-file','A:\\documents\\file-parent\\nest',
                 'A:\\documents\\phoeNirvana\\nest\\user.tns'):
        assert m.read_file(path,4)==expected_hash
    report=dict(schema='phoe-nest-stock31-directory-setup/1',passed=True,raw=pin(raw),
        stock_service=pin(a.stock_service_elf),component=pin(elf),command=command,
        source_files=[pin(p)for p in sources+[linker,Path(__file__),ROOT/'src/nest/pn_nest_setup31.h',ROOT/'src/nest/pn_nest_handoff.h']],
        cases=rows,native=m.finish(),backend=backend.finish(),user_fixture_hashes_preserved=True,
        exact_lower_status_translation_observed=True,record_is_synthetic_trusted_capture_fixture=True,
        original_instructions_patched=False,negative_controls_replace_failing_boundary_only=True,
        full_Launcher_executed=False,full_OS=False,hardware=False,lower_durability_qualified=False)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=len(rows),result=str(out/'RESULT.json'))))

if __name__=='__main__':main()
