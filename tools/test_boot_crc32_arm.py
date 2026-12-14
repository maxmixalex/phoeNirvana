#!/usr/bin/env python3
"""Exact CRC component and progress boundary checks; no CM model or SHA run."""
import argparse
import importlib.util
import json
import struct
import subprocess
import zlib
from pathlib import Path

sha_fixture = Path(__file__).resolve().with_name('test_boot_sha256_arm.py')
spec = importlib.util.spec_from_file_location('bounded_arm_fixture', sha_fixture)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
un, ar, ELFFile = base.un, base.ar, base.ELFFile
pin, save, content = base.pin, base.save, base.content
CODE, INPUT, DATA, CONTEXT, STACK, STACK_BYTES, STOP = (
    base.CODE, base.INPUT, base.DATA, base.CONTEXT, base.STACK, base.STACK_BYTES, base.STOP)


class CRC(base.Machine):
    def __init__(self, elf, input_bytes=0x12000, exact_counter=False):
        self.u = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
        self.u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        for address, size in ((CODE,0x10000),(INPUT,input_bytes),(DATA,0x1000),
                              (STACK,STACK_BYTES),(STOP,0x1000)):
            self.u.mem_map(address,size)
        self.loads=[]
        with Path(elf).open('rb') as f:
            e=ELFFile(f)
            assert e.elfclass==32 and e.little_endian and e['e_machine']=='EM_ARM'
            table=e.get_section_by_name('.symtab')
            assert not [s.name for s in table.iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF']
            self.symbols={s.name:s['st_value'] for s in table.iter_symbols() if s.name}
            self.rodata_bytes=e.get_section_by_name('.rodata')['sh_size']
            for segment in e.iter_segments():
                if segment['p_type']=='PT_LOAD' and segment['p_memsz']:
                    lo=segment['p_vaddr'];hi=lo+segment['p_memsz']
                    assert CODE<=lo<hi<=CODE+0x10000
                    self.loads.append((lo,hi));self.u.mem_write(lo,segment.data())
        self.u.mem_protect(CODE,0x10000,un.UC_PROT_READ|un.UC_PROT_EXEC)
        self.input_bytes=input_bytes;self.read_range=None;self.instructions=0
        self.code_instructions=0;self.count_code=False;self.enforce_memory=True
        self.error=None;self.calls=0;self.input_reads=0;self.read_sizes={}
        self.u.hook_add(un.UC_HOOK_BLOCK,self.block)
        self.u.hook_add(un.UC_HOOK_MEM_READ,self.read)
        self.u.hook_add(un.UC_HOOK_MEM_WRITE,self.write)
        self.code_hook=self.u.hook_add(un.UC_HOOK_CODE,self.code) if exact_counter else None

    def read(self,uc,access,addr,size,value,user):
        super().read(uc,access,addr,size,value,user)
        if INPUT<=addr<INPUT+self.input_bytes:
            assert size in (1,4), ('unexpected input read size',size)
            if size==4:assert addr%4==0,('unaligned ARM word read',hex(addr))
            self.read_sizes[size]=self.read_sizes.get(size,0)+1

    def run_crc(self,data,alignment=0,at=None,exact_counter=False):
        self.u.mem_write(DATA,b'\xA7'*0x1000)
        self.u.mem_write(CONTEXT,bytes(128))
        self.u.mem_write(INPUT,b'\x5A'*self.input_bytes)
        ptr=INPUT+64+alignment if at is None else at
        assert INPUT<=ptr and ptr+len(data)<=INPUT+self.input_bytes
        if data:self.u.mem_write(ptr,data)
        self.read_sizes={}
        crc,count=self.call('pncp_crc32',ptr if data else 0x60000000,len(data),
            input_range=(ptr,ptr+len(data)) if data else None,exact_code_count=exact_counter)
        assert crc==zlib.crc32(data),('CRC mismatch',len(data),alignment,hex(crc))
        assert bytes(self.u.mem_read(ptr,len(data)))==data
        assert bytes(self.u.mem_read(DATA,CONTEXT-DATA))==b'\xA7'*(CONTEXT-DATA)
        tail=CONTEXT+128
        assert bytes(self.u.mem_read(tail,DATA+0x1000-tail))==b'\xA7'*(DATA+0x1000-tail)
        values=struct.unpack('<32I',self.u.mem_read(CONTEXT,128))
        assert values[0]<=4 and values[1]==0,'callback log overflow'
        callbacks=[list(values[2+i*2:4+i*2]) for i in range(values[0])]
        return dict(bytes=len(data),alignment=alignment,crc32=crc,instructions=count,
                    callbacks=callbacks,input_accesses=dict(self.read_sizes))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    repo=a.repo.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    source=repo/'legacy/CM24/source/boot/compressed/crc32.c'
    # The same source without the fast macro retains the bytewise algorithm.
    old=source
    before=pin(source)
    stub=out/'progress_stub.c'
    stub.write_text('#include "pn_decoder_animation.h"\n'
        'void pnda_hash_progress(uint32_t done,uint32_t total) {\n'
        ' volatile uint32_t *r=(volatile uint32_t *)0x40000100u;\n'
        ' uint32_t n=r[0];if(n>=4u){r[1]=1u;return;}\n'
        ' r[2u+2u*n]=done;r[3u+2u*n]=total;r[0]=n+1u;\n}\n')
    ld=out/'component.ld';ld.write_text('ENTRY(pncp_crc32)\nSECTIONS {\n . = 0x10000000;\n'
        ' .text : { *(.text*) }\n .rodata : { *(.rodata*) }\n'
        ' .data : { *(.data*) }\n .bss : { *(.bss*) *(COMMON) }\n'
        ' /DISCARD/ : { *(.comment) *(.note*) }\n}\n')
    flags=['-mcpu=arm926ej-s','-marm','-Os','-std=c11','-ffreestanding','-fno-builtin',
           '-fno-pie','-fno-stack-protector','-fno-jump-tables','-fno-unwind-tables',
           '-fno-asynchronous-unwind-tables','-fno-lto','-Wall','-Wextra','-Werror',
           '-I'+str(source.parent),'-I'+str(repo/'src/boot_display')]
    commands=[];variants={}
    def run(cmd):
        commands.append(list(map(str,cmd)))
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=40)
        with (out/'compile.log').open('a') as log:log.write(result.stdout+result.stderr)
        assert result.returncode==0,result.stdout+result.stderr
    for label,file,extra in (('old',old,[]),('fast',source,['-DPN_COMPRESSED_FAST_CRC']),
                            ('old_progress',old,['-DPN_DECODE_ANIMATION']),
                            ('fast_progress',source,['-DPN_COMPRESSED_FAST_CRC','-DPN_DECODE_ANIMATION'])):
        directory=out/label;directory.mkdir();obj=directory/'crc32.o';elf=directory/'crc32.elf'
        run([str(a.compiler),*flags,*extra,'-c',file,'-o',obj]);objects=[obj]
        if label.endswith('_progress'):
            sobj=directory/'progress_stub.o';run([str(a.compiler),*flags,'-c',stub,'-o',sobj]);objects.append(sobj)
        run([str(a.compiler),'-mcpu=arm926ej-s','-marm','-nostdlib','-Wl,-T,'+str(ld),*objects,'-lgcc','-o',elf])
        variants[label]=pin(elf)
    build=dict(schema='phoe-arm926-crc-build/1',compiler=pin(a.compiler),current_source=before,
               bytewise_reference=dict(source=pin(old),fast_macro=False),
               headers=[pin(source.parent/'pn_compressed.h'),pin(repo/'src/boot_display/pn_decoder_animation.h')],
               progress_stub=pin(stub),progress_stub_contract='Execute ARM callback; collect at most four exact done/total pairs in fixture-owned RAM. No display action.',
               variants=variants,commands=commands,shared_harness=pin(sha_fixture),no_SHA_execution=True)
    save(out/'BUILD.json',build)
    machines={label:CRC(row['path'],exact_counter=(label=='fast')) for label,row in variants.items()}
    rows=[];performance={}
    for n in (0,1,3,4,5,63,64,65,65535,65536,65537):
        data=content(n)
        for alignment in range(4):
            results={label:machines[label].run_crc(data,alignment,exact_counter=(label=='fast' and n==64 and alignment==0))
                     for label in ('old','fast')}
            assert results['old']['crc32']==results['fast']['crc32']
            assert all(not r['callbacks'] for r in results.values())
            rows.append(dict(bytes=n,alignment=alignment,results=results))
            if n==65536 and alignment==0:performance=results
    assert machines['fast'].rodata_bytes-machines['old'].rodata_bytes==3072
    progress=[]
    for n in (65535,65536,65537):
        expected=[[done,n] for done in range(65536,n+1,65536)]
        if n%65536:expected.append([n,n])
        results={label:machines[label].run_crc(content(n),1) for label in ('old_progress','fast_progress')}
        assert all(r['callbacks']==expected for r in results.values()),(n,results,expected)
        progress.append(dict(bytes=n,expected=expected,results=results))
    boundary=CRC(variants['fast']['path'],input_bytes=4096)
    ends=[]
    for n in (64,5):
        at=INPUT+4096-n
        row=boundary.run_crc(content(n),at=at,alignment=at%4)
        row.update(end=hex(INPUT+4096),next_page_unmapped=True);ends.append(row)
    assert pin(source)==before,'CRC source changed during component verification'
    old_count=performance['old']['instructions'];fast_count=performance['fast']['instructions']
    result=dict(schema='phoe-arm926-crc-component/1',passed=True,rows=rows,progress=progress,
                exact_end=ends,performance_64KiB=performance,instruction_reduction=1-fast_count/old_count,
                readonly_bytes_delta=3072,guards=dict(input_immutable=True,read_bounds=True,
                    every_word_input_read_aligned=True,fixture_output_bounds=True,R4_R11=True,SP=True,mode=True),
                total_component_calls=sum(m.calls for m in machines.values())+boundary.calls,
                scope='Unicorn ARM926 component only, synthetic progress collector; no SHA execution, OS/model boot, MMIO, display or physical qualification',
                tool=pin(__file__),build=pin(out/'BUILD.json'))
    save(out/'RESULT.json',result)
    print(json.dumps(dict(passed=True,boundaries=len(rows),progress=len(progress),performance_64KiB=performance,
                          instruction_reduction=result['instruction_reduction'],readonly_bytes_delta=3072)),flush=True)


if __name__=='__main__':main()
