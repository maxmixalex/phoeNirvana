#!/usr/bin/env python3
"""Exercise actual CM32 font-page pools and a fixed scatter decoder, serially.

All font, cache, decoder and pool storage is inside copied CM32 RAM. Only the
fixture stack, UTF16 text and stop address are outside it. This is not a cold
boot, scheduler/exception protocol, or product RAM-reclamation acceptance.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess

from si34_memory_fontbanks import BASE, pack, pin, require
from si34_memory_font_render import ENDPOINT_SHA, SETFONT, WIDTH, DRAW
from si34_memory_pressure import pool_list
from verify_si2_runtime_state import Snapshot, POOL_COUNT, POOL_HEAD

ROOT=Path(__file__).resolve().parents[1]
MODULE=0x116c6000
STACK,STOP,TEXT=0x24000000,0x25000000,0x26000000
CREATE,ALLOCATE,FREE=0x103a92b8,0x103a9404,0x104210e8


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','snapshot','plan','compiler','output'):
        ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args()
    import unicorn as un
    from unicorn import arm_const as ar
    from elftools.elf.elffile import ELFFile
    raw=a.raw.read_bytes();fonts,_,encoded=pack(raw,'lz4hc')
    plan=json.loads(a.plan.read_text());layout=plan['static_scatter_cache_plans'][0]
    require(plan['raw']['sha256']==pin(a.raw)['sha256'] and layout['normal_cache_slots']==1,'page plan binding')
    snapshot=pin(a.snapshot);require(snapshot['sha256']==ENDPOINT_SHA,'accepted endpoint')
    a.output.mkdir(parents=True,exist_ok=False)
    directory=a.output/'scatter-directory.inc'
    rows=[]
    for f,p in zip(fonts[1:],plan['fonts'][1:]):
        require(f['address']==p['header'] and f['bank_count']<=2,'non-Chinese directory')
        fields=[f['address'],f['metadata_bytes'],f['row_table_offset'],f['height'],f['row_stride'],f['bank_count'],f['bytes']]
        banks=['{'+','.join(hex(b[k])+'u' for k in ('address','bytes','decoded_bytes'))+'}' for b in p['banks']]
        banks+=['{0,0,0}']*(2-len(banks))
        rows.append('{'+','.join(hex(v)+'u' for v in fields)+',{'+','.join(banks)+'}}')
    text='static const struct font_entry pnsf_fonts[74] = {\n'+',\n'.join(rows)+'};\n'
    text+='static const uint32_t pnsf_buffers[2] = {'+','.join(hex(b['address'])+'u' for b in layout['buffers'] if b['role']=='normal')+'};\n'
    metric=[b for b in layout['buffers'] if b['role']=='original-metric-bytes']
    text+='static const uint32_t pnsf_metric_buffers[2] = {'+','.join(hex(b['address'])+'u' for b in metric)+'};\n'
    text+='static const struct pool_entry pnsf_pools[74] = {\n'+',\n'.join(
        '{'+hex(p['start'])+'u,'+hex(p['bytes'])+'u}' for p in layout['native_pool_extents'])+'};\n'
    text+='static const char pnsf_names[74][8] = {'+','.join('"PNF%04d"'%i for i in range(74))+'};\n'
    directory.write_text(text)
    linker=a.output/'scatter.ld'
    linker.write_text('ENTRY(pnsf_setfont)\nSECTIONS { . = 0x116c6000;\n'
        '.text : { *(.text*) *(.rodata*) } . = ALIGN(4);\n'
        '.data : { *(.data*) } .bss : { *(.bss*) *(COMMON) }\n'
        'ASSERT(. <= 0x116ca000, "scatter component exceeds existing module reserve") }\n')
    sources=[ROOT/'src/compat/cm24_font_scatter.c',ROOT/'src/compat/cm24_font_scatter.S',ROOT/'src/compat/cm24_font_bank.c']
    elf_path=a.output/'scatter.elf'
    command=[str(a.compiler),'-mcpu=arm926ej-s','-marm','-Os','-ffreestanding','-fno-builtin',
        '-fno-common','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fstack-usage',
        '-Wall','-Wextra','-Werror','-nostdlib','-I'+str(a.output),'-Wl,-T,'+str(linker),
        '-Wl,--build-id=none',*[str(p) for p in sources],'-o',str(elf_path)]
    result=subprocess.run(command,capture_output=True,text=True)
    (a.output/'build.log').write_text(result.stdout+result.stderr)
    require(result.returncode==0,'compile: '+result.stderr)
    elf=ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    module=bytearray(16384);used=0
    for segment in elf.iter_segments():
        if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
        address=segment['p_vaddr'];end=address+segment['p_memsz']
        require(MODULE<=address<end<=MODULE+len(module),'module reservation')
        module[address-MODULE:address-MODULE+segment['p_filesz']]=segment.data()
        used=max(used,end-MODULE)
    (a.output/'scatter.bin').write_bytes(module)
    snap=Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
    ram=b''.join(snap.physical(BASE+offset,65536) for offset in range(0,32<<20,65536));snap.finish()
    candidate_ram=bytearray(ram)
    require(candidate_ram[MODULE-BASE:MODULE-BASE+16384]==bytes([167])*16384,'existing unused module region')
    candidate_ram[MODULE-BASE:MODULE-BASE+16384]=module
    hooks=[]
    for address,name in ((SETFONT,'pnsf_setfont'),(0x103df030,'pnsf_select'),
            (0x103e11e8,'pnsf_metric_half'),(0x103e1208,'pnsf_metric_word0'),
            (0x103e123c,'pnsf_metric_word1'),(0x103e1268,'pnsf_metric_signed')):
        offset=symbols[name]-address-8;require(offset%4==0 and -(1<<25)<=offset<(1<<25),'branch range')
        before=struct.unpack_from('<I',raw,address-BASE)[0]
        require(struct.unpack_from('<I',candidate_ram,address-BASE)[0]==before,'original hook')
        after=0xea000000|((offset>>2)&0xffffff)
        struct.pack_into('<I',candidate_ram,address-BASE,after)
        hooks.append(dict(address=address,before=before,after=after,symbol=name))
    for f,p in zip(fonts[1:],plan['fonts'][1:]):
        for bank,placed in zip(f['banks'],p['banks']):
            block=encoded[bank['offset']:bank['offset']+bank['bytes']]
            require(hashlib.sha256(block).hexdigest()==placed['encoded_sha256'],'prefix block hash')
            offset=placed['address']-BASE;candidate_ram[offset:offset+len(block)]=block
    for b in layout['buffers']:
        candidate_ram[b['address']-BASE:b['address']-BASE+b['bytes']]=bytes([0xa5])*b['bytes']
    invalid=[]
    def machine(data):
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,len(data));m.mem_write(BASE,bytes(data))
        for address,count in ((STACK,65536),(STOP,4096),(TEXT,4096)):m.mem_map(address,count)
        def bad(uc,access,address,size,value,ignored):
            invalid.append(dict(pc=uc.reg_read(ar.UC_ARM_REG_PC),address=address,size=size,access=access));return False
        m.hook_add(un.UC_HOOK_MEM_INVALID,bad);return m
    original,candidate=machine(ram),machine(candidate_ram)
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(12)]
    def word(m,address):return struct.unpack('<I',m.mem_read(address,4))[0]
    def call(m,address,*args):
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for reg,value in zip(regs[4:],range(0xaca00004,0xaca0000c)):m.reg_write(reg,value)
        for i,value in enumerate(args):
            if i<4:m.reg_write(regs[i],value)
            else:m.mem_write(sp+4*(i-4),struct.pack('<I',value))
        m.emu_start(address,STOP,count=30000000,timeout=10000000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp and
            [m.reg_read(r) for r in regs[4:]]==list(range(0xaca00004,0xaca0000c)),'native return/AAPCS')
        require(m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13,'native IRQ/mode preservation')
        return m.reg_read(ar.UC_ARM_REG_R0)
    class Live:
        def __init__(self,m):self.m=m
        def physical(self,address,size):
            require(BASE<=address<address+size<=BASE+len(ram),'physical range')
            return bytes(self.m.mem_read(address,size))
    def pools(m):
        count=word(m,POOL_COUNT);head=word(m,POOL_HEAD);address=head;seen=set();out=[];view=Live(m)
        require(0<count<=81,'explicit original plus74 pool bound')
        for _ in range(count):
            require(address not in seen,'pool cycle');seen.add(address)
            data=view.physical(address,68);w=struct.unpack('<17I',data)
            require(w[5]==0x44594e41 and BASE<=w[8]<w[8]+w[9]<=BASE+len(ram),'native pool descriptor')
            d=dict(address=hex(address),previous=hex(w[0]),next=hex(w[1]),
                name=data[24:32].split(b'\0')[0].decode(),start=hex(w[8]),bytes=w[9],raw_hex=data.hex())
            out.append(pool_list(view,d));address=w[1]
        require(address==head and all(p['free_list_consistent'] for p in out),'pool free lists')
        for i,p in enumerate(out):require(p['descriptor']['previous']==out[i-1]['descriptor']['address'],'reverse pool links')
        return out
    initial=pools(candidate)
    negative=[]
    decoder=symbols['pnsf_decode_metrics']
    for name,block,source,size,decoded,expected in [
            ('empty',b'',TEXT,0,1,-1),('output-capacity',b'\x10A',TEXT,2,126977,-1),
            ('input-wrap',b'',0xfffffff0,32,1,-1),
            ('first-piece-overlap',b'',metric[0]['address'],4,4,-1),
            ('second-piece-overlap',b'',metric[1]['address'],4,4,-1),
            ('short-literal',b'\x30ab',TEXT,3,3,-2),
            ('zero-distance',b'\x10A\x00\x00',TEXT,4,5,-2),
            ('distance-before-output',b'\x10A\x02\x00',TEXT,4,5,-2),
            ('length-overflow',b'\xf0\xff\xff',TEXT,3,1,-2),
            ('short-output',b'\x10A',TEXT,2,2,-2),
            ('no-final-literals',b'\x10A\x01\x00',TEXT,4,5,-2)]:
        if block:candidate.mem_write(TEXT,block)
        observed=call(candidate,decoder,source,size,decoded)
        require(observed==expected&0xffffffff,'split decoder negative case: '+name)
        negative.append(dict(case=name,status=observed))
    # Prove the fixed decoder itself has no ordinary malloc initialization dependency.
    old_default=word(candidate,0x11330390);candidate.mem_write(0x11330390,bytes(4))
    require(call(candidate,symbols['pnsf_materialize'],fonts[-2]['address'])==0,'preheap materialize')
    candidate.mem_write(0x11330390,struct.pack('<I',old_default))
    require(call(candidate,symbols['pnsf_register_pools'])==0,'actual native create 74 pools')
    created=pools(candidate);new=[p for p in created if p['descriptor']['name'].startswith('PNF')]
    require(len(created)==81 and len(new)==74,'actual pool count')
    capacity=sum(p['validated_total_free_payload'] for p in new)
    require(capacity==layout['conditional_native_free_payload']==3265648,'physical pool payload sum')
    allocations=[];scratch=symbols['pnsf_stats']+60
    for p in new:
        size=p['validated_largest_free_payload'];descriptor=int(p['descriptor']['address'],16)
        require(call(candidate,ALLOCATE,descriptor,scratch,size,0)==0,'allocate complete candidate pool')
        pointer=word(candidate,scratch);value=1+len(allocations)%251;payload=bytes([value])*size
        candidate.mem_write(pointer,payload)
        digest=call(candidate,symbols['pnsf_hash'],pointer,size)
        allocations.append(dict(pointer=pointer,bytes=size,pattern=value,arm_fnv1a=digest,
            sha256=hashlib.sha256(payload).hexdigest()))
    require(all(p['validated_total_free_payload']==0 for p in pools(candidate)
        if p['descriptor']['name'].startswith('PNF')),'all candidate payload actually held')
    touches=[];watch=[]
    def touched(m,access,address,size,value,ignored):
        touches.append(dict(pc=m.reg_read(ar.UC_ARM_REG_PC),access=access,address=address,size=size))
    for p in layout['native_pool_extents']:
        watch.append(candidate.hook_add(un.UC_HOOK_MEM_READ|un.UC_HOOK_MEM_WRITE,touched,
            begin=p['start'],end=p['end']-1))
    port=word(original,0x1149381c);bitmap=word(original,port);table=word(original,bitmap+32)
    require((word(original,bitmap+12),word(original,bitmap+16))==(320,240),'native framebuffer')
    frame_rows=[word(original,table+4*i) for i in range(240)]
    frame_before=b''.join(bytes(original.mem_read(p,640)) for p in frame_rows)
    def frame(m):return b''.join(bytes(m.mem_read(p,640)) for p in frame_rows)
    cases=[]
    for f in fonts:
        previous_touches=len(touches)
        values=[ord(c) for c in 'A1π∑√−中文']
        for bank in range(f['bank_count']):
            ranges=[r for r in f['unicode_ranges'] if r['bank']==bank and r['last']>0]
            values.append(max(1,ranges[0]['first']))
        text=struct.pack('<'+'H'*(len(values)+1),*values,0);outcomes=[]
        for m in (original,candidate):
            for i,p in enumerate(frame_rows):m.mem_write(p,frame_before[i*640:(i+1)*640])
            m.mem_write(TEXT,text);sf=call(m,SETFONT,f['address'])
            sp=call(m,0x103daf14,word(m,0x1149381c));call(m,0x103d2ae0,10,30)
            width=call(m,WIDTH,TEXT,0,len(values),1);draw=call(m,DRAW,TEXT,0,len(values),0)
            after=frame(m);outcomes.append(dict(setfont=sf,setport=sp,width=width,draw=draw,
                framebuffer_sha256=hashlib.sha256(after).hexdigest(),
                changed_frame_bytes=sum(x!=y for x,y in zip(frame_before,after))))
        if outcomes[0]!=outcomes[1] or not outcomes[0]['changed_frame_bytes']:
            (a.output/'FAILED.json').write_text(json.dumps(dict(font=f['name'],outcomes=outcomes,
                prior_cases=cases,touches=touches,invalid=invalid),indent=2)+'\n')
            raise ValueError('scatter native frame mismatch: '+f['name'])
        cases.append(dict(font=f['name'],codepoints=values,original=outcomes[0],scatter=outcomes[1],
            allocator_segment_accesses=touches[previous_touches:]))
    # Exhaustive source-byte equivalence for every table byte address reachable
    # by these four loads for ANY 16-bit input accepted by each font's first/last
    # bounds. Include neighboring records and cross-bank/boundary accesses.
    metric_intervals=[]
    for f in fonts:
        offset=f['address']-BASE;first,last=struct.unpack_from('<HH',raw,offset+0x4c)
        last,first=first,last
        position,width=struct.unpack_from('<II',raw,offset+0x7c)
        require(first<=last,'native character bounds')
        low=f['address']+min(position,width)
        high=f['address']+max(position+4*(last-first)+8,width+4*(last-first)+2)
        metric_intervals.append((low,high))
        # Also cover every original bitmap byte, including banks that are not
        # reached by the renderer's metric ranges for this input format.
        metric_intervals.append((f['address']+f['metadata_bytes'],f['address']+f['bytes']))
    merged=[]
    for low,high in sorted(metric_intervals):
        if merged and low<=merged[-1][1]:merged[-1][1]=max(high,merged[-1][1])
        else:merged.append([low,high])
    boundary_addresses=set()
    for f in fonts:
        first=f['address']+f['metadata_bytes']
        for bank in range(f['bank_count']+1):
            boundary=first+bank*f['bank_bytes']
            boundary_addresses.update((boundary-4,boundary-2,boundary-1,boundary,boundary+1))
    wrapper_tests=[]
    wrappers=[('pnsf_metric_half',0x103e11ec,2,8),('pnsf_metric_word0',0x103e120c,4,9),
              ('pnsf_metric_word1',0x103e1240,4,5),('pnsf_metric_signed',0x103e126c,1,9)]
    unit=machine(bytes(candidate.mem_read(BASE,len(ram))))
    full_regs=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(13)]
    for name,continuation,size,destination in wrappers:
        # A continuation can sit inside an already translated renderer block;
        # an explicit instruction stop is needed after earlier full-frame runs.
        stop_hook=unit.hook_add(un.UC_HOOK_CODE,lambda m,pc,n,u:m.emu_stop(),
            begin=continuation,end=continuation)
        tested=0
        for address in sorted(boundary_addresses):
            if address%size:continue # Original metrics half/word indices are aligned.
            values=[0xabc00000+i for i in range(13)]
            if name.endswith('half'):values[0],values[1]=address-4,4
            elif name.endswith('word0'):values[1],values[11]=8,address-8
            elif name.endswith('word1'):values[9]=address-4
            else:values[7]=address-1
            flags=0xa0000013;sp=STACK+0xff00;lr=STOP+0x100
            unit.reg_write(ar.UC_ARM_REG_CPSR,flags)
            unit.reg_write(ar.UC_ARM_REG_SP,sp);unit.reg_write(ar.UC_ARM_REG_LR,lr)
            for reg,value in zip(full_regs,values):unit.reg_write(reg,value)
            helper_entries=[]
            def helper_trace(m,pc,n,u):
                if len(helper_entries)<8:helper_entries.append([pc,m.reg_read(ar.UC_ARM_REG_R0),m.reg_read(ar.UC_ARM_REG_R1)])
            trace_hook=unit.hook_add(un.UC_HOOK_CODE,helper_trace,
                begin=symbols['pnsf_metric_read'],end=symbols['pnsf_metric_read'])
            try:
                unit.emu_start(symbols[name],STOP,count=30000000,timeout=10000000)
            except un.UcError:
                (a.output/'FAILED-wrapper.json').write_text(json.dumps(dict(wrapper=name,address=address,
                    invalid=invalid,PC=unit.reg_read(ar.UC_ARM_REG_PC),
                    registers=[unit.reg_read(r) for r in full_regs],SP=unit.reg_read(ar.UC_ARM_REG_SP),
                    continuation=continuation,input_registers=values,helper_entries=helper_entries,
                    symbol=symbols[name]),indent=2)+'\n')
                raise
            unit.hook_del(trace_hook)
            expected=int.from_bytes(original.mem_read(address,size),'little',signed=name.endswith('signed'))&0xffffffff
            values[destination]=expected
            require(unit.reg_read(ar.UC_ARM_REG_PC)==continuation and
                [unit.reg_read(reg) for reg in full_regs]==values and
                unit.reg_read(ar.UC_ARM_REG_SP)==sp and unit.reg_read(ar.UC_ARM_REG_LR)==lr and
                unit.reg_read(ar.UC_ARM_REG_CPSR)==flags,'metric load width/register/flags preservation')
            tested+=1
        unit.hook_del(stop_hook)
        wrapper_tests.append(dict(symbol=name,load_bytes=size,signed=name.endswith('signed'),
            aligned_bank_boundary_cases=tested,all_registers_and_CPSR_preserved=True))
    virtual_bytes=0
    for low,high in merged:
        for address in range(low,high,4096):
            size=min(4096,high-address)
            call(candidate,symbols['pnsf_metric_copy'],address,size,TEXT)
            actual=bytes(candidate.mem_read(TEXT,size));expected=bytes(original.mem_read(address,size))
            if actual!=expected:
                differences=[i for i,(x,y) in enumerate(zip(actual,expected)) if x!=y]
                (a.output/'FAILED-metric-bytes.json').write_text(json.dumps(dict(passed=False,
                    address=address,bytes=size,first_differences=[dict(address=address+i,
                        original=expected[i],candidate=actual[i]) for i in differences[:32]]),indent=2)+'\n')
                raise ValueError('virtual original metric bytes differ at '+hex(address+differences[0]))
            virtual_bytes+=size
    for hook in watch:candidate.hook_del(hook)
    if touches:
        (a.output/'FAILED-owned-page-access.json').write_text(json.dumps(dict(passed=False,
            cases=cases,touches=touches,invalid=invalid,actual_new_native_payload_bytes=capacity),indent=2)+'\n')
    require(not touches,'font execution touched pages owned by held allocations')
    for allocation in allocations:
        p,n=allocation['pointer'],allocation['bytes']
        require(call(candidate,symbols['pnsf_hash'],p,n)==allocation['arm_fnv1a'] and
            hashlib.sha256(candidate.mem_read(p,n)).hexdigest()==allocation['sha256'],'held native allocation changed')
        call(candidate,FREE,p)
    final=pools(candidate)
    def ownership(rows):
        return {p['descriptor']['name']:(sorted(p['nodes'],key=lambda n:n['address']),
            p['validated_total_free_payload'],p['validated_largest_free_payload']) for p in rows}
    require(ownership(final)==ownership(created),'native free restores every original and new pool')
    require({k:v for k,v in ownership(final).items() if not k.startswith('PNF')}==ownership(initial),
        'original pool payload ownership changed')
    require(not invalid and pin(a.snapshot)==snapshot,'invalid access/input change')
    stats=list(struct.unpack('<16I',candidate.mem_read(symbols['pnsf_stats'],64)))
    require(stats[3]==stats[4]==0 and stats[5]==74,'decode/selector/pool status')
    result=dict(schema='si34-serialized-scatter-font-native-pools-component/1',passed=True,
        raw=pin(a.raw),snapshot=snapshot,plan=pin(a.plan),tool=pin(__file__),
        compiler=pin(a.compiler),sources=[pin(p) for p in sources],generated=pin(directory),
        elf=pin(elf_path),binary=pin(a.output/'scatter.bin'),module_used_bytes=used,
        compile_command=command,hooks=hooks,symbols=symbols,stats=stats,cases=cases,
        static_cache_buffers=layout['buffers'],cache_bytes=380928,
        exhaustive_original_metric_byte_intervals=merged,exhaustive_metric_source_bytes_compared=virtual_bytes,
        metric_load_wrapper_boundary_cases=wrapper_tests,split_decoder_negative_cases=negative,
        preheap_decoder_succeeds_with_default_pool_pointer_zero=True,
        actual_new_native_pools=74,actual_new_native_payload_bytes=capacity,
        actual_allocated_and_filled_bytes=sum(x['bytes'] for x in allocations),
        allocations=allocations,font_accesses_to_allocator_owned_segments=touches,
        created_pools=created,final_pools=final,all_75_fonts_native_frames_equal=True,
        all_held_allocations_intact_after_font_rendering=True,original_native_free_restores_every_pool=True,
        Chinese_original_bitmap_preserved=True,metadata_VAs_unchanged=True,
        cache_and_pools_all_inside_CM32=True,extra_host_font_storage_used=False,
        fixture_text_region_reused_as_4096_byte_comparison_output=True,
        service_shims=False,invalid_accesses=invalid,serialized_component_only=True,
        cache_borrow_or_callback_lifetime_proven=False,task_IRQ_exception_protocol_proven=False,
        ordinary_malloc_policy_not_installed=True,full_cold_boot=False,
        runtime_modified=False,physical_hardware=False,native_allocator_reclaimed_bytes=0,
        note='The isolated copied machine really owns and allocates these pages. Product acceptance remains zero until '
            'cache context, lock/unwind/callback lifetime, ordinary malloc routing and ordinary Launcher regressions pass.')
    (a.output/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(passed=True,fonts=len(cases),module_used_bytes=used,
        component_native_allocated_bytes=capacity,native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
