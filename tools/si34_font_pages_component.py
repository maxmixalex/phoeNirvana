#!/usr/bin/env python3
"""ARM independent-page reader, exact native rendering and pool-policy fixture.

Copied RAM only. This is a consumer-candidate test, not cold-boot acceptance or
proof that its currently bounded consumer set closes the whole native image.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import random
import struct
import subprocess

from si34_memory_fontbanks import BASE, font_records, pin, require
from si34_memory_font_render import ENDPOINT_SHA, SETFONT, WIDTH, DRAW
from si34_font_page_codec import make_plan, include
from si34_memory_pressure import pool_list
from verify_si2_runtime_state import Snapshot, POOL_COUNT, POOL_HEAD

ROOT=Path(__file__).resolve().parents[1]
MODULE=0x116c6000
STACK,STOP,TEXT=0x24000000,0x25000000,0x26000000
ALLOCATE,FREE,MALLOC=0x103a9404,0x104210e8,0x10421120

# This complete mono-to-16-bit ROP set comes from the native 32-entry dispatch
# table, not just the three loads observed during ordinary black text drawing.
MONO_SOURCE=[0x1043019c,0x104301f0,0x10430214,0x104302e0,0x10430308,0x10430324,
             0x104303fc,0x10430428,0x10430448,0x1043053c,0x104305ac,0x104305fc,0x10430634,
             0x1042fd7c,0x1042fe74,0x1042ff80]
DIRECT_FONT=[0x103e11e8,0x103e1208,0x103e123c,0x103e1268,0x103e127c,
             0x103e166c,0x103e1690,0x103e16a4,0x103e16b0]


def wrappers(raw):
    rows=[];asm=['.syntax unified','.arm','.text']
    for address in DIRECT_FONT+MONO_SOURCE:
        w=struct.unpack_from('<I',raw,address-BASE)[0]
        rn=(w>>16)&15;rd=(w>>12)&15
        if w&0x0c000000==0x04000000:
            size=1 if w&0x400000 else 4;signed=False
            require(w&0x100000 and w&0x1000000 and not w&0x200000,'simple preindexed load')
            reg=bool(w&0x2000000);off=w&4095
            require(not reg or not off&0xff0,'unshifted source index')
        else:
            require(w&0x0e100090==0x00100090 and w&0x1000000 and not w&0x200000,'extra load')
            size=1 if w&0x40 else 2;signed=bool(w&0x40)
            reg=not bool(w&0x400000);off=(w&15) if reg else ((w>>4)&0xf0)|(w&15)
        require(rn<13 and rd<13,'scalar general registers')
        name='pnv_load_'+hex(address)[2:]
        lines=['.global '+name,'.type '+name+',%function',name+':',
            'sub sp,sp,#8','push {r0-r12,lr}','mrs ip,cpsr','str ip,[sp,#56]',
            'ldr r0,[sp,#%d]'%(rn*4)]
        if reg:
            lines += ['ldr r3,[sp,#%d]'%(off*4),('add' if w&0x800000 else 'sub')+' r0,r0,r3']
        elif off:lines += [('add' if w&0x800000 else 'sub')+' r0,r0,#%d'%off]
        lines += ['mov r1,#%d'%size]
        if address in MONO_SOURCE:
            # Resolve the source identity inside the reader's IRQ/FIQ region.
            lines += ['mvn r2,#0']
        elif address in DIRECT_FONT[:5]:
            # Native r3 is the actual font for all five metric instructions.
            # Use it even if a previous callback changed the current port.
            lines += ['ldr r2,[sp,#12]','ldr r3,[r2,#0x8c]','add r2,r2,r3']
        else:lines += ['mvn r2,#1']
        lines += ['bl pnv_read']
        if signed:lines += ['lsl r0,r0,#24','asr r0,r0,#24']
        lines += ['str r0,[sp,#%d]'%(rd*4),'ldr ip,[sp,#56]','msr cpsr_f,ip',
            'pop {r0-r12,lr}','add sp,sp,#8','ldr pc,='+hex(address+4),'.ltorg']
        asm+=lines
        rows.append(dict(address=address,before=w,symbol=name,bytes=size,signed=signed,
            identity='native-source-bitmap-inside-critical' if address in MONO_SOURCE else
                'actual-font-r3' if address in DIRECT_FONT[:5] else 'current-font-inside-critical'))
    asm+=['.section .note.GNU-stack,"",%progbits']
    return '\n'.join(asm)+'\n',rows


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','snapshot','compiler','output'):ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args();raw=a.raw.read_bytes();fonts=font_records(raw)
    require(pin(a.snapshot)['sha256']==ENDPOINT_SHA,'accepted owner endpoint')
    import unicorn as un
    from unicorn import arm_const as ar
    from elftools.elf.elffile import ELFFile
    a.output.mkdir(parents=True,exist_ok=False)
    plan,writes=make_plan(raw)
    (a.output/'PLAN.json').write_text(json.dumps(plan,indent=2)+'\n')
    (a.output/'font-pages.inc').write_text(include(plan))
    assembly,hooks=wrappers(raw);(a.output/'loads.S').write_text(assembly)
    linker=a.output/'pages.ld';linker.write_text('ENTRY(pnv_read)\nSECTIONS { . = 0x116c6000;\n'
        '.text : { *(.text*) *(.rodata*) } . = ALIGN(4); .data : { *(.data*) }\n'
        '.bss : { *(.bss*) *(COMMON) } ASSERT(. <= 0x116ca000,"page module exceeds reserve") }\n')
    elf_path=a.output/'pages.elf'
    command=[str(a.compiler),'-mcpu=arm926ej-s','-marm','-Os','-ffreestanding','-fno-builtin',
        '-fno-common','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fstack-usage',
        '-Wall','-Wextra','-Werror','-nostdlib','-I'+str(a.output),'-Wl,-T,'+str(linker),
        '-Wl,--build-id=none',str(ROOT/'src/compat/cm24_font_pages.c'),
        str(ROOT/'src/compat/cm24_font_bank.c'),str(a.output/'loads.S'),'-o',str(elf_path)]
    result=subprocess.run(command,capture_output=True,text=True)
    (a.output/'build.log').write_text(result.stdout+result.stderr)
    require(result.returncode==0,'compile: '+result.stderr)
    elf=ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    module=bytearray(16384);used=0
    for segment in elf.iter_segments():
        if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
        address=segment['p_vaddr'];end=address+segment['p_memsz']
        require(MODULE<=address<end<=MODULE+len(module),'module ownership')
        module[address-MODULE:address-MODULE+segment['p_filesz']]=segment.data()
        used=max(used,end-MODULE)
    (a.output/'pages.bin').write_bytes(module)
    snap=Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
    ram=b''.join(snap.physical(BASE+i,65536) for i in range(0,32<<20,65536));snap.finish()
    changed=bytearray(ram);changed[MODULE-BASE:MODULE-BASE+16384]=module
    for address,data in writes:changed[address-BASE:address-BASE+len(data)]=data
    for address,count in [(plan['controls_address'],plan['controls_bytes']),
            (plan['cache_address'],plan['cache_bytes'])]:changed[address-BASE:address-BASE+count]=bytes(count)
    for hook in hooks:
        offset=symbols[hook['symbol']]-hook['address']-8
        require(offset%4==0 and -(1<<25)<=offset<(1<<25),'hook branch range')
        hook['after']=(hook['before']&0xf0000000)|0x0a000000|((offset>>2)&0xffffff)
        struct.pack_into('<I',changed,hook['address']-BASE,hook['after'])
    invalid=[]
    def machine(data):
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,len(data));m.mem_write(BASE,bytes(data))
        for address,count in ((STACK,65536),(STOP,4096),(TEXT,8192)):m.mem_map(address,count)
        def bad(uc,access,address,size,value,ignored):
            invalid.append(dict(pc=uc.reg_read(ar.UC_ARM_REG_PC),address=address,size=size));return False
        m.hook_add(un.UC_HOOK_MEM_INVALID,bad);return m
    original,candidate=machine(ram),machine(changed)
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(13)]
    word=lambda m,address:struct.unpack('<I',m.mem_read(address,4))[0]
    def call(m,address,*args):
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for reg,value in zip(regs[4:12],range(0xaca00004,0xaca0000c)):m.reg_write(reg,value)
        for i,value in enumerate(args):
            if i<4:m.reg_write(regs[i],value)
            else:m.mem_write(sp+4*(i-4),struct.pack('<I',value))
        m.emu_start(address,STOP,count=100000000,timeout=10000000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp,'native return')
        require([m.reg_read(r) for r in regs[4:12]]==list(range(0xaca00004,0xaca0000c)),'AAPCS registers')
        require(m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13,'native IRQ/mode preservation')
        return m.reg_read(regs[0])
    class Live:
        def __init__(self,m):self.m=m
        def physical(self,address,count):return bytes(self.m.mem_read(address,count))
    def pools(m):
        count=word(m,POOL_COUNT);head=word(m,POOL_HEAD);address=head;seen=set();out=[]
        require(0<count<=81,'explicit original plus74 pool bound')
        for _ in range(count):
            require(address not in seen,'pool cycle');seen.add(address)
            data=m.mem_read(address,68);w=struct.unpack('<17I',data)
            require(w[5]==0x44594e41,'native descriptor')
            d=dict(address=hex(address),previous=hex(w[0]),next=hex(w[1]),name=bytes(data[24:32]).split(b'\0')[0].decode(),
                start=hex(w[8]),bytes=w[9],raw_hex=bytes(data).hex())
            out.append(pool_list(Live(m),d));address=w[1]
        require(address==head and all(p['free_list_consistent'] for p in out),'native free lists')
        return out
    initial=pools(candidate)
    old_default=word(candidate,0x11330390);candidate.mem_write(0x11330390,bytes(4))
    first=plan['blocks'][0]['address']
    require(call(candidate,symbols['pnv_read'],first,4,0)==struct.unpack_from('<I',raw,first-BASE)[0],'preheap decode')
    candidate.mem_write(0x11330390,struct.pack('<I',old_default))
    require(call(candidate,symbols['pnv_create'])==0,'native create')
    created=pools(candidate);new=[p for p in created if p['descriptor']['name'].startswith('PNV')]
    capacity=sum(p['validated_total_free_payload'] for p in new)
    require(len(new)==74 and capacity==plan['conditional_native_free_payload'],'actual native payload')
    held=[];out=symbols['pnv_stats']+124
    for i,pool in enumerate(new):
        size=pool['validated_largest_free_payload'];descriptor=int(pool['descriptor']['address'],16)
        require(call(candidate,ALLOCATE,descriptor,out,size,0)==0,'hold entire reclaimed pool')
        pointer=word(candidate,out);data=bytes([(i*29+17)&255])*size;candidate.mem_write(pointer,data)
        held.append((pointer,data))
    # Old bytes and newly allocated data coexist at identical addresses. Only a
    # built-in bitmap identity may request the old-byte interpretation.
    for pointer,data in held:
        require(call(candidate,symbols['pnv_read'],pointer,4,0x11898b50)==int.from_bytes(data[:4],'little'),'heap source alias bypass')
    exact=0
    for i,block in enumerate(plan['blocks']):
        address=block['address'];call(candidate,symbols['pnv_copy'],address,4096,TEXT)
        require(candidate.mem_read(TEXT,4096)==raw[address-BASE:address-BASE+4096],'exact original page')
        exact+=4096
        if i%256==0:print(json.dumps(dict(stage='exact-pages',pages=i)),flush=True)
    # Freeze the same valid starting graphics state for the separate ROP matrix.
    # The broad style sequence mutates more port state than the face field.
    rop_ram=bytes(candidate.mem_read(BASE,len(ram)))
    cases=[]
    for font in fonts:
        for face in (0,1,2,4,8,16,32,64,128):
            frame=[];returns=[]
            for m in (original,candidate):
                call(m,SETFONT,font['address']);call(m,0x103daf14,word(m,0x1149381c))
                for port in (0x11493190,word(m,0x1149381c)):m.mem_write(port+0x90,struct.pack('<H',face))
                call(m,0x103d2ae0,10,30)
                values=[ord(c) for c in 'A1π∑√−中文']
                for bank in range(font['bank_count']):
                    ranges=[r for r in font['unicode_ranges'] if r['bank']==bank and r['last']>0]
                    values.append(max(1,ranges[0]['first']))
                m.mem_write(TEXT,struct.pack('<'+'H'*(len(values)+1),*values,0))
                returns.append([call(m,WIDTH,TEXT,0,len(values),1),call(m,DRAW,TEXT,0,len(values),0)])
                bitmap=word(m,0x11493190);rows=word(m,bitmap+0x20)
                frame.append(b''.join(bytes(m.mem_read(word(m,rows+y*4),640)) for y in range(240)))
            if returns[0]!=returns[1] or frame[0]!=frame[1]:
                failure=dict(font=font['name'],face=face,returns=returns,
                    frame_differing_bytes=sum(x!=y for x,y in zip(*frame)),
                    bitmaps=plan['builtin_bitmaps'],
                    globals={hex(p):[hex(word(m,p)) for m in (original,candidate)] for p in
                        (0x1149a7c8,0x1149a8f0,0x1149321c)},
                    current_bitmap=hex(font['address']+struct.unpack_from('<I',raw,font['address']-BASE+0x8c)[0]),
                    stats=list(struct.unpack('<32I',candidate.mem_read(symbols['pnv_stats'],128))),
                    exact_original_bytes_already_passed=exact,native_allocator_reclaimed_bytes=0)
                (a.output/'FAILED-native-render.json').write_text(json.dumps(failure,indent=2)+'\n')
                raise ValueError('native font/style exact '+font['name']+' '+str(face))
            cases.append(dict(font=font['name'],face=face,returns=returns[1],frame_sha256=hashlib.sha256(frame[1]).hexdigest()))
        print(json.dumps(dict(stage='native-render',font=font['name'])),flush=True)
    # Exercise all native mono ROP dispatch entries, including source loads not
    # reached by the ordinary text mode in the style matrix above.
    rops=[];source_sites=set()
    def source_site(uc,address,size,ignored):
        if address in MONO_SOURCE:source_sites.add(address)
    def full_frame(m):
        bitmap=word(m,0x11493190);rows=word(m,bitmap+0x20)
        return b''.join(bytes(m.mem_read(word(m,rows+y*4),640)) for y in range(240))
    for font in (fonts[0],fonts[1],fonts[6]):
        original=machine(ram);candidate=machine(rop_ram)
        site_watch=candidate.hook_add(un.UC_HOOK_CODE,source_site,begin=0x1042f000,end=0x10430700)
        captured=[]
        def capture(uc,address,size,ignored):
            if captured or address!=0x10432390:return
            pointer=uc.reg_read(ar.UC_ARM_REG_R0)
            record=bytes(uc.mem_read(pointer,0x34));count=struct.unpack_from('<h',record,14)[0]
            require(0<count<=2,'bounded captured glyph rectangles')
            captured.append((record,bytes(uc.mem_read(struct.unpack_from('<I',record,0x30)[0],count*32))))
        watch=original.hook_add(un.UC_HOOK_CODE,capture,begin=0x1042f000,end=0x10432800)
        for m in (original,candidate):
            call(m,SETFONT,font['address']);call(m,0x103daf14,word(m,0x1149381c))
            for port in (0x11493190,word(m,0x1149381c)):m.mem_write(port+0x90,bytes(2))
            call(m,0x103d2ae0,10,30)
            seed=[ord(c) for c in 'A1π∑√−中文']
            for bank in range(font['bank_count']):
                ranges=[r for r in font['unicode_ranges'] if r['bank']==bank and r['last']>0]
                seed.append(max(1,ranges[0]['first']))
            m.mem_write(TEXT,struct.pack('<'+'H'*(len(seed)+1),*seed,0));call(m,DRAW,TEXT,0,len(seed),0)
        original.hook_del(watch)
        if len(captured)!=1:
            (a.output/'FAILED-capture.json').write_text(json.dumps(dict(font=font['name'],
                captured=len(captured),current_font=hex(word(original,0x1149321c)),
                current_port=hex(word(original,0x1149381c)),native_allocator_reclaimed_bytes=0),indent=2)+'\n')
            raise ValueError('native mono record captured: '+font['name'])
        record,pairs=captured[0]
        # Native request record, with bounded valid source/destination rectangles
        # covering byte/nibble alignment and odd/even width peel loops.
        geometries=[('captured',pairs),('odd-x-even-width',struct.pack('<8i',1,0,19,2,10,30,28,32)),
            ('even-x-odd-width',struct.pack('<8i',0,0,17,2,10,30,27,32))]
        for geometry,pairs in geometries:
          for mode in range(32):
            request=bytearray(record);struct.pack_into('<H',request,10,mode)
            struct.pack_into('<h',request,14,len(pairs)//32)
            struct.pack_into('<I',request,0x30,TEXT+0x100)
            struct.pack_into('<I',request,0x28,0x1357);struct.pack_into('<I',request,0x2c,0xeca8)
            returned=[];frames=[]
            for m in (original,candidate):
                m.mem_write(TEXT,bytes(request));m.mem_write(TEXT+0x100,pairs)
                returned.append(call(m,0x10432390,TEXT));frames.append(full_frame(m))
            require(returned[0]==returned[1] and frames[0]==frames[1],'native mono ROP '+font['name']+' '+str(mode))
            rops.append(dict(font=font['name'],geometry=geometry,mode=mode,return_value=returned[1],
                framebuffer_sha256=hashlib.sha256(frames[1]).hexdigest()))
        candidate.hook_del(site_watch)
    if source_sites!=set(MONO_SOURCE):
        (a.output/'FAILED-source-coverage.json').write_text(json.dumps(dict(
            observed=sorted(source_sites),missing=sorted(set(MONO_SOURCE)-source_sites),
            all_32_native_mono_ROP_cases=rops,native_allocator_reclaimed_bytes=0),indent=2)+'\n')
        raise ValueError('unexecuted source loads: '+', '.join(hex(p) for p in sorted(set(MONO_SOURCE)-source_sites)))
    for pointer,data in held:
        require(candidate.mem_read(pointer,len(data))==data,'held allocation intact')
        call(candidate,FREE,pointer)
    after=pools(candidate)
    require([(p['validated_total_free_payload'],p['validated_largest_free_payload']) for p in after]==
        [(p['validated_total_free_payload'],p['validated_largest_free_payload']) for p in created],'all pool free/max restored')
    report=dict(schema='si34-independent-font-pages-component/1',raw=pin(a.raw),snapshot=pin(a.snapshot),
        module=pin(a.output/'pages.bin'),module_used_bytes=used,plan=pin(a.output/'PLAN.json'),hooks=hooks,
        actual_component_native_allocated_bytes=capacity,exact_original_bytes=exact,
        held_heap_source_alias_cases=len(held),native_font_style_cases=cases,
        all_32_native_mono_ROP_cases=rops,mono_source_load_sites_executed=sorted(source_sites),
        native_default_pool_temporarily_null_decode_passed=True,pools_before=initial,pools_created=created,pools_after=after,
        stats=list(struct.unpack('<32I',candidate.mem_read(symbols['pnv_stats'],128))),invalid=invalid,
        compressed_streams_and_font_metadata_static_before_OS_entry=True,
        cold_boot_or_complete_consumer_closure_proven=False,native_allocator_reclaimed_bytes=0)
    require(not invalid,'no invalid native accesses')
    (a.output/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(actual_component_native_allocated_bytes=capacity,exact_original_bytes=exact,
        render_cases=len(cases),module_used_bytes=used,native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
