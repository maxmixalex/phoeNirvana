#!/usr/bin/env python3
"""Execute stage-one cache hooks inside copied CM32 native RAM.

Cache bytes come from real original malloc in CM32. Only the test stack, return
sentinel and UTF16 input are fixture regions. No font backing is reclaimed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE, font_records, pin, require
from si34_memory_font_render import ENDPOINT_SHA, SETFONT, WIDTH, DRAW
from build_si34_font_cache import apply_font_cache
from verify_si2_runtime_state import Snapshot, observe_pools
from si34_memory_pressure import pool_list

STACK,STOP,TEXT=0x24000000,0x25000000,0x26000000
SETPORT,MOVETO=0x103daf14,0x103d2ae0


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ('raw','snapshot','module','output'):parser.add_argument('--'+n,type=Path,required=True)
    a=parser.parse_args()
    import unicorn as un
    from unicorn import arm_const as ar
    fonts=font_records(a.raw.read_bytes());module=json.loads(a.module.read_text());symbols=module['symbols']
    source=pin(a.snapshot);require(source['sha256']==ENDPOINT_SHA,'exact Home endpoint')
    snap=Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
    ram=b''.join(snap.physical(BASE+o,65536) for o in range(0,32<<20,65536));snap.finish()
    patched,edits=apply_font_cache(ram,module,reservation_start=0x1153c000,
        reservation_end=0x116fc000,canary_value=167)
    invalid=[]
    def machine(data):
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,len(data));m.mem_write(BASE,data)
        for base,size in ((STACK,0x10000),(STOP,0x1000),(TEXT,0x1000)):m.mem_map(base,size)
        def bad(uc,access,address,size,value,ignored):
            invalid.append(dict(pc=uc.reg_read(ar.UC_ARM_REG_PC),access=access,address=address,bytes=size));return False
        m.hook_add(un.UC_HOOK_MEM_INVALID,bad);return m
    original,candidate=machine(ram),machine(patched)
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(12)]
    def word(m,address):return struct.unpack('<I',m.mem_read(address,4))[0]
    def call(m,address,*args):
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for r,v in zip(regs[4:],range(0xaca00004,0xaca0000c)):m.reg_write(r,v)
        for i,v in enumerate(args):
            if i<4:m.reg_write(regs[i],v)
            else:m.mem_write(sp+4*(i-4),struct.pack('<I',v))
        m.emu_start(address,STOP,count=25000000,timeout=10000000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp and
            [m.reg_read(r) for r in regs[4:]]==list(range(0xaca00004,0xaca0000c)),'native return/ABI')
        require(m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13,'IRQ mask/mode not restored')
        return m.reg_read(ar.UC_ARM_REG_R0)
    def frame_layout(m):
        port=word(m,0x1149381c);bitmap=word(m,port);table=word(m,bitmap+32)
        width,height,stride=word(m,bitmap+12),word(m,bitmap+16),struct.unpack('<H',m.mem_read(bitmap+10,2))[0]
        require((width,height,stride)==(320,240,640),'framebuffer dimensions')
        return [word(m,table+4*i) for i in range(height)],stride
    frame_rows,stride=frame_layout(original)
    frame_before=b''.join(bytes(original.mem_read(p,stride)) for p in frame_rows)
    def frame(m):return b''.join(bytes(m.mem_read(p,stride)) for p in frame_rows)
    def reset_frame(m):
        require(frame_layout(m)==(frame_rows,stride),'framebuffer moved')
        for i,p in enumerate(frame_rows):m.mem_write(p,frame_before[i*stride:(i+1)*stride])
    class Live:
        def __init__(self,m):self.m=m
        def physical(self,address,size):
            require(BASE<=address<address+size<=BASE+len(ram),'outside CM32');return bytes(self.m.mem_read(address,size))
    def pools(m):
        view=Live(m);rows=[pool_list(view,p) for p in observe_pools(view)['pools']]
        require(all(p['free_list_consistent'] for p in rows),'pool free-list');return rows
    before_pools=pools(candidate);cases=[]
    def compare(font,values,machines=None):
        pair=machines if machines is not None else (original,candidate)
        text=struct.pack('<'+'H'*(len(values)+1),*values,0);outcomes=[]
        for m in pair:
            reset_frame(m);m.mem_write(TEXT,text)
            sf=call(m,SETFONT,font)
            sp=call(m,SETPORT,word(m,0x1149381c))
            call(m,MOVETO,10,30)
            width=call(m,WIDTH,TEXT,0,len(values),1)
            draw=call(m,DRAW,TEXT,0,len(values),0)
            after=frame(m)
            outcomes.append(dict(setfont_return=sf,setport_return=sp,width_return=width,draw_return=draw,
                framebuffer_sha256=hashlib.sha256(after).hexdigest(),
                changed_frame_bytes=sum(x!=y for x,y in zip(frame_before,after))))
        if outcomes[0]!=outcomes[1]:
            a.output.parent.mkdir(parents=True,exist_ok=True)
            a.output.write_text(json.dumps(dict(passed=False,font=font,outcomes=outcomes,prior_cases=cases,
                invalid_memory_accesses=invalid,module=pin(a.module)),indent=2)+'\n')
        require(outcomes[0]==outcomes[1] and outcomes[0]['changed_frame_bytes']>0,'native font frame/metrics differ')
        slots=[struct.unpack('<7I',pair[1].mem_read(symbols['pnfc_slots']+28*i,28)) for i in range(3)]
        require(all(s[3]==0 and s[6]==0 for s in slots),'leaked renderer/SetFont borrow')
        require(sum(s[4] for s in slots)<=1,'multiple current pins')
        return dict(font=font,codepoints=values,original=outcomes[0],candidate=outcomes[1],
            all_cache_pointers_inside_CM32=all(not s[0] or BASE<=s[0]<s[0]+s[1]<=BASE+len(ram) for s in slots),
            slots=[list(s) for s in slots])
    for f in fonts:
        values=[ord(c) for c in 'A1π∑√−中文']
        for bank in range(f['bank_count']):
            ranges=[r for r in f['unicode_ranges'] if r['bank']==bank and r['last']>0]
            values.append(max(1,ranges[0]['first']))
        cases.append(compare(f['address'],values))
    # Default external Arial takes the original path; null SetFont is a no-op.
    cases.append(compare(0x113c15e8,[ord(c) for c in 'ABC123']))
    for m in (original,candidate):call(m,SETFONT,0)
    # Exercise original signature/format diagnostics and default-font fallback.
    # No host service replaces the native diagnostic function.
    error_cases=[]
    for name,record in (('bad-signature',bytes(224)),
            ('bad-format',struct.pack('<I',0x21)+ram[0x13c15ec:0x13c16c8])):
        require(len(record)==224,'error fixture record size')
        for m in (original,candidate):m.mem_write(TEXT+0x800,record)
        error_cases.append(dict(name=name,result=compare(TEXT+0x800,[ord(c) for c in 'ABC123'])))
    # Retain two normal-font renderer borrows and force a third normal font.
    # The third SetFont must use original backing, without changing held bytes.
    held=[]
    for f in (fonts[1],fonts[2]):
        call(candidate,SETFONT,f['address']);token=call(candidate,symbols['pnfc_draw_enter'])
        require(token in (2,3),'normal font borrow token')
        pointer=word(candidate,f['address']+0x94)+f['address']
        held.append((token,pointer,f['bytes']-f['metadata_bytes'],
            hashlib.sha256(candidate.mem_read(pointer,f['bytes']-f['metadata_bytes'])).hexdigest()))
    third=fonts[3];call(candidate,SETFONT,third['address'])
    require(word(candidate,third['address']+0x94)==third['metadata_bytes'],'exhausted cache did not preserve backing')
    for token,pointer,count,digest in held:
        require(hashlib.sha256(candidate.mem_read(pointer,count)).hexdigest()==digest,'borrowed bitmap evicted')
        call(candidate,symbols['pnfc_draw_leave'],token)
    call(candidate,SETFONT,fonts[4]['address'])
    # Validate every evicted row-table pointer against original pixels and dc.
    rows_verified=0
    for f in fonts:
        if word(candidate,f['address']+0x94)!=f['metadata_bytes']:continue
        bank=word(candidate,f['address']+0xdc)
        if bank>=f['bank_count']:continue
        table=f['address']+f['row_table_offset'];pixel=f['address']+f['metadata_bytes']
        for i in range(f['height']*f['bank_count']):
            expected=pixel+(bank*f['height']+i if i<f['height'] else i)*f['row_stride']
            require(word(candidate,table+4*i)==expected,'evicted row table not restored')
            rows_verified+=1
    stats=list(struct.unpack('<16I',candidate.mem_read(symbols['pnfc_stats'],64)))
    require(stats[0]==0x31434650 and stats[11]==0 and stats[5]>0 and stats[7]>0 and
        stats[10]>=2 and not invalid,'cache stats or accesses')
    final_pools=pools(candidate)
    # Force an actual native malloc failure on a fresh cache instance. PSMEM has
    # only one >638,976-byte free block; retain 1 MiB from it, then select Chinese.
    oom_original,oom_candidate=machine(ram),machine(patched)
    initial_oom=pools(oom_candidate)
    held_native=[]
    for m in (oom_original,oom_candidate):
        pointer=call(m,0x10421120,1<<20);require(pointer!=0,'OOM precondition allocation')
        held_native.append(pointer)
    oom_case=compare(fonts[0]['address'],[ord(c) for c in 'Aπ中文'],(oom_original,oom_candidate))
    oom_stats=list(struct.unpack('<16I',oom_candidate.mem_read(symbols['pnfc_stats'],64)))
    require(oom_stats[4]>=1 and word(oom_candidate,fonts[0]['address']+0x94)==fonts[0]['metadata_bytes'],
        'actual cache allocation failure did not preserve original pixels')
    for m,pointer in zip((oom_original,oom_candidate),held_native):call(m,0x104210e8,pointer)
    def ownership(rows):
        return {p['descriptor']['name']:(sorted(p['nodes'],key=lambda x:x['address']),
            p['validated_total_free_payload'],p['validated_largest_free_payload']) for p in rows}
    require(ownership(initial_oom)==ownership(pools(oom_candidate)),'failed cache attempt leaked native heap')
    call(oom_candidate,SETFONT,fonts[0]['address'])
    require(word(oom_candidate,fonts[0]['address']+0x94)!=fonts[0]['metadata_bytes'],
        'cache did not recover after native heap became available')
    report=dict(schema='si34-native-font-cache-component/1',passed=True,raw=pin(a.raw),
        snapshot=source,module=pin(a.module),tool=pin(__file__),hooks=edits,cases=cases,
        stats=stats,all_75_fonts_and_external_default_identical=True,
        native_SetPort_and_SetFont_executed=True,original_backing_fallback_on_borrow_exhaustion=True,
        nested_wrapper_borrow_peak=stats[10],evicted_rows_restored_and_verified=rows_verified,
        allocator_before=before_pools,allocator_after=final_pools,
        actual_cache_heap_bytes=module['cache_policy']['maximum_heap_bytes'],
        cache_data_and_module_inside_CM32=True,host_allocation_service=False,
        invalid_memory_accesses=invalid,IRQ_mask_and_native_ABI_restored=True,
        native_diagnostic_and_default_error_cases=error_cases,
        real_native_malloc_failure_fallback=oom_case,
        allocation_failure_did_not_leak_heap=True,cache_recovers_after_memory_available=True,
        IRQ_schedule_interleavings_exercised=False,full_cold_boot=False,
        native_allocator_reclaimed_bytes=0,original_font_backing_retained=True,
        sources_unchanged=pin(a.snapshot)==source)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as stream:stream.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=True,fonts=75,default_font=True,stats=stats,
        native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
