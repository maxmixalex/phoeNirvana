#!/usr/bin/env python3
"""Pin native font consumer/context boundaries without inventing a lock owner.

Static instruction regions and exact original save/restore execution establish
specific edges. They do not certify arbitrary asynchronous custom callbacks or
replace ordinary cold UI, task-switch and exception regression.
"""
import argparse
import array
import hashlib
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE,font_records,pin,require
from si34_memory_font_render import ENDPOINT_SHA
from verify_si2_runtime_state import Snapshot

SOURCE,BACKUP=0x1149a8f0,0x1149a5e0


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ('raw','snapshot','output'):ap.add_argument('--'+n,type=Path,required=True)
    a=ap.parse_args();raw=a.raw.read_bytes();fonts=font_records(raw)
    require(pin(a.snapshot)['sha256']==ENDPOINT_SHA,'accepted owner endpoint')
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM);md.skipdata=True
    word=lambda p:struct.unpack_from('<I',raw,p-BASE)[0]
    def region(name,start,end):
        instructions=[dict(address=i.address,word=hex(word(i.address)),mnemonic=i.mnemonic,
            operands=i.op_str) for i in md.disasm(raw[start-BASE:end-BASE],start)]
        return dict(name=name,start=start,end=end,
            sha256=hashlib.sha256(raw[start-BASE:end-BASE]).hexdigest(),instructions=instructions)
    pure=[]
    for name,start,end in [('glyph byte-copy loop',0x103e1638,0x103e16e4),
            ('4bpp source converter',0x1042fcc8,0x10430110),
            ('mono ROP1',0x10430134,0x10430258),('mono ROP2',0x1043027c,0x1043037c),
            ('mono ROP3',0x1043039c,0x104304a4),('mono ROP4',0x104304c0,0x104306e0)]:
        entry=region(name,start,end)
        require(all(not (word(i['address'])&0x0f000000==0x0b000000) and
            not (word(i['address'])&0x0ffffff0==0x012fff30) for i in entry['instructions']),
            'pure copy/converter unexpectedly calls a service')
        require(all(not i['operands'].startswith('pc,') and
            not ('pc' in i['operands'] and i['mnemonic'] in ('pop','ldm','ldmib'))
            for i in entry['instructions']),'unexpected indirect service in pure region')
        pure.append(entry)
    pinned=[region(name,start,end) for name,start,end in [
        ('native global save',0x1042d94c,0x1042dcac),
        ('native global restore',0x1042de34,0x1042e194),
        ('cursor nested bitmap callbacks',0x103ce840,0x103ce940),
        ('second cursor context helper',0x103cea10,0x103cec08),
        ('software bitmap callback installation',0x1042e7bc,0x1042e8b8),
        ('mono dispatch source publication',0x10432390,0x10432420),
        ('1bpp/4bpp software adapter dispatch',0x104324a0,0x104327c0),
        ('style palette callback before copy loop',0x103e2590,0x103e2678),
        ('native palette callback',0x103e37c0,0x103e382c),
        ('Display release/sleep/reacquire',0x103ffa74,0x103ffb54),
        ('saved port restoration',0x10a6103c,0x10a61080)]]
    literals=[]
    for pc,expected in [(0x1042d954,SOURCE),(0x1042d9e8,BACKUP),
            (0x1042de3c,BACKUP),(0x1042ded0,SOURCE)]:
        w=word(pc);address=pc+8+(w&4095)
        require(w&0x0f7f0000==0x051f0000 and w&0x800000 and word(address)==expected,
            'native context literal pin')
        literals.append(dict(load=pc,literal=address,value=expected))
    require([word(p) for p in (0x1042d97c,0x1042d9f0,0x1042de64,0x1042ded8)]==
        [0xe5989000,0xe58a9000,0xe5989000,0xe58a9000],'exact source save/restore instructions')
    words=array.array('I');words.frombytes(raw)
    branches={p:[] for p in (0x1042d94c,0x1042de34)}
    for n,w in enumerate(words):
        if w&0x0e000000!=0x0a000000:continue
        pc=BASE+4*n;offset=(w&0xffffff)*4
        if offset&0x2000000:offset-=0x4000000
        if pc+8+offset in branches:branches[pc+8+offset].append(pc)
    require(branches=={0x1042d94c:[0x103ce870,0x103ceb34],
        0x1042de34:[0x103ce92c,0x103ceba8]},'all aligned direct context branches')
    palette=word(0x10430120)
    require(palette==0x10bad198 and palette+0x410<fonts[0]['address'],'4bpp palette outside font storage')
    # Execute both exact native bodies, with their original global storage and
    # no substituted service. This validates the identified copy edges only.
    import unicorn as un
    from unicorn import arm_const as ar
    snap=Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
    ram=b''.join(snap.physical(BASE+i,65536) for i in range(0,32<<20,65536));snap.finish()
    m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    m.mem_map(BASE,len(ram));m.mem_write(BASE,ram)
    m.mem_map(0x24000000,65536);m.mem_map(0x25000000,4096)
    def current(p):return struct.unpack('<I',m.mem_read(p,4))[0]
    def call(pc):
        m.reg_write(ar.UC_ARM_REG_CPSR,0x13);m.reg_write(ar.UC_ARM_REG_SP,0x2400ff00)
        m.reg_write(ar.UC_ARM_REG_LR,0x25000000)
        m.emu_start(pc,0x25000000,count=10000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==0x25000000 and
            m.reg_read(ar.UC_ARM_REG_SP)==0x2400ff00,'original context helper return')
    contexts=[]
    for source in (fonts[1]['address']+word(fonts[1]['address']+0x8c),0x11898b50):
        m.mem_write(SOURCE,struct.pack('<I',source));call(0x1042d94c)
        require(current(BACKUP)==source,'source saved to exact native backup')
        m.mem_write(SOURCE,struct.pack('<I',0x11900000));call(0x1042de34)
        require(current(SOURCE)==source,'source restored after nested context')
        contexts.append(dict(saved_source=source,overwritten_source=0x11900000,restored_source=current(SOURCE)))
    report=dict(schema='si34-font-native-consumer-lifetime/1',raw=pin(a.raw),snapshot=pin(a.snapshot),
        tool=pin(__file__),pure_regions=pure,pinned_regions=pinned,source_backup_literals=literals,
        direct_context_calls={hex(k):v for k,v in branches.items()},native_context_cases=contexts,
        builtin_source_bpp=sorted(set(struct.unpack_from('<H',raw,
            f['address']+word(f['address']+0x8c)-BASE+0x18)[0] for f in fonts)),
        unchanged_palette=dict(address=palette,bytes=0x410,index_bounds='four256-byte tables plus16 alpha entries'),
        established=[
            'All old bitmap/header/row-pointer addresses remain native; no decoded address is returned.',
            'Scalar readers finish before an original callback/yield and preserve original caller frames.',
            'The pure native byte-copy and software leaf loops contain no service/callback call.',
            'Native cursor nested callbacks save/restore source1149a8f0 through backup1149a5e0.',
            'Display helpers restore the saved port and SetFont; they do not themselves restore blitter source.',
            'No cache pin or allocation must be released when an outer native function unwinds.'],
        explicit_remaining_conditions=[
            'Original Display synchronization must serialize ordinary native drawing across tasks; a semaphore count alone is not owner proof.',
            'Custom palette/bitmap callbacks must preserve the original graphics context contract; the static default callback installation does not certify arbitrary asynchronous device readers.',
            'The native context backup is one global bank, not a proof of arbitrary recursive depth.',
            'Cold initialization, actual preemption/yield, nonlocal native exits and UI/app/language behavior need model regression.',
            'Whole-image constructed aliases or arbitrary external direct reads of internal font pixels are not certified by this bounded consumer inventory.'],
        full_task_or_callback_closure_proven=False,native_allocator_reclaimed_bytes=0)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(native_context_cases=len(contexts),pure_regions=len(pure),
        source_backup=hex(BACKUP),native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
