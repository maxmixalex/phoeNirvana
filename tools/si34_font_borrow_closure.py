#!/usr/bin/env python3
"""Pin the native font-field/borrow control-flow inventory for controlled trials.

The bounded NU font cluster has a complete instruction-form inventory for the
listed fields. Generic callbacks, external API users and whole-image computed
references remain explicit obligations, not a mathematical whole-OS proof.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE,font_records,pin,require

CLUSTER=(0x103de644,0x103e278c)
FIELDS={
    0x94:{0x103de6a4:'stroke renderer: r3 <- current font sb bitmap/stroke offset; forms font+offset at 0x103de750',
          0x103df06c:'bank selector: r2 <- explicit font r3 pixel offset',
          0x103dfefc:'SetFont: r1 <- validated font r4 pixel offset; forms first row at 0x103dff04',
          0x103e00cc:'scratch stroke-font builder: writes relative source offset; external record retained'},
    0x90:{0x103df058:'bank selector: row-table relative offset',
          0x103dfef4:'SetFont: row-table relative offset',
          0x103e01a4:'scratch stroke-font builder: initializes offset to zero'},
    0xd4:{0x103def24:'Unicode resolver reads cached range index',
          0x103defb0:'Unicode resolver stores selected range index',
          0x103df00c:'Unicode resolver stores alternate selected range index'},
    0xd8:{0x103defc4:'Unicode resolver stores selected bank',
          0x103df024:'Unicode resolver stores alternate selected bank',
          0x103df174:'Unicode dispatch reads bank for resolved character',
          0x103df178:'Unicode dispatch retains prior bank on missing-glyph path',
          0x103df198:'Unicode dispatch detects bank transition',
          0x103df2ec:'Unicode dispatch detects bank transition',
          0x103df304:'Unicode dispatch detects bank transition'},
    0xdc:{0x103df040:'bank selector skips unchanged bank',
          0x103df0e4:'bank selector records row-table bank',
          0x103df260:'Unicode dispatch compares required bank',
          0x103df2c4:'Unicode dispatch resets final selected bank to zero'},
}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--raw',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args();raw=a.raw.read_bytes();fonts=font_records(raw)
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    def word(address):return struct.unpack_from('<I',raw,address-BASE)[0]
    def instruction(address):
        data=raw[address-BASE:address-BASE+4];ops=list(md.disasm(data,address))
        require(len(ops)==1,'instruction decode')
        return dict(address=address,word=hex(word(address)),mnemonic=ops[0].mnemonic,operands=ops[0].op_str)
    fields=[]
    for offset,known in FIELDS.items():
        found=[]
        for address in range(*CLUSTER,4):
            w=word(address);rn=(w>>16)&15;rt=(w>>12)&15
            if w&0x0e400000==0x04000000 and w&4095==offset and rn not in (13,15) and rt!=15:
                found.append(address)
        require(set(found)==set(known),'font-cluster field inventory changed: '+hex(offset)+' '+str(found))
        fields.append(dict(offset=hex(offset),all_matching_word_load_store_sites_in_cluster=
            [dict(instruction(x),semantics=known[x]) for x in found]))
    regions=[('SetPort',0x103daf14,0x103daffc),('stroke consumer',0x103de644,0x103debc0),
        ('stroke transform dispatcher',0x103debf0,0x103deebc),
        ('Unicode resolver',0x103def00,0x103df030),('bank selector',0x103df030,0x103df0f0),
        ('Unicode dispatcher',0x103df0f0,0x103df374),
        ('SetFont',0x103dfd78,0x103dff84),('scratch stroke-font draw',0x103dffb4,0x103e04c0),
        ('alignment dispatcher',0x103e0f68,0x103e1008),('bitmap consumer',0x103e1018,0x103e278c)]
    routines=[]
    for name,start,end in regions:
        exits=[];indirect=[];direct=[]
        for address in range(start,end,4):
            w=word(address)
            if w&0x0fff8000==0x08bd8000 or w&0x0fffffff==0x012fff1e:
                exits.append(instruction(address))
            if w&0x0fff0000==0x059f0000:continue # PC-relative data literal load
            if w&0x0c10f000==0x0410f000:
                indirect.append(instruction(address))
            if w&0x0e000000==0x0a000000:
                offset=(w&0xffffff)<<2
                if offset&0x2000000:offset-=0x4000000
                target=address+8+offset
                if not start<=target<end:direct.append(dict(instruction(address),target=target))
        routines.append(dict(name=name,start=start,bytes=end-start,
            sha256=hashlib.sha256(raw[start-BASE:end-BASE]).hexdigest(),
            syntactic_return_sites=exits,syntactic_indirect_transfers=indirect,
            direct_transfers_leaving_region=direct,
            literal_data_inside_region_means_transfer_candidates_need_semantic_review=True))
    important=[0x103dafec,0x103dfe54,0x103dfe58,0x103dff0c,0x103dff14,
        0x103dff20,0x103dff3c,0x103df118,0x103e10a4,0x103e14bc,0x103e14ec,
        0x103e1504,0x103dee44,0x103e04a4,0x103e04a8,0x103dfd9c,0x103dff70,
        0x103dff78,0x103dff7c,0x103dfe30,0x103dfe34,0x103dfe38,0x103dfe3c,
        0x1042e958,0x1042eb84,0x1042eb88,0x1042eb94]
    report=dict(schema='si34-native-font-borrow-closure-inventory/1',raw=pin(a.raw),tool=pin(__file__),
        font_cluster=dict(start=CLUSTER[0],end=CLUSTER[1]),field_inventory=fields,routines=routines,
        control_flow_and_parameter_witnesses=[instruction(x) for x in important],
        builtin_font_format_values=sorted(set(word(f['address']) for f in fonts)),
        builtin_font_flags_at_0x56=sorted(set(struct.unpack_from('<H',raw,f['address']-BASE+0x56)[0] for f in fonts)),
        current_font=dict(shadow_port=0x11493190,shadow_font_word=0x1149321c,
            actual_port_pointer=0x1149381c,actual_port_font_offset=0x8c,
            SetFont_writes_both=True,SetPort_tail_calls_SetFont=True),
        borrow_boundaries=[
            dict(entry=0x103df0f0,normal_exit=0x103df2e0,coverage='Unicode cache, bank changes, every nested text callback'),
            dict(entry=0x103e1018,normal_exit=0x103e1454,coverage='bitmap rows and all synchronous blit callbacks'),
            dict(entry=0x103de644,normal_exit=0x103deba8,coverage='stroke source and all synchronous stroke callbacks')],
        preserved_paths=[
            'SetFont(NULL) returns through original 0x103dfed4 without prepare; finish uses actual existing font.',
            'Bad signature/format executes original 0x105c8c64 diagnostics and 0x1149329c default selection before prepare.',
            'External Arial and scratch stroke font are never relocated or replaced.',
            'Every normal consumer return resumes its wrapper and releases exactly its own token.',
            'Suspended/reentrant renderers retain their borrows; no victim with a borrow/current pin is reusable.',
            'Nonlocal abort may retain a conservative pin; in stage one cache exhaustion still uses original pixels.',
            'Original bitmap service dispatch, allocation, copy and renderer execute without added IRQ masking.'],
        finite_remaining_obligations=[
            'Controlled ordinary cold boot and application/UI/USB/reset tests for the exact linked candidate.',
            'Determine whether any generic graphics callback retains source rows after returning or uses DMA from font storage.',
            'Classify whole-image constructed/interior font references before any header relocation.',
            'For reclaim stage, replace original-backing fallback with a bounded equivalent and prove exception pin recovery or reserve.',
            'Measure IRQ scheduling and sustained SetFont latency with actual model time, not only component instruction completion.'],
        whole_OS_mathematical_closure_claimed=False,original_backing_retained=True,native_allocator_reclaimed_bytes=0)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as stream:stream.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(fields=len(fields),sites=sum(len(x) for x in FIELDS.values()),
        routines=len(routines),stage_one_can_be_model_tested=True,native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
