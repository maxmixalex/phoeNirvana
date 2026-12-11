#!/usr/bin/env python3
"""Read a clean sleeping PN0306 endpoint and recompute the original Boot1 CRCs.

This reports mismatches without accepting a wake or authorizing continuation.
It never executes a guest, repairs a header, or changes any input bytes.
"""
import argparse,gzip,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from build_si34_cm_power_adapter import load_module
from pack_si34_cm_power_evidence import ram_offset
from review_si34_cm_power_functional import MISC,observe,cpu_matches_metadata
from si34_usb_cable_profile import pin

MODEL='fc837b93de6950b0881916eb8af7589fac0f08c0acbc45de319462651962d5d2'
TABLE=[]
for v in range(256):
    c=v<<24
    for _ in range(8):c=((c<<1)^(0x04c11db7 if c&0x80000000 else 0))&0xffffffff
    TABLE.append(c)


def crc(data):
    c=0xffffffff
    for b in data:c=((c<<8)&0xffffffff)^TABLE[(c>>24)^b]
    return (~c)&0xffffffff


def inspect(result_path,module_path,output):
    r=json.loads(result_path.read_text())
    assert r['schema']=='si34-wfi-stock-segment/1' and r['clean']
    assert r['returncode']==0 and r['forced_stop'] is None
    assert r['inputs_unchanged'] and r['media_unchanged_during_guest'] and r['NAND_audit_complete']
    assert r['mutation_intents']==r['commits'] and not r['snapshot_rewritten'] and not r['RAM_or_register_injection']
    for row in r['paired_state'].values():assert pin(row['path'])==row
    model=r['inputs']['binary'];assert pin(model['path'])==model and model['sha256']==MODEL
    with Path(model['path']).open('rb') as f:
        symbols=ELFFile(f).get_section_by_name('.symtab')
        sizes={n:symbols.get_symbol_by_name(n)[0]['st_size'] for n in MISC}
        assert list(sizes.values())==[12,48,102,4096,12,8,24,72,1,20,120]
        assert symbols.get_symbol_by_name('pn_cm_dma')[0]['st_size']==64
        assert symbols.get_symbol_by_name('pn_cm_sleep')[0]['st_size']==32
    m,blob,s=load_module(module_path)
    snp=Path(r['paired_state']['snapshot']['path']);end=observe(snp,sizes);cpu_matches_metadata(end,r['summary'])
    assert end['sleep']['armed'] and not end['control']&1 and end['CPSR']&0xc0==0xc0
    offset=ram_offset(snp)
    with gzip.open(snp,'rb') as f:
        f.seek(offset);ram=f.read(32<<20);assert len(ram)==32<<20
        f.seek(offset-0x80000-212);cpu=struct.unpack('<51I',f.read(204))
        f.seek(offset-0x80000+(65<<20)+12+48+102);published=f.read(256)
    def read(a,n):
        assert 0x10000000<=a<a+n<=0x12000000
        return ram[a-0x10000000:a+n-0x10000000]
    for row in m['loads']:
        if row['flags']==5:
            a,n=row['address'],row['bytes'];assert read(a,n)==blob[a-m['module_start']:a-m['module_start']+n]
    for row in m['patches']:assert read(row['address'],4)==bytes.fromhex(row['after'])
    native=read(0x113f725c,256);assert native==published
    words=struct.unpack('<64I',native)
    assert words[:3]==(0xb1a7e3b1,1,0x101072e4) and words[6]==5
    assert words[3]==0xa4004000 and words[4]==0xa4000c12
    h=bytearray(native);expected=words[10];h[40:44]=bytes(4)
    header=dict(expected=expected,actual=crc(h));header['equal']=header['expected']==header['actual']
    rows=[]
    for i in range(4):
        lo,hi,stride,want=struct.unpack_from('<4I',native,0x2c+16*i)
        assert stride in (1,4) and 0x10000000<=lo<hi<=0x12000000
        actual=crc(read(lo,hi-lo)[::stride])
        rows.append(dict(block=i+1,start=lo,end=hi,stride=stride,expected=want,actual=actual,equal=want==actual))
    stack=None
    if 'finalization' in m:
        lo,hi=s['__power_stack_bottom'],s['__power_stack_top']
        guard=struct.unpack('<2I',read(lo,8));assert guard==(0x5354414b,0xacabbeb4)
        assert lo+8<=cpu[13]<=hi-16 and all(hi<=row['start'] or lo>=row['end'] for row in rows)
        stack=dict(start=lo,end=hi,current_SP=cpu[13],guard_words=list(guard),outside_all_CRC_regions=True)
    inputs=dict(result=pin(result_path),snapshot=pin(snp),media=r['paired_state']['media'],model=model,module=pin(module_path),
        observer=pin(__file__),snapshot_reader=pin(Path(__file__).with_name('review_si34_cm_power_functional.py')),
        layout_reader=pin(Path(__file__).with_name('pack_si34_cm_power_evidence.py')))
    report=dict(schema='si34-PN0306-sleep-native-fastboot-CRC-readonly/1',inputs=inputs,endpoint=end,
        published_header_exactly_equals_native=True,header_CRC=header,body_CRCs=rows,
        all_CRCs_match=header['equal'] and all(row['equal'] for row in rows),owned_stack=stack,
        native_module_RX_and_hooks_exact=True,physical_execution=False,guest_executed=False,
        snapshot_or_media_modified=False,ON_or_ROM_executed=False,whole_wake_qualified=False)
    assert all(pin(row['path'])==row for row in inputs.values())
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
    return dict(output=pin(output),all_CRCs_match=report['all_CRCs_match'],body_CRCs=rows,owned_stack=stack)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('result','module','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(inspect(a.result,a.module,a.output)))


if __name__=='__main__':main()
