#!/usr/bin/env python3
"""Read the retained CM Off GPIO alias defect; never run guest or open NAND."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from verify_si2_runtime_state import Snapshot
sys.path.insert(0, str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import pin, check, read_ram, Memory


def exact(row):
    check(pin(row['path']) == row, 'input changed: '+row['path'])


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args();w=a.workspace.resolve();repo=Path(__file__).resolve().parents[1]
    run=w/'power-checks/stock-Off-v2-replay-r1'
    check(pin(run/'RESULT.json')['sha256']=='91d642256fa6895f25680054a3eb6bfe7d0cf82bd09e12a9668e86967e4263e8','wrong retained run')
    result=json.loads((run/'RESULT.json').read_text())
    for row in [result['model'],result['inputs']['snapshot'],result['inputs']['stock31'],
                result['outputs']['trace.jsonl'],result['outputs']['final.snp']]: exact(row)
    frozen=Path(result['model']['path']).parent.parent
    manifest=json.loads((frozen/'SOURCE.json').read_text())
    frozen_sources=[]
    for name in ('misc.c','misc.h','mem.c'):
        path=frozen/'core-usb-pmu-pl022-v2'/name
        row=next(r for r in manifest['parent_source']['source_files'] if r['relative']=='core-usb-pmu-pl022-v2/'+name)
        p=pin(path);check((p['bytes'],p['sha256'])==(row['bytes'],row['sha256']),'frozen source pin differs')
        frozen_sources.append(p)
    with Path(result['model']['path']).open('rb') as f:
        elf=ELFFile(f);symtab=elf.get_section_by_name('.symtab')
        symbols={s.name:s for s in symtab.iter_symbols()}
        check(int(symbols['gpio']['st_size'])==48 and int(symbols['memctl_cx']['st_size'])==12,'GPIO ABI differs')
        s=symbols['gpio_write'];sec=elf.get_section(s['st_shndx']);off=int(s['st_value'])-int(sec['sh_addr'])
        data=sec.data()[off:off+int(s['st_size'])]
        symbol=dict(name='gpio_write',address=int(s['st_value']),bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
    def gpio_snapshot(path):
        s=Snapshot(path,{'nand':4232,'arm':204,'cpu_events':4})
        off=s.memory_offset+65*1024*1024+12;s.f.seek(off);b=s.exact(48);s.finish()
        return b,dict(source=pin(path),decompressed_offset=off,raw_hex=b.hex(),
            fields={n:list(b[i*8:i*8+8])for i,n in enumerate(('direction','output','input','invert','sticky','unknown_24'))})
    initial,initial_row=gpio_snapshot(result['inputs']['snapshot']['path'])
    final,final_row=gpio_snapshot(result['outputs']['final.snp']['path'])
    rows=[json.loads(line)for line in (run/'trace.jsonl').read_text().splitlines()]
    mmio=[r for r in rows if r['kind']=='mmio']
    check(len(mmio)==result['summary']['mmio_accesses'],'trace MMIO count differs')
    gp=[r for r in mmio if 0x90000000<=r['address']<0x90010000]
    state=bytearray(initial);fields={0x10:0,0x14:8,0x1c:24,0x20:32,0x24:40}
    for r in gp:
        check(r['width']==1 and r['address']&3==0,'unexpected GPIO width/alignment')
        reg=r['address']&0x3f;p=(r['address']>>6)&(3 if r['write']else 7)
        if r['write']: state[fields[reg]+p]=r['value']&255
        else:
            value=(state[16+p]|state[8+p])if reg==0x18 else state[fields[reg]+p]
            check(value==r['value'],'old GPIO replay differs at step '+str(r['step']))
    check(bytes(state)==final,'full final GPIO state mismatch')
    check(len(gp)==162,'unexpected retained trace')
    raw=Path(result['inputs']['stock31']['path']).read_bytes()
    check(hashlib.sha256(raw).hexdigest()=='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d','original stock raw differs')
    ram,layout=read_ram(result['outputs']['final.snp']['path'],result['summary']);m=Memory(ram,result['summary']['ttbr'])
    code=[];md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    ranges=[(0x100b3110,0x100b3128),(0x100b31b0,0x100b369c),(0x100b3f8c,0x100b3fe4),(0x100b58f0,0x100b5908)]
    for lo,hi in ranges:
        b=raw[lo-0x10000000:hi-0x10000000];check(m.read(lo,hi-lo)==b,'actual original instructions differ')
        code.append(dict(start=lo,end=hi,hex=b.hex(),sha256=hashlib.sha256(b).hexdigest(),snapshot_equal=True,
            words=[dict(address=lo+j,hex=b[j:j+4].hex(),decode=[i.mnemonic+' '+i.op_str for i in md.disasm(b[j:j+4],lo+j)])for j in range(0,len(b),4)],
            literal_pools_are_data_not_a_proven_control_flow_graph=True))
    for r in gp:
        check(m.read(r['pc'],4)==raw[r['pc']-0x10000000:r['pc']-0x10000000+4],'GPIO caller differs from original raw')
    late=[r for r in gp if r['step']>=5539277]
    check([(r['pc'],r['address'],r['value'],r['write'])for r in late]==[
        (0x100b3258,0x90000154,0,False),(0x100b3274,0x90000154,16,True),
        (0x100b3420,0x90000154,0,False),(0x100b343c,0x90000154,8,True)],'Off suffix differs')
    inputs=dict(result=pin(run/'RESULT.json'),trace=pin(run/'trace.jsonl'),raw=result['inputs']['stock31'],
        model=result['model'],model_manifest=pin(frozen/'SOURCE.json'),reporter=pin(__file__),
        historical_closure=pin(w/'power-closure-r1/REPORT.json'),
        subtype_sources=pin(w/'power-subtype-r1/upstream/SOURCES.json'))
    primary_cache=[]
    for row in json.loads((w/'power-subtype-r1/upstream/SOURCES.json').read_text()):
        p=pin(w/'power-subtype-r1/upstream'/row['name'])
        check((p['bytes'],p['sha256'])==(row['bytes'],row['sha256']),'cached primary source changed')
        primary_cache.append(dict(**p,url=row['url']))
    report=dict(schema='cm-original-power-gpio-audit/1',inputs=inputs,frozen_sources=frozen_sources,
        model_GPIO_symbol=symbol,initial=initial_row,final=final_row,snapshot_layout=layout,
        independently_rehashed_primary_cache=primary_cache,
        all_GPIO_MMIO=gp,all_GPIO_caller_words_original=True,all_GPIO_reads_reproduced=True,
        old_alias_model_final_all_48_bytes_equal=True,source_code=code,Off_suffix=late,
        defect='Read indexes ports0..7; write indexes ports0..3, aliasing port5 to port1.',
        component_expected_RMW='For isolated initial port5 output=0, OR0x10 then OR0x08 gives0x18; corrected full guest flow not predicted.',
        DMA=dict(last_read=[r for r in mmio if 0xbc000000<=r['address']<0xbc010000],
                 failed_read_value_valid=False,subtype_confirmed=False,state_known=False),
        OTG=dict(diagnostic_records=[r for r in rows if r['kind']=='diagnostic-gated-OTG-read'],
                 gate_accessibility_proven=False,GPIO_external_circuit_function_proven=False),
        guest_executed=False,NAND_opened=False,original_files_modified=False,
        power_sleep_qualified=False,old_snapshot_semantic_acceptance_inherited=False,
        next_model_requirement='New independent source identity/admission and cold reconstruction; do not repair or reinterpret a legacy GPIO snapshot as hardware-correct.')
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(pin(a.output)))


if __name__=='__main__':main()
