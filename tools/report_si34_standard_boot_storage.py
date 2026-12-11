#!/usr/bin/env python3
"""Read an exact Standard-r5 endpoint; no execution, media copy or state edits.

This is a frozen-endpoint observation, not a general unwind/acceptance engine.
Only the original ARM frame-pointer chain and explicitly decoded compiler stack
allocations are admitted. NAND sequence fifths are not time intervals.
"""
import argparse
import collections
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
sys.path.insert(0, str(Path(__file__).resolve().parent / 'si34_launcher_handoff'))
from read_stock_vfs import read_ram, Memory, pin, check

RESULT_SHA = '2a8f6be2c472eb056b1a69abe36c1673fe73099c8fdc6836d765913f1029cb87'
SNP_SHA = '39c3ecf9cbbd6cf21e1a103342799d61a0beddac9185767390bb5b77e818e2fc'
RAW_SHA = 'c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
ELF_SHA = '516e06f6698ba374b8740fd5e90929f03f3a166e34f5ff78ed8ed1d30a71937d'
STATS = ('initialized mounted busy fault last_sequence calls reads writes syncs '
         'lower_calls lower_completed_sectors allocation_calls allocation_failures '
         'heap_live heap_peak heap_blocks heap_blocks_peak locks_live locks_peak diagnostics').split()

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--expect-result', default=RESULT_SHA)
    a = ap.parse_args(); b = a.workspace.resolve()
    seg = b/'runs/integrated-standard-r5/installed-standard-boot-r1/segment'
    resident = b/'builds/integrated-standard-r5/resident'
    paths = {'result': seg/'RESULT.json', 'snapshot': seg/'final.snp',
             'original31': b/'recovery/inputs/stock31/stock31-component/inputs/cm31-snapshot107-main.bin',
             'resident_elf': resident/'resident31.elf', 'resident_build': resident/'BUILD.json',
             'runtime': b/'builds/integrated-standard-r5/runtime/runtime.json', 'plan': seg/'PLAN.json', 'nand_audit': seg/'nand.jsonl.gz',
             'trace': seg/'trace.jsonl.gz', 'model_log': seg/'model.log', 'reporter': Path(__file__),
             'snapshot_reader': Path(__file__).resolve().parent/'si34_launcher_handoff/read_stock_vfs.py'}
    paths.update({f'source_{n}': resident/'source/src'/n for n in (
        'resident/resident31.c', 'resident/resident31.h', 'resident/resident_format3.c',
        'resident/resident_format3.h', 'resident/resident_physical31.c',
        'resident/resident_physical31.h', 'stock_container/pnsc_transaction.c',
        'stock_container/pnsc_transaction.h', 'stock_container/pnst_rel31_io.c',
        'stock_container/pnst_rel31_io.h')})
    pins = {k: pin(p) for k,p in paths.items()}
    for k,h in [('result',a.expect_result),('snapshot',SNP_SHA),('original31',RAW_SHA),('resident_elf',ELF_SHA)]:
        check(pins[k]['sha256']==h, 'wrong frozen input: '+k)
    result = json.loads(paths['result'].read_text()); s = result['summary']
    check(s['registers'][15]==272172740==0x103906c4, 'wrong endpoint PC')
    ram, layout = read_ram(paths['snapshot'],s); m = Memory(ram,s['ttbr'])
    raw = paths['original31'].read_bytes(); cs = Cs(CS_ARCH_ARM,CS_MODE_ARM)
    sy = json.loads(paths['resident_build'].read_text())['symbols']
    def words(addr,n): return list(struct.unpack('<'+'I'*n,m.read(addr,4*n)))
    def dis(addr,n): return [dict(pc=hex(i.address),instruction=i.mnemonic+' '+i.op_str,bytes=i.bytes.hex()) for i in cs.disasm(m.read(addr,n),addr)]
    def equal_stock(addr,n):
        observed = m.read(addr,n); expected = raw[addr-0x10000000:addr-0x10000000+n]
        check(observed==expected, 'stock bytes differ at '+hex(addr))
        return dict(va=hex(addr),pa=hex(m.pa(addr)),bytes=n,sha256=hashlib.sha256(observed).hexdigest(),original_equal=True)
    with paths['resident_elf'].open('rb') as f:
        elf=ELFFile(f); t=elf.get_section_by_name('.text'); text=t.data(); va=int(t['sh_addr'])
        actual=b''.join(m.read(va+i,min(4096,len(text)-i))for i in range(0,len(text),4096))
        patches=json.loads(paths['runtime'].read_text())['configuration_patches']
        check([p['field']for p in patches]==['request_ptr','payload_ptr'],'unreviewed ELF configuration patch')
        expected=bytearray(text)
        for p in patches:
            off=p['address']-va; before=bytes.fromhex(p['before']);after=bytes.fromhex(p['after'])
            check(len(before)==len(after)==4 and expected[off:off+4]==before,'configuration original mismatch')
            expected[off:off+4]=after
        check(actual==expected,'resident .text differs from pinned ELF and recorded two-pointer binding')
        text_identity=dict(va=hex(va),bytes=len(text),elf_sha256=hashlib.sha256(text).hexdigest(),bound_sha256=hashlib.sha256(expected).hexdigest(),actual_equal=True,configuration_patches=patches)
    code=[equal_stock(lo,n)for lo,n in [(0x10390610,264),(0x10389c00,260),(0x1036f8ac,0x2fc)]]
    frames=[]; fp=s['registers'][11]; leaf=dict(fp=hex(fp),lr=hex(s['registers'][14]),locals=words(fp-32,9))
    fp=words(fp,1)[0]  # verified leaf: str fp,[sp,#-4]!; add fp,sp,#0
    for _ in range(40):
        check(s['registers'][13]<=fp<0x11100000,'frame outside private stack')
        prev,lr=words(fp-4,2); ins=dis(lr-4,4)
        check(len(ins)==1 and ins[0]['instruction'].split()[0] in ('bl','blx'),'return not after call')
        row=dict(fp=hex(fp),saved_fp=hex(prev),return_pc=hex(lr),call=ins)
        if lr<0x11000000:row['original_callsite']=equal_stock(lr-4,4)
        frames.append(row)
        if prev<=fp:break
        fp=prev
    check(frames[-1]['fp']=='0x110fff0c' and frames[-1]['return_pc']=='0x11e01cb0','unexpected original/native boundary')
    # Optimized native_write + write_at each push six registers (24B).
    # pnst_write pushes nine +44B locals (80B); pnr3_write pushes five +20B (40B).
    optimized=[]; sp=0x110fff10
    for name,size,lr_off,want in [('native_write',24,20,0x11e03e3c),('write_at',24,20,0x11e035a0),
                                 ('pnst_write',80,76,0x11e0235c),('pnr3_write',40,36,0x11e00d48)]:
        lr=words(sp+lr_off,1)[0]; check(lr==want,'optimized return differs: '+name)
        optimized.append(dict(function=name,sp=hex(sp),frame_bytes=size,stack_words=words(sp,size//4),
                              return_pc=hex(lr),prologue=dis(sy[name],min(48,size*2)),call=dis(lr-4,4)))
        sp+=size
    pnst_sp=0x110fff40; record=words(pnst_sp+8,8)
    check(record==[2599,1,1,3422,1,0x3f55d17f,2599,0],'in-flight record differs')
    service=dict(zip(STATS,words(sy['pnr_stats'],20)))
    config=words(sy['pnr_configuration'],14); request_addr=config[12]
    request=dict(zip(('magic','version','op','epoch','lba','count','payload','sequence','status','completed'),words(request_addr,10)))
    request['status']=struct.unpack('<i',m.read(request_addr+32,4))[0]
    check(request['sequence']==563 and request['op']==2 and request['lba']==3422 and request['count']==1,'request differs')
    layout_words=words(sy['pnr3_layout'],6);check(layout_words==[2568,0,64,40,2548,2560],'unreviewed service layout')
    base=sy['pnr_format3']; tw=words(base,18)
    tx=dict(state=tw[8],busy=tw[9],generation=tw[10],slot=tw[11],last_lba=tw[12],last_count=tw[13],
            last_crc=tw[14],last_txid=tw[16]+(tw[17]<<32))
    binding=words(tw[1],2);owner=words(binding[0],18)
    owner=dict(zip(('native','lease','commit','lease_owner','commit_owner','fd','last_native_result','last_error',
                    'epoch','active','busy','file_bytes','size_known','header_bound','durability','reads','writes','syncs'),owner))
    physical=dict(zip(('state','failure_stage','fim','fml','vbf','capacity_bytes','sectors','syncs','format_denials'),words(sy['pnr_physical31_stats'],9)))
    counts=collections.Counter(); mutations=[]; audit_summary=None; audit_coverage=None
    with gzip.open(paths['nand_audit'],'rt') as f:
        for line in f:
            v=json.loads(line);counts[v['kind']]+=1
            if v['kind']=='mutation-committed':mutations.append(v)
            elif v['kind']=='summary':audit_summary=v
            elif v['kind']=='audit-coverage':audit_coverage=v
    check(audit_coverage and audit_coverage['complete'] and not audit_coverage['overflow'],'incomplete audit')
    check(len(mutations)==counts['mutation-intent']==15501,'mutation coverage differs')
    fifths=[]
    for j in range(5):
        q=mutations[len(mutations)*j//5:len(mutations)*(j+1)//5]
        fifths.append(dict(ordered_fifth=j+1,count=len(q),unique_rows=len({v['row']for v in q}),
            first_seq=q[0]['seq'],last_seq=q[-1]['seq'],first_row=q[0]['row'],last_row=q[-1]['row'],
            minimum_row=min(v['row']for v in q),maximum_row=max(v['row']for v in q),
            command_counts=dict(collections.Counter(hex(v['value'])for v in q))))
    timed=[]
    for p in sorted(seg.glob('frame-*.json')):
        v=json.loads(p.read_text());timed.append(dict(input=pin(p),pc=v.get('pc'),registers=v.get('registers'),
                                                    instructions=v.get('instructions'),guest_elapsed_ns=v.get('guest_elapsed_ns')))
    out=dict(schema='si34-standard-r5-storage-endpoint/1',guest_executed=False,media_materialized=False,
        inputs=pins,snapshot_layout=layout,resident_text=text_identity,stock_code=code,
        PC=dict(decimal=272172740,hex='0x103906c4',earlier_decimal=272038172,earlier_hex=hex(272038172)),
        service=service,physical_service=physical,file_owner=owner,current_request=request,
        format3_layout=layout_words,format3_tail=words(base+2548,4),transaction=tx,
        transaction_inflight=dict(txid=2599,lba=3422,count=1,slot=1,payload_file_offset=14336,
            phase='first journal payload write; before its sync, descriptor write and replay',record_words=record),
        flush_stats=words(sy['pnr_physical31_flush_stats'],4),leaf=leaf,original_frames=frames,optimized_frames=optimized,
        code_excerpts={hex(lo):dis(lo,n)for lo,n in [(0x10390610,264),(0x10389c00,260),(0x1036f8ac,200),
                                                  (0x11e03540,120),(0x11e03d70,240),(0x11e01c40,140)]},
        timed_frames=timed,nand=dict(counts=dict(counts),summary=audit_summary,coverage=audit_coverage,
            ordered_mutation_fifths=fifths,last_ten=mutations[-10:],
            read_confirm_to_program_command_ratio=audit_summary['commands']['30']/audit_summary['program_attempts']),
        findings=['Current PC is bounded original3.1 tag parity/ECC computation under native REL write, not a waiting MMIO read.',
            '45s/65s samples lie in original256-byte NAND ECC generation; these snapshots do not retain per-frame RAM counters.',
            '562 requests completed and 549 writes returned success. Sequence563 / transaction2599 remains in flight.',
            'Physical lower_completed_sectors is unused logical-backend accounting; its zero is not a failed physical transfer.',
            'NAND mutations span changing rows and 125 erases, with substantial read-command overhead.',
            'Observed progress is consistent with storage initialization; this report alone does not prove every loop terminates or Home is reached.'],
        limits=['Mutation fifths partition event sequence, not guest time. Audit read commands are aggregate counts, not payload or timing observations.',
            'Read/program command ratio is not byte write amplification or physical-media timing.',
            'busy=1 is expected inside a call and is not a quiescent endpoint. No new reset, sleep, UI or physical qualification.'])
    check(pins=={k:pin(p)for k,p in paths.items()},'input changed during report')
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(report=pin(a.output),completed_requests=service['calls'],current_sequence=request['sequence'],
                         pending_txid=2599,programs=audit_summary['program_attempts'],Home_qualified=False)))
if __name__=='__main__':main()
