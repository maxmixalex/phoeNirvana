#!/usr/bin/env python3
"""Compare pinned upstream DMA layouts and bounded original-code references.

Host reader only. A layout overlap, guessed ID, undefined read or code scan
without a full control-flow graph cannot establish CM hardware identity.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

from audit_si34_power_paths import CM24, STOCK31
from si34_reset_run import pin
from validate_si34_usb_cable_model import check

J4 = 'a5acac25926f27f8ea01aab2ad941a9d5f09d5dbc05e219f4065c8b322cb9139'
BOOT = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
UPSTREAM = {
    'linux-pl080.h': '04c0fb409622005545c75478fc18f5b684c92abe70645684f0449c20af0ee59f',
    'linux-amba-pl08x.c': '580eac50f020eae243f5d5184de476f9aac0976844d15ea9287322255e842d7a',
    'linux-arm-pl08x.yaml': '25d2c557f39819ab2676667b4b73a9a02cf89dc13552d12c00d0c4d3c4a278c7',
    'qemu-pl080.c': '2def8bcf1795fbd4641e01cb12a1643ca0496ebd9781667a9a74da03e7c807b6',
    'qemu-dma-directory.json': 'ca9c028720ccdc3f75b0e80f8b1fa91316e6f2f552a63e32ab677bb2a773129e',
    'qemu-dma-meson.build': 'e354182347c4fed87cce1e76701681f9658e5291c17f35ca7de0a5841cd51368',
    'linux-v4.14-arm-pl08x.txt': '4162898b31ce189d154580b9113ce55feb6df4b7c45329d991794071467baefd',
}


def scalar_definitions(text):
    """Strict selected header forms, no eval/preprocessor execution."""
    result = {}
    for line in text.splitlines():
        m = re.match(r'#define\s+((?:PL080|FTDMAC020)_\w+)\s+(.+)', line)
        if not m: continue
        name, expression = m.groups(); expression = expression.split('/*')[0].strip()
        plain = re.fullmatch(r'\(?(0x[0-9a-fA-F]+|\d+)\)?', expression)
        bit = re.fullmatch(r'BIT\((\d+)\)', expression)
        mask = re.fullmatch(r'GENMASK\((\d+),\s*(\d+)\)', expression)
        if plain: value = int(plain[1], 0)
        elif bit: value = 1 << int(bit[1])
        elif mask:
            hi, lo = map(int, mask.groups()); value = ((1 << (hi+1))-1) ^ ((1 << lo)-1)
        else: continue
        check(name not in result or result[name] == value, 'conflicting upstream definition')
        result[name] = value
    return result


def reference_scan(raw, base, thumb=False):
    """Conservative linear constant candidates, explicitly not a CFG proof.

    Constant chains stop at branches/calls and unsupported instructions.
    ARM literal loads, immediate ALU, copies, immediate loads/stores and
    common Thumb16 constant/address forms are supported. Conditional chains
    are possibilities, never claims that the predicate actually held.
    """
    regs = {}; found = []; step = 2 if thumb else 4
    def constant(value, origin): return (value & 0xffffffff, origin[-12:])
    def emit(pc, addr, op, origin, word):
        if 0xbc000000 <= addr < 0xbc010000:
            found.append(dict(pc=pc,address=addr,operation=op,encoded=word,
                constant_provenance=origin,instruction_mode='Thumb16' if thumb else 'ARM',
                executed=False,code_vs_data_not_proven=True))
    for offset in range(0, len(raw)-step+1, step):
        pc = base+offset; word = int.from_bytes(raw[offset:offset+step], 'little')
        if thumb:
            if word & 0xf800 == 0x2000: # MOV immediate
                regs[(word>>8)&7] = constant(word&255,[pc]); continue
            if word & 0xf800 == 0x4800: # LDR literal
                rd=(word>>8)&7; literal=((pc+4)&~3)+4*(word&255); o=literal-base
                if 0<=o<=len(raw)-4:regs[rd]=constant(struct.unpack_from('<I',raw,o)[0],[pc,literal])
                else:regs.pop(rd,None)
                continue
            if word & 0xf800 == 0: # LSL immediate
                rd,rm,shift=word&7,(word>>3)&7,(word>>6)&31
                if rm in regs:regs[rd]=constant(regs[rm][0]<<shift,regs[rm][1]+[pc])
                else:regs.pop(rd,None)
                continue
            if word & 0xf000 == 0x3000: # ADD/SUB immediate
                rd=(word>>8)&7
                if rd in regs:regs[rd]=constant(regs[rd][0]+(-1 if word&0x800 else 1)*(word&255),regs[rd][1]+[pc])
                continue
            if word & 0xf000 == 0x6000: # word load/store, immediate offset
                rd,rn=word&7,(word>>3)&7
                if rn in regs:emit(pc,regs[rn][0]+4*((word>>6)&31),'read' if word&0x800 else 'write',regs[rn][1],word)
                if word&0x800:regs.pop(rd,None)
                continue
            regs.clear(); continue
        # All branches/calls and condition=1111 extensions discard tracking.
        if word>>28 == 15 or word & 0x0e000000 == 0x0a000000:
            regs.clear();continue
        if word & 0x0c000000 == 0x04000000 and not word & (1<<25):
            rd,rn=(word>>12)&15,(word>>16)&15; immediate=word&4095
            known=(pc+8,[pc]) if rn==15 else regs.get(rn)
            if known:
                address=known[0]+((1 if word&(1<<23) else -1)*immediate if word&(1<<24) else 0)
                emit(pc,address,'read' if word&(1<<20) else 'write',known[1],word)
                if word&(1<<20) and rn==15 and word&(1<<24) and not word&(1<<22):
                    o=address-base
                    if 0<=o<=len(raw)-4:regs[rd]=constant(struct.unpack_from('<I',raw,o)[0],known[1]+[address])
                    else:regs.pop(rd,None)
                elif word&(1<<20):regs.pop(rd,None)
            elif word&(1<<20):regs.pop(rd,None)
            if word&(1<<21) or not word&(1<<24):regs.pop(rn,None)
            if rd==15 and word&(1<<20):regs.clear()
            continue
        if word & 0x0e000000 == 0x02000000:
            op,rn,rd=(word>>21)&15,(word>>16)&15,(word>>12)&15
            imm,rot=word&255,((word>>8)&15)*2
            value=((imm>>rot)|(imm<<(32-rot)))&0xffffffff if rot else imm
            origin=[pc]
            if op==13:pass
            elif op==15:value=~value
            elif op in (8,9,10,11):continue # tests change no general register
            elif rn in regs and op in (0,1,2,4,12,14):
                lhs,chain=regs[rn];origin=chain+[pc]
                value={0:lambda:lhs&value,1:lambda:lhs^value,2:lambda:lhs-value,
                       4:lambda:lhs+value,12:lambda:lhs|value,14:lambda:lhs&~value}[op]()
            else:regs.pop(rd,None);continue
            regs[rd]=constant(value,origin)
            if rd==15:regs.clear()
            continue
        if word & 0x0fe00ff0 == 0x01a00000: # MOV register, no shift
            rd,rm=(word>>12)&15,word&15
            if rm in regs:regs[rd]=constant(regs[rm][0],regs[rm][1]+[pc])
            else:regs.pop(rd,None)
            if rd==15:regs.clear()
            continue
        if word & 0x0e000000 == 0x08000000 and ((word>>16)&15)==13: # stack transfer
            if word&(1<<20):
                for r in range(16):
                    if word&(1<<r):regs.pop(r,None)
                if word&(1<<15):regs.clear()
            regs.pop(13,None);continue
        # Comparisons in register form also preserve the tracked registers.
        if word & 0x0c000000 == 0 and ((word>>21)&15) in (8,9,10,11):continue
        regs.clear()
    return found


def host_controls():
    words=lambda *v:struct.pack('<'+'I'*len(v),*v)
    # Deliberately synthetic host fixtures; no ARM emulator or register model.
    cases=[('ARM combined base plus PID',words(0xe3a0020b,0xe3800303,0xe2800efe,0xe5901000),False,[0xbc000fe0]),
           ('ARM unknown load kills base',words(0xe3a0032f,0xe5920000,0xe5901000),False,[]),
           ('ARM call boundary stops chain',words(0xe3a0032f,0xeb000000,0xe5901000),False,[]),
           ('Thumb literal-free base',struct.pack('<3H',0x20bc,0x0600,0x69c1),True,[0xbc00001c])]
    result=[]
    for name,data,thumb,want in cases:
        got=reference_scan(data,0x10000000,thumb);check([r['address']for r in got]==want,name)
        result.append(dict(name=name,input_hex=data.hex(),addresses=want,passed=True,synthetic=True))
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--workspace',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args();w=a.workspace.resolve()
    check(not a.output.exists(),'new output required');u=w/'power-subtype-r1/upstream';manifest=json.loads((u/'SOURCES.json').read_text())
    texts={};sources=[]
    for name,digest in UPSTREAM.items():
        f=u/name;r=pin(f);check(r['sha256']==digest,'upstream source differs: '+name)
        row=next(x for x in manifest if x['name']==name);check(row['sha256']==digest and row['bytes']==r['bytes'],'source manifest differs')
        sources.append(dict(**r,url=row['url']));texts[name]=f.read_text()
    defs=scalar_definitions(texts['linux-pl080.h'])
    selected=['PL080_EN_CHAN','PL080_CONFIG','PL080_SYNC','PL080_CH_SRC_ADDR','PL080_CH_DST_ADDR','PL080_CH_LLI','PL080_CH_CONTROL','PL080_CH_CONFIG',
        'FTDMAC020_CH_BUSY','FTDMAC020_CSR','FTDMAC020_SYNC','FTDMAC020_REVISION','FTDMAC020_FEATURE',
        'FTDMAC020_CH_CSR','FTDMAC020_CH_CFG','FTDMAC020_CH_SRC_ADDR','FTDMAC020_CH_DST_ADDR','FTDMAC020_CH_LLP','FTDMAC020_CH_SIZE',
        'PL080_CONFIG_ACTIVE','PL080_CONFIG_HALT','FTDMAC020_CH_CFG_BUSY','FTDMAC020_CH_CSR_EN','FTDMAC020_CH_CSR_ABT']
    check([defs[x]for x in selected[:8]]==[28,48,52,0,4,8,12,16],'PL08x offsets differ')
    check([defs[x]for x in selected[8:19]]==[32,36,44,48,52,0,4,8,12,16,20],'FT offsets differ')
    directory=json.loads(texts['qemu-dma-directory.json']);names=sorted(x['name']for x in directory)
    check('pl080.c'in names and not any('ftdmac'in x.lower()for x in names),'QEMU directory differs')
    check('FTDMAC020'not in texts['qemu-pl080.c'] and 'ftdmac'not in texts['qemu-dma-meson.build'].lower(),'QEMU scope differs')
    files=[('CM31',w/'recovery/inputs/stock31/stock31-component/inputs/cm31-snapshot107-main.bin',STOCK31,0x10000000),
        ('Boot1',w/'recovery/inputs/history-entry/history/inputs/boot1.img',BOOT,0)]
    scans={}
    for name,path,digest,base in files:
        raw=path.read_bytes();check(hashlib.sha256(raw).hexdigest()==digest,'original source differs')
        scans[name]=dict(source=pin(path),ARM=reference_scan(raw,base),Thumb16=reference_scan(raw,base,True),
            complete_control_flow_or_indirect_reference_coverage=False,
            absent_candidate_does_not_mean_device_unused=True)
    cm=w/'recovery/inputs/history-entry/history/inputs/CM24.raw';jp=w/'recovery/lean-inputs/j4-decoded-raw.bin'
    cb,jb=cm.read_bytes(),jp.read_bytes();check(hashlib.sha256(cb).hexdigest()==CM24 and hashlib.sha256(jb).hexdigest()==J4,'composite source differs')
    lo,hi=0x40280,0x405dc;check(cb[lo:hi]==jb[lo:hi],'J4 DMA region changed')
    region=dict(start=0x10000000+lo,end=0x10000000+hi,bytes=hi-lo,sha256=hashlib.sha256(cb[lo:hi]).hexdigest(),hex=cb[lo:hi].hex())
    check(struct.unpack_from('<I',jb,0x40504)[0]==0xe1a00000,'known substituted instruction changed')
    model=w/'recovery/ordinary-base/cp15-model/core-usb-pmu-pl022-v2/cx2.cpp'
    check(pin(model)['sha256']=='90ee64414ece1776f609a5d4e3e839df393bba24b4f3b371a2cdcf11ac025fa3','CXII model source differs')
    provenance=[]
    for path,field in [(w/'recovery/LEAN-CHECKPOINT-PLAN.json','immutable_inputs'),
                       (w/'phoeNirvana/evidence/si34-lean/RESULT.json','source_inputs')]:
        doc=json.loads(path.read_text());entry=next(x for x in doc[field]if x.get('sha256')==J4)
        provenance.append(dict(source=pin(path),field=field,J4=entry))
    index_path=w/'checkpoints/HISTORY-RECOVERY-INDEX.json';index=json.loads(index_path.read_text())
    lineage=index['branch_identity']['J4'];check(lineage['raw']['sha256']==J4,'J4 indexed lineage differs')
    provenance.append(dict(source=pin(index_path),field='branch_identity/J4',value=lineage))
    pnrs=w/'recovery/lean-inputs/resource.pnrs.tns';envelope=pnrs.read_bytes()
    check(hashlib.sha256(envelope).hexdigest()=='d8d75feb8accbed263af3450f423205c267b300aef67387e4b18fb26755f64b8','PNRS differs')
    payload=envelope[1024:];package_hash=hashlib.sha256(payload).hexdigest()
    check(package_hash=='7a7fea033432820d204d0daeec73fdbf64dfaed9e1d56bf55d47381e0d0d39a0','preserved package differs')
    check(struct.unpack_from('<III',envelope,8)==(1,1024,len(payload)) and envelope[24:56]==bytes.fromhex(package_hash),'PNRS header differs')
    bridge_path=w/'recovery/bridge-audit-20261209.json';bridge=json.loads(bridge_path.read_text())
    original_package=next(x for x in bridge['firmware_and_build_inputs']if x['sha256']==package_hash)
    firmware=w/'recovery/cx64-source/overlay/verification/cx19-independent-review-r1/original-inputs/firmware.py'
    check(pin(firmware)['sha256']=='51d0f12e1321df274328c3ef82f9dc8e4f436f5e201d2089b18c0ca7030bb1e0','retained package reader differs')
    spec=importlib.util.spec_from_file_location('si34_retained_firmware_reader',firmware)
    fw=importlib.util.module_from_spec(spec);sys.modules[spec.name]=fw;spec.loader.exec_module(fw)
    package_report,members=fw.package(payload)
    load_address,flags=fw.descriptor(members['TI-Nspire.hdr'],fw.parse_fields(members['TI-Nspire.hdr'],header_padding=True))
    check((load_address,flags)==(0x10000000,24),'preserved CXII image format differs')
    package_provenance=dict(PNRS=pin(pnrs),payload_offset=1024,bytes=len(payload),sha256=package_hash,
        Bridge_audit=pin(bridge_path),Bridge_observed_package=original_package,reader=pin(firmware),package=package_report,
        main_image_load_address=load_address,main_image_flags=flags,
        advertised_decoded_bytes=int(members['TI-Nspire.dat'].strip()),
        flags_meaning=['3DES-CBC','deflate-wrapper'],main_image_decrypted=False,decoded_kernel_written=False,
        signature_verified=False,missing='A separately sourced CXII executable-payload decode prerequisite, or an independently verified unmodified decoded kernel; CM Boot1 is not substituted for a CXII key-injected BootROM')
    report=dict(schema='si34-readonly-DMA-subtype-audit/1',tool=pin(Path(__file__)),upstream=sources,
        upstream_definitions={k:defs[k]for k in selected},QEMU_scope=dict(version='v9.2.0',directory_names=names,
            FTDMAC020_model_found_in_inspected_dma_directory=False,PL080_PL081_model_only_in_inspected_source=True,
            QEMU_invalid_offset_and_soft_request_reads_return_zero=True,that_zero_policy_admitted_for_CM=False),
        Linux_scope=dict(version='v6.12',FTDMAC020_has_separate_enable_busy_abort_layout=True,
            binding_supplies_primecell_periphid_0003b080=True,software_supplied_ID_proves_hardware=False,
            reg_busy_pointer_expression='ch->base + FTDMAC020_CH_BUSY',
            reg_busy_pointer_not_independent_TI_register_map_proof=True,
            board_reset_clock_describes_Gemini_not_CM=True),
        original_reference_candidates=scans,host_controls=host_controls(),
        decoded_source_boundary=dict(CM24=pin(cm),J4=pin(jp),identical_region=region,
            J4_filename_or_region_equality_proves_pristine=False,
            known_Nop_at_10040504=True,source_must_precede_compatibility_replacements=True),
        J4_provenance=provenance,preserved_package_provenance=package_provenance,
        existing_CXII_model=dict(source=pin(model),subtype_comment='FTDMAC020',
            global_csr=0x24,channel_control=0x100,channel_config=0x104,source_address=0x108,destination_address=0x10c,size=0x114,
            enabled_channel_1c_is_constant_zero_in_existing_source=True,CM_mapping_allowed=False),
        distinguishing_observations=[
            dict(question='PL08x versus FTDMAC020',required='an unmodified original initialization/transfer sequence with base provenance and all source/destination/length/configuration writes; +1C alone does not distinguish',
                PL08x='global enable+30; channel source+100,destination+104,LLI+108,control+10C,enable+110',
                FTDMAC020='global enable+24; channel CSR+100,CFG+104,source+108,destination+10C,LLP+110,size+114'),
            dict(question='PL080 versus PL081',required='independent valid hardware identity/integration evidence; stock programming of channel>=2 can distinguish software expectations, but lack of that programming cannot prove only two channels'),
            dict(question='gated bus readable versus gated engine only',required='authoritative TI clock-domain/reset integration or already authorized independent observation; generic IP manuals and model-invented responses cannot decide'),
            dict(question='unknown legacy DMA state versus known reset/program history',required='complete source-logged original Boot1+Boot2 cold-reset history, no missing BC trace, then exact state serialization; this bounds model behavior but does not replace physical identity evidence')],
        minimum_cold_observation=dict(status='plan only; not executed',start='before first original Boot1 instruction after an independently recorded true model reset',
            stop='first BC access or first unsupported operation; retain original stop semantics',
            windows=['BC000000..BC00FFFF all widths/directions including PID/feature/channel references','900B0018/20 clock writes','original PC/registers/call provenance at each access'],
            trace_saturation_must_stop_observation=True,UI_loops_required=False,failed_Off_snapshot_resume=False,
            hardware_state_read_by_unimplemented_model_is_not_evidence=True),
        model_changed=False,guest_executed=False,NAND_accessed=False,controller_subtype_established=False)
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(output=pin(a.output),candidates={k:{m:len(v[m])for m in ('ARM','Thumb16')}for k,v in scans.items()},controller_subtype_established=False)))


if __name__=='__main__':main()
