#!/usr/bin/env python3
"""Pin and inspect stock3.1 physical dependencies without mapping a device.

The optional ARM probe stops at the first missing MMIO access. Observing that
expected boundary is NOT an NTM/FFX success, media test or complete closure.
Original files are read-only; original prologues are restored only in private
Unicorn RAM. The bounded resident allocator remains actual compiled ARM code.
"""
from pathlib import Path
import argparse, collections, gc, hashlib, json, struct, sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from build_si3_resident import RAW_SHA, pin

BASE=0x10000000
# Explicit, reviewed spans. These are not inferred function-size metadata.
SPANS={
    'ASIC_cache_initializer':(0x10044534,0x1004456c),
    'ASIC_0101_predicate':(0x1004456c,0x10044598),
    'ASIC_0010_predicate':(0x10044598,0x100445bc),
    'NTM_0101_scratch_buffer':(0x1036f6f0,0x1036f738),
    'NTM_0010_pool_buffer':(0x1036f7a4,0x1036f824),
    'NTM_0010_clock':(0x1036f868,0x1036f894),
    'logical_sector_write':(0x10371d18,0x10371df0),
    'logical_byte_write':(0x10371ef8,0x10371fb8),
    'VBF_mount_candidate':(0x103731a4,0x10373274),
    'FIM_create_candidate':(0x1037ab2c,0x1037b07c),
    'FML_create_candidate':(0x1037c2c0,0x1037c664),
    'driver_option_query':(0x1037df60,0x1037e058),
    'option_fallback':(0x103824f4,0x10382778),
    'lower_create':(0x10384d68,0x10385058),
    'NTM_0101_create':(0x10387034,0x1038733c),
    'NTM_0101_controller_init':(0x10388b08,0x10388bb4),
    'NTM_0101_controller_reset':(0x10388c50,0x10388c8c),
    'NTM_0010_create':(0x1038b1c4,0x1038b4cc),
    'NTM_0010_controller_init':(0x1038c944,0x1038cb84),
    'NTM_0010_program_candidate':(0x1038d3e8,0x1038d5a4),
    'NTM_0010_erase_candidate':(0x1038d760,0x1038d870),
    'timeout_start':(0x10381688,0x10381724),
    'timeout_test':(0x10381724,0x1038175c),
    'tick_source':(0x1038fdf4,0x1038fe0c),
}
TABLES={
    'FIM_lists':(0x10aaec18,2),
    'FIM_list0':(0x10aaec10,2),
    'NTM_lists':(0x10aaec2c,2),
    'NTM_list0':(0x10aaec20,3),
    'NTM_0010_functions':(0x10aaecec,16),
    'NTM_0101_functions':(0x10aaecac,16),
}

def static_report(raw):
    import capstone as cs
    from capstone.arm import ARM_INS_BL,ARM_INS_BLX,ARM_OP_IMM,ARM_OP_MEM,ARM_REG_PC
    md=cs.Cs(cs.CS_ARCH_ARM,cs.CS_MODE_ARM);md.detail=True
    def word(a):
        assert BASE<=a<=BASE+len(raw)-4
        return struct.unpack_from('<I',raw,a-BASE)[0]
    functions={};text=[]
    for name,(start,end) in SPANS.items():
        body=raw[start-BASE:end-BASE]
        row=dict(start=start,end=end,bytes_sha256=hashlib.sha256(body).hexdigest(),calls=[],pc_literals=[])
        text.append('\n'+name+' '+hex(start)+'..'+hex(end))
        for i in md.disasm(body,start):
            text.append(f'{i.address:08x}  {i.bytes.hex():8s}  {i.mnemonic} {i.op_str}')
            if i.id in (ARM_INS_BL,ARM_INS_BLX):
                row['calls'].append(dict(pc=i.address,kind=i.mnemonic,
                    target=i.operands[0].imm if i.operands[0].type==ARM_OP_IMM else None,
                    operand=i.op_str))
            for o in i.operands:
                if o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC and not o.mem.index:
                    address=i.address+8+o.mem.disp
                    row['pc_literals'].append(dict(pc=i.address,address=address,value=word(address)))
        functions[name]=row
    tables={name:dict(address=a,words=[word(a+4*i) for i in range(n)]) for name,(a,n) in TABLES.items()}
    assert tables['NTM_list0']['words']==[0x10aaecec,0x10aaecac,0]
    assert tables['NTM_0010_functions']['words'][0]==0x1038b1c4
    assert tables['NTM_0101_functions']['words'][0]==0x10387034
    return dict(functions=functions,tables=tables,raw_va_end=BASE+len(raw),
        board_id_cache=0x10b01730,board_id_register=word(0x10044568),
        controller_option=0,controller_pointer_from_device_object_offset=0x10,
        ntm_list_index_option=0x2000,ntm_list_index_from_device_object_offset=0xc,
        complete_call_graph=False,
        limitations=['Selected linear disassembly includes literal pools; only audited ranges are claimed.',
            'Indirect call slots are retained as unresolved unless the explicit table is pinned above.',
            'No inference from OS6.4 function addresses or physical-component results.']), '\n'.join(text)+'\n'

def probe(build,raw):
    from verify_si3_resident import ResidentMachine
    class NoMedia:
        sectors=32768
        def read(self,*args):raise AssertionError('logical media must not be reached')
        def write(self,*args):raise AssertionError('logical media must not be reached')
        def sync(self,*args):raise AssertionError('logical media must not be reached')
    results=[]
    for name,asic,expected in [
        ('cached_observed_CM_family',0x101,(0x10388b50,0x8fff1008)),
        ('uncached_board_identity',0,(0x10044548,0x900a0000)),
        ('unsupported_ASIC',0xdead,None),
    ]:
        m=ResidentMachine(build,NoMedia());m.call('pnr_runtime_reset')
        changes=[]
        for pc in (0x10384d68,0x10387034,0x1038b1c4):
            before=bytes(m.u.mem_read(pc,8));original=raw[pc-BASE:pc-BASE+8]
            assert before!=original
            m.u.mem_write(pc,original)
            changes.append(dict(address=pc,profile_before=before.hex(),original_restored=original.hex()))
        def put(p,v):m.u.mem_write(p,struct.pack('<I',v))
        handle,obj,result=0x110e0000,0x110e0100,0x110e0200
        put(handle,obj);m.u.mem_write(obj,bytes(128));put(obj+0x10,0x8fff1000)
        put(0x10b01730,asic)
        visits=[];allocations=[]
        def entry(u,pc,size,data):
            visits.append(dict(pc=pc,args=[u.reg_read(r) for r in m.regs[:4]]))
        def allocate(u,pc,size,data):
            allocations.append(u.reg_read(m.regs[0]))
        for pc in [0x10384d68,0x1038b1c4,0x10387034,0x10388b08,0x1038c944]:
            m.u.hook_add(m.un.UC_HOOK_CODE,entry,begin=pc,end=pc)
        m.u.hook_add(m.un.UC_HOOK_CODE,allocate,
            begin=m.symbols['pnr_allocate'],end=m.symbols['pnr_allocate'])
        caught=None
        try:m.call(0x10384d68,handle,result,expected=0 if expected is None else None)
        except AssertionError as e:caught=str(e)
        if expected is None:
            observed=caught is None and not m.invalid and m.calls[-1]['result']==0 and m.stats()['heap_live']==0
        else:
            observed=bool(caught) and len(m.invalid)==1 and (
                m.invalid[0]['pc'],m.invalid[0]['address'])==expected and not m.calls[-1]['completed']
        observed=observed and not m.transport
        results.append(dict(name=name,expected_boundary_observed=observed,
            fixture=dict(board_cache_address=0x10b01730,board_cached_low24=asic,
                handle=handle,object=obj,object_bytes=128,controller_option=0x8fff1000),
            private_RAM_prologue_restorations=changes,entry_visits=visits,
            allocator_request_bytes=allocations,expected_unmapped=expected,
            call_assertion=caught,machine=m.report()))
        m = None;gc.collect()
    return dict(expected_boundaries_observed=all(r['expected_boundary_observed'] for r in results),
        cases=results,physical_backend_passed=False,NTM_initialization_completed=False,
        MMIO_mapped=False,NAND_file_opened=False,host_heap=False,host_file=False,
        scope='Three separate dependency probes; each has one CPU, actual ARM allocator, no device mapping. '
              'A deliberate unmapped fault is a dependency observation, not successful physical execution.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--build',type=Path,help='optional compiled resident BUILD.json for expected-boundary probes')
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=False)
    raw=args.raw.read_bytes();assert hashlib.sha256(raw).hexdigest()==RAW_SHA
    analysis,listing=static_report(raw)
    report=dict(schema='phoe-si34-stock31-physical-dependency-investigation/1',hardware=False,
        raw=pin(args.raw),source=pin(Path(__file__)),analysis=analysis,
        static_scope='Partial original3.1 instruction and explicit table dependencies; not a closure proof.',
        model_identity_source=pin(ROOT/'models/firebird/core-usb-pmu-pl022-v2/cm_identity_profile.h'))
    if args.build:
        build=json.loads(args.build.read_text());assert build['source']['sha256']==RAW_SHA
        report['build']=pin(args.build);report['elf']=build['elf']
        report['probe_source']=pin(ROOT/'tools/verify_si3_resident.py')
        report['ARM_boundary_probe']=probe(build,raw)
    (args.output/'DISASSEMBLY.txt').write_text(listing)
    report['disassembly']=pin(args.output/'DISASSEMBLY.txt')
    (args.output/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(raw_end=hex(analysis['raw_va_end']),
        expected_boundaries_observed=report.get('ARM_boundary_probe',{}).get('expected_boundaries_observed'),
        physical_backend_passed=False,output=str(args.output))))
    if args.build and not report['ARM_boundary_probe']['expected_boundaries_observed']:raise SystemExit(1)

if __name__=='__main__':main()
