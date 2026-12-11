#!/usr/bin/env python3
"""Read the retained CM3.1 Off failure, its driver closure, and 6.4 evidence.

No guest execution, NAND materialization, register reads/writes, model changes,
or physical-hardware access. Original instructions and actual saved RAM are
evidence; a candidate controller manual is not a TI identity or state proof.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from audit_si34_power_paths import STOCK31, CM24
from si34_reset_run import pin
from validate_si34_usb_cable_model import check, exact
sys.path.insert(0, str(Path(__file__).parent / 'si34_launcher_handoff'))
from read_stock_vfs import Memory, read_ram

REPLAY = '91d642256fa6895f25680054a3eb6bfe7d0cf82bd09e12a9668e86967e4263e8'
OLDER = '23faa9c4078dfc0e54db2ab5ac1c18a8220042fdf5527616a80824a9b4e7ea2b'
BOOT1 = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
CODE = {
    'ASIC_identity': (0x10044534, 0x100445bc),
    'Off_entry_and_IRQ_disable': (0x100b5414, 0x100b54b4),
    'Off_CM_broadcast_then_DMA_poll': (0x100b58f0, 0x100b5908),
    'DMA_query_PMUGate_guard': (0x100b3f8c, 0x100b3fe4),
    'OTG_ID_query': (0x100b3110, 0x100b3128),
    'OTG_GPIO_branch': (0x100b31b0, 0x100b333c),
    'power_broadcast_wrappers': (0x100b71a0, 0x100b71f0),
    'driver_broadcast': (0x100447ac, 0x10044890),
    'driver_dispatch': (0x1026eda0, 0x1026ee00),
    'driver_registry_count_and_enumeration': (0x1026efb4, 0x1026f02c),
    'driver_object_validity': (0x1004451c, 0x10044534),
    'driver_forward': (0x100445ec, 0x10044614),
    'rtc_drv': (0x100e7040, 0x100e7228),
    'RTC_fire_select': (0x100e7280, 0x100e7334),
    'RTC_fire_literals': (0x100e7460, 0x100e7470),
    'RTC_save': (0x100e7f08, 0x100e7f74),
    'nand_drv_select': (0x1006ad8c, 0x1006ae38),
    'nand_drv_64_65_forward': (0x1006b000, 0x1006b034),
    'nand_drv_literals': (0x1006b25c, 0x1006b27c),
    'NAND_backend_object': (0x1006c050, 0x1006c05c),
    'nfc_fb_select': (0x1006ccf4, 0x1006cd34),
    'nfc_fb_64_65_return': (0x1006ce0c, 0x1006ce34),
    'nfc_fb_literals': (0x1006d010, 0x1006d020),
    'serial_drv': (0x100fe1e0, 0x100fe2d4),
    'SERIAL_fire_select': (0x100fe328, 0x100fe418),
    'SERIAL_fire_64': (0x100fe480, 0x100fe494),
    'SERIAL_fire_literals': (0x100fe600, 0x100fe610),
    'UART_save_wrapper': (0x100feda0, 0x100fedc0),
    'UART_save_registers': (0x100ff0b0, 0x100ff104),
    'spi_drv': (0x100b0f80, 0x100b1074),
    'SPI_fire_select': (0x100b10c4, 0x100b1180),
    'SPI_fire_64_65_return': (0x100b11e4, 0x100b11fc),
    'SPI_fire_literals': (0x100b1258, 0x100b1264),
    'keypad_drv': (0x10055abc, 0x10055be4),
    'keypad_save_restore': (0x10055a34, 0x10055a6c),
    'null_64_65': (0x100a28f4, 0x100a2948),
    'console_64_65': (0x104948a4, 0x1049490c),
    'native_memset_prefix': (0x10362e9c, 0x10362f08),
}
DRIVERS = [
    ('rtc_drv', 0x100e7040, 'CM saves three RTC/timer words, clears bit7 at 900C0008/900D0008/900D0028'),
    ('RTC_fire', 0x100e7280, 'clears RAM status byte and returns'),
    ('nand_drv', 0x1006ad8c, 'forwards to actual nfc_fb object through checked native dispatch'),
    ('nfc_fb', 0x1006ccf4, '64/65 return without a hardware operation'),
    ('serial_d', 0x100fe1e0, '64/65 return without a hardware operation'),
    ('SERIAL_f', 0x100fe328, 'saves UART words at base+24,+28,+2C,+30 to existing buffer'),
    ('spi_drv', 0x100b0f80, '64/65 return without a hardware operation'),
    ('SPI_fire', 0x100b10c4, 'clears RAM status byte and returns'),
    ('keypad_d', 0x10055abc, 'CM saves 900E0000 and 900E0004 to existing buffer'),
    ('null', 0x100a28f4, '64/65 return without a hardware operation'),
    ('console', 0x104948a4, '64/65 return without a hardware operation'),
]


def record_code(raw, lo, hi, base=0x10000000):
    data = raw[lo-base:hi-base]
    check(len(data) == hi-lo, 'original code bounds')
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    # Decode each aligned word independently; retained literal pools are data,
    # so this listing is not itself a control-flow or ARM/Thumb classification.
    listing = []
    for offset in range(0, len(data), 4):
        insns = list(md.disasm(data[offset:offset+4], lo+offset))
        listing.append(dict(address=lo+offset, hex=data[offset:offset+4].hex(),
            decode=(insns[0].mnemonic+' '+insns[0].op_str) if insns else None))
    return dict(start=lo, end=hi, bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                original_hex=data.hex(), aligned_word_disassembly=listing)


def arm_constant_candidates(raw, base):
    moves, literals = [], []
    for offset in range(0, len(raw)-3, 4):
        word = struct.unpack_from('<I', raw, offset)[0]
        if word & 0x0fe00000 == 0x03a00000:
            imm, rot = word & 255, ((word >> 8) & 15)*2
            value = ((imm >> rot) | (imm << (32-rot))) & 0xffffffff if rot else imm
            if value == 0xbc000000:
                moves.append(dict(address=base+offset, word=word))
        if 0xbc000000 <= word < 0xbc010000:
            literals.append(dict(address=base+offset, word=word))
    return dict(aligned_ARM_MOV_immediate_BC000000_candidates=moves,
        aligned_literal_BC_window_candidates=literals,
        indirect_base_construction_Thumb_data_and_other_firmware_not_excluded=True,
        complete_programming_closure_proven=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--workspace', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args(); w = a.workspace.resolve()
    check(not a.output.exists(), 'new report required')
    repo = Path(__file__).resolve().parents[1]
    run = w/'power-checks/stock-Off-v2-replay-r1'
    result_pin = pin(run/'RESULT.json')
    check(result_pin['sha256'] == REPLAY, 'wrong retained original CM3.1 Off run')
    d = json.loads((run/'RESULT.json').read_text()); s = d['summary']
    for name in ('trace.jsonl', 'summary.json', 'final.snp'):
        exact(d['outputs'][name])
    exact(d['model']); exact(d['plan'])
    for name in ('stock31', 'boot1'):
        exact(d['inputs'][name])
    raw = Path(d['inputs']['stock31']['path']).read_bytes()
    boot = Path(d['inputs']['boot1']['path']).read_bytes()
    check(hashlib.sha256(raw).hexdigest() == STOCK31 and hashlib.sha256(boot).hexdigest() == BOOT1,
          'original CM3.1/Boot1 identity')
    ram, layout = read_ram(d['outputs']['final.snp']['path'], s)
    m = Memory(ram, s['ttbr'])
    def u(address): return struct.unpack_from('<I', raw, address-0x10000000)[0]
    code = {}
    for name, (lo, hi) in CODE.items():
        item = record_code(raw, lo, hi)
        check(m.read(lo, hi-lo) == raw[lo-0x10000000:hi-0x10000000], 'actual original code differs: '+name)
        item['retained_failure_snapshot_byte_equal'] = True
        code[name] = item
    count_slot, head_slot = u(0x1026efc8), u(0x1026f028)
    check((count_slot, head_slot) == (0x10b76560, 0x10b7655c), 'registry literals differ')
    count, head = m.u32(count_slot), m.u32(head_slot)
    check(count == len(DRIVERS), 'registry count differs')
    nodes, address = [], head
    for expected_name, expected_entry, meaning in DRIVERS:
        node = m.read(address, 40)
        name = node[20:28].split(b'\0', 1)[0].decode('ascii')
        prev, next_ = struct.unpack_from('<II', node)
        owner, magic, entry = struct.unpack_from('<III', node, 28)
        check((name, entry, magic) == (expected_name, expected_entry, 0x494f4452), 'driver registry differs')
        nodes.append(dict(address=address, previous=prev, next=next_, name=name, owner=owner,
                          magic=magic, entry=entry, raw_hex=node.hex(), opcode_64_static_branch=meaning))
        address = next_
    check(address == head and all(n['previous'] == nodes[i-1]['address'] for i,n in enumerate(nodes)),
          'registry ring not closed in both directions')
    nand_slot = u(0x1006b268); nand_object = m.u32(nand_slot)
    check(nand_object == nodes[3]['owner'] == u(0x1006c058) and
          m.u32(nand_object+8) == 0x1006c050 and m.u32(nand_object+12) == 1 and
          m.u32(nand_object+0x44) == nodes[3]['entry'], 'actual NAND dispatch closure differs')
    def actual_words(name, address, n):
        data = m.read(address, n*4)
        return dict(name=name, address=address, raw_hex=data.hex(), words=list(struct.unpack('<'+'I'*n, data)))
    rtc_buffer = m.u32(u(0x100e7224)+4)
    keypad_buffer = m.u32(u(0x10055be0))
    serial_state = u(0x100fe604)
    serial_buffer = m.u32(serial_state+12)
    uart_object = m.u32(u(0x100ff100))
    uart_base = m.u32(uart_object+4)
    buffers = [actual_words('RTC', rtc_buffer, 3), actual_words('UART', serial_buffer, 4),
               actual_words('keypad', keypad_buffer, 2)]
    check([b['words'] for b in buffers] == [[32,65535,128], [0,0,0,769], [1297615443,16714504]],
          'actual saved original driver words differ')
    check(uart_base == 0x90020000, 'actual UART base differs')
    rows = [json.loads(line) for line in Path(d['outputs']['trace.jsonl']['path']).open()]
    mmio = [r for r in rows if r['kind'] == 'mmio']
    bad = [r for r in rows if r['kind'] == 'bad-access']
    check(len(mmio) == s['mmio_accesses'] == 57163, 'retained MMIO coverage differs')
    check(len(bad) == s['unsupported_accesses'] == 1 and s['stop_reason'] == 'bad-access', 'failure count differs')
    check((bad[0]['step'],bad[0]['pc'],bad[0]['address'],bad[0]['width'],bad[0]['write']) ==
          (5541314,0x100b58f8,0xbc00001c,4,False), 'original DMA failure differs')
    dma = [r for r in mmio if 0xbc000000 <= r['address'] < 0xbc010000]
    check(len(dma) == 1 and dma[0]['step'] == bad[0]['step'], 'unexpected DMA programming trace')
    otg = [r for r in rows if r['kind'] == 'diagnostic-gated-OTG-read']
    check(len(otg) == 1 and otg[0]['value'] == 0x1120 and otg[0]['missing_gates'] == 7 and
          not otg[0]['clock_domain_modeled'], 'diagnostic OTG contract differs')
    late = [r for r in mmio if r['step'] >= otg[0]['step']]
    gpio = [r for r in late if r['pc'] in (0x100b3258,0x100b3274)]
    check([(r['address'],r['value'],r['width'],r['write']) for r in gpio] ==
          [(0x90000154,0,1,False),(0x90000154,16,1,True)], 'actual OTG GPIO set branch differs')
    read_pc_sets = [(0x100e7f2c,0x100e7f34,0x100e7f3c),
                    (0x100ff0c4,0x100ff0d4,0x100ff0e4,0x100ff0f4), (0x10055a38,0x10055a40)]
    saved_word_checks = []
    for buffer, pcs in zip(buffers, read_pc_sets):
        reads = [r for r in late if r['pc'] in pcs and not r['write']]
        check([r['pc'] for r in reads] == list(pcs) and [r['value'] for r in reads] == buffer['words'],
              'observed MMIO does not match original driver buffer')
        saved_word_checks.append(dict(buffer=buffer, reads=reads, word_for_word_equal=True))
    slots = d['observations']['final']['slots']
    watches = {r['pc']:r for r in s['pc_watches']}
    deep = [dict(slot=r['offset'],entry=r['actual'],hits=watches[r['actual']]['hits'])
            for r in slots if r['offset'] != 8]
    check(all(r['hits'] == 0 for r in deep), 'deep SRAM path was reached')
    # Historical 6.4 observation is source-checked again without restoring its
    # full pair or calling the old observer's guest runner.
    older_path = repo/'evidence/si34-power-audit/POWER-UI-OBSERVATION-r2.json'
    older_pin = pin(older_path); check(older_pin['sha256'] == OLDER, 'historical 6.4 observation differs')
    older = json.loads(older_path.read_text())
    cm24_path = w/'recovery/inputs/history-entry/history/inputs/CM24.raw'
    cm24 = cm24_path.read_bytes(); check(hashlib.sha256(cm24).hexdigest() == CM24, 'CM24 raw identity')
    native64 = {}
    for name, previous in older['actual_native_source'].items():
        current = record_code(cm24, previous['address'], previous['end'])
        check(current['sha256'] == previous['sha256'] and previous['actual_snapshot_equal'],
              'historically observed 6.4 native code differs: '+name)
        native64[name] = current
    cx2 = w/'recovery/ordinary-base/cp15-model/core-usb-pmu-pl022-v2/cx2.cpp'
    check(pin(cx2)['sha256'] == older['model_source']['sha256'], 'historical DDR model source differs')
    mem = cx2.with_name('mem.c')
    check('if(emulate_cx2)' in mem.read_text() and 'apb_set_map(0x12, memc_ddr_read, memc_ddr_write)' in mem.read_text(),
          'DDR model mapping changed')
    boot_code = record_code(boot, 0xda88, 0xdadc, base=0)
    check(boot[0xda88:0xdadc] == boot[0x4da88:0x4dadc], 'Boot1 query duplicate differs')
    report = dict(schema='si34-readonly-power-Off-closure/1', tool=pin(Path(__file__)),
        source_result=result_pin, model=d['model'], source_snapshot=d['outputs']['final.snp'],
        trace=d['outputs']['trace.jsonl'], raw=d['inputs']['stock31'], boot1=d['inputs']['boot1'], snapshot_layout=layout,
        registry=dict(count_slot=count_slot,head_slot=head_slot,count=count,head=head,nodes=nodes,
            snapshot_is_after_broadcast=True,each_dispatch_PC_individually_traced=False,
            NAND_forward=dict(slot=nand_slot,object=nand_object,raw_hex=m.read(nand_object,0x48).hex(),
                checked_getter=0x1006c050,checked_node=nand_object+0x20,entry=0x1006ccf4)),
        original_CM31_code=code,
        broadcast=dict(opcode=0x64,restore_opcode=0x65,maximum_driver_count=50,command_bytes=40,
            fresh_command_copy_for_each_driver=True,driver_error_words_not_aggregated=True,
            DMA_reset_or_disable_implemented_by_this_broadcast=False,
            scope='static opcode64 branches of the actual retained registry plus observed peripheral MMIO; not all firmware DMA programming'),
        saved_original_driver_words=saved_word_checks,
        OTG=dict(record=otg[0],original_query_returns_not_ID_bit8=True,computed_return=0,
            actual_GPIO_records=gpio,actual_GPIO_operation='read 90000154 byte0, write byte0x10 (OR bit4)',
            physical_gated_readability_proven=False,clock_domain_model_present=False),
        trace_coverage=dict(kinds=dict(Counter(r['kind'] for r in rows)),MMIO_count=len(mmio),
            summary_MMIO_count=s['mmio_accesses'],all_recorded_MMIO_accounted=True,
            interval='one retained segment from accepted 3.1 Home parent, not cold-reset history',
            all_BC_window_records=dma,invalid_failed_read_value_is_hardware_state=False,
            OTG_to_DMA_MMIO_records=late,last_PMU_state=s['power_state']),
        SRAM=dict(deep_entries=deep,ordinary_idle_entry=watches[slots[2]['actual']],deep_sleep_qualified=False),
        boot1_query=dict(code=boot_code,duplicate_offset=0x40000,byte_equal=True,
            same_PMUGate_08000000_and_low2_DMA_query=True,actual_Boot1_query_execution_newly_observed=False),
        bounded_constant_scan=dict(CM31=arm_constant_candidates(raw,0x10000000),Boot1=arm_constant_candidates(boot,0)),
        comparison_6_4=dict(historical_observation=older_pin,original_raw=pin(cm24_path),
            raw_is_historical_CM_compatibility_composite_not_pristine_CXII=True,
            code=native64,findings=older['findings'],qualified=older['qualifications'],
            model_source=pin(cx2),model_mapping_source=pin(mem),
            prior_observed_snapshot_match_reused=True,new_6_4_snapshot_opened=False),
        conclusion=dict(CM_DMA_controller_identity_proven=False,CM_DMA_state_known=False,
            CM_DMA_programming_history_complete=False,PL081_candidate_only=True,
            BC_poll_not_a_CXII_DDR_error=True,model_implementation_authorized_by_this_evidence=False,
            whole_Off_wake_RAM_clock_qualified=False),
        guest_executed=False,NAND_copied=False,MMIO_modified=False,source_model_modified=False,
        physical_hardware=False,whole_model_descriptor_reset_started=False)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(output=pin(a.output),registry_entries=count,MMIO=len(mmio),
        saved_words_verified=sum(len(b['words']) for b in buffers),DMA_status_known=False,guest_executed=False)))


if __name__ == '__main__':
    main()
