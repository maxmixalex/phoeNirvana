#!/usr/bin/env python3
"""Read strict journal-open, native startup and resident state after real UI.

Consumes the dedicated reset experiment's normal UI result, not a fabricated
ordinary-admission record. No guest executes. Recovered transaction IDs come
from compiled successful remember instructions, before later boot writes.
"""
import argparse
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from build_si34_boot_recovery import load_module
from report_si34_boot_recovery import arm_layout, SCALARS, SIGNED
from si34_private_samples import private_translation
from si34_reset_memory import RAM
from si34_reset_save_control import transaction_code
from si34_reset_run import pin
from si34_resident_state import inspect_private_state
from si3_runtime_evidence import STATS
from validate_si34_usb_cable_model import check, exact
from si34_launcher_handoff.read_stock_vfs import read_ram


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('run','cut','build','resident-build','boot-module','layout-output','output'):
        p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();run=json.loads(a.run.read_text());cut=json.loads(a.cut.read_text())
    check(run['schema']=='si34-reset-recovery-UI/1' and run['clean_test_segment'] and
          run['source_inputs_unchanged'] and not run['physical_hardware'],'clean actual reset UI endpoint required')
    exact(run['request']);request=json.loads(Path(run['request']['path']).read_text())
    # Follow the exact normal-input lineage back to this cut's cold endpoint.
    ancestor=request
    while True:
        exact(ancestor['parent']);previous=json.loads(Path(ancestor['parent']['path']).read_text())
        if previous['schema']=='si34-reset-save-cut/1':
            check(ancestor['parent']==pin(a.cut),'UI belongs to another cut');break
        check(previous['schema']=='si34-reset-recovery-UI/1' and previous['clean_test_segment'], 'unclean UI ancestor')
        exact(previous['request']);ancestor=json.loads(Path(previous['request']['path']).read_text())
    build=json.loads(a.build.read_text());exact(build['runtime'])
    runtime=json.loads(Path(build['runtime']['path']).read_text())
    check(build['paired_payload']==request['roles']['payload'] and
          request['roles']['candidate'] in build['artifacts'],'candidate/payload lineage differs')
    resident=json.loads(a.resident_build.read_text());transaction_code(a.resident_build)
    pair=run['final_pair']
    for ref in pair.values():exact(ref)
    ram_bytes,snapshot_layout=read_ram(pair['snapshot']['path'],run['summary']);ram=RAM(ram_bytes)
    page_map={x['va']:x for x in runtime['physical_pages']}
    def service_bytes(address,count):
        data=bytearray()
        while count:
            translated=private_translation(ram,runtime,address);row=page_map[address&~4095]
            check(translated['mapped'] and translated['physical']==row['pa']+(address&4095),
                  'actual private mapping differs')
            n=min(count,4096-(address&4095));data.extend(ram.physical(translated['physical'],n))
            address+=n;count-=n
        return bytes(data)
    # The actual compiler-emitted layout table is the authority for state offsets.
    layout=struct.unpack('<6I',service_bytes(resident['symbols']['pnr3_layout'],24))
    expected=resident['format3_layout']
    check(list(layout)==[expected[k]for k in ('service_bytes','transaction_offset','last_txid_offset',
          'generation_offset','state_offset','last_core_error_offset')],'resident ARM layout table differs')
    context_address=resident['symbols']['pnr_format3'];context=service_bytes(context_address,layout[0])
    state=dict(generation=struct.unpack_from('<I',context,layout[3])[0],
        txid=struct.unpack_from('<Q',context,layout[2])[0],
        transaction_state=struct.unpack_from('<I',context,32)[0],transaction_busy=struct.unpack_from('<I',context,36)[0],
        resident_state=struct.unpack_from('<I',context,layout[4])[0],
        resident_busy=struct.unpack_from('<I',context,layout[4]+4)[0],
        last_core_error=struct.unpack_from('<i',context,layout[5])[0])
    stats=dict(zip(STATS,struct.unpack('<20I',service_bytes(runtime['service_symbols']['pnr_stats'],80))))
    private=ram.physical(runtime['reserved_start'],runtime['reserved_end']-runtime['reserved_start'])
    private_report=inspect_private_state(runtime,private,service_bytes,stats)
    exact(run['segment']);segment=Path(run['segment']['path']).parent
    trace=[json.loads(x)for x in (segment/'trace.jsonl').read_text().splitlines()]
    watches={x['pc']:x for x in run['summary']['pc_watches']}
    pcs=dict(strict=0x11e03254,legacy=0x11e03234,returned=0x11e041bc,generation=0x11e03178,txid=0x11e0318c)
    observed={}
    with Path(resident['elf']['path']).open('rb')as f:
        elf=ELFFile(f)
        for label,pc in pcs.items():
            records=[x for x in trace if x.get('kind')=='pc-watch' and x['pc']==pc]
            check(watches[pc]['hits']==watches[pc]['records']==len(records)==(0 if label=='legacy' else 1),
                  'strict reopen observation missing, repeated or truncated: '+label)
            if not records:continue
            event=records[0];seg=next(s for s in elf.iter_segments()if s['p_vaddr']<=pc<s['p_vaddr']+s['p_filesz'])
            opcode=struct.unpack_from('<I',seg.data(),pc-seg['p_vaddr'])[0]
            check(event['opcode']==opcode and event['width']==4 and event['ttbr']==runtime['private_ttbr'],
                  'observed strict instruction identity differs')
            observed[label]=event
    remembered=dict(generation=observed['generation']['registers'][3],
                    txid=observed['txid']['registers'][2]|observed['txid']['registers'][3]<<32,
                    strict_result=observed['returned']['registers'][0])
    pending=cut['actual_transaction']['pending_record']
    expected_txid=pending['txid']-(cut['boundary']=='payload_synced_before_descriptor')
    check(remembered==dict(generation=expected_txid,txid=expected_txid,strict_result=0),
          'strict open recovered unexpected transaction')
    module,blob,symbols=load_module(a.boot_module)
    check(any(x['id']=='native-boot-recovery-cm24-v1' and x['manifest']==pin(a.boot_module)
              for x in runtime['native_modules']),'boot module is not the bound candidate')
    boot_layout=arm_layout(module,a.layout_output);addr=symbols['pnbr_cm24'];start=module['module_start']
    boot_elf=ELFFile(io.BytesIO(Path(module['elf']['path']).read_bytes()))
    obj=next(s for s in boot_elf.get_section_by_name('.symtab').iter_symbols()if s.name=='pnbr_cm24')
    check(obj['st_value']==addr and obj['st_size']==boot_layout['size'],'boot receipt ELF ABI differs')
    actual=bytearray(ram.physical(start,len(blob)));off=addr-start
    actual[off:off+boot_layout['size']]=blob[off:off+boot_layout['size']]
    check(bytes(actual)==blob,'boot module changed outside its exact receipt')
    for hook in module['patches']:
        expected_bytes=bytes.fromhex(hook['after']);check(ram.physical(hook['address'],len(expected_bytes))==expected_bytes,
                                                       'native startup hook differs')
    data=ram.physical(addr,boot_layout['size']);decoded={}
    for group,names in SCALARS.items():
        dest=decoded.setdefault(group,{})if group else decoded
        for name in names:
            field=boot_layout['fields'][(group+'.'if group else '')+name];check(field['bytes']==4,'boot scalar size')
            dest[name]=struct.unpack_from('<i'if name in SIGNED else '<I',data,field['offset'])[0]
    boot_ok=bool(decoded['magic']==0x52424e50 and decoded['stage']==5 and decoded['completed']==1 and
        decoded['original_init_calls']==1 and decoded['original_init_status']==0 and decoded['result']==0 and
        decoded['lease_status']==decoded['release_status']==0 and not decoded['active'] and
        not decoded['native_cursor_active'] and not decoded['files']['open_descriptors'] and
        not decoded['files']['faulted'] and not decoded['lease']['active'] and not decoded['lease']['release_fault'] and
        decoded['lease']['stage']==5 and not decoded['lease']['preemption_changed'] and
        not decoded['lease']['drive_acquired'] and not decoded['lease']['owner_entered'] and not decoded['lease']['list_acquired'] and
        decoded['walk']['finished']==1 and decoded['walk']['result']==0 and not decoded['walk']['iterator_open'])
    live=bool(state['transaction_state']==1 and state['resident_state']==2 and
        not state['transaction_busy'] and not state['resident_busy'] and not state['last_core_error'] and
        state['txid']>=remembered['txid'] and stats['initialized']==stats['mounted']==1 and
        not stats['busy'] and not stats['fault'] and private_report['passed'])
    report=dict(schema='si34-reset-ordinary-strict-reopen-observation/1',run=pin(a.run),cut=pin(a.cut),
        build=pin(a.build),resident_build=pin(a.resident_build),boot_module=pin(a.boot_module),
        snapshot=pair['snapshot'],snapshot_layout=snapshot_layout,trace=pin(segment/'trace.jsonl'),
        actual_instructions=observed,recovered=remembered,expected_recovered_txid=expected_txid,
        actual_legacy_open_calls=0,strict_reopen_completed=True,resident_layout=list(layout),
        endpoint_transaction=state,endpoint_resident_stats=stats,resident_live=live,private_state=private_report,
        startup_ARM_layout=boot_layout,startup_receipt=decoded,startup_completed_and_lease_released=boot_ok,
        passed=live and boot_ok,complete_file_comparison_pending=True,new_guest_executed=False,
        whole_system_acceptance=False,physical_hardware=False,runner=pin(__file__))
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),passed=report['passed'],recovered=remembered,
        startup_directories=decoded['walk']['directories'],startup_entries=decoded['walk']['entries'])))


if __name__=='__main__':main()
