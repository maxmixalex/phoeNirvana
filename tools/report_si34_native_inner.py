#!/usr/bin/env python3
"""Read the compiled inner-teardown receipt and native tables from an ordinary run.

An accepted model segment is only a sound paired observation. This report
separately classifies failed/unreached/successful inner teardown. It never
promotes that observation to outer shutdown, native restart or physical proof.
"""
import argparse
import gzip
import json
from pathlib import Path
import struct
import sys
from si34_cm24_inner_return import load_inner, pin, check
from si34_cm24_return import load_module, LOG_SITE, SITE
sys.path.insert(0, str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram, Memory


def fields(memory, address, format_, names):
    return dict(zip(names.split(), struct.unpack(format_, memory.physical(address, struct.calcsize(format_)))))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('module', 'result', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    a = p.parse_args()
    result_pin = pin(a.result)
    result = json.loads(a.result.read_text())
    check(result['model_segment_accepted'] and result['source_inputs_unchanged'] and
          result['physical_hardware'] is False and result.get('guest_registers_or_PC_changed') is False,
          'accepted paired ordinary observation required')
    module, pages, symbols = load_inner(a.module)
    menu, menu_pages, menu_symbols = load_module(module['return_module']['path'])
    snapshot = result['paired_state']['snapshot']
    check(pin(snapshot['path']) == snapshot, 'snapshot pin differs')
    ram, _ = read_ram(snapshot['path'], result['summary'])
    memory = Memory(ram, result['summary']['ttbr'])
    for manifest, data, base in ((module, pages, 0x116ca000), (menu, menu_pages, 0x116c2000)):
        for load in manifest['loads']:
            if load['flags'] == 5:
                address, size = load['address'], load['bytes']
                check(memory.physical(address, size) == data[address-base:address-base+size],
                      'module executable bytes differ')
    check(memory.physical(LOG_SITE, 8) == struct.pack('<II', 0xe51ff004, menu_symbols['pnlog_cm24_close_stream']),
          'native logger close hook differs')
    check(memory.physical(SITE, 8) == struct.pack('<II', 0xe51ff004, menu_symbols['pnret_cm24_settings']),
          'native Settings hook differs')
    address = symbols['pnret_cm24_inner_receipt']
    receipt = fields(memory, address, '<7I2i',
        'magic stage task unmounted removed last_object release_fault result native_status')
    logger = fields(memory, address+36, '<6I3i',
        'state task close_before close_after paused_events paused_task_state pause_status resume_status result')
    lease = fields(memory, address+72, '<20I2i9I',
        'active task old_preemption old_if mount drive volume table list_mutex serial_mutex drive_mutex '
        'table_mutex handle drive_acquired owner_entered list_acquired preemption_changed open_files '
        'release_fault stage native_status result readonly_entry readonly_owner observed_readonly_entries '
        'log_entry log_owner log_backing_file paused_events paused_task_state teardown_transferred')
    sync = fields(memory, address+196, '<5I8i2I',
        'task mount drive volume handle lock_status list_lock drive_lock list_release commit_status '
        'drive_release vfs_release result commit_called release_fault')
    closes = fields(memory, menu_symbols['pnlog_cm24_closes'], '<2I2i',
        'calls sticky_error flush_status close_status')
    mounts, devices, semaphores = [], [], []
    for i in range(20):
        m = 0x114cc7d8+40*i
        if memory.p32(m+12) & 1:
            mounts.append(dict(address=m, ops=memory.p32(m), driver=memory.p32(m+4),
                device=memory.p32(m+8), refs=memory.p32(m+16),
                letter_index=struct.unpack('<H', memory.physical(m+20, 2))[0]))
    for i in range(40):
        d = 0x114cb478+44*i
        if memory.p32(d+24) or memory.p32(d+28):
            devices.append(dict(address=d, flags=memory.p32(d+24), refs=memory.p32(d+28),
                name_hex=memory.physical(d+36, 8).hex(), close=memory.p32(d+4)))
    for i in range(8):
        s = 0x114ccaf8+40*i
        semaphores.append(dict(index=i, magic=memory.p32(s+12), count=memory.p32(s+24),
            waiters=memory.p32(s+32), wait_queue=memory.p32(s+36)))
    trace_path = a.result.parent/'trace.jsonl.gz'
    with gzip.open(trace_path, 'rt') as stream:
        watches = [e for line in stream if (e := json.loads(line)).get('kind') == 'pc-watch']
    watched = {e['pc'] for e in watches}
    native = dict(current=memory.p32(0x1149a060), execute=memory.p32(0x1149a068),
        logger_closed=memory.p32(0x113d6670), logger_events=memory.p32(0x1147fa58),
        logger_state=memory.physical(0x114aeca8, 1)[0],
        pnraw_FILE=memory.p32(0x114fb63c), pnraw_registered=memory.p32(0x114fb640),
        REL_drive_head=memory.p32(0x11415f24), mounts=mounts, devices=devices, semaphores=semaphores)
    complete = symbols['pnret_cm24_inner_complete'] in watched
    failed = symbols['pnret_cm24_inner_failed'] in watched
    outcome = 'failed' if failed else ('completed-inner-only' if complete else 'endpoint-unreached')
    if complete:
        check(not failed and receipt['magic'] == 0x34524950 and receipt['stage'] == 6 and
            receipt['result'] == receipt['release_fault'] == 0, 'success marker and receipt disagree')
        check(native['current'] == native['execute'] == receipt['task'] and not mounts and not devices and
            not native['REL_drive_head'] and not native['pnraw_FILE'] and not native['pnraw_registered'],
            'native objects remain after reported inner completion')
        check(logger['state'] == 2 and logger['result'] == logger['pause_status'] == 0 and
            logger['close_after'] == logger['close_before']+1 and native['logger_closed'] == 1 and
            native['logger_events'] & 1 == 0 and native['logger_state'] == 7 and
            closes['sticky_error'] == closes['flush_status'] == closes['close_status'] == 0,
            'logger barrier is not complete')
        check(lease['active'] == 0 and lease['teardown_transferred'] == 1 and lease['stage'] == 6 and
            lease['result'] == lease['release_fault'] == 0 and lease['preemption_changed'] == 1,
            'namespace ownership was not transferred')
        check(sync['result'] == sync['commit_status'] == sync['release_fault'] == 0 and
            sync['commit_called'] == 1 and all(s['magic'] == 0x53454d41 and s['count'] == 1 and
            s['waiters'] == s['wait_queue'] == 0 for s in semaphores), 'sync or VFS lock state incomplete')
    if failed:
        check(not complete and receipt['stage'] & 0x80000000 and receipt['result'] != 0,
              'failure marker and receipt disagree')
    check(result_pin == pin(a.result), 'result changed during inspection')
    report = dict(schema='si34-CM24-native-inner-observation/1', outcome=outcome,
        result=result_pin, module=pin(a.module), snapshot=snapshot, NAND=result['paired_state']['NAND'],
        trace=pin(trace_path), receipt_address=address, receipt=receipt, logger=logger, lease=lease,
        sync=sync, closes=closes, native=native, trace_pc_watches=watches,
        NAND_commits=result['NAND_commits'], actual_module_RX_and_hooks_verified=True,
        actual_inner_detach_observed=complete, guest_PC_register_memory_injected=False,
        outer_shutdown_observed=False, native_restart_observed=False, completed_exit=False,
        physical_execution=False, tool=pin(__file__))
    with a.output.open('x') as stream: stream.write(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output), outcome=outcome)))


if __name__ == '__main__': main()
