#!/usr/bin/env python3
"""Observe original CM24 canonical paths and open-handle checks on GUI RAM copies.

No native TASK, owner, handle or service return is manufactured. Open admission
stops before allocating a new entry or reaching file data. These discarded
component copies neither create files nor demonstrate foreign-task execution.
"""
import argparse
import json
from pathlib import Path
import struct

from verify_si2_runtime_state import Snapshot, pin, same_pin
from verify_si34_namespace_primitives import Machine, RECEIPT, check
from verify_si34_native_heap_probe import BASE, RAM_BYTES, RAW_SHA

CANONICAL = 0x104cf76c
FIND_OPEN = 0x104d0a44
OPEN = 0x104cd804
BEFORE_ALLOCATE = 0x104cd928
ALLOCATE_ENTRY = 0x104d0720


def cstring(m, address):
    data = bytes(m.u.mem_read(address, 256))
    check(b'\0' in data, 'bounded native string')
    return data.split(b'\0')[0].decode('ascii')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('parent-result', 'raw', 'caller-elf', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    inputs = [pin(p) for p in (args.parent_result, args.raw, args.caller_elf)]
    parent = json.loads(args.parent_result.read_text())
    check(parent['model_segment_accepted'] and not parent['guest_registers_or_PC_changed'],
          'accepted natural GUI snapshot required')
    snapshot = parent['paired_state']['snapshot']
    check(same_pin(pin(snapshot['path']), snapshot), 'snapshot identity')
    check(inputs[1]['sha256'] == RAW_SHA, 'original CM24 code identity')
    s = Snapshot(Path(snapshot['path']), {'nand': 4232, 'arm': 204, 'cpu_events': 4})
    ram = b''.join(s.physical(BASE+i, 65536) for i in range(0, RAM_BYTES, 65536))
    s.f.seek(s.memory_offset+0x80000+RAM_BYTES)
    sram = s.exact(65536)+s.exact(65536)
    s.finish()
    raw = args.raw.read_bytes()

    def machine():
        return Machine(ram, sram, parent['summary'], raw, args.caller_elf)

    m = machine()
    table, drive = m.word(0x11415e1c), m.word(0x11415f24)
    first = m.word(table+4)
    count = struct.unpack('<H', m.u.mem_read(table+8, 2))[0]
    check(1 <= count <= 128, 'bounded actual REL table')
    entries = []
    for i in range(count):
        entry = first+i*0x368
        if m.word(entry+0x35c):
            entries.append(dict(address=entry, path=cstring(m, entry+0x254),
                mode=struct.unpack('<H', m.u.mem_read(entry+0x244, 2))[0],
                share_word=m.word(entry+4), object_word=m.word(entry+0x240),
                driver_slot=struct.unpack('<H', m.u.mem_read(entry+0x360, 2))[0],
                drive=struct.unpack('<H', m.u.mem_read(entry+0x358, 2))[0],
                owner=m.word(entry+0x364)))
    resources = [e for e in entries if e['path'].lower() == '\\phoe-os.tcc2']
    check(len(resources) == 1 and resources[0]['mode'] == 0 and
          resources[0]['share_word'] == 0 and resources[0]['owner'] == m.task,
          'exact existing ordinary GUI readonly resource handle')
    resource = resources[0]
    aliases = ('A:/phoe-os.tcc2', 'A:/PHOE-OS.TCC2', 'A:\\phoe-os.tcc2',
               'A:/./phoe-os.tcc2', 'A:/documents/../phoe-os.tcc2')
    cases = []
    # POSIX descriptors, VFS descriptors and REL slots are distinct namespaces.
    # Resolve the real still-open resource through both native getter layers.
    m = machine()
    matching_descriptors = []
    for descriptor in range(50):
        native = m.call(0x10493388, [descriptor])
        if not 0 <= native < 10:
            continue
        record = 0x114ccc3c+native*16
        mount = m.word(record+4)
        if not (m.word(record+8)&1) or not mount:
            continue
        slot = m.call(0x1049c124, [native])
        if (slot == resource['driver_slot'] and
            struct.unpack('<H', m.u.mem_read(mount+0x16, 2))[0] == resource['drive']):
            check(m.word(record) == slot and m.word(record+12) == m.word(mount+0x1c),
                  'native descriptor/mount generation identity')
            matching_descriptors.append(dict(POSIX_descriptor=descriptor,
                VFS_descriptor=native, REL_driver_slot=slot, VFS_record=record,
                mount=mount, mount_generation=m.word(record+12)))
    check(len(matching_descriptors) == 1 and m.state() == m.initial,
          'unambiguous actual descriptor mapping and native VFS4 release')
    row = m.result('actual_POSIX_to_VFS_to_REL_descriptor_mapping')
    row.pop('receipt')
    row.update(descriptors=matching_descriptors, all_native_locks_restored=True,
               resource_descriptor_closed=False)
    cases.append(row)
    for alias in aliases:
        m = machine()
        m.u.mem_write(RECEIPT, alias.encode()+b'\0')
        check(m.call(CANONICAL, [RECEIPT, 1, RECEIPT+512]) == 0,
              'native canonicalizer rejected observed alias fixture')
        canonical = cstring(m, RECEIPT+512)
        match = m.call(FIND_OPEN, [table, resource['drive'], RECEIPT+512])
        check(match == resource['address'], 'native case-insensitive active-file identity differs')
        check(m.state() == m.initial, 'canonicalization/query changed native ownership or locks')
        row = m.result('canonical_alias_matches_existing_native_entry')
        row.update(path=alias, canonical=canonical, entry=match, all_native_locks_restored=True)
        row.pop('receipt')
        cases.append(row)

    for flags, rejected in ((0, False), (1, False), (2, False), (4, True),
                            (0x800, True), (0x100, False), (0x200, False), (0x300, True)):
        m = machine()
        m.u.mem_write(RECEIPT, b'A:/phoe-os.tcc2\0')
        observed = {}
        def stop_before_new_entry(cpu, pc, size, unused):
            if pc == BEFORE_ALLOCATE:
                fp = cpu.reg_read(m.ar.UC_ARM_REG_R11)
                observed.update(pc=pc, entry=m.word(fp-0x18), path=cstring(m, m.word(fp-12)))
                cpu.emu_stop()
        m.u.hook_add(m.uc.UC_HOOK_CODE, stop_before_new_entry)
        try:
            result = m.call(OPEN, [RECEIPT, flags, 0])
        except ValueError:
            check(not rejected and observed.get('pc') == BEFORE_ALLOCATE and
                  observed['entry'] == resource['address'] and not m.errors and not m.invalid and
                  not m.calls[-1]['exception'], 'unexpected original open boundary failure')
            result = None
        if rejected:
            check(result == -3023 and not observed and m.state() == m.initial,
                  'native existing-entry rejection or cleanup differs')
        else:
            check(result is None and observed and not m.hits.get(ALLOCATE_ENTRY),
                  'new entry/data path was executed')
        row = m.result('native_existing_handle_rejects_flags' if rejected else
                       'native_existing_handle_admits_before_new_entry')
        row.pop('receipt')
        row.update(internal_REL_flags=flags, native_rejected=rejected,
                   boundary=observed or None, all_native_locks_restored=rejected,
                   component_copy_discarded_without_resume=True,
                   new_entry_allocated=False, file_data_path_executed=False)
        cases.append(row)

    # Rename checks this exact active source before examining the destination
    # or visiting the file-data implementation. These are original failures,
    # not simulated successful renames or proof for an ancestor directory.
    for alias in aliases:
        m = machine()
        m.u.mem_write(RECEIPT, alias.encode()+b'\0')
        m.u.mem_write(RECEIPT+512, b'A:/pn34-never-renamed.tns\0')
        m.u.hook_add(m.uc.UC_HOOK_CODE,
            lambda cpu, pc, size, unused: cpu.emu_stop() if pc == 0x104cde20 else None)
        check(m.call(0x104cdce8, [RECEIPT, RECEIPT+512]) == -3023 and
              not m.hits.get(0x104cde20) and m.state() == m.initial,
              'exact active source rename did not reject before destination processing')
        row = m.result('native_active_source_rename_rejected')
        row.pop('receipt')
        row.update(path=alias, native_status=-3023, all_native_locks_restored=True,
                   source_entry=resource['address'], destination_processing_reached=False,
                   file_data_path_executed=False)
        cases.append(row)

    check(inputs == [pin(p) for p in (args.parent_result, args.raw, args.caller_elf)] and
          same_pin(pin(snapshot['path']), snapshot), 'immutable inputs changed')
    report = dict(schema='si34-native-file-sharing-boundary/1', passed=True,
        parent_result=inputs[0], original_raw=inputs[1], caller_elf=inputs[2], snapshot=snapshot,
        native_resource_handle=resource, actual_open_entries=entries, cases=cases,
        actual_resource_descriptor_mapping=matching_descriptors,
        source_snapshot_unchanged=True, OS_service_replacements=0, native_TASK_fields_modified=False,
        foreign_task_executed=False, new_files_created=False, NAND_access=False,
        ordinary_UI_launch=False, whole_OS_namespace_qualification=False,
        reservation_fd_alone_excludes_other_opens=False,
        source_ancestor_rename_protection_proved=False, tool=pin(__file__))
    with args.output.open('x') as stream:
        stream.write(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(report=pin(args.output), passed=True, cases=len(cases),
                          native_services_replaced=0, ordinary_UI_launch=False)))


if __name__ == '__main__':
    main()
