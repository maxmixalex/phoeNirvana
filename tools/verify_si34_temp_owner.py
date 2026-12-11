#!/usr/bin/env python3
"""Exercise the opt-in temporary owner on isolated, naturally captured GUI RAM.

No new file or native TASK/handle is manufactured. The positive identity case
uses an existing readonly resource descriptor; binding it as a reservation must
FAIL. Filter fixtures arm a private controller without creating a file and, for
negative foreign-owner branches, change only that controller's owner. Native
open admission stops before entry allocation. This is not dual-fd media proof.
"""
import argparse
import json
from pathlib import Path
import struct

from build_si34_save_publish import load_module, START, pin, check
from verify_si2_runtime_state import Snapshot
from verify_si34_namespace_primitives import Machine, RECEIPT
from verify_si34_native_heap_probe import BASE, RAM_BYTES
from verify_si34_native_file_sharing import cstring, BEFORE_ALLOCATE, ALLOCATE_ENTRY
from report_si34_native_save import elf_layout, parse_extra_receipts

STATE_FIELDS = ('active phase owner drive table mount generation descriptor result close_status '
                'close_calls canonical_calls rejected owner_passes last_entry last_task last_cpsr '
                'identity_checks identity_failures').split()
IDENTITY_FIELDS = ('descriptor vfs_descriptor vfs_record mount generation driver_slot entry object '
                   'table drive_handle owner REL_mode POSIX_flags').split()
PATH, OTHER, IDENT = RECEIPT+0x400, RECEIPT+0x600, RECEIPT+0x800


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('module', 'parent-result', 'caller-elf', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    inputs = [pin(p) for p in (args.module, args.parent_result, args.caller_elf)]
    parent = json.loads(args.parent_result.read_text())
    check(parent['model_segment_accepted'] and not parent['guest_registers_or_PC_changed'],
          'accepted natural GUI parent required')
    snapshot = parent['paired_state']['snapshot']
    check(pin(snapshot['path']) == snapshot, 'snapshot identity')
    module, page, symbols = load_module(args.module)
    check('pnft_cm24' in symbols and 'pnq_cm24' in symbols, 'paired experimental candidates required')
    layout = elf_layout(module, symbols)
    check(layout['temporary_owner_bytes'] == 384, 'independent ELF/header receipt ABI')
    raw = Path(module['original']['path']).read_bytes()
    patches = [p for p in module['patches'] if p['reason'].startswith(
        ('native semaphore owner recursion:', 'temporary owner after native canonicalization:'))]
    check(len(patches) == 8, 'exact four queue plus four canonical hooks')
    expected = bytearray(raw)
    for patch in patches:
        offset = patch['address']-BASE
        expected[offset:offset+len(bytes.fromhex(patch['after']))] = bytes.fromhex(patch['after'])
    s = Snapshot(Path(snapshot['path']), {'nand': 4232, 'arm': 204, 'cpu_events': 4})
    ram = b''.join(s.physical(BASE+i, 65536) for i in range(0, RAM_BYTES, 65536))
    s.f.seek(s.memory_offset+0x80000+RAM_BYTES)
    sram = s.exact(65536)+s.exact(65536)
    s.finish()

    def machine():
        m = Machine(ram, sram, parent['summary'], bytes(expected), args.caller_elf)
        m.u.mem_write(START, page)
        for patch in patches:
            m.u.mem_write(patch['address'], bytes.fromhex(patch['after']))
        m.caller_ranges += [(x['address'], x['address']+x['bytes']) for x in module['loads'] if x['flags'] == 5]
        return m

    def call(m, name, arguments=()):
        return m.call(symbols.get(name, name), arguments)

    def state(m):
        address = symbols['pnft_cm24']
        value = dict(zip(STATE_FIELDS, struct.unpack('<7I3i9I', m.u.mem_read(address, 76))))
        value['identity'] = dict(zip(IDENTITY_FIELDS, struct.unpack('<13I', m.u.mem_read(address+76, 52))))
        value['canonical'] = cstring(m, address+128)
        return value

    def acquire(m):
        check(call(m, 'pnns_cm24_acquire', [RECEIPT]) == 0, 'actual native queue lease')

    def arm(m, path):
        acquire(m)
        m.u.mem_write(PATH, path.encode()+b'\0')
        check(call(m, 'pnft_cm24_arm', [RECEIPT, PATH]) == 0, 'arm with real lease')
        check(state(m)['phase'] == 1 and state(m)['descriptor'] == -1, 'armed state')

    def release(m):
        check(call(m, 'pnns_cm24_release', [RECEIPT]) == 0 and m.state() == m.initial,
              'all native locks, owner, IRQ masks and preemption restored')

    def row(m, name, **extra):
        class ReadOnlyMemory:
            def physical(self, address, size):
                return bytes(m.u.mem_read(address, size))
            def p32(self, address):
                return m.word(address)
        parsed = parse_extra_receipts(ReadOnlyMemory(), symbols, layout)['temporary_owner']
        check(all(parsed[key] == state(m)[key] for key in STATE_FIELDS) and
              parsed['identity'] == state(m)['identity'] and
              parsed['canonical']['text'] == state(m)['canonical'],
              'readonly snapshot reporter disagrees with component state')
        value = m.result(name)
        value.update(temp_owner=state(m), **extra)
        return value

    cases = []
    m = machine()
    acquire(m)
    table = m.receipt()['table']
    matches = []
    for fd in range(50):
        result = call(m, 'pnft_cm24_describe', [RECEIPT, fd, IDENT])
        if result == 0:
            identity = dict(zip(IDENTITY_FIELDS, struct.unpack('<13I', m.u.mem_read(IDENT, 52))))
            if cstring(m, identity['entry']+0x254).lower() == '\\phoe-os.tcc2':
                matches.append(identity)
    check(len(matches) == 1, 'unique actual resource descriptor chain')
    identity = matches[0]
    check(identity['REL_mode'] == 0 and identity['owner'] == m.task and identity['table'] == table,
          'actual readonly owner identity')
    native_fd = call(m, 0x10493388, [identity['descriptor']])
    native_slot = call(m, 0x1049c124, [native_fd])
    check(native_fd == identity['vfs_descriptor'] and native_slot == identity['driver_slot'],
          'original native descriptor getters agree')
    release(m)
    cases.append(row(m, 'actual_POSIX_VFS_mount_generation_REL_identity', identity=identity,
                     native_getters_agree=True, existing_resource_closed=False, all_native_locks_restored=True))

    m = machine()
    arm(m, 'A:/phoe-os.tcc2')
    check(call(m, 'pnft_cm24_bind', [RECEIPT, identity['descriptor']]) == -5902,
          'existing readonly resource must not become an exclusive reservation')
    check(state(m)['active'] == 1 and state(m)['phase'] == 1 and state(m)['result'] == -5902,
          'binding failure retains exact descriptor evidence')
    check(call(m, 'pnft_cm24_drop_descriptor', [RECEIPT]) == -5902 and
          not m.hits.get(0x10491ca8), 'failed binding did not close unrelated resource')
    cases.append(row(m, 'readonly_resource_cannot_be_claimed_as_created_temp',
                     component_copy_discarded_without_resume=True, existing_resource_closed=False))

    for path in ('A:/documents/private.tmp', '/documents/./private.tmp',
                 'A:/documents/a/../private.tmp'):
        m = machine()
        arm(m, path)
        canonical = state(m)['canonical']
        check(canonical == '\\documents\\private.tmp', 'native normalized reservation path')
        check(call(m, 'pnft_cm24_disarm', [RECEIPT]) == 0, 'unbound reservation disarm')
        release(m)
        cases.append(row(m, 'real_lease_arm_canonicalize_disarm', supplied_path=path,
                         all_native_locks_restored=True))

    m = machine()
    arm(m, 'A:/phoe-os.tcc2')
    release(m)
    # PRIVATE negative fixture: claiming HELD without any descriptor must fail
    # even for the same actual GUI owner; do not manufacture a native handle.
    m.put(symbols['pnft_cm24']+4, 2)
    check(call(m, 0x104cd804, [PATH, 0, 0]) == -3023 and
          state(m)['result'] == -5902 and state(m)['identity_failures'] == 1 and
          m.state() == m.initial and not m.hits.get(ALLOCATE_ENTRY),
          'owner canonical boundary allowed an unbound HELD controller')
    cases.append(row(m, 'synthetic_held_without_descriptor_refuses_owner_open',
        private_controller_phase_perturbation=2, native_handle_manufactured=False,
        all_native_locks_restored=True, new_entry_allocated=False))

    # No native handle/TCB mutation: only the PRIVATE controller claims another
    # owner so the actual captured GUI caller takes the foreign rejection path.
    aliases = ('A:/documents/private.tmp', 'A:/DOCUMENTS/PRIVATE.TMP',
               'A:\\documents\\private.tmp', 'A:/./documents/private.tmp',
               'A:/documents/x/../private.tmp')
    for alias in aliases:
        for operation, entry in (('open', 0x104cd804), ('delete', 0x104cd684)):
            m = machine()
            arm(m, 'A:/documents/private.tmp')
            release(m)
            m.put(symbols['pnft_cm24']+8, 0x114ac9ac)
            m.u.mem_write(PATH, alias.encode()+b'\0')
            result = call(m, entry, [PATH, 0, 0] if operation == 'open' else [PATH])
            check(result == -3023 and state(m)['rejected'] == 1 and m.state() == m.initial,
                  'canonical refusal and native cleanup')
            check(not m.hits.get(ALLOCATE_ENTRY) and not m.hits.get(0x104d4478),
                  'foreign rejection reached allocation or file metadata')
            cases.append(row(m, 'synthetic_controller_foreign_'+operation+'_reject', alias=alias,
                native_status=result, all_native_locks_restored=True,
                private_controller_owner_perturbation=0x114ac9ac, real_foreign_TASK_executed=False,
                new_entry_allocated=False, file_metadata_accessed=False))

    for source, target, expected_site in (
        ('A:/documents/private.tmp', 'A:/never.tmp', 0x104cdd94),
        ('A:/Documents', 'A:/never', 0x104cdd94),
        ('A:/x/../documents', 'A:/never', 0x104cdd94),
        ('A:/not-open.tmp', 'A:/documents/private.tmp', 0x104cdf04),
        ('A:/not-open.tmp', 'A:/DOCUMENTS', 0x104cdf04)):
        m = machine()
        arm(m, 'A:/documents/private.tmp')
        release(m)
        m.put(symbols['pnft_cm24']+8, 0x114ac9ac)
        m.u.mem_write(PATH, source.encode()+b'\0')
        m.u.mem_write(OTHER, target.encode()+b'\0')
        result = call(m, 0x104cdce8, [PATH, OTHER])
        check(result == -3023 and state(m)['rejected'] == 1 and
              state(m)['last_entry'] == expected_site and m.state() == m.initial,
              'exact/ancestor native rename filter and cleanup')
        check(not m.hits.get(0x104d4478) and not m.hits.get(0x104d3768), 'rename reached metadata')
        cases.append(row(m, 'synthetic_controller_foreign_rename_exact_or_ancestor',
            source=source, target=target, native_status=result, all_native_locks_restored=True,
            private_controller_owner_perturbation=0x114ac9ac, real_foreign_TASK_executed=False,
            file_metadata_accessed=False))

    # Owner and inactive paths must still reach the original open admission
    # boundary. Stop BEFORE a new native handle is allocated; discard the copy.
    for enabled in (False, True):
        m = machine()
        if enabled:
            arm(m, 'A:/phoe-os.tcc2')
            release(m)
        m.u.mem_write(PATH, b'A:/phoe-os.tcc2\0')
        observed = {}
        def stop(cpu, pc, size, unused):
            if pc == BEFORE_ALLOCATE:
                observed.update(pc=pc, task=m.word(0x1149a060))
                cpu.emu_stop()
        m.u.hook_add(m.uc.UC_HOOK_CODE, stop)
        try:
            call(m, 0x104cd804, [PATH, 0, 0])
        except ValueError:
            pass
        check(observed.get('pc') == BEFORE_ALLOCATE and not m.errors and not m.invalid and
              not m.calls[-1]['exception'] and not m.hits.get(ALLOCATE_ENTRY),
              'owner/inactive normal open admission changed')
        check(state(m)['owner_passes'] == int(enabled), 'owner bypass count')
        cases.append(row(m, 'owner_open_admitted_before_allocation' if enabled else
            'inactive_open_original_admission', boundary=observed,
            component_copy_discarded_without_resume=True, new_entry_allocated=False))

    check(inputs == [pin(p) for p in (args.module, args.parent_result, args.caller_elf)] and
          pin(snapshot['path']) == snapshot, 'preserved inputs changed')
    report = dict(schema='si34-native-temp-owner-component/1', passed=True,
        module=inputs[0], parent_result=inputs[1], caller_elf=inputs[2], snapshot=snapshot,
        candidate_patches=patches, actual_resource_identity=identity, cases=cases,
        verified_reporter_layout=layout,
        native_TASK_or_owner_fields_manufactured=False, source_snapshot_unchanged=True,
        OS_service_return_replacements=0, new_files_created=False, NAND_access=False,
        full_foreign_wait_resume_cycle=False, actual_dual_descriptor_media_tested=False,
        ordinary_UI_launch=False, whole_OS_namespace_qualification=False,
        lower_filesystem_and_management_bypasses_closed=False, tool=pin(__file__))
    with args.output.open('x') as stream:
        stream.write(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(report=pin(args.output), passed=True, cases=len(cases),
                         actual_dual_descriptor_media_tested=False)))


if __name__ == '__main__':
    main()
