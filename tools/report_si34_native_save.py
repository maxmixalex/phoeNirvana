#!/usr/bin/env python3
"""Inspect an exact ordinary-model save endpoint without executing guest code.

The report accepts an unentered, refused, intermediate, terminal or completed
save. Module/RX/hook identity is mandatory; successful publication is not.
Receipts describe this past endpoint and do not qualify whole-OS exclusion,
power-loss recovery, or physical hardware.
"""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
from build_si34_save_publish import load_module, START
from si34_cm24_return import load_module as load_return, START as MENU_START, LOG_SITE, SITE, check
sys.path.insert(0, str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram, Memory, pin
from verify_si2_runtime_state import Snapshot

MAGIC, RECEIPT_BYTES, NATIVE_TTBR = 0x34565350, 2140, 0xa4004000
OFFSETS = dict(paths=0x5c, logger=0x65c, lease=0x680, sync=0x6fc, files=0x738)
ABI_HEADERS = {
    'pn_save_replace.h': '2602fab59c3047863fe735e72cb4850f23e462c578be768d846c3356f33b09aa',
    'cm24_file_io.h': '9bf36c227f3cabdd37a99ca7fe4f9acdfa5a9e0e3bae2933d49e0391ce8733c3',
    'cm24_namespace.h': '1782b23b013a11eaaa2defe0c9da817f735268f7edb0b7e708e43180d3e9cdb4',
    'cm24_save_publish.h': '6ce6944454d487bd9a4ff52854977c3f31fbdfeda0ea1a168936d6d132416594',
    'cm24_log_pause.h': '4aa0a68b8796dccb874afab26159ea62e25ac8ec5b38376d6664a76e3872f585',
    'cm24_fs_sync.h': 'bf74d5015e276b8c313fe85a77e4714e814d006a69b82038cedea5c1a8b5517a',
}
NARROW_ABI_HEADERS = {
    'cm24_file_io.h': '8bef3979b7c1756455de50dad4d5358239fe012c172a0ba14b8b54b174b09a51',
    'cm24_save_publish.h': '6e93cfb4b339f0d1572531592010a02e48b958157f9734a36113682146a63085',
}
QUEUE_ABI_HEADERS = {'cm24_namespace_queue.h': '83a0ccf5afa919b612a17f9c684989e618d949c42ea489e9f87a4e3b85a2554f'}
TEMP_ABI_HEADERS = {'cm24_temp_owner.h': 'ce154edaff0840e68c960ae8e1b4616fa6f8e53d5b462b87f35cf9c8f933f838'}
PATH_CONTRACT_HEADERS = {
    'pn_save_replace.h': '8523604e78ecacd08d7243bd999386cc21b696e670be96b5dc67a8b863c88070',
    'cm24_file_io.h': 'bbfd782d9b907355a0dd53b9cd83907dbb865bf1e475959af8255f87bd571c45',
}
TEMP_FIELDS = ('active phase owner drive table mount generation descriptor result close_status '
    'close_calls canonical_calls rejected owner_passes last_entry last_task last_cpsr identity_checks identity_failures')
TEMP_IDENTITY_FIELDS = ('descriptor vfs_descriptor vfs_record mount generation driver_slot entry object '
    'table drive_handle owner REL_mode POSIX_flags')
QUEUE_FIELDS = ('active owner lease vfs_mask list_mutex list_depth '+
    ' '.join('vfs_depth'+str(i) for i in range(8))+
    ' owner_passes foreign_waits fault entry index cpsr current physical_obtains physical_releases '+
    'foreign_completed last_foreign_task last_foreign_entry last_foreign_status')
SCHEDULER = {0x1042a014: 'TCC_Suspend_Task', 0x1042c090: 'control_to_system',
             0x1042c108: 'system_task_exit', 0x1042c2f8: 'protect_switch',
             0x1042c340: 'protect_contention', 0x1042bfac: 'scheduler_dispatch',
             0x1042c020: 'protected_dispatch'}
STAGES = {0: 'not-entered-or-initializing', 1: 'context-path-and-logger-pause',
          2: 'namespace-acquisition', 3: 'recover-and-reserve-temporary',
          4: 'serialize-temporary', 5: 'publish', 6: 'published-restoring-resources',
          7: 'completed', 8: 'cleaning-known-allocator-failure',
          9: 'serializer-failure-cleaned-for-retry', 255: 'terminal'}
RESULTS = {0: 'OK', -5801: 'PATH', -5802: 'CONTEXT', -5803: 'LOCKED',
           -5804: 'PAUSE', -5805: 'LEASE', -5806: 'RECOVER', -5807: 'TEMP',
           -5808: 'SERIALIZE', -5809: 'PUBLISH', -5810: 'RELEASE',
           -5811: 'RESUME', -5812: 'CWD_CHANGED', -5813: 'CONCURRENT_CLIENT_GUARD'}

HISTORICAL_LAYOUT = (76208, 'c353c0ca2b81b4c6d1260e79af549abab4d1cf9d778bef5eba731b70c86b4596')
HISTORICAL_LAYOUT_MODULE = dict(
    path='/path/to/private-workspace/reliability-checks/save-r3/save-publish.json',
    bytes=21011, sha256='5d955726017a161cf4d3739d383a6dd48c257e5bdfebc72ff76fc8ffc7587ebc')
HISTORICAL_LAYOUT_HELPER_PATH = Path(__file__).resolve().with_name('si34_save_receipt_abi_legacy_7cbb5b.py')
HISTORICAL_LAYOUT_HELPER = (8932, '7cbb5b104ff835f2b901b63458637df2681d0766c21fb9b92c9db50e8b913ae8')


def historical_layout_source(expected):
    expressions = []
    for key in expected:
        if key == 'sizeof(void*)':
            expressions.append('sizeof(void *)')
        elif key.startswith('sizeof('):
            expressions.append('sizeof(struct '+key[7:-1]+')')
        else:
            type_, member, kind = key.rsplit('.', 2)
            expressions.append(('offsetof(struct '+type_+', '+member+')') if kind == 'offset'
                               else ('sizeof(((struct '+type_+' *)0)->'+member+')'))
    return ('#include <stddef.h>\n#include <stdint.h>\n'+
        ''.join('#include "'+h+'"\n' for h in
                ('cm24_save_publish.h', 'cm24_namespace_queue.h', 'cm24_temp_owner.h'))+
        '__attribute__((used,section(".pnsv_layout"))) const uint32_t layout[] = {\n'+
        ',\n'.join(expressions)+'\n};\n')


def finish_historical_layout(proof):
    check([pin(p['path']) for p in proof['inputs']] == proof['inputs'],
          'historical layout input changed before publication')


def revalidate_historical_layout(module_path, module, proof_path):
    """Only the saved production ARM compilation record; never a new compile."""
    proof_pin, module_pin = pin(proof_path), pin(module_path)
    check((proof_pin['bytes'], proof_pin['sha256']) == HISTORICAL_LAYOUT,
          'unreviewed historical layout proof identity')
    check(module_pin == HISTORICAL_LAYOUT_MODULE, 'historical layout requires exact production module')
    old = json.loads(Path(proof_path).read_text())
    check(old['module'] == module_pin and json.loads(Path(module_path).read_text()) == module,
          'historical layout module tuple or loaded content differs')
    helper = HISTORICAL_LAYOUT_HELPER_PATH
    helper_pin = pin(helper)
    check((helper_pin['bytes'], helper_pin['sha256']) == HISTORICAL_LAYOUT_HELPER,
          'historical layout ABI helper changed')
    inputs = [proof_pin, module_pin, helper_pin, module['compiler'], module['elf'], *module['sources']]
    check(len(module['sources']) == 19 and [pin(p['path']) for p in inputs] == inputs,
          'historical layout compiler/source/ELF input identity differs')
    # Compile exact Python source in a private namespace, without import cache or pyc.
    namespace = {'__name__': 'si34_historical_layout_bound_helper', '__file__': str(helper)}
    helper_bytes = helper.read_bytes()
    check(len(helper_bytes) == helper_pin['bytes'] and
          hashlib.sha256(helper_bytes).hexdigest() == helper_pin['sha256'], 'ABI helper read changed')
    exec(compile(helper_bytes, str(helper), 'exec'), namespace)
    expected = namespace['expected_layout'](True, True)
    recorded = old['receipt_layout']['compiler_derived_layout']
    headers = [p for p in module['sources'] if Path(p['path']).suffix == '.h']
    check(len(headers) == 8 and recorded['frozen_headers'] == headers and
          recorded['compiler'] == module['compiler'], 'historical ordered headers/compiler differ')
    command = module['command']
    check('-mcpu=arm926ej-s' in command and '-marm' in command and
          not any(a.startswith(('-fpack-struct', '-fshort-enums', '-fshort-wchar', '-mabi=')) for a in command),
          'unreviewed module ARM layout flags')
    flags = ['-std=c11', '-mcpu=arm926ej-s', '-marm', '-ffreestanding', '-fno-lto']
    flags += [a for a in command if a.startswith('-D')]
    source = historical_layout_source(expected)
    check(recorded['flags'] == flags and recorded['source'] == source and
          recorded['source_SHA256'] == hashlib.sha256(source.encode()).hexdigest(),
          'historical layout flags/generated C differ')
    check(recorded['schema'] == 'si34-ARM-compiler-receipt-layout/1' and
          recorded['machine'] == 'EM_ARM' and recorded['ELF_bits'] == 32 and recorded['little_endian'] is True and
          recorded['checked_constants'] == len(expected) == 399 and recorded['actual'] == expected and
          all(type(v) is int for v in recorded['actual'].values()) and
          recorded['all_expected_offsets_and_sizes_equal'] is True and
          recorded['object_executed'] is False and recorded['guest_executed'] is False,
          'historical ARM layout constants/record differ')
    check(recorded['object_bytes'] == 2384 and recorded['object_SHA256'] ==
          'e9acd386f120f805216bea6d3b25fc7103944216e8df51a276247a95c0357547',
          'historical object identity differs')
    sizes = dict(pnsp_cm24=2140, pnsp_serializer=84, pnsp_staging=100, pnq_cm24=108, pnft_cm24=384)
    with Path(module['elf']['path']).open('rb') as stream:
        elf = ELFFile(stream)
        check(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM', 'layout ELF is not ARM32 LE')
        symbols = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        actual = {n: dict(address=symbols[n]['st_value'], bytes=symbols[n]['st_size']) for n in sizes}
        check(all(actual[n]['bytes'] == size and actual[n]['address'] == module['symbols'][n]
                  for n, size in sizes.items()), 'historical layout ELF symbol address/size differs')
    result = dict(schema='si34-historical-ARM-layout-revalidation/1', historical_proof=proof_pin,
        module=module_pin, inputs=inputs, recorded_compiler_layout=recorded,
        current_compilation=False, object_bytes_available=False, historical_ARM_evidence_revalidated=True,
        original_object_bytes=recorded['object_bytes'], original_object_SHA256=recorded['object_SHA256'],
        checked_constants=399, ELF_symbols=actual, guest_executed=False,
        scope='Revalidated saved ARM compilation evidence and current exact artifacts; no new ARM ABI compilation.')
    finish_historical_layout(result)
    return result


class SnapshotMemory(Memory):
    """Native page tables live in SRAM; GUI stacks can use ARM large pages."""
    def __init__(self, ram, ttbr, sram):
        super().__init__(ram, ttbr)
        self.sram = sram

    def physical(self, address, n):
        if 0xa4000000 <= address <= 0xa4000000+len(self.sram)-n:
            return self.sram[address-0xa4000000:address-0xa4000000+n]
        return super().physical(address, n)

    def pa(self, address):
        l1 = self.p32(self.ttbr+4*(address >> 20))
        if l1 & 3 == 2:
            return (l1 & 0xfff00000) | (address & 0xfffff)
        check(l1 & 3 == 1, 'unsupported/nonresident first-level mapping')
        l2 = self.p32((l1 & 0xfffffc00)+4*((address >> 12) & 255))
        check(l2 & 3 in (1, 2, 3), 'unsupported/nonresident second-level mapping')
        if l2 & 3 == 1:
            return (l2 & 0xffff0000) | (address & 0xffff)
        return (l2 & 0xfffff000) | (address & 4095)


def read_sram(snapshot):
    stream = Snapshot(Path(snapshot), {'nand': 4232, 'arm': 204, 'cpu_events': 4})
    stream.f.seek(stream.memory_offset+0x80000+(32 << 20))
    sram = stream.exact(65536)+stream.exact(65536)
    stream.finish()
    return sram


def fields(memory, address, format_, names):
    return dict(zip(names.split(), struct.unpack(format_, memory.physical(address, struct.calcsize(format_)))))


def string_field(memory, address, size=256):
    raw = memory.physical(address, size)
    text = raw.split(b'\0', 1)[0]
    row = dict(address=address, text=text.decode('utf-8', 'replace'), terminated=b'\0' in raw,
               bytes_before_NUL=len(text), raw_sha256=hashlib.sha256(raw).hexdigest())
    try:
        text.decode('utf-8')
        row['valid_UTF8'] = True
    except UnicodeDecodeError:
        row.update(valid_UTF8=False, value_hex=text.hex())
    return row


def optional(function, address):
    if not address:
        return dict(address=0, present=False)
    try:
        return dict(present=True, **function(address))
    except (ValueError, struct.error) as error:
        return dict(address=address, present=True, decode_error=str(error))


def parse_receipt(memory, address):
    receipt = fields(memory, address, '<12I10iI',
        'magic attempt busy faulted stage task document previous_modified native_error_bits temp_reserved '
        'serialization_called publication_complete result native_last_status serializer_status recovery_status '
        'publication_status lease_status release_status pause_status resume_status terminal_preemption_before terminal_irq_masks')
    paths = {name: string_field(memory, address+OFFSETS['paths']+i*256)
             for i, name in enumerate(('documents', 'cwd', 'target', 'directory', 'temporary', 'journal'))}
    logger = fields(memory, address+OFFSETS['logger'], '<6I3i',
        'state task close_before close_after paused_events paused_task_state pause_status resume_status result')
    lease = fields(memory, address+OFFSETS['lease'], '<20I2i9I',
        'active task old_preemption old_if mount drive volume table list_mutex serial_mutex drive_mutex '
        'table_mutex handle drive_acquired owner_entered list_acquired preemption_changed open_files '
        'release_fault stage native_status result readonly_entry readonly_owner observed_readonly_entries '
        'log_entry log_owner log_backing_file paused_events paused_task_state teardown_transferred')
    sync = fields(memory, address+OFFSETS['sync'], '<5I8i2I',
        'task mount drive volume handle lock_status list_lock drive_lock list_release commit_status '
        'drive_release vfs_release result commit_called release_fault')
    files = fields(memory, address+OFFSETS['files'], '<3I', 'api durable_sync sync_owner')
    files['directory'] = string_field(memory, address+OFFSETS['files']+12)
    files.update(fields(memory, address+OFFSETS['files']+268, '<4I2i',
        'faulted open_descriptors opened closed last_native_status last_errno'))
    return dict(receipt=receipt, paths=paths, logger=logger, lease=lease, sync=sync, file_owner=files)


def native_state(memory, receipt, lease):
    m = memory
    p8 = lambda a: m.physical(a, 1)[0]
    p16 = lambda a: struct.unpack('<H', m.physical(a, 2))[0]

    def task(a):
        return dict(address=a, magic=m.p32(a+12), name=string_field(m, a+16, 8),
            state=p8(a+0x18), priority=p8(a+0x1a), preemption=p8(a+0x1b),
            stack_low=m.p32(a+0x24), stack_high=m.p32(a+0x28), protect=m.p32(a+0x38),
            saved_stack=m.p32(a+0x2c), suspend_context=p8(a+0x5a), entry=m.p32(a+0x5c),
            cleanup=m.p32(a+0x68), suspend_info=m.p32(a+0x6c))

    def waiting_record(q, semaphore):
        words = [m.u32(q+4*i) for i in range(6)]
        t = task(words[4])
        result = dict(address=q, next=words[0], previous=words[1], priority_word=words[2],
            semaphore=words[3], task=t, native_result_word=words[5],
            semaphore_matches=words[3] == semaphore, task_suspend_info_matches=t['suspend_info'] == q,
            task_is_semaphore_blocked=t['magic'] == 0x5441534b and t['state'] == 6)
        sp, low, high = t['saved_stack'], t['stack_low'], t['stack_high']
        if low <= sp < sp+48 <= high:
            context = [m.u32(sp+4*i) for i in range(12)]
            result['saved_context_words'] = context
            # Exact control_to_system stores type0, CPSR, r4-r12, LR.
            if context[0] == 0 and context[1] & 31 in (0x13, 0x1f):
                result['saved_CPU_context'] = dict(cpsr=context[1], r4_r12=context[2:11], lr=context[11])
                fp, frames, seen = context[9], [], set()
                while low+4 <= fp < high and fp not in seen and len(seen) < 24:
                    seen.add(fp)
                    previous, lr = m.u32(fp-4), m.u32(fp)
                    frames.append(dict(fp=fp, previous_fp=previous, return_address=lr))
                    fp = previous
                result['native_frame_pointer_chain'] = frames
        return result

    def semaphore(a):
        count, q = m.p32(a+32), m.p32(a+36)
        rows, seen = [], set()
        while q and q not in seen and len(seen) < min(count, 32):
            seen.add(q)
            row = optional(lambda p: waiting_record(p, a), q)
            rows.append(row)
            if 'decode_error' in row:
                break
            q = row['next']
        return dict(address=a, magic=m.p32(a+12), count=m.p32(a+24),
                    waiters=count, wait_queue=m.p32(a+36), waiting_records=rows,
                    waiting_record_bound=32, unparsed_waiters=count-len(rows))

    def mutex(a):
        return dict(address=a, name=string_field(m, a, 8), held=m.p32(a+12), native=semaphore(a+16))

    def drive(a):
        return dict(address=a, next=m.p32(a+4), volume=m.p32(a+8), magic=m.p32(a+0x10),
                    owner=m.p32(a+0x14), depth=m.p32(a+0x18), handle=p16(a+0x21c),
                    refs=m.p32(a+0x220), mutex=optional(mutex, m.p32(a)))

    def table(a):
        entries, capacity = m.p32(a+4), p16(a+8)
        row = dict(address=a, entries=entries, capacity=capacity, mutex=optional(mutex, m.p32(a)))
        if not entries or not 0 < capacity <= 128:
            return dict(**row, decode_error='REL handle-table bound or pointer invalid')
        handles = []
        for i in range(capacity):
            e = entries+i*0x368
            used = m.p32(e+0x35c)
            if used:
                handles.append(dict(slot=i, address=e, active=used, mode=p16(e+0x244),
                    path=string_field(m, e+0x254), table=m.p32(e+0x354), drive=p16(e+0x358),
                    native_slot=p16(e+0x360), owner=m.p32(e+0x364)))
        return dict(**row, active_count=len(handles), active_handles=handles)

    current, execute = m.p32(0x1149a060), m.p32(0x1149a068)
    mounts = []
    for i in range(20):
        a = 0x114cc7d8+40*i
        flags = m.p32(a+12)
        if flags & 1:
            mounts.append(dict(address=a, ops=m.p32(a), driver=m.p32(a+4), device=m.p32(a+8),
                flags=flags, refs=m.p32(a+16), letter_index=p16(a+20), drive_handle=p16(a+22)))
    drives, seen, a = [], set(), m.p32(0x11415f24)
    while a and a not in seen and len(seen) < 16:
        seen.add(a)
        row = optional(drive, a)
        drives.append(row)
        if 'decode_error' in row:
            break
        a = row['next']
    document = optional(lambda p: dict(address=p, modified=m.p32(p+16)), receipt['document'])
    return dict(current=current, execute=execute, current_task=optional(task, current),
        execute_task=optional(task, execute), receipt_task=optional(task, receipt['task']),
        kernel_protect=m.p32(0x1149a558), kernel_protect_waiting=m.p32(0x1149a55c),
        document=document, documents_root=string_field(m, 0x113cf3b4),
        logger=dict(task=optional(task, 0x114aec90), closed=m.p32(0x113d6670),
            events=m.p32(0x1147fa58), stream_pointer_may_be_stale=m.p32(0x11459494),
            backing_FILE=m.p32(0x114fb63c), backing_registered=m.p32(0x114fb640),
            backing_newfile=m.p32(0x114fb644)),
        VFS_mounts=mounts, VFS_semaphores=[dict(index=i, **semaphore(0x114ccaf8+40*i)) for i in range(8)],
        REL_drive_head=m.p32(0x11415f24), REL_special_drive=m.p32(0x11415f28),
        REL_drives=drives, REL_drive_list_remainder=a,
        lease_drive=optional(drive, lease['drive']),
        REL_handle_table=optional(table, m.p32(0x11415e1c)),
        REL_mutexes=dict(list=optional(mutex, m.p32(0x11415f1c)),
                        serial=optional(mutex, m.p32(0x11415f20))))


def elf_layout(module, symbols, historical_proof=None, *, layout_compiler=None):
    check(historical_proof is None or layout_compiler is None,
          'historical layout proof and current layout compiler are mutually exclusive')
    source_hashes = {Path(s['path']).name: s['sha256'] for s in module['sources']}
    narrow = module.get('staging_strategy') == 'serialize-without-drive-serial-lease-v1'
    queue = 'pnq_cm24' in symbols
    temporary = 'pnft_cm24' in symbols
    supported = {**ABI_HEADERS, **(NARROW_ABI_HEADERS if narrow else {}), **(QUEUE_ABI_HEADERS if queue else {}),
                 **(TEMP_ABI_HEADERS if temporary else {})}
    path_contract = narrow and all(source_hashes.get(n) == h for n,h in PATH_CONTRACT_HEADERS.items())
    if path_contract:
        supported.update(PATH_CONTRACT_HEADERS)
    check(all(source_hashes.get(name) == digest for name, digest in supported.items()),
          'unsupported receipt layout headers; review offsets before accepting a new ABI')
    compiler_proof = None
    check(historical_proof is None or path_contract and queue and temporary,
          'historical layout proof is not applicable to this module')
    check(layout_compiler is None or path_contract,
          'independent layout compiler requires the supported frozen path-contract headers')
    if path_contract:
        if historical_proof is None:
            from si34_save_receipt_abi import module_layout
            compiler_proof = module_layout(module, queue, temporary, layout_compiler=layout_compiler)
        else:
            compiler_proof = historical_proof['recorded_compiler_layout']
        check(compiler_proof['actual']['sizeof(pnsp_cm24_receipt)'] == RECEIPT_BYTES and
              all(compiler_proof['actual']['pnsp_cm24_receipt.'+name+'.offset'] == offset
                  for name,offset in OFFSETS.items()), 'parser offsets differ from compiled ARM receipt')
    with Path(module['elf']['path']).open('rb') as stream:
        elf = ELFFile(stream)
        objects = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        check(objects['pnsp_cm24']['st_size'] == RECEIPT_BYTES, 'unsupported save receipt ABI size')
        if narrow:
            check(objects['pnsp_serializer']['st_size'] == 84 and objects['pnsp_staging']['st_size'] == 100,
                  'unsupported serializer/staging telemetry ABI')
        queue_range = None
        if queue:
            check(objects['pnq_cm24']['st_size'] == 108, 'unsupported queue receipt ABI')
            q = objects['pnq_cm24_terminal']
            queue_range = [q['st_value'], q['st_value']+q['st_size']]
        if temporary:
            check(queue and objects['pnft_cm24']['st_size'] == 384, 'unsupported temporary owner ABI')
        save = objects['pn34_save_guard']
        lo, hi = save['st_value'], save['st_value']+save['st_size']
        returns = []
        for segment in elf.iter_segments():
            if segment['p_type'] != 'PT_LOAD' or not segment['p_flags'] & 1:
                continue
            base, data = segment['p_vaddr'], segment.data()
            for pc in range(lo, hi, 4):
                word = struct.unpack_from('<I', data, pc-base)[0]
                if word >> 24 == 0xeb:
                    delta = word & 0xffffff
                    if delta & 0x800000:
                        delta -= 0x1000000
                    if (pc+8+(delta << 2)) & 0xffffffff == symbols['pnns_cm24_acquire']:
                        returns.append(pc+4)
        counts=(3,) if 'pnsp_cm24_retryable_serializer' in symbols else ((1, 2) if narrow else (1,))
        check(len(returns) in counts, 'unsupported direct namespace-acquire call shape')
        terminal = objects['pnsp_cm24_terminal']
        return dict(receipt_bytes=RECEIPT_BYTES, offsets=OFFSETS, verified_header_hashes=supported,
                    compiler_derived_layout=compiler_proof,
                    acquire_return=returns[0], acquire_returns=returns,
                    serializer_bytes=84 if narrow else 0, staging_bytes=100 if narrow else 0,
                    namespace_queue_bytes=108 if queue else 0, namespace_queue_terminal_range=queue_range,
                    temporary_owner_bytes=384 if temporary else 0,
                    retry_cleanup_enabled='pnsp_cm24_retryable_serializer' in symbols,
                    terminal_range=[terminal['st_value'], terminal['st_value']+terminal['st_size']])


def parse_extra_receipts(memory, symbols, layout):
    if not layout['serializer_bytes']:
        return dict(serializer_telemetry=None, staging_telemetry=None)
    serializer = fields(memory, symbols['pnsp_serializer'], '<8I4i8Ii',
        'attempt failure_sources archive_open_calls archive_opened archive file path_matches_reserved archive_close_calls '
        'ferror_before flush_status ferror_after close_status fflush_calls fclose_calls archive_freed close_complete '
        'dirty_native_return dirty_after_restore temporary_removed retry_eligible cleanup_status')
    a = symbols['pnsp_staging']
    staging = fields(memory, a, '<3I4i',
        'reservation_released serialization_without_lease publication_lease_acquired original_status observed_new_status '
        'publication_old_status publication_new_status')
    for i, name in enumerate(('original', 'observed_new')):
        p = a+28+36*i
        staging[name] = dict(bytes=memory.p32(p), sha256=memory.physical(p+4, 32).hex())
    result = dict(serializer_telemetry=serializer, serializer_telemetry_address=symbols['pnsp_serializer'],
                  staging_telemetry=staging, staging_telemetry_address=a)
    if layout.get('namespace_queue_bytes'):
        result.update(namespace_queue=fields(memory, symbols['pnq_cm24'], '<26Ii', QUEUE_FIELDS),
                      namespace_queue_address=symbols['pnq_cm24'])
    if layout.get('temporary_owner_bytes'):
        address = symbols['pnft_cm24']
        temporary = fields(memory, address, '<7I3i9I', TEMP_FIELDS)
        temporary['identity'] = fields(memory, address+76, '<13I', TEMP_IDENTITY_FIELDS)
        temporary['canonical'] = string_field(memory, address+128)
        temporary['phase_name'] = {0: 'idle', 1: 'armed-before-create', 2: 'descriptor-held',
            3: 'closing-descriptor', 4: 'publication-lease', 5: 'done'}.get(temporary['phase'], 'unknown')
        live = None
        fd = temporary['descriptor']
        if temporary['active'] and 0 <= fd < 50:
            posix = 0x114c46cc+fd*0x228
            native_fd = memory.p32(0x114cb29c+4*fd)
            live = dict(POSIX_descriptor=fd, POSIX_record=posix, record_descriptor=memory.p32(posix),
                        POSIX_flags=memory.p32(posix+0x214), VFS_descriptor=native_fd)
            if native_fd < 10:
                vfs = 0x114ccc3c+16*native_fd
                live.update(VFS_record=vfs, driver_slot=memory.p32(vfs), mount=memory.p32(vfs+4),
                            active_flags=memory.p32(vfs+8), generation=memory.p32(vfs+12))
                if 0x10000000 <= live['mount'] <= 0x12000000-32:
                    live['mount_generation'] = memory.p32(live['mount']+28)
                    live['generation_matches_mount'] = live['generation'] == live['mount_generation']
            table = temporary['table']
            if 0x10000000 <= table <= 0x12000000-12:
                entries = memory.p32(table+4)
                capacity = struct.unpack('<H', memory.physical(table+8, 2))[0]
                slot = live.get('driver_slot', 0xffffffff)
                if 0 < capacity <= 128 and slot < capacity and 0x10000000 <= entries <= 0x12000000-capacity*0x368:
                    entry = entries+slot*0x368
                    half = lambda offset: struct.unpack('<H', memory.physical(entry+offset, 2))[0]
                    live['REL'] = dict(entry=entry, used=memory.p32(entry+0x35c), table=memory.p32(entry+0x354),
                        drive_handle=half(0x358), slot=half(0x360), owner=memory.p32(entry+0x364),
                        object=memory.p32(entry+0x240), mode=half(0x244), share_word=memory.p32(entry+4),
                        canonical=string_field(memory, entry+0x254))
        result.update(temporary_owner=temporary, temporary_owner_address=address,
                      temporary_native_descriptor=live)
    return result


def classify(parsed, summary, layout, extra=None):
    r, l, log, f, sync = (parsed[k] for k in ('receipt', 'lease', 'logger', 'file_owner', 'sync'))
    issues = []
    pc = summary['pc']
    terminal_pc = layout['terminal_range'][0] <= pc < layout['terminal_range'][1]
    queue_range = layout.get('namespace_queue_terminal_range')
    queue_terminal = bool(queue_range and queue_range[0] <= pc < queue_range[1])
    if r['magic'] == 0 and not any(r.values()):
        outcome = 'not-entered'
    elif r['magic'] != MAGIC:
        outcome = 'unrecognized-or-partially-written-receipt'
        issues.append('receipt magic is not the compiled coordinator magic')
    elif queue_terminal:
        outcome = 'namespace-queue-terminal'
    elif r['stage'] == 255 or terminal_pc:
        outcome = 'terminal'
    elif r['stage'] == 7:
        outcome = 'completed-native-save-receipt'
        checks = {
            'coordinator completion': r['attempt'] > 0 and r['busy'] == r['faulted'] == r['result'] == 0,
            'successful serialization and publication': r['temp_reserved'] == r['serialization_called'] ==
                r['publication_complete'] == 1 and r['native_error_bits'] == 0 and r['serializer_status'] == 1 and
                r['recovery_status'] in (0, 1) and r['publication_status'] == 0,
            'successful barrier calls': all(r[k] == 0 for k in ('lease_status', 'release_status', 'pause_status', 'resume_status')),
            'released lease': l['active'] == l['drive_acquired'] == l['owner_entered'] == l['list_acquired'] ==
                l['preemption_changed'] == l['release_fault'] == l['result'] == l['teardown_transferred'] == 0 and l['stage'] == 5,
            'resumed logger': log['state'] == 4 and log['result'] == log['pause_status'] == log['resume_status'] == 0 and
                log['close_after'] == log['close_before']+1 and log['paused_task_state'] == 7 and not log['paused_events'] & 1,
            'closed adapter descriptors': f['faulted'] == f['open_descriptors'] == 0 and f['opened'] == f['closed'],
            'checked volume commit': sync['commit_called'] == 1 and sync['result'] == sync['release_fault'] == sync['commit_status'] == 0,
        }
        issues.extend(name for name, ok in checks.items() if not ok)
        if issues:
            outcome = 'inconsistent-completion-receipt'
    elif r['stage'] == 9:
        outcome = 'cleaned-serialization-failure-retryable'
        t = (extra or {}).get('serializer_telemetry') or {}
        source = t.get('failure_sources')
        empty_archive = (source == 1 and all(t.get(k) == 0 for k in
            ('archive_opened', 'archive', 'file', 'archive_close_calls', 'fflush_calls', 'fclose_calls',
             'archive_freed', 'close_complete')))
        closed_archive = (source in (2, 4, 8) and t.get('archive', 0) != 0 and t.get('file', 0) != 0 and
            all(t.get(k) == 1 for k in ('archive_opened', 'archive_close_calls', 'fflush_calls', 'fclose_calls',
                                       'archive_freed', 'close_complete')))
        checks = {
            'enabled cleanup candidate': layout.get('retry_cleanup_enabled') is True,
            'ordinary failure after completed cleanup': r['attempt'] > 0 and r['busy'] == r['faulted'] == 0 and
                r['result'] == -5808 and r['serializer_status'] == r['native_error_bits'] == r['publication_complete'] == 0,
            'known allocation source and owned archive cleanup': (empty_archive or closed_archive) and
                t.get('attempt') == r['attempt'] and t.get('archive_open_calls') == t.get('path_matches_reserved') == 1 and
                all(t.get(k) == 0 for k in ('ferror_before', 'flush_status', 'ferror_after', 'close_status', 'cleanup_status')),
            'temporary removed and retry permitted': t.get('temporary_removed') == t.get('retry_eligible') == 1 and
                t.get('dirty_after_restore') == r['previous_modified'],
            'successful cleanup barrier calls': all(r[k] == 0 for k in ('lease_status', 'release_status', 'pause_status', 'resume_status')),
            'released cleanup lease': l['active'] == l['drive_acquired'] == l['owner_entered'] == l['list_acquired'] ==
                l['preemption_changed'] == l['release_fault'] == l['result'] == l['teardown_transferred'] == 0 and l['stage'] == 5,
            'resumed logger after cleanup': log['state'] == 4 and log['result'] == log['pause_status'] == log['resume_status'] == 0 and
                log['close_after'] == log['close_before']+1 and log['paused_task_state'] == 7 and not log['paused_events'] & 1,
            'closed cleanup adapter descriptors': f['faulted'] == f['open_descriptors'] == 0 and f['opened'] == f['closed'],
            'checked deletion volume commit': sync['commit_called'] == 1 and sync['result'] == sync['release_fault'] == sync['commit_status'] == 0,
        }
        issues.extend(name for name, ok in checks.items() if not ok)
        if issues:
            outcome = 'inconsistent-retry-cleanup-receipt'
    elif not r['busy'] and r['result']:
        outcome = 'precondition-rejected' if not r['temp_reserved'] and not r['serialization_called'] else 'failed-after-temporary-reservation'
    else:
        outcome = 'in-progress'
    checkpoint = None
    if pc in layout['acquire_returns']:
        value = summary['registers'][0]
        checkpoint = dict(name='namespace-acquire-return-before-status-store', r0=value,
            r0_signed=value-(1 << 32) if value & 0x80000000 else value,
            lease_status_field_is_not_yet_written=True)
    return dict(outcome=outcome, stage_name=STAGES.get(r['stage'], 'unknown'),
        result_name=RESULTS.get(r['result'], 'unknown'), consistency_issues=issues,
        checkpoint=checkpoint, terminal_entry_observed=terminal_pc,
        namespace_queue_terminal_observed=queue_terminal,
        publication_complete_in_receipt=bool(r['publication_complete']),
        retryable_failure_receipt=outcome == 'cleaned-serialization-failure-retryable',
        completed_save_receipt=outcome == 'completed-native-save-receipt')


def read_watches(path, summary, symbols, menu_symbols):
    opener = gzip.open if path.suffix == '.gz' else open
    records = []
    with opener(path, 'rt') as stream:
        for line in stream:
            event = json.loads(line)
            if event.get('kind') == 'pc-watch':
                check(len(records) < 65536, 'unexpected unbounded PC watch trace')
                records.append(event)
    counts = Counter(e['pc'] for e in records)
    rows = []
    names = {value: name for name, value in {**menu_symbols, **symbols}.items() if name.startswith(('pnsp_', 'pnns_', 'pnq_', 'pnft_', 'pn34_', 'pnlog_', 'pnfs_'))}
    names.update(SCHEDULER)
    for row in summary.get('pc_watches', []):
        check(row['records'] == counts.pop(row['pc'], 0), 'PC watch summary/trace count differs')
        check(0 <= row['records'] <= row['hits'], 'PC watch count order differs')
        rows.append(dict(**row, name=names.get(row['pc']), records_omitted=row['hits']-row['records'],
                         recording_limit_reached=row['records'] >= 64))
    check(not counts, 'trace includes a PC watch absent from summary')
    scheduler = [dict(e, native_name=SCHEDULER[e['pc']]) for e in records
                 if e['pc'] in SCHEDULER and e.get('ttbr') == NATIVE_TTBR]
    return dict(summary=rows, recorded_count=len(records), records=records,
        records_omitted=sum(row['records_omitted'] for row in rows),
        native_scheduler_records=scheduler, scheduler_watches_requested=sorted(set(SCHEDULER) & {row['pc'] for row in rows}),
        scheduler_absence_proves_no_yield=False,
        note='Each watch has a bounded recording budget (64 in this runner); hits may exceed retained records. '
             'Only actual native TTBR records enter native_scheduler_records. No live TASK value is reconstructed from a later endpoint.')


def resource_observations(parsed, native, closes, summary, queue=None):
    """Facts at this stopped endpoint, never a future ownership permission."""
    r, lease, files = (parsed[k] for k in ('receipt', 'lease', 'file_owner'))
    drive, task, logger = native['lease_drive'], native['current_task'], native['logger']
    def held(row):
        semaphore = row.get('native', {})
        return row.get('held') == 1 and semaphore.get('magic') == 0x53454d41 and all(
            semaphore.get(k) == 0 for k in ('count', 'waiters', 'wait_queue'))
    masks, mode = summary['cpsr'] & 0xc0, summary['cpsr'] & 31
    checks = dict(
        normal_unmasked_context=mode in (0x13, 0x1f) and masks == 0 and task.get('magic') == 0x5441534b,
        current_matches_receipt=bool(r['task']) and native['current'] == r['task'],
        execute_matches_current=bool(native['current']) and native['current'] == native['execute'],
        native_preemption_disabled=task.get('preemption') == 0,
        drive_owned_by_receipt_task=bool(lease['task']) and drive.get('magic') == 0x55aaaa55 and
            drive.get('owner') == lease['task'] and drive.get('depth') == 1,
        drive_mutex_held_without_waiters=held(drive.get('mutex', {})),
        serial_mutex_held_without_waiters=held(native['REL_mutexes']['serial']),
        original_logger_paused=logger['closed'] == 1 and not logger['events'] & 1 and logger['task'].get('state') == 7,
        checked_logger_close_clean=closes['sticky_error'] == closes['flush_status'] == closes['close_status'] == 0,
        adapter_descriptor_balance=files['open_descriptors'] == 0 and files['opened'] == files['closed'],
        document_modified_matches_previous=native['document'].get('modified') == r['previous_modified'] if r['document'] else None,
        document_modified_cleared=native['document'].get('modified') == 0 if r['document'] else None,
    )
    ownership = ('normal_unmasked_context', 'current_matches_receipt', 'native_preemption_disabled',
                 'drive_owned_by_receipt_task', 'drive_mutex_held_without_waiters',
                 'serial_mutex_held_without_waiters', 'original_logger_paused', 'checked_logger_close_clean')
    if queue is not None:
        lst = native['REL_mutexes']['list']
        def sem_held(row):
            return row.get('magic') == 0x53454d41 and row.get('count') == 0 and bool(row.get('waiters')) == bool(row.get('wait_queue'))
        checks['queue_owner_matches_lease'] = queue['active'] == 1 and queue['owner'] == lease['task'] and queue['fault'] == 0
        checks['list_real_semaphore_retained'] = lease['list_acquired'] == 1 and lst.get('held') == 1 and sem_held(lst.get('native', {}))
        checks['all_eight_VFS_semaphores_retained'] = queue['vfs_mask'] == 255 and all(sem_held(row) for row in native['VFS_semaphores'])
        checks['recursion_depths_at_outer_baseline'] = queue['list_depth'] == 1 and all(queue['vfs_depth'+str(i)] == 1 for i in range(8))
        ownership += ('queue_owner_matches_lease', 'list_real_semaphore_retained', 'all_eight_VFS_semaphores_retained')
    return dict(lease_active_in_receipt=bool(lease['active']), checks=checks,
        concrete_lease_state_consistent_now=lease['active'] == 1 and all(checks[k] for k in ownership),
        current_CPSR_mode=mode, current_IF_masks=masks,
        future_namespace_ownership_granted=False, all_foreign_clients_excluded=False)


SCHEMA2 = 'si34-ordinary-lifecycle-segment/2'
SCHEMA2_RUNTIME = (180898, '321c3a9813cbaf081b0cb24507537fb5ba28fa6505708af23f2ede0b0ca57b92')


def schema2_inputs(module_path, result_path, result, runtime_path, allow_failed):
    """Explicit new endpoint seam; never edits a legacy RESULT or grants resume."""
    check(not allow_failed, 'schema2 does not admit failed endpoints through the legacy diagnostic flag')
    check(runtime_path is not None, 'schema2 save observation requires explicit --runtime')
    from si34_ordinary_endpoint_admission import admit_schema2
    from observe_si34_logfs_endpoint import nand_counts
    admission = admit_schema2(result_path, result)
    admission.capture(__file__)
    admission.capture(Path(__file__).with_name('observe_si34_logfs_endpoint.py'))
    runtime_pin = admission.capture(runtime_path)
    check((runtime_pin['bytes'], runtime_pin['sha256']) == SCHEMA2_RUNTIME,
          'schema2 requires the exact reviewed eight-module r7 runtime metadata')
    runtime_ref = {k: runtime_pin[k] for k in ('path', 'bytes', 'sha256')}
    runtime = admission.read(runtime_ref)
    check(runtime.get('diagnostic_only') is False and len(runtime['native_modules']) == 8 and
          all('oom' not in row['id'].lower() for row in runtime['native_modules']),
          'schema2 production module scope differs')
    matches = [row for row in runtime['native_modules'] if row['id'] == 'native-save-publication-cm24-v1']
    menu_matches = [row for row in runtime['native_modules'] if row['id'] == 'native-return-cm24-v1']
    module_pin = pin(module_path)
    check(len(matches) == len(menu_matches) == 1 and matches[0]['manifest'] == module_pin,
          'save module is not uniquely bound to the exact runtime')
    module = admission.read(module_pin)
    check(menu_matches[0]['manifest'] == module['return_module'], 'shared return module runtime binding differs')
    menu = admission.read(module['return_module'])
    check(matches[0]['physical_start'] == START and matches[0]['bytes'] == module['module_bytes'] and
          matches[0]['pages'] == module['pages'] and matches[0]['symbols'] == module['symbols'] and
          matches[0]['patches'] == module['patches'], 'runtime save row differs from actual module')
    # Preserve all load_module predicates below; capture their inputs again at finish.
    for item in (module['elf'], module['pages'], module['original'], module['compiler'],
                 *module['sources'], menu['elf'], menu['page'], *menu['sources'], runtime['model_image']):
        admission.capture(item['path'], item)
    image = Path(runtime['model_image']['path']).read_bytes()
    page = Path(module['pages']['path']).read_bytes()
    start = START-0x10000000
    check(image[start:start+len(page)] == page, 'runtime initial save page bytes differ')
    trace = result_path.parent/'trace.jsonl'
    audit = result_path.parent/'nand.jsonl'
    admission.capture(trace); audit_pin = admission.capture(audit)
    counts = nand_counts(audit)
    check(type(result.get('commits')) is int and type(result.get('mutation_intents')) is int and
          counts['completed_mutation_events'] == result['commits'] == result['mutation_intents'],
          'schema2 actual NAND audit counts differ')
    return admission, dict(runtime=runtime_ref, module=module_pin,
        shared_module=module['return_module'], initial_save_pages_equal=True,
        full_runtime_RAM_identity_inferred=False), trace, dict(input=audit_pin, counts=counts)


def report(module_path, result_path, allow_failed_clean_observation=False, runtime_path=None, layout_proof_path=None):
    result_pin, module_pin = pin(result_path), pin(module_path)
    result = json.loads(result_path.read_text())
    admission = None
    if result.get('schema') == SCHEMA2:
        admission, runtime_binding, schema2_trace, audit = schema2_inputs(
            module_path, result_path, result, runtime_path, allow_failed_clean_observation)
        accepted = result['accepted'] is True
    else:
        check(runtime_path is None, '--runtime is only supported for exact ordinary schema2 endpoints')
        accepted = result['model_segment_accepted'] is True
        clean_failed = (result['model_segment_accepted'] is False and result.get('clean_model_segment') is True and
            result.get('child_unchanged_during_guest') is True and result.get('NAND_audit_complete') is True and
            result.get('NAND_intent_commit_order_valid') is True and result.get('forced_stop') is None and
            result.get('CP15_audit_coverage', {}).get('passed') is True and
            result.get('CP15_audit_coverage', {}).get('final_coverage') is True)
        check((accepted or allow_failed_clean_observation and clean_failed) and result['source_inputs_unchanged'] and
              result['physical_hardware'] is False and result.get('guest_registers_or_PC_changed') is False and
              result['returncode'] == 0, 'accepted paired observation required; a clean failed run needs explicit read-only diagnostic mode')
    module, pages, symbols = load_module(module_path)
    layout_proof = (revalidate_historical_layout(module_path, module, layout_proof_path)
                    if layout_proof_path is not None else None)
    menu, menu_pages, menu_symbols = load_return(module['return_module']['path'])
    snapshot, nand = (result['paired_state'][k] for k in ('snapshot', 'media' if admission else 'NAND'))
    check(pin(snapshot['path']) == snapshot and pin(nand['path']) == nand, 'paired snapshot/NAND pin differs')
    ram, snapshot_metadata = read_ram(snapshot['path'], result['summary'])
    memory = SnapshotMemory(ram, result['summary']['ttbr'], read_sram(snapshot['path']))
    verified = []
    for label, manifest, data, base in (('save', module, pages, START), ('shared-menu-log-sync', menu, menu_pages, MENU_START)):
        for load in manifest['loads']:
            if load['flags'] == 5:
                address, size = load['address'], load['bytes']
                actual = memory.physical(address, size)
                check(actual == data[address-base:address-base+size], label+' executable bytes differ')
                verified.append(dict(module=label, address=address, bytes=size, sha256=hashlib.sha256(actual).hexdigest()))
    hooks = list(module['patches']) + [dict(address=site, after=struct.pack('<II', 0xe51ff004, menu_symbols[name]).hex(), reason=name)
        for site, name in ((LOG_SITE, 'pnlog_cm24_close_stream'), (SITE, 'pnret_cm24_settings'))]
    for hook in hooks:
        expected = bytes.fromhex(hook['after'])
        check(memory.physical(hook['address'], len(expected)) == expected, 'native hook differs at '+hex(hook['address']))
    wait_code = []
    original = Path(module['original']['path']).read_bytes()
    for lo, hi in ((0x103a7aac, 0x103a7b78), (0x1042a014, 0x1042a21c),
                   (0x1042c090, 0x1042c108), (0x104e9400, 0x104e96a4)):
        actual = memory.physical(lo, hi-lo)
        check(actual == original[lo-0x10000000:hi-0x10000000], 'native wait/context layout instructions differ')
        wait_code.append(dict(address=lo, bytes=hi-lo, sha256=hashlib.sha256(actual).hexdigest()))
    retry_code=[]
    for guard in module.get('retry_cleanup_original_ranges',[]):
        actual=memory.physical(guard['address'],guard['bytes'])
        check(hashlib.sha256(actual).hexdigest()==guard['sha256'],'native retry cleanup prerequisite differs')
        retry_code.append(guard)
    layout = elf_layout(module, symbols, layout_proof)
    address = symbols['pnsp_cm24']
    parsed = parse_receipt(memory, address)
    extra = parse_extra_receipts(memory, symbols, layout)
    native = native_state(memory, parsed['receipt'], parsed['lease'])
    closes = fields(memory, menu_symbols['pnlog_cm24_closes'], '<2I2i', 'calls sticky_error flush_status close_status')
    if admission:
        trace = schema2_trace
    else:
        trace = result_path.parent/'trace.jsonl.gz'
        if not trace.exists():
            trace = result_path.parent/'trace.jsonl'
    trace_pin = pin(trace)
    watches = read_watches(trace, result['summary'], symbols, menu_symbols)
    classification = classify(parsed, result['summary'], layout, extra)
    released_outcome = classification['completed_save_receipt'] or classification['retryable_failure_receipt']
    queue = extra.get('namespace_queue')
    if queue is not None and released_outcome:
        baseline = all(queue[k] == 0 for k in ('active', 'owner', 'lease', 'vfs_mask', 'list_mutex', 'list_depth', 'fault'))
        baseline = baseline and all(queue['vfs_depth'+str(i)] == 0 for i in range(8)) and queue['physical_obtains'] == queue['physical_releases']
        if not baseline:
            classification['outcome'] = ('inconsistent-retry-cleanup-receipt' if classification['retryable_failure_receipt']
                                         else 'inconsistent-completion-receipt')
            classification['completed_save_receipt'] = False
            classification['retryable_failure_receipt'] = False
            classification['consistency_issues'].append('native queue outer locks or fault were not cleared')
    temporary = extra.get('temporary_owner')
    if temporary is not None and released_outcome:
        clean = (temporary['active'] == 0 and temporary['phase'] == 5 and temporary['descriptor'] == -1 and
                 temporary['close_calls'] == 1 and temporary['close_status'] == 0 and temporary['result'] == 0 and
                 temporary['identity_failures'] == 0 and extra['staging_telemetry']['reservation_released'] == 1)
        if not clean:
            classification['outcome'] = ('inconsistent-retry-cleanup-receipt' if parsed['receipt']['stage'] == 9
                                         else 'inconsistent-completion-receipt')
            classification['completed_save_receipt'] = False
            classification['retryable_failure_receipt'] = False
            classification['consistency_issues'].append('temporary descriptor ownership or close was not fully discharged')
    if classification['retryable_failure_receipt'] and native['document'].get('modified') != parsed['receipt']['previous_modified']:
        classification['outcome'] = 'inconsistent-retry-cleanup-receipt'
        classification['retryable_failure_receipt'] = False
        classification['consistency_issues'].append('live document dirty value differs from the restored failure value')
    check(pin(result_path) == result_pin and pin(module_path) == module_pin and pin(snapshot['path']) == snapshot and
          pin(nand['path']) == nand and pin(trace) == trace_pin, 'observation input changed during inspection')
    output = dict(schema='si34-CM24-native-save-observation/1', **classification, result=result_pin,
        module=module_pin, shared_module=module['return_module'], snapshot=snapshot, NAND=nand, trace=trace_pin,
        summary={k: result['summary'][k] for k in ('stop_reason', 'pc', 'registers', 'cpsr', 'control', 'ttbr')},
        receipt_address=address, receipt_layout=layout, **parsed, **extra, closes=closes,
        close_record_address=menu_symbols['pnlog_cm24_closes'], native=native, pc_watches=watches,
        resource_observations=resource_observations(parsed, native, closes, result['summary'], extra.get('namespace_queue')),
        verified_RX=verified, verified_hooks=hooks, verified_wait_layout_code=wait_code,
        verified_retry_cleanup_code=retry_code, snapshot_metadata=snapshot_metadata,
        NAND_commits=result['commits'] if admission else result['NAND_commits'], actual_module_RX_and_hooks_verified=True,
        model_segment_accepted=accepted, failed_run_readonly_diagnostic=not accepted,
        failed_run_acceptance_changed=False, execution_resume_permitted=False,
        ordinary_run_status={k: result.get(k) for k in ('returncode', 'forced_stop', 'clean_model_segment',
            'USB_all_actions_complete', 'upload_and_GET_accepted', 'NAND_audit_complete', 'NAND_intent_commit_order_valid')},
        USB_endpoint={k: result['summary'].get(k) for k in ('usb_actions', 'usb_host', 'usb_protocol', 'os_transfer_progress')},
        guest_PC_register_memory_injected=False,
        input_files_unchanged=True, whole_OS_namespace_qualification=False,
        crash_or_powerloss_consistency_proved=False, native_restart_observed=False,
        completed_exit=False, physical_execution=False, tool=pin(__file__))
    if admission:
        output.update(schema='si34-CM24-native-save-observation/2', endpoint_schema=result['schema'],
            runtime_binding=runtime_binding, NAND_audit_observation=audit,
            accepted=result['accepted'], clean=result['clean'], commits=result['commits'],
            ordinary_run_status={k: result.get(k) for k in ('returncode', 'forced_stop', 'clean',
                'usb_complete', 'NAND_audit_complete', 'ordered', 'input_bytes_unchanged',
                'media_unchanged_during_guest')})
        del output['model_segment_accepted'], output['NAND_commits']
        output['endpoint_admission'] = admission.finish()
    if layout_proof is not None:
        finish_historical_layout(layout_proof)
        output['layout_evidence'] = layout_proof
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('module', 'result', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--allow-failed-clean-observation', action='store_true',
        help='read a clean paired failed run for diagnostics only; preserve its failed acceptance and never authorize resume')
    parser.add_argument('--runtime', type=Path,
        help='required only for exact schema2 endpoints: reviewed eight-module r7 runtime metadata')
    parser.add_argument('--layout-proof', type=Path,
        help='explicit exact historical production ARM-layout evidence; does not perform a fresh compilation')
    args = parser.parse_args()
    result = report(args.module.resolve(strict=True), args.result.resolve(strict=True), args.allow_failed_clean_observation,
                    args.runtime.resolve(strict=True) if args.runtime else None,
                    args.layout_proof.resolve(strict=True) if args.layout_proof else None)
    with args.output.open('x') as stream:
        stream.write(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(report=pin(args.output), outcome=result['outcome'],
        stage=result['receipt']['stage'], result=result['receipt']['result'],
        pc_watch_records=result['pc_watches']['recorded_count'], pc_watch_omissions=result['pc_watches']['records_omitted'])))


if __name__ == '__main__':
    main()
