#!/usr/bin/env python3
"""Derive the ARM receipt layout from a module's exact frozen headers.

Compiles constants only; neither the object nor guest instructions execute.
Every member consumed by the save reporter has an offset and size assertion.
"""
import hashlib
import io
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from si34_cm24_return import check
from si34_usb_cable_profile import pin


def expected_layout(queue=True, temporary=True):
    result = {'sizeof(void*)': 4}
    def fields(type_, words, size, start=0):
        result['sizeof(' + type_ + ')'] = size
        for i, name in enumerate(words.split()):
            result[type_ + '.' + name + '.offset'] = start + 4*i
            result[type_ + '.' + name + '.bytes'] = 4
    def member(type_, name, offset, size):
        result[type_ + '.' + name + '.offset'] = offset
        result[type_ + '.' + name + '.bytes'] = size
    fields('pnsp_cm24_receipt',
        'magic attempt busy faulted stage task document previous_modified native_error_bits temp_reserved '
        'serialization_called publication_complete result native_last_status serializer_status recovery_status '
        'publication_status lease_status release_status pause_status resume_status terminal_preemption_before terminal_irq_masks', 2140)
    for name, offset, size in (('paths',92,1536),('logger',1628,36),('lease',1664,124),
                               ('sync',1788,60),('files',1848,292)):
        member('pnsp_cm24_receipt', name, offset, size)
    result['sizeof(pnsp_paths)'] = 1536
    for i, name in enumerate(('documents','cwd','target','directory','temporary','journal')):
        member('pnsp_paths', name, 256*i, 256)
    fields('pnlog_cm24_receipt',
        'state task close_before close_after paused_events paused_task_state pause_status resume_status result', 36)
    fields('pnns_cm24_lease',
        'active task old_preemption old_if mount drive volume table list_mutex serial_mutex drive_mutex table_mutex '
        'handle drive_acquired owner_entered list_acquired preemption_changed open_files release_fault stage native_status '
        'result readonly_entry readonly_owner observed_readonly_entries log_entry log_owner log_backing_file '
        'paused_events paused_task_state teardown_transferred', 124)
    fields('pnfs_cm24_receipt',
        'task mount drive volume handle lock_status list_lock drive_lock list_release commit_status drive_release '
        'vfs_release result commit_called release_fault', 60)
    fields('cm24_file_owner', 'api durable_sync sync_owner', 292)
    member('cm24_file_owner', 'directory', 12, 256)
    fields('cm24_file_owner', 'faulted open_descriptors opened closed last_native_status last_errno', 292, 268)
    fields('pnsp_serializer_receipt',
        'attempt failure_sources archive_open_calls archive_opened archive file path_matches_reserved archive_close_calls '
        'ferror_before flush_status ferror_after close_status fflush_calls fclose_calls archive_freed close_complete '
        'dirty_native_return dirty_after_restore temporary_removed retry_eligible cleanup_status', 84)
    fields('pnsp_staging_receipt',
        'reservation_released serialization_without_lease publication_lease_acquired original_status observed_new_status '
        'publication_old_status publication_new_status', 100)
    member('pnsp_staging_receipt', 'original', 28, 36)
    member('pnsp_staging_receipt', 'observed_new', 64, 36)
    fields('pnsv_fingerprint', 'bytes', 36)
    member('pnsv_fingerprint', 'sha256', 4, 32)
    if queue:
        fields('pnq_cm24_state', 'active owner lease vfs_mask list_mutex list_depth', 108)
        member('pnq_cm24_state', 'vfs_depth', 24, 32)
        fields('pnq_cm24_state', ' '.join('vfs_depth[' + str(i) + ']' for i in range(8)), 108, 24)
        fields('pnq_cm24_state',
            'owner_passes foreign_waits fault entry index cpsr current physical_obtains physical_releases '
            'foreign_completed last_foreign_task last_foreign_entry last_foreign_status', 108, 56)
    if temporary:
        fields('pnft_cm24_state',
            'active phase owner drive table mount generation descriptor result close_status close_calls canonical_calls '
            'rejected owner_passes last_entry last_task last_cpsr identity_checks identity_failures', 384)
        member('pnft_cm24_state', 'identity', 76, 52)
        member('pnft_cm24_state', 'canonical', 128, 256)
        fields('pnft_identity',
            'descriptor vfs_descriptor vfs_record mount generation driver_slot entry object table drive_handle owner '
            'REL_mode POSIX_flags', 52)
    return result


def compiler_layout(headers, compiler, defines=(), queue=True, temporary=True):
    """Public for negative controls; header identity admission stays in reporter."""
    before = [pin(path) for path in headers]
    compiler_pin = pin(compiler)
    expected = expected_layout(queue, temporary)
    expressions = []
    for key in expected:
        if key == 'sizeof(void*)':
            expressions.append('sizeof(void *)')
        elif key.startswith('sizeof('):
            expressions.append('sizeof(struct ' + key[7:-1] + ')')
        else:
            type_, member, kind = key.rsplit('.', 2)
            expressions.append(('offsetof(struct ' + type_ + ', ' + member + ')') if kind == 'offset'
                               else ('sizeof(((struct ' + type_ + ' *)0)->' + member + ')'))
    includes = ['cm24_save_publish.h']
    if queue:
        includes.append('cm24_namespace_queue.h')
    if temporary:
        includes.append('cm24_temp_owner.h')
    source = '#include <stddef.h>\n#include <stdint.h>\n' + ''.join('#include "' + h + '"\n' for h in includes)
    source += '__attribute__((used,section(".pnsv_layout"))) const uint32_t layout[] = {\n'
    source += ',\n'.join(expressions) + '\n};\n'
    flags = ['-std=c11','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-lto', *defines]
    # The recovered compiler maps the workspace, not the host /tmp directory.
    with tempfile.TemporaryDirectory(prefix='si34-save-layout-', dir=Path(__file__).resolve().parents[1]) as directory:
        root = Path(directory)
        names = set()
        for ref in before:
            name = Path(ref['path']).name
            check(name not in names, 'ambiguous frozen ABI header basename')
            names.add(name)
            shutil.copyfile(ref['path'], root / name)
        c, obj = root / 'layout.c', root / 'layout.o'
        c.write_text(source)
        command = [str(compiler), *flags, '-I'+str(root), '-c', str(c), '-o', str(obj)]
        result = subprocess.run(command, text=True, capture_output=True, timeout=30)
        check(result.returncode == 0, 'ARM receipt layout compiler failed: ' + result.stderr.strip())
        data = obj.read_bytes()
    elf = ELFFile(io.BytesIO(data))
    check(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM', 'receipt probe is not ARM32 LE')
    values = elf.get_section_by_name('.pnsv_layout').data()
    check(len(values) == 4*len(expected), 'receipt probe result length differs')
    actual = dict(zip(expected, struct.unpack('<' + str(len(expected)) + 'I', values)))
    differences = {k:dict(expected=v, actual=actual[k]) for k,v in expected.items() if actual[k] != v}
    check(not differences, 'compiler-derived receipt ABI differs: ' + str(differences))
    check(before == [pin(p['path']) for p in before] and pin(compiler) == compiler_pin,
          'receipt probe input changed')
    return dict(schema='si34-ARM-compiler-receipt-layout/1', compiler=compiler_pin,
        frozen_headers=before, flags=flags, source=source,
        source_SHA256=hashlib.sha256(source.encode()).hexdigest(), object_SHA256=hashlib.sha256(data).hexdigest(),
        object_bytes=len(data), machine='EM_ARM', ELF_bits=32, little_endian=True,
        checked_constants=len(expected), actual=actual, all_expected_offsets_and_sizes_equal=True,
        object_executed=False, guest_executed=False)


def module_layout(module, queue, temporary, *, layout_compiler=None):
    command = module['command']
    check('-mcpu=arm926ej-s' in command and '-marm' in command, 'unknown module ARM ABI flags')
    check(not any(arg.startswith(('-fpack-struct','-fshort-enums','-fshort-wchar','-mabi=')) for arg in command),
          'unreviewed module layout-altering flag')
    # A separately identified ABI probe validates frozen headers and every
    # consumed constant. It does not execute or rebuild the historical module,
    # and must not pretend that its original compiler chain is available.
    if layout_compiler is None:
        check(pin(module['compiler']['path']) == module['compiler'], 'module compiler identity changed')
    headers = [Path(s['path']) for s in module['sources'] if Path(s['path']).suffix == '.h']
    for spec in module['sources']:
        if Path(spec['path']).suffix == '.h':
            check(pin(spec['path']) == spec, 'frozen module header changed')
    proof = compiler_layout(headers, layout_compiler or module['compiler']['path'],
                            [arg for arg in command if arg.startswith('-D')], queue, temporary)
    if layout_compiler is not None:
        proof.update(module_compiler=module['compiler'], validation_compiler=proof['compiler'],
                     independent_ABI_validation_only=True, runtime_module_rebuilt=False,
                     historical_compiler_chain_restored=False)
    return proof
