#!/usr/bin/env python3
"""Read the actual PN0306 CM functional-power endpoint without translation.

This is a read-only observer for one reviewed model and runner. It does not
relax PN0106 readers, manufacture their admission fields, or grant execution.
The current snapshot, all cumulative dirty blocks, and materialized NAND must
agree before application observers receive the active RAM and SRAM bytes.
"""
import gzip
import hashlib
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from si34_lifecycle_stock import pin
from si34_compact_ordinary_media import blocks, BLOCK, TOTAL
from review_si34_cm_power_functional import MISC, observe, cpu_matches_metadata

SCHEMA = 'si34-wfi-stock-segment/1'
MODEL_SHA = 'fc837b93de6950b0881916eb8af7589fac0f08c0acbc45de319462651962d5d2'
BOOT_SHA = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
TIME_SHA = '4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428'
RUNNER_SHA = 'a2f05b910a778c5b8df9b10182b3ab715dce0a38c895982872c3be3232e20161'
IDENTITY = (0x44494e50, 1, 32, 2, 0x10000101, 2, 0x8c001cc4, 0)
RAM_BYTES, SRAM_BYTES = 32 << 20, 0x20000
MISC_BYTES = (12, 48, 102, 4096, 12, 8, 24, 72, 1, 20, 120)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked(row):
    require(isinstance(row, dict) and set(row) == {'path', 'bytes', 'sha256'},
            'exact power input pin required')
    require(pin(row['path']) == row, 'changed power input: ' + row['path'])
    return Path(row['path'])


def gate(result, plan):
    require(result.get('schema') == SCHEMA, 'actual PN0306 runner schema required')
    for key in ('clean', 'inputs_unchanged', 'media_unchanged_during_guest', 'NAND_audit_complete'):
        require(result.get(key) is True, 'unclean power endpoint: ' + key)
    require(type(result.get('returncode')) is int and result['returncode'] == 0 and
            result.get('forced_stop') is None, 'completed power process required')
    for owner in (result, plan):
        require(all(owner.get(k) is False for k in
                    ('snapshot_rewritten', 'RAM_or_register_injection', 'physical_execution')),
                'unmodified offline endpoint required')
    require(plan.get('schema') == 'si34-wfi-stock-plan/1' and
            plan.get('inputs') == result['inputs'] and plan.get('CPU_only_reset') is None and
            plan.get('device_controls_modified') is False, 'ordinary power plan required')
    require(plan['runner']['sha256'] == plan['preserved_runner']['sha256'] == RUNNER_SHA and
            plan['runner']['bytes'] == plan['preserved_runner']['bytes'],
            'reviewed actual runner identity required')
    require(plan['environment']['PN_NAND_READONLY'] == '1' and
            plan['environment']['PN_HISTORY_SPARSE_FLAGS'] == '1', 'read-only host media required')
    require(type(result.get('commits')) is int and result['commits'] >= 0 and
            result['commits'] == result.get('mutation_intents'), 'NAND transaction audit incomplete')
    require(set(result.get('paired_state') or {}) == {'snapshot', 'media'}, 'actual state/media pair required')
    inputs = result['inputs']
    require([inputs[k]['sha256'] for k in ('binary', 'boot1', 'fixed_time')] ==
            [MODEL_SHA, BOOT_SHA, TIME_SHA], 'reviewed model/Boot1/time required')
    summary = result['summary']
    require((summary['model'], summary['product'], summary['ram_mib'], summary['sram_bytes']) ==
            ('cm-cas', 0x110, 32, SRAM_BYTES), 'observed CM-C CAS32 identity required')
    identity = summary['cm_identity_profile']
    require((identity['name'], identity['asic_900a0000'], identity['user_hi_900a002c'], identity['user_lo_900a0028']) ==
            ('observed-cm-cas-20261205', 0x10000101, 0x8c001cc4, 2), 'CM ASIC profile differs')
    require(summary['snapshot_write_version'] == 0x504e0306 and
            summary['cm_power_functional']['profile'] == 'si34-cm-power-functional-v2' and
            summary['cm_power_functional']['faults'] == 0 and summary['unsupported_accesses'] == 0 and
            summary['halted_exception'] == -1 and
            all(summary['fault_state'][k] == 0 for k in ('address', 'data_status', 'instruction_status')),
            'functional power model endpoint is not clean')
    expected_stop = 'usb-actions-complete' if plan['ordinary_USB_actions'] else 'guest-time-limit'
    require(summary['stop_reason'] == expected_stop, 'unexpected process stop')
    if plan['ordinary_USB_actions']:
        require(result['USB_readbacks'] and all(r['exact'] for r in result['USB_readbacks']) and
                all(x['finished'] and x['progress'] == 100 for x in summary['usb_actions']),
                'ordinary USB operation did not complete')


def read_endpoint(result_path):
    """Return active RAM, SRAM with the unchanged original runner admission."""
    return _read_endpoint(result_path, gate)


def _read_endpoint(result_path, admission_gate):
    """Shared byte parser; each explicit schema supplies its reviewed gate."""
    result_path = Path(result_path)
    result_pin = pin(result_path)
    result = json.loads(result_path.read_text())
    plan_path = checked(result['plan'])
    plan = json.loads(plan_path.read_text())
    admission_gate(result, plan)
    # Historic parent caches are not execution prerequisites for this read-only
    # current endpoint. Their original pins remain in the preserved plan. The
    # actual model, Boot1, clock, runner, current SNP/delta/media are rechecked.
    roles = {k: checked(result['inputs'][k]) for k in ('binary', 'boot1', 'fixed_time')}
    checked(plan['preserved_runner'])
    snapshot = checked(result['paired_state']['snapshot'])
    media = checked(result['paired_state']['media'])
    require(media.stat().st_size == TOTAL and not media.stat().st_mode & 0o222,
            'exact read-only CM NAND required')
    materialized = result['materialized_media']
    require(materialized['after'] == result['paired_state']['media'] and
            materialized['applied_only_after_guest_terminated'] is True,
            'paired media materialization differs')
    delta = checked(materialized['delta'])
    with roles['binary'].open('rb') as f:
        symbols = ELFFile(f).get_section_by_name('.symtab')
        sizes = {n: symbols.get_symbol_by_name(n)[0]['st_size'] for n in MISC}
        require(tuple(sizes.values()) == MISC_BYTES and
                symbols.get_symbol_by_name('pn_cm_dma')[0]['st_size'] == 64 and
                symbols.get_symbol_by_name('pn_cm_sleep')[0]['st_size'] == 32,
                'actual model serialization sizes differ')
    state = observe(snapshot, sizes)
    cpu_matches_metadata(state, result['summary'])
    iterator = iter(blocks(delta))
    current = next(iterator, None)
    dirty_blocks = []
    def exact(f, n):
        data = f.read(n)
        require(len(data) == n, 'truncated PN0306 state')
        return data
    with gzip.open(snapshot, 'rb') as f, media.open('rb') as nand:
        header = exact(f, 1064)
        require(struct.unpack_from('<II', header) == (0xcafebee0, 0x504e0306) and
                struct.unpack_from('<8I', header, 1032) == IDENTITY, 'PN0306 identity mismatch')
        for raw, expected in ((header[8:520], roles['boot1']), (header[520:1032], media)):
            require(b'\0' in raw and Path(raw.split(b'\0')[0].decode()).resolve() == expected.resolve(),
                    'snapshot file identity differs')
        controller = exact(f, 4232)
        require(struct.unpack_from('<BBHB3xI', controller) == (0xec, 0xa1, 2112, 6, 65536),
                'NAND geometry differs')
        flags = controller[49:2097]
        require(set(flags) <= {0, 1} and not any(flags[1024:]), 'invalid NAND dirty map')
        extension = struct.unpack('<4I', exact(f, 16))
        require(extension[:2] == (0x31434e50, 1) and extension[2] <= 5 and extension[3] == 0,
                'NAND controller extension differs')
        for index, flag in enumerate(flags[:1024]):
            if not flag:
                continue
            data = exact(f, BLOCK)
            require(current is not None and current == (index, data), 'snapshot/delta block mismatch')
            nand.seek(index * BLOCK)
            require(nand.read(BLOCK) == data, 'snapshot/media block mismatch')
            dirty_blocks.append(index)
            current = next(iterator, None)
        require(current is None and dirty_blocks == materialized['completed_exported_blocks'],
                'complete cumulative NAND overlay required')
        cpu = exact(f, 208)
        require(list(struct.unpack_from('<16I', cpu)) == result['summary']['registers'] and
                struct.unpack_from('<2I', cpu, 72) == (result['summary']['control'], result['summary']['ttbr']),
                'full register/CP15 identity mismatch')
        require(struct.unpack('<I', exact(f, 4))[0] == RAM_BYTES, 'active SDRAM size differs')
        boot = exact(f, 0x80000)
        require(hashlib.sha256(boot).hexdigest() == BOOT_SHA, 'serialized Boot1 differs')
        ram_offset = f.tell()
        ram = exact(f, RAM_BYTES)
        sram = exact(f, SRAM_BYTES)
    require(hashlib.sha256(ram).hexdigest() == state['RAM_SHA256'] and
            hashlib.sha256(sram).hexdigest() == state['SRAM_SHA256'], 'second read changed RAM/SRAM')
    current_pins = [result_pin, result['plan'], plan['preserved_runner'],
                    *[result['inputs'][k] for k in roles], *result['paired_state'].values(), materialized['delta']]
    require(current_pins == [pin(x['path']) for x in current_pins], 'observation input changed')
    return ram, sram, dict(schema='si34-pn0306-endpoint-read/1', result=result_pin,
        source_schema_verified=result['schema'], original_plan=result['plan'], verified_current_inputs=current_pins,
        original_input_pins=result['inputs'], ancestor_cache_bytes_revalidated=False,
        state=state, active_RAM_offset=ram_offset, RAM_bytes=RAM_BYTES, SRAM_bytes=SRAM_BYTES,
        every_cumulative_dirty_block_compared_to_snapshot_and_NAND=True, dirty_blocks=dirty_blocks,
        full_CPU_NZCV_CP15_verified=True, complete_original_device_tail=True, gzip_trailer_verified=True,
        source_result_not_transformed=True, input_files_unchanged=True,
        guest_execution=False, guest_memory_modified=False, execution_resume_permitted=False,
        physical_execution=False, whole_system_qualified=False, reader=pin(__file__))
