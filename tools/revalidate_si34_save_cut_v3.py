#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read-only addendum for a completed Save cut and cold PN0306 Boot1 run.

The original wrapper, control and failure receipts remain untouched. This
separate observer admits only the exact cold frontend callback profile proven
by the frozen model and zero-reset cold process. It never runs the model and
never turns a cold boot into strict-reopen or file-persistence qualification.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct

ORIGINAL_WRAPPER_SHA = 'f0c470b3bfec3d54dbafabf55d5538351984d7f05773833d945880a669d797bd'
RESTORED_SHA = '5240b1da38fe66e64236215e2e823f5f6d85273d498fe889792b641c7a75a924'
BUILD_SHA = 'd6f07dc92e9bae086ffea8b30e8422ae4a89406d34f997efed333229c20003b0'
COMMON = ('_ZL17keypad_scan_eventi', 'lcd_event', 'timer_cx_event', 'watchdog_event')
PROFILES = {
    'resumed-core': ('_Z23throttle_interval_eventi',) + COMMON,
    'cold-frontend': ('_ZL14io_timer_eventi',) + COMMON,
}
SOURCE_FILES = ('core-usb-pmu-pl022-v2/schedule.h', 'core-usb-pmu-pl022-v2/schedule.c',
    'core-usb-pmu-pl022-v2/emu.cpp', 'core-usb-pmu-pl022-v2/keypad.cpp',
    'core-usb-pmu-pl022-v2/lcd.c', 'core-usb-pmu-pl022-v2/misc.c',
    'headless-usb-pmu-pl022-v2/main.cpp')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path):
    p = Path(path)
    with p.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    return dict(path=str(p.resolve()), bytes=p.stat().st_size, sha256=digest)


def callbacks(sched, symbols, profile):
    """Verify all five exact symbols at one ASLR bias; no unknown-pointer path."""
    require(profile in PROFILES and len(sched) == 152, 'explicit scheduler profile and exact ABI required')
    names = PROFILES[profile]
    require(all(type(symbols.get(n)) is int and symbols[n] > 0 for n in names),
            'complete positive ELF symbol values required')
    pointers = [struct.unpack_from('<Q', sched, i * 24 + 16)[0] for i in range(5)]
    # The four common device callbacks establish the same bias independently
    # of the profile-specific throttle callback.
    bias = pointers[1] - symbols[names[1]]
    require(bias > 0 and bias % 4096 == 0 and
            all(p == bias + symbols[n] for p, n in zip(pointers, names)),
            'unverified host scheduler pointers for explicit profile')
    return dict(profile=profile, ELF_load_bias=bias,
        callbacks=[dict(slot=i, field_offset=i*24+16, symbol=n,
            stored_pointer=p, ELF_offset=symbols[n]) for i, (p, n) in enumerate(zip(pointers, names))],
        profiles_normalized_together=False)


def cold_admission(plan, summary):
    require(plan.get('cold_boot1_start') is True and plan.get('raw_payload_intervention') is False and
            plan.get('action') == 'none' and 'snapshot' not in plan.get('input_roles', {}) and
            '--snapshot-in' not in plan.get('argv', []) and '--payload' not in plan.get('argv', []),
            'cold frontend requires exact cold Boot1 process without inherited snapshot or payload')
    require(type(summary.get('machine_resets')) is int and type(summary.get('scheduler_resets')) is int and
            summary['machine_resets'] == summary['scheduler_resets'] == 0,
            'cold frontend profile requires no intervening machine or scheduler reset')
    return 'cold-frontend'


def source_evidence(v, recovery_path, model):
    require(pin(recovery_path)['sha256'] == RESTORED_SHA, 'reviewed source recovery receipt differs')
    recovery = v.load(recovery_path)
    build_path = v.checked(recovery['historical_build'])
    require(pin(build_path)['sha256'] == BUILD_SHA, 'reviewed model build receipt differs')
    build = v.load(build_path)
    require(pin(model)['sha256'] == v.MODEL_SHA == build['binary']['sha256'] ==
            recovery['historical_binary']['sha256'], 'frozen model/source build binding differs')
    rows = []
    for relative in SOURCE_FILES:
        found = [r for r in recovery['compiled_inputs'] if r['relative'] == relative]
        require(len(found) == 1, 'one recovered source required: ' + relative)
        row = found[0]
        actual = pin(row['path'])
        require(all(actual[k] == row[k] for k in ('path', 'bytes', 'sha256')), 'recovered source changed')
        historical = [r for r in build['compiled_inputs'] if r['path'].endswith('/' + relative)]
        require(len(historical) == 1 and all(historical[0][k] == actual[k] for k in ('bytes', 'sha256')),
                'source differs from actual frozen model build')
        rows.append(dict(relative=relative, recovered=actual, historical=historical[0]))
    return dict(recovery=pin(recovery_path), historical_build=pin(build_path), files=rows)


def model_symbols(v, model):
    from elftools.elf.elffile import ELFFile
    require(pin(model)['sha256'] == v.MODEL_SHA, 'frozen model required')
    elf = ELFFile(io.BytesIO(Path(model).read_bytes()))
    require(elf.elfclass == 64 and elf.little_endian and elf['e_machine'] == 'EM_X86_64' and
            elf['e_type'] == 'ET_DYN', 'exact host ELF ABI required')
    table = elf.get_section_by_name('.symtab')
    syms = {}
    for name in (*v.MISC, 'sched', *dict.fromkeys(PROFILES['resumed-core'] + PROFILES['cold-frontend'])):
        rows = table.get_symbol_by_name(name) or []
        require(len(rows) == 1, 'unique actual model symbol required: ' + name)
        syms[name] = rows[0]
    sizes = {n: syms[n]['st_size'] for n in v.MISC}
    require(tuple(sizes.values()) == v.MISC_BYTES and syms['sched']['st_size'] == 152 and
            syms['sched']['st_info']['type'] == 'STT_OBJECT', 'fixed model serialization ABI differs')
    evidence = {}
    for name in dict.fromkeys(PROFILES['resumed-core'] + PROFILES['cold-frontend']):
        symbol = syms[name]; start, size = symbol['st_value'], symbol['st_size']
        segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD' and s['p_flags'] == 5 and
                    s['p_vaddr'] <= start < start + size <= s['p_vaddr'] + s['p_filesz']]
        require(symbol['st_info']['type'] == 'STT_FUNC' and len(segments) == 1,
                'callback must be wholly owned by one actual executable ELF segment')
        segment = segments[0]; code = segment.data()[start-segment['p_vaddr']:start-segment['p_vaddr']+size]
        evidence[name] = dict(ELF_value=start, bytes=size, sha256=hashlib.sha256(code).hexdigest())
    return sizes, {n: r['ELF_value'] for n, r in evidence.items()}, evidence


def snapshot_data_profile(v, snapshot, media, flash_binding, boot, model, delta, profile):
    """Retain the original full SNP/media checks with an explicit callback profile.

    This reads every NAND byte and compares every dirty block to the cumulative
    delta. observe() independently checks full serialized RAM/SRAM/device state.
    No callback normalization is performed by this revalidation-only parser.
    """
    sizes, values, symbols = model_symbols(v, model)
    state = v.observe(snapshot, sizes)
    from si34_compact_ordinary_media import blocks
    iterator = iter(blocks(Path(delta)))
    current = next(iterator, None)
    with gzip.open(snapshot, 'rb') as f, Path(media).open('rb') as medium, Path(flash_binding).open('rb') as base:
        header = f.read(1064)
        require(struct.unpack_from('<II', header) == (0xcafebee0, 0x504e0306), 'PN0306 required')
        for raw, expected in ((header[8:520], boot), (header[520:1032], flash_binding)):
            require(b'\0' in raw and Path(raw.split(b'\0')[0].decode()).resolve() == Path(expected).resolve(),
                    'snapshot file binding differs')
        ctl = f.read(4232); flags = ctl[49:2097]
        require(len(flags) == 2048 and set(flags) <= {0, 1} and not any(flags[1024:]), 'dirty map')
        f.read(16)
        for index, flag in enumerate(flags[:1024]):
            actual, original = medium.read(v.BLOCK), base.read(v.BLOCK)
            require(len(actual) == len(original) == v.BLOCK, 'truncated medium')
            expected = f.read(v.BLOCK) if flag else original
            require(actual == expected, 'phase medium differs from complete serialized NAND/base')
            if flag:
                require(current == (index, expected), 'complete cumulative delta differs from captured NAND')
                current = next(iterator, None)
        require(current is None, 'unexpected trailing delta block')
        require(not medium.read(1) and not base.read(1), 'oversize medium')
        cpu = f.read(204); f.read(4)
        require(struct.unpack('<I', f.read(4))[0] == 32 << 20, 'RAM geometry')
        require(hashlib.sha256(f.read(0x80000)).hexdigest() == v.BOOT_SHA, 'serialized Boot1 differs')
        ram = f.read(32 << 20); sram = f.read(0x20000)
        sched = state['decompressed_bytes'] - 512 - 152
        f.seek(sched); sched_bytes = f.read(152); suffix = f.read(512)
        for off, magic, size in ((0,0x4d554e50,32),(32,0x53534e50,256),(288,0x57504e50,32),
                                 (320,0x48504e50,64),(384,0x414d4443,64),(464,0x504c5343,32)):
            require(struct.unpack_from('<3I', suffix, off) == (magic,1,size), 'device tail geometry')
        scheduler = callbacks(sched_bytes, values, profile)
        require(not f.read(1), 'unexpected state suffix')
    require(hashlib.sha256(ram).hexdigest() == state['RAM_SHA256'] and
            hashlib.sha256(sram).hexdigest() == state['SRAM_SHA256'], 'snapshot reread differs')
    return dict(state=state, cpu=cpu, scheduler=scheduler, model_symbols=symbols)


def revalidate(cut_path, recovery_path):
    wrapper_path = Path(__file__).with_name('si34_reset_save_v3.py')
    require(pin(wrapper_path)['sha256'] == ORIGINAL_WRAPPER_SHA, 'original Save wrapper changed')
    import si34_reset_save_v3 as v
    require(Path(v.__file__).resolve() == wrapper_path.resolve(), 'wrong original wrapper import')
    cut_path = Path(cut_path).resolve()
    failure_path, request_path = cut_path/'FAILURE.json', cut_path/'REQUEST.json'
    pins = [pin(wrapper_path), pin(failure_path), pin(request_path), pin(__file__)]
    failure, cut_request = v.load(failure_path), v.load(request_path)
    require(failure.get('passed') is False and failure.get('error') == 'unverified host scheduler pointers' and
            failure.get('source_deletion_allowed') is False and failure.get('whole_system_durability_qualified') is False,
            'exact original observer-only failure required')
    require(cut_request['schema'] == 'si34-v3-save-cut-request/1' and cut_request['wrapper'] == pins[0],
            'original cut wrapper binding differs')
    control_path = v.checked(cut_request['control'])
    request, proof = v.verify_control(control_path)
    boundary = cut_request['boundary']
    require(boundary in v.BOUNDARIES and cut_request['selected'] == proof['selected'][boundary],
            'cut selection differs from full passive equality control')
    selected = proof['selected'][boundary]
    cut, cut_plan = v.verify_segment(cut_path/'segment-cut/result.json', 'power-cycle-model')
    require(cut_plan == v.invocation(request, cut_path/'segment-cut', 'power-cycle-model', selected),
            'actual cut invocation differs from selected original control')
    before = cut['phases'][-1]
    transaction = v.transaction_state(before, cut_plan, selected, request)
    control_result = v.load(v.checked(v.load(control_path)['segment']))
    prefix = v.mutation_prefix(cut['audit']['path'], v.checked(control_result['audit']))
    medium = v.checked(before['media'])
    cold, cold_plan = v.verify_segment(cut_path/'segment-cold-boot1/result.json', 'none')
    require(cold_plan == v.invocation(request, cut_path/'segment-cold-boot1', cold_media=medium) and
            cold_plan['input_roles']['nand'] == before['media'], 'exact completed NAND-only cold invocation differs')
    profile = cold_admission(cold_plan, cold['summary'])
    for phase in cold['phases']:
        require(phase['observation']['machine_resets'] == phase['observation']['scheduler_resets'] == 0,
                'cold phase recorded a reset')
    roles = cold_plan['input_roles']
    source = source_evidence(v, recovery_path, roles['binary']['path'])
    final = cold['phases'][-1]
    parsed = snapshot_data_profile(v, final['snapshot']['path'], final['media']['path'], medium,
        roles['boot1']['path'], roles['binary']['path'], cold['delta']['path'], profile)
    v.cpu_matches_metadata(parsed['state'], final['observation'])
    require(list(struct.unpack_from('<16I', parsed['cpu'])) == final['observation']['registers'],
            'complete cold CPU register observation differs')
    boot = [pc for pc in (0, 0x11800000, 0x10000000)
            if any(w['pc'] == pc and w['hits'] for w in cold['summary']['pc_watches'])]
    require(boot == [0, 0x11800000, 0x10000000], 'Boot1/Boot2/stock entry not all observed')
    again_request, again_proof = v.verify_control(control_path)
    require((request, proof) == (again_request, again_proof), 'control changed during read-only revalidation')
    for row in pins + [source['recovery'], source['historical_build']] + [r['recovered'] for r in source['files']]:
        require(pin(row['path']) == row, 'revalidation input changed')
    return dict(schema='si34-v3-save-storage-cut-readonly-addendum/1', passed=False,
        original_failure=pins[1], original_failure_preserved=True, original_request=pins[2],
        original_wrapper=pins[0], observer=pins[3], control=cut_request['control'],
        control_full_state_comparison_recomputed=True, boundary=boundary, selected=selected,
        segments=[pin(cut_path/'segment-cut/result.json'), pin(cut_path/'segment-cold-boot1/result.json')],
        actual_transaction=transaction, control_NAND_prefix=prefix,
        cold_scheduler=parsed['scheduler'], model_symbols=parsed['model_symbols'], source_evidence=source,
        cold_snapshot_state=parsed['state'], cold_snapshot_full_media_delta_RAM_SRAM_Boot_suffix_verified=True,
        model_cut_and_clean_cold_Boot1_completed=True, committed_NAND_only=True,
        final_pair=dict(snapshot=final['snapshot'], media=final['media']),
        interrupted_pair=dict(snapshot=before['snapshot'], media=before['media']),
        strict_reopen_pending=True, semantic_file_comparison_pending=True,
        source_deletion_allowed=False, whole_system_durability_qualified=False,
        guest_or_model_executed_by_revalidation=False, guest_memory_or_NAND_modified=False,
        original_evidence_modified=False, physical_execution=False, electrical_partial_program_modeled=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cut', 'source-recovery', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    require(not a.output.exists(), 'new independent addendum path required')
    result = revalidate(a.cut, a.source_recovery)
    with a.output.open('x') as f:
        json.dump(result, f, indent=2); f.write('\n')
    print(json.dumps(dict(output=pin(a.output), passed=False,
        cold_Boot1_revalidated=True, strict_reopen_pending=True)))


if __name__ == '__main__':
    main()
