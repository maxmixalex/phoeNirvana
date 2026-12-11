"""Independent PN0406 readers and exact native Return boundary checks.

The PN0206 reader and its reset rejection stay unchanged. A reset trace is
accepted only after a separately observed native shutdown boundary; a reset
count by itself is never a Return receipt.
"""
import gzip
import json
from pathlib import Path
import struct

import cx64_cold_evidence as old
from cx64_public_abi import DISPATCH_SHA, TABLE_SHA, SERVICES
from cx64_stock_observer import observe_vfs
from verify_cx64_original_baseline import pin, require

VERSION = 0x504e0406
TAG = (*old.TAG[:-1], 2)
PROFILE = 'cx31-noncas-watchdog-PN0406-r1'
MODEL_SHA = 'e679f3a7b598c08c4866de1224509eae1829d85cf93983aa2f93a5d54b11fa36'
BUILD_SHA = '77049a40e9b15b9c8b7536600dc7f482e88a141e033d7d4f62dde95314289790'
COMPONENT_SHA = '87b04d4fdb6110d2d114518ea2d5a2afbda611d5b8c9db98db6390a49e7a6fa2'
MEDIA_SHA = 'd187f8a6fa2ccf79ebc0d1febd8d684ea0c8fe8a686cfadeae306636f8d5288a'


def checked(row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'} and
            pin(row['path']) == row, 'exact PN0406 input changed')
    return Path(row['path'])


def model(build_path, components_path):
    """Admit the archived binary and its complete derived source tree only."""
    require(pin(build_path)['sha256'] == BUILD_SHA and
            pin(components_path)['sha256'] == COMPONENT_SHA, 'frozen PN0406 model evidence differs')
    build = json.loads(Path(build_path).read_text())
    components = json.loads(Path(components_path).read_text())
    require(build['schema'] == 'cx64-watchdog-functional-model-build/1' and
            build['binary']['sha256'] == MODEL_SHA and build['snapshot_version'] == '0x504e0406' and
            not build['old_snapshot_admitted'] and not build['legacy_snapshot_conversion'],
            'PN0406 model identity differs')
    for row in (*build['derived_sources'], build['binary'], build['source_diff']): checked(row)
    require(components['model_build'] == pin(build_path) and components['passed'] is True and
            all(case['passed'] is True for case in (*components['cases'], *components['actual_NAND_cases'])) and
            components['whole_machine_reset_executed'] is False, 'component evidence differs')
    # These tests are host fixtures. Their results never qualify an OS Return.
    return build


def candidate(runtime):
    """Recompose every candidate byte using the unchanged existing builders."""
    from build_cx64_return_runtime import compose, NEW_END
    composition = runtime['native_return']; modules = {r['kind']: r for r in composition['modules']}
    require(len(composition['modules']) == 3 and set(modules) == {'menu', 'inner', 'outer'} and
            composition['reset_request_enabled'] is True, 'complete restart candidate required; stop-only is not Return')
    base, image, actual = compose(checked(composition['base_runtime']),
        *(checked(modules[k]['manifest']) for k in ('menu', 'inner', 'outer')))
    require(actual == composition and bytes(image) == checked(runtime['model_image']).read_bytes(),
            'candidate full composition differs')
    # Reject a descriptor graft even when its image happens to match.
    expected = dict(base, model_image=runtime['model_image'], reserved_end=NEW_END,
        native_return=composition, source_runtime=composition['base_runtime'],
        patches=base['patches']+composition['patches'], ordinary_Launcher_executed=False,
        OS64_runtime_qualified=False, return_builder=runtime['return_builder'])
    require(runtime == expected, 'candidate descriptor differs from existing composer')
    checked(runtime['return_builder'])
    return modules


def snapshot(path, media_path, boot1_path, summary, delta):
    """Read the complete native PN0406 layout, never translate an old SNP."""
    before = pin(path)
    with gzip.open(path, 'rb') as stream:
        head = old.exact(stream, 1032)
        require(struct.unpack_from('<II', head) == (0xcafebee0, VERSION),
                'only original PN0406 snapshots are admitted')
        for chunk, expected in ((head[8:520], str(boot1_path)),
                                (head[520:1032], str(media_path))):
            require(b'\0' in chunk and chunk.split(b'\0', 1)[0].decode() == expected,
                    'PN0406 snapshot input path differs')
        require(struct.unpack('<8I', old.exact(stream, 32)) == TAG, 'PN0406 identity tag differs')
        nand = old.exact(stream, 4232); flags = old.nand_layout(nand)
        ext = struct.unpack('<4I', old.exact(stream, 16))
        require(ext[:2] == (0x31434e50, 1) and 0 <= ext[2] <= 3 and ext[3] == 0,
                'unknown PN0406 controller state')
        controller = dict(known=True, remaining_address_bytes=ext[2],
            row=struct.unpack_from('<I', nand, 2100)[0], column=struct.unpack_from('<I', nand, 2104)[0],
            address_state=nand[2108], buffer_position=struct.unpack_from('<i', nand, 4224)[0],
            state=struct.unpack_from('<i', nand, 4228)[0], raw_page_bytes=old.PAGE, page_count=old.PAGES)
        require(controller == summary['cx_nand_controller'], 'PN0406 controller/summary differs')
        blocks = [dict(index=i, sha256=old.digest(old.exact(stream, old.BLOCK)))
                  for i in range(old.BLOCKS) if flags[i]]
        require(blocks == delta['dirty_blocks'], 'PN0406 complete dirty bytes differ')
        cpu_start = stream.tell(); cpu = old.exact(stream, 204)
        events = struct.unpack('<I', old.exact(stream, 4))[0]
        require(not events & 4, 'pending reset cannot be accepted')
        require(list(struct.unpack_from('<16I', cpu)) == summary['registers'] and
                struct.unpack_from('<I', cpu, 60)[0] == summary['pc'], 'PN0406 CPU/summary differs')
        control, ttbr = struct.unpack_from('<II', cpu, 72)
        require((control, ttbr) == (summary['control'], summary['ttbr']), 'PN0406 CP15 differs')
        require(struct.unpack('<I', old.exact(stream, 4))[0] == 64 << 20, 'PN0406 RAM size differs')
        memory = old.Memory(old.exact(stream, 0x40a0000), control, ttbr)
        expected_end = cpu_start + old.SERIALIZED_CPU_AND_DEVICES
        while stream.read(65536):
            require(stream.tell() <= expected_end, 'oversize PN0406 device state')
        require(stream.tell() == expected_end, 'incomplete PN0406 device state')
    require(pin(path) == before, 'PN0406 snapshot changed')
    return memory, dict(snapshot=before, format=VERSION, identity_tag=list(TAG),
        complete_gzip_and_length=True, controller=controller, dirty_blocks_match=True,
        cpu_events=events, decompressed_bytes=expected_end, snapshot_converted=False)


def clean_summary(summary, *, cold=False, resets=0, stop='guest-time-limit'):
    require(type(resets) is int and resets in (0, 1), 'explicit reset expectation required')
    require((summary['model'], summary['product'], summary['ram_mib'], summary['sram_bytes']) ==
            ('cx', 0x100, 64, 0x20000), 'wrong PN0406 machine tuple')
    require(summary['cx_profile'] == dict(name=PROFILE, format=VERSION, cold_boot=cold,
        legacy_snapshot_executed=False, hardware_qualified=False), 'wrong PN0406 profile')
    require(summary['stop_reason'] == stop and 0 < summary['instructions'] <= 12000000000 and
            0 < summary['guest_elapsed_ns'] <= 90010000000, 'PN0406 stop/budget differs')
    require(summary['unsupported_accesses'] == 0 and summary['halted_exception'] == -1 and
            not any(summary['fault_state'].values()) and summary['machine_resets'] == resets,
            'PN0406 fault/unsupported/unexpected reset')
    require(summary['clock_phase']['continuity_known'] is True and
            summary['cx_nand_controller']['known'] is True, 'unknown PN0406 phase/controller')


def trace(path, *, reset=False, cold=False):
    rows = []; configs = []
    forbidden = {'bad-access', 'unsupported-cx-machine-reset', 'exception-fault',
        'rejected-cx-watchdog-reset', 'cx-nonwatchdog-reset-source', 'injected-pc-redirection'}
    wanted = ('cx-watchdog-reset-source', 'cx-watchdog-reset-before',
              'cx-watchdog-reset-after', 'cx-watchdog-reset-scheduler')
    with Path(path).open() as stream:
        for line in stream:
            require(len(line) <= 32768, 'oversize PN0406 trace row')
            row = json.loads(line); kind = row['kind']
            require(kind not in forbidden and not kind.startswith('injected-'), 'forbidden PN0406 event: '+kind)
            if kind == 'configuration': configs.append(row)
            if kind in wanted: rows.append(row)
    require(len(configs) == 1, 'one actual PN0406 configuration required')
    c = configs[0]
    require((c['model'], c['product'], c['features'], c['asic_user_flags'], c['ram_mib']) ==
            ('cx', 0x100, 5, 0, 64) and c['bootrom_supplied'] is True and
            c['nand_supplied'] is True and c['nand_bytes'] == old.MEDIA_BYTES and
            c['sram_bytes'] == 0x20000 and
            c['initial_state'] == ('synthetic-reset' if cold else 'snapshot') and
            (not cold or c['entry'] == 0),
            'wrong observed PN0406 configuration')
    if not reset:
        require(not rows, 'reset evidence in a non-reset segment')
        return dict(configuration=c, reset_executed=False)
    require([r['kind'] for r in rows] == list(wanted), 'one ordered complete watchdog reset required')
    source, before, after, scheduler = rows
    require(source['source'] == 1 and source['control'] == 3 and source['interrupt'] == 1 and
            type(source['load']) is int and source['load'] > 0, 'not the actual second watchdog timeout')
    require(before['scope'] == 'offline-whole-machine' and before['raw_bytes'] == old.MEDIA_BYTES,
            'wrong reset scope')
    for key in ('media_sha256', 'controller_sha256'):
        require(type(before[key]) is str and len(before[key]) == 64 and
                set(before[key]) <= set('0123456789abcdef') and before[key] == after[key],
                'reset changed '+key)
    require(type(before['dirty_blocks']) is int and 0 <= before['dirty_blocks'] <= old.BLOCKS and
            before['dirty_blocks'] == after['dirty_blocks'], 'reset changed dirty bitmap count')
    require(all(after[k] is True for k in ('effect_executed', 'all_64MiB_SDRAM_zero',
        'Boot1_and_SRAM_preserved', 'NAND_and_dirty_bitmap_preserved', 'native_CPU_reset')) and
        after['physical_equivalence'] is False, 'incomplete native reset proof')
    require(scheduler['phase_ticks'] == scheduler['phase_ns'] == 0 and
            scheduler['IRQ_controller_matches_native_reset'] is True and
            scheduler['clock_rates'] == [90000000, 45000000, 22500000, 27000000, 12000000, 32768], 'reset phase/IRQ evidence differs')
    return dict(configuration=c, reset_executed=True, reset_events=rows,
                complete_media_and_controller_preserved=True)


def stock(memory, raw):
    require(len(raw) == 11163876 and old.digest(raw) == old.RAW_SHA, 'original CX raw differs')
    require(memory.virtual(0x10000020, 4) == struct.pack('<I', 0x102f0a10), 'not original CX3.1')
    vector = memory.virtual(0, 64)
    require(vector[:32] == struct.pack('<I', 0xe59ff018)*8, 'stock vector differs')
    address = struct.unpack_from('<I', vector, 40)[0]
    require(old.digest(memory.virtual(address, 240)) == DISPATCH_SHA, 'stock r914 dispatcher differs')
    table = struct.unpack('<I', memory.virtual(address+240, 4))[0]; entries = memory.virtual(table, 300)
    require(old.digest(entries) == TABLE_SHA, 'stock public service table differs')
    for number, name, entry, _ in SERVICES:
        require(struct.unpack_from('<I', entries, number*4)[0] == entry and
                memory.virtual(entry, 64) == raw[entry-0x10000000:entry-0x10000000+64],
                'stock native service differs: '+name)
    return dict(original_stock_observed=True, dispatcher=address, table=table,
                VFS=observe_vfs(memory, raw), UI_visually_verified=False)


def return_boundary(memory, summary, runtime):
    """Read a real stop before native_restart, after the ordinary menu path."""
    from build_cx64_return_components import load_component
    from build_cx64_outer_return import load_outer
    modules = candidate(runtime); composition = runtime['native_return']
    menu, mp, ms = load_component(modules['menu']['manifest']['path'], 'menu')
    inner, ip, ins = load_component(modules['inner']['manifest']['path'], 'inner')
    outer, op, os = load_outer(modules['outer']['manifest']['path'])
    require(summary['cpsr'] & 31 in (0x13, 0x1f) and not summary['cpsr'] & 0xe0,
            'Return boundary is not the original unmasked ARM task')
    require(summary['pc'] == os['pnret_cx64_native_restart'], 'not the native restart boundary')
    for m, data, start in ((menu, mp, modules['menu']['start']),
                           (inner, ip, modules['inner']['start']), (outer, op, modules['outer']['start'])):
        for load in m['loads']:
            if load['flags'] == 5:
                a, n = load['address'], load['bytes']
                require(memory.virtual(a, n) == data[a-start:a-start+n], 'executing Return code differs')
    for patch in composition['patches']:
        a = patch['address']; b = bytes.fromhex(patch['after'])
        require(memory.virtual(a, len(b)) == b, 'ordinary installed Return hook differs')
    def words(a, n): return list(struct.unpack('<'+'I'*n, memory.virtual(a, n*4)))
    def word(a): return words(a, 1)[0]
    require(word(ms['pnret_cx64_activations']) == 1 and word(ms['pnret_cx64_menu_builds']) >= 1 and
            word(ms['pnret_cx64_dialog_result']) == 0x13ef, 'normal menu confirmation missing')
    menu_receipt = words(ms['pnret_cx64_receipt'], 10)
    require(menu_receipt == [0x34545250, 1, 0, 0, 0, 0, 0, 0, 0, 0], 'menu/lifecycle state differs')
    o = words(os['pnret_cx64_outer_receipt'], 20)
    require(o[0:2] == [0x34524f50, 3] and o[6:9] == [0, 0, 4] and
            o[13] == 0x7f and o[14:] == [0]*6 and o[11] & 0x20 and o[12] & 0xc1 == 0x40,
            'actual outer shutdown incomplete')
    i = words(ins['pnret_cx64_inner_receipt'], 64); logger=i[9:18]; lease=i[18:49]; sync=i[49:64]
    require(i[0:2] == [0x34524950, 6] and i[2] == o[2] and i[6:9] == [0, 0, 0],
            'actual inner detach incomplete')
    require(logger[0] == 2 and logger[1] == o[2] and logger[3] == logger[2]+1 and
            logger[4] & 1 == 0 and logger[5] == 7 and logger[6:] == [0, 0, 0], 'logger not quiesced')
    require(lease[0] == 0 and lease[1] == o[2] and lease[18] == 0 and lease[19] == 6 and
            lease[21] == 0 and lease[30] == 1 and sync[12] == 0 and sync[13:] == [1, 0],
            'native lease/sync incomplete')
    b = outer['bindings']['macros']
    require(word(b['PNOUT_BUSY']) == word(b['PNOUT_FAULT']) == word(b['PNOUT_READY']) == 0 and
            word(b['PNOUT_CLOSED']) == 1 and words(b['PNOUT_HANDLES'], 2) == [0xffffffff]*2,
            'outer gateway still open or busy')
    required = [ms['pnret_cx64_activate'], ms['pnret_cx64_confirm'], ms['pnret_cx64_close_documents'],
                ins['pnret_cx64_inner_probe'], os['pnret_cx64_outer_entry']]
    watches = {r['pc']:r['hits'] for r in summary['pc_watches']}
    require(watches.get(required[0], 0) >= 1 and all(watches.get(a) == 1 for a in required[1:]), 'ordinary Return call chain not observed once')
    return dict(menu_receipt=menu_receipt, inner_receipt=i, outer_receipt=o,
        native_restart_entry=os['pnret_cx64_native_restart'], ordinary_menu_confirmed=True,
        shutdown_complete=True, reset_executed=False, physical_execution=False)
