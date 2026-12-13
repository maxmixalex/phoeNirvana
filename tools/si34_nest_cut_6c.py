#!/usr/bin/env python3
"""Fixed 6c, host-only Nest interruption observation contract.

No guest calls, RAM/register edits, firmware/model patches, arbitrary stop PC,
or stopped-CPU continuation. A matching PC is insufficient: the exact routed
tree, native lease, immutable content receipt and successful sync must agree.
Whole recovery/content qualification still requires ordinary cold boot + GET.
"""
import hashlib
import importlib
import itertools
import json
import math
from pathlib import Path
import struct

from si34_lifecycle_stock import pin

SOURCE_COMMIT = '6c9587a7d66fad31b6bca689ffa21a37cc65da28'
CASE_SCHEMA = 'si34-fixed-6c-nest-cut-case/1'
PLAN_SCHEMA = 'si34-fixed-6c-nest-cut-plan/1'
RESULT_SCHEMA = 'si34-fixed-6c-nest-cut-observation/1'
READ_SCHEMA = 'si34-fixed-6c-nest-cut-read/1'
BEFORE = 'before-source-prune'
AFTER = 'recovery-first-file-synced'
STOP_PCS = {BEFORE: 0x116ff7d8, AFTER: 0x1170086e}
ROOT = 'pn-r9-cut6c'
QUEUE = '/documents/phoeNirvana/nest'
NAMES = ('a.tns', 'b.tns')
MIB = 1 << 20
BLOCK, TOTAL, PROTECTED = 135168, 138412032, 4325376
BUDGET = dict(instructions=8000000000, guest_seconds=120, wall_seconds=600,
    rss_mib=768, minimum_free_mib=1536, disk_floor_mib=1050,
    minimum_mem_available_mib=1536, runtime_mem_floor_mib=256,
    nand_audit_bytes=256*MIB, log_bytes=16*MIB, nand_audit_max_sites=65536)
WATCHES = (0x1170216a, 0x116ff7d8, 0x11700864, 0x11700818)
FIXED = {
 'build_identity': (1264, 'c943e1ec5f9bee535481cacbb8376d1c9415ab257fe94e2f12316d0d5076baca'),
 'family': (5169, '027e8e46fe8986fcc22784a8f5a2123bf49f8e4908aa3a1a5d6bb5db2f4471e3'),
 'runtime': (248061, 'd7cbcaac024bbbb5ff5174fe4e6baa693521001c94bc9ebbc70581af659a3fc9'),
 'nest': (54082, '68e96e54ac0f9de7f952c96866d1fff3695c50eecc133e8d397ae05f5bb2d7f0'),
 'nest_elf': (46116, '92cb020000dd05bdf12ce32d15e96f2bff3643e786b3d3b595d4f6fe83c3bb3a'),
 'resident_elf': (125760, 'f6e56aee83d7347da0cf4bc1011005e5cfb1759ca5edc65698c06160b2eb8c7c'),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_json(path, maximum=1*MIB):
    def unique(rows):
        out = {}
        for key, value in rows:
            require(key not in out, 'duplicate JSON key')
            out[key] = value
        return out
    p = Path(path)
    require(p.stat().st_size <= maximum, 'bounded JSON required')
    return json.loads(p.read_text(), object_pairs_hook=unique,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))


def checked(row, maximum=TOTAL):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'exact input pin required')
    require(type(row['path']) is str and Path(row['path']).is_absolute() and
        type(row['bytes']) is int and 0 <= row['bytes'] <= maximum and
        type(row['sha256']) is str and len(row['sha256']) == 64 and
        all(c in '0123456789abcdef' for c in row['sha256']), 'typed bounded input pin required')
    p = Path(row['path'])
    require(p.is_file() and not any(x.is_symlink() for x in (p, *p.parents)),
        'regular, non-symlink input required')
    require(pin(p) == row, 'changed input: ' + str(p))
    return p


def fixed(role, row):
    require(type(row) is dict and (row.get('bytes'), row.get('sha256')) == FIXED[role],
        'wrong fixed 6c ' + role)
    return checked(row)


def input_failures(inputs):
    """Keep failure evidence even when a pinned input vanishes or changes."""
    failed = {}
    for role, row in inputs.items():
        try:
            checked(row)
        except (OSError, ValueError, KeyError, TypeError) as error:
            failed[role] = str(error)
    return failed


def validate_case(value):
    keys = {'schema', 'source_commit', 'boundary', 'capacity_mib', 'build_identity',
            'family', 'runtime', 'storage', 'files', 'prior_cut', 'cold_boot'}
    require(type(value) is dict and set(value) == keys and value['schema'] == CASE_SCHEMA and
        value['source_commit'] == SOURCE_COMMIT and value['boundary'] in STOP_PCS,
        'exact fixed 6c Nest case required')
    require(type(value['capacity_mib']) is int and value['capacity_mib'] in (16, 32, 48, 64),
        'one fixed disk capacity; CM RAM remains 32 MiB')
    build = read_json(fixed('build_identity', value['build_identity']))
    family = read_json(fixed('family', value['family']))
    runtime = read_json(fixed('runtime', value['runtime']))
    require(build['source_commit'] == SOURCE_COMMIT and value['runtime'] in build['artifacts'] and
        family['runtime'] == value['runtime'], 'candidate/family/runtime mismatch')
    rows = [r for r in family['capacities'] if r['storage']['sectors'] == value['capacity_mib']*512]
    require(len(rows) == 1 and value['storage'] == rows[0]['binding'], 'wrong fixed capacity binding')
    storage = read_json(checked(value['storage'], 16384))
    require(storage['storage'] == rows[0]['storage'], 'capacity geometry differs')
    nests = [r for r in runtime['native_modules'] if r['id'] == 'native-nest-cm24-v1']
    require(len(nests) == 1, 'one fixed Nest module')
    nest_pin = nests[0]['manifest']
    nest = read_json(fixed('nest', nest_pin))
    fixed('nest_elf', nest['elf'])
    resident = runtime['nest_authority']['symbol_pin']['resident_elf']
    fixed('resident_elf', resident)
    require(nest['fixed_queue_routes'] == 2 and nest['required_resident_nest_commit_protocol'] == 3 and
        runtime['nest_authority']['authority_version'] == 2, 'fixed routed protocol 3 required')
    require(type(value['files']) is list and len(value['files']) == 2, 'exactly two test TNS files')
    for row, name in zip(value['files'], NAMES):
        require(type(row) is dict and set(row) == {'name', 'content'} and row['name'] == name,
            'fixed test leaf names required')
        checked(row['content'], 65536)
        require(row['content']['bytes'] > 0, 'nonempty bounded test file')
    if value['boundary'] == BEFORE:
        require(value['prior_cut'] is None and value['cold_boot'] is None, 'first cut has no inherited CPU or cut')
    else:
        checked(value['prior_cut'], MIB)
        checked(value['cold_boot'], MIB)
    inputs = {k: value[k] for k in ('build_identity', 'family', 'runtime', 'storage')}
    inputs.update(nest=nest_pin, nest_elf=nest['elf'], resident_elf=resident)
    for row in value['files']:
        inputs['test_' + row['name']] = row['content']
    for key in ('prior_cut', 'cold_boot'):
        if value[key] is not None:
            inputs[key] = value[key]
    return dict(identity=value, inputs=inputs, storage=rows[0]['storage'],
                stop_pc=STOP_PCS[value['boundary']], budget=dict(BUDGET))


def expected_trees(case):
    """Only the two possible native enumeration orders, no sorting fiction."""
    values = []
    for files in itertools.permutations(case['files']):
        inventory = hashlib.sha256(ROOT.encode() + b'\0')
        content = hashlib.sha256()
        for item in files:
            name, source = item['name'], item['content']
            inventory.update((ROOT + '/' + name).encode() + b'\0')
            inventory.update(struct.pack('<II', 1, source['bytes']))
            content.update(b'\1' + name.encode() + b'\0' + bytes.fromhex(source['sha256']))
        values.append(dict(order=[x['name'] for x in files], inventory=inventory.hexdigest(),
                           digest=content.hexdigest()))
    return values


def ordinary_inputs(keys, touches):
    require(type(keys) is list and type(touches) is list and 0 < len(keys)+len(touches) <= 32,
        'one bounded ordinary UI sequence required')
    previous = -1
    held = set()
    for row in keys:
        require(type(row) in (list, tuple) and len(row) == 4 and all(type(x) is int for x in row),
            'typed ordinary key input')
        us, r, c, down = row
        require(previous < us <= BUDGET['guest_seconds']*1000000 and 0 <= r < 16 and
            0 <= c < 16 and down in (0, 1), 'ordered bounded keypad input')
        previous = us
        require(((r, c) not in held) == bool(down), 'paired ordinary key press/release')
        if down: held.add((r, c))
        else: held.remove((r, c))
    require(not held, 'UI plan must release every key even if cut occurs earlier')
    previous = -1
    for row in touches:
        require(type(row) in (list, tuple) and len(row) == 5, 'typed ordinary touch input')
        us, x, y, contact, down = row
        require(type(us) is int and previous < us <= BUDGET['guest_seconds']*1000000 and
            type(x) in (int, float) and type(y) in (int, float) and math.isfinite(x) and math.isfinite(y) and
            0 <= x <= 1 and 0 <= y <= 1 and type(contact) is int and contact in (0, 1) and
            type(down) is int and down in (0, 1), 'ordered bounded touch input')
        previous = us
    require(not touches or touches[-1][3:] in ([0, 0], (0, 0)), 'touch plan must release contact')
    return [list(x) for x in keys], [list(x) for x in touches]


def reader_for(schema):
    suffix = {'si34-wfi-stock-segment/' + str(n): ('' if n == 1 else '_v' + str(n))
              for n in range(1, 6)}
    require(schema in suffix, 'only original strict ordinary parent schemas are accepted')
    return importlib.import_module('read_si34_power_endpoint' + suffix[schema])


def ordinary_parent(path, case, full=True):
    parent = read_json(path)
    reader = reader_for(parent.get('schema'))
    plan = read_json(checked(parent['plan']))
    reader.gate(parent, plan)
    for key in ('seed_transfer', 'product_transfer'):
        receipt = parent.get(key)
        require(not receipt or receipt.get('ordinary_continuation_allowed') is True,
                'unfinished USB transfer cannot become a cut parent')
    require(parent['summary']['ttbr'] & 0xffffc000 == 0xa4004000,
        'parent must already be executing the guest translation context')
    if not full:
        return parent, plan, None
    ram, sram, provenance = reader.read_endpoint(path)
    view = candidate_memory(ram, case)
    require(view['basic']['last_transfer']['active'] == 0, 'parent is already inside Nest')
    require(parent['summary'].get('usb_host', {}).get('pending_actions') == 0,
        'parent retains unfinished host USB action')
    proof = dict(reader=provenance['reader'], RAM_SHA256=provenance['state']['RAM_SHA256'],
                 verified_readonly_bytes=view['basic']['verified_readonly_bytes'],
                 storage_identity_verified=True)
    del ram, sram
    return parent, plan, proof


def model_summary(summary, boundary):
    require(type(summary) is dict and summary.get('stop_reason') == 'stop-pc' and
        summary.get('pc') == STOP_PCS[boundary] and summary.get('halted_exception') == -1,
        'normal exact stop-pc required; instruction/time/fault stops are not observations')
    require((summary.get('model'), summary.get('product'), summary.get('ram_mib'), summary.get('sram_bytes')) ==
        ('cm-cas', 0x110, 32, 0x20000), 'CM-C CAS 32 MiB identity differs')
    identity = summary.get('cm_identity_profile', {})
    require((identity.get('name'), identity.get('asic_900a0000'), identity.get('user_hi_900a002c'), identity.get('user_lo_900a0028')) ==
        ('observed-cm-cas-20261205', 0x10000101, 0x8c001cc4, 2), 'fixed CM ASIC identity differs')
    require(summary.get('snapshot_write_version') == 0x504e0306 and
        summary.get('canonical_model_profile') == 'si34-cm-power-functional-v2' and
        summary.get('cm_power_functional', {}).get('profile') == 'si34-cm-power-functional-v2' and
        summary['cm_power_functional'].get('faults') == 0 and summary.get('unsupported_accesses') == 0 and
        all(summary.get('fault_state', {}).get(k) == 0 for k in ('address', 'data_status', 'instruction_status')) and
        summary.get('machine_resets') == summary.get('scheduler_resets') == 0,
        'faulted, reset or different model observation')
    regs = summary.get('registers')
    require(type(regs) is list and len(regs) == 16 and all(type(x) is int and 0 <= x <= 0xffffffff for x in regs) and
        regs[15] == summary['pc'] and type(summary.get('cpsr')) is int and
        summary['cpsr'] & 0x20 and summary['cpsr'] & 31 in (0x13, 0x1f) and not summary['cpsr'] & 0xc0 and
        summary['ttbr'] & 0xffffc000 == 0xa4004000, 'ordinary Thumb guest context required')
    require(summary.get('usb_actions') == [] and summary.get('usb_host', {}).get('pending_actions') == 0,
        'cut observer cannot initiate or carry pending USB actions')
    require(type(summary.get('instructions')) is int and 0 < summary['instructions'] < BUDGET['instructions'],
        'stop must precede instruction budget exhaustion')


def scan_export(audit, delta):
    """Existing profile footer check plus exact sequential mutation pairing."""
    from si34_fixed_seed_usb import scan_nand_audit
    from si34_compact_ordinary_media import blocks
    scanned = scan_nand_audit(audit, BUDGET['nand_audit_bytes'])
    require(scanned['complete'], 'incomplete NAND audit/footer')
    indexes = [i for i, data in blocks(Path(delta))]
    pending = None
    previous_seq = 0
    exports = 0
    with Path(audit).open('rb') as f:
        for line in f:
            row = json.loads(line)
            kind = row['kind']
            if 'seq' in row:
                require(type(row['seq']) is int and row['seq'] > previous_seq, 'nonmonotone audit sequence')
                previous_seq = row['seq']
            if kind == 'mutation-intent':
                require(pending is None and row.get('operation') in ('program', 'erase') and
                    row.get('write_enabled') is True, 'invalid/nested NAND mutation')
                start, size = row['raw_offset'], row['bytes']
                require(type(start) is int and type(size) is int and PROTECTED <= start < TOTAL and
                    0 < size <= BLOCK and start+size <= TOTAL and row['block'] == row['row']//64 and
                    start == row['row']*2112+row['column'] and 0 <= row['column'] < 2112,
                    'mutation outside ordinary data or wrong geometry')
                require((row['operation'] == 'program' and size <= 2112-row['column']) or
                    (row['operation'] == 'erase' and row['row'] % 64 == 0 and row['column'] == 0 and size == BLOCK),
                    'mutation geometry differs')
                pending = row
            elif kind == 'mutation-committed':
                require(pending is not None and row['seq'] == pending['seq']+1 and
                    row['row'] == pending['row'] and row['pc_raw'] == pending['pc_raw'] and
                    (row['value'], row['state']) == ((0x10, 0x80) if pending['operation'] == 'program' else (0xd0, 0x60)) and
                    (pending['operation'] == 'erase' or row['column'] == pending['column']),
                    'NAND commit does not match its actual preceding intent')
                require(pending['block'] in indexes, 'committed block omitted from cumulative delta')
                pending = None
            elif kind == 'delta-export-complete':
                require(pending is None and row.get('dirty_blocks') == len(indexes) and
                    row.get('raw_block_bytes') == BLOCK, 'delta footer/geometry mismatch')
                exports += 1
            elif pending is not None:
                raise ValueError('NAND observation interrupted inside a mutation')
    require(pending is None and exports == 1 and scanned['commits'] > 0,
        'complete nonempty publication/cleanup commit history required')
    require(pin(audit) == scanned['source'], 'audit changed during pair verification')
    return dict(scanned, exact_mutation_pairs=True, delta=pin(delta), exported_blocks=indexes,
                protected_prefix_mutation_attempts=0)


def verify_materialization(source, media, delta):
    """Compare all 1024 blocks, including unchanged blocks, against exact source."""
    from si34_compact_ordinary_media import blocks
    iterator = iter(blocks(Path(delta)))
    current = next(iterator, None)
    require(Path(source).stat().st_size == Path(media).stat().st_size == TOTAL, 'exact raw NAND extent')
    with Path(source).open('rb') as before, Path(media).open('rb') as after:
        for index in range(1024):
            original = before.read(BLOCK)
            expected = original
            if current is not None and current[0] == index:
                expected = current[1]
                current = next(iterator, None)
            actual = after.read(BLOCK)
            require(len(original) == len(actual) == BLOCK and actual == expected, 'full source/delta reconstruction differs')
            if index < PROTECTED//BLOCK:
                require(actual == original, 'protected raw NAND prefix changed')
    require(current is None, 'trailing delta blocks')


def candidate_memory(ram, case):
    from observe_si34_nest_endpoint_v3 import inspect_memory, Memory, Image, fields
    runtime = read_json(checked(case['runtime']))
    basic = inspect_memory(ram, case['runtime']['path'])
    fixed('nest', basic['nest'])
    fixed('resident_elf', basic['resident_elf'])
    nest = read_json(checked(basic['nest']))
    fixed('nest_elf', nest['elf'])
    m = Memory(ram, runtime['physical_pages'])
    ni, ri = Image(nest['elf']), Image(basic['resident_elf'])
    config = m.resident(ri.object('pnr_configuration', 56), 56)
    storage = read_json(checked(case['storage']))['storage']
    require(config[24:40] == bytes.fromhex(storage['uuid']) and struct.unpack_from('<II', config, 40) ==
        (storage['transaction_protocol'], storage['sectors']), 'actual guest disk identity differs')
    # The immutable ELF fixes these two actual Thumb boundaries, not caller PCs.
    symbols = ni.elf.get_section_by_name('.symtab')
    for name, expected in (('pnnest_tree_prune', (0x116ff7d9, 548)),
                           ('guest_prune_file', (0x11700865, 12)),
                           ('guest_prune', (0x1170075d, 264)),
                           ('tree_transfer.constprop.0', (0x11701c1d, 1648))):
        rows = symbols.get_symbol_by_name(name) or []
        require(len(rows) == 1 and (rows[0]['st_value'], rows[0]['st_size']) == expected,
            'fixed 6c boundary symbol differs')
    for address, raw in ((0x1170216a, 'fdf735fb'), (0x1170086a, 'fff777ff10bd'),
                         (0x11700814, 'fff7c4febbe7')):
        require(m.read(address, len(raw)//2) == bytes.fromhex(raw), 'actual boundary/call/sync code differs')
    return dict(basic=basic, memory=m, nest=ni, resident=ri, runtime=runtime)


def cstring(raw):
    require(b'\0' in raw, 'unterminated bounded project path')
    return raw.split(b'\0', 1)[0].decode('utf-8', 'strict')


def boundary_view(ram, case, summary):
    from observe_si34_nest_endpoint_v3 import fields, LEASE_FIELDS
    context = candidate_memory(ram, case)
    m, ni, ri, basic = (context[k] for k in ('memory', 'nest', 'resident', 'basic'))
    def word(address): return struct.unpack('<I', m.read(address, 4))[0]
    def ndata(name, size): return m.read(ni.object(name, size), size)
    def rdata(name, size): return m.resident(ri.object(name, size), size)
    def nword(name): return struct.unpack('<I', ndata(name, 4))[0]
    def rword(name): return struct.unpack('<I', rdata(name, 4))[0]
    def function(image, name):
        rows = image.elf.get_section_by_name('.symtab').get_symbol_by_name(name) or []
        require(len(rows) == 1 and rows[0]['st_info']['type'] == 'STT_FUNC', 'exact function symbol: '+name)
        return rows[0]['st_value']
    lease_address = nword('active_lease')
    require(lease_address and not lease_address & 3, 'active native lease pointer is absent')
    lease = fields(m.read(lease_address, 124), LEASE_FIELDS, ('native_status', 'result'))
    task, drive = lease['task'], lease['drive']
    require(0x10000000 <= task < 0x12000000-0x20 and 0x10000000 <= drive < 0x12000000-0x224,
        'bounded live task/drive identity')
    sync = fields(ndata('sync_receipt', 60),
        'task mount drive volume handle lock_status list_lock drive_lock list_release commit_status drive_release vfs_release result commit_called release_fault'.split(),
        'lock_status list_lock drive_lock list_release commit_status drive_release vfs_release result'.split())
    tree_raw = ndata('tree', 632)
    tree = fields(tree_raw[576:600], 'depth entries files directories bytes calls'.split())
    tree.update(path=cstring(tree_raw[:256]), name=cstring(tree_raw[256:512]), inventory=tree_raw[600:632].hex())
    dest_raw = rdata('pnr_nest_destination', 2808)
    dest = fields(dest_raw[:56],
        'api lease owner epoch busy state last_sequence serial total written verified fd native_status close_attempted'.split(), ('fd', 'native_status'))
    dest.update(root=cstring(dest_raw[56:312]), target=cstring(dest_raw[312:568]),
        tree_target=cstring(dest_raw[2160:2416]), digest=dest_raw[1848:1880].hex(),
        **fields(dest_raw[2136:2160], 'tree_active tree_expected tree_completed tree_failed cursor_live cursor_close_attempted'.split()),
        **fields(dest_raw[2672:2680], 'durable recovery'.split()))
    journal_raw = rdata('pnr_nest_journal', 2488)
    journal = fields(journal_raw[:56],
        'api lease commit finish_barrier owner epoch phase active faulted direction kind bytes entries sequence'.split())
    journal.update(uuid=journal_raw[56:72].hex(), roots=journal_raw[72:104].hex(),
        stamp=journal_raw[104:120].hex(), digest=journal_raw[120:152].hex(), previous=journal_raw[152:184].hex(),
        heads=[journal_raw[184+i*32:216+i*32].hex() for i in range(4)],
        root=cstring(journal_raw[312:568]), name=cstring(journal_raw[568:824]),
        base=cstring(journal_raw[824:1080]), path=cstring(journal_raw[1080:1336]),
        record=journal_raw[1336:1880].hex(), readback=journal_raw[1880:2424].hex(),
        **fields(journal_raw[2424:2456], 'writer reader opened closed removed authorization_mask cleanup_only route'.split(), ('writer', 'reader')),
        route_roots=journal_raw[2456:2488].hex())
    commit = fields(rdata('pnr_nest_commit_receipt', 64),
        'state epoch descriptor anchor_descriptor file anchor_file context policy file_flags flush_before flush_after completion_before completion_after controller nand result'.split(), ('result',))
    wire_raw = ndata('wire', 1324)
    wire = fields(wire_raw[:20], 'operation sequence offset bytes total'.split())
    wire.update(fields(wire_raw[1300:], 'status native_status state completed verified source_delete_allowed'.split(), ('status', 'native_status')))
    wire['digest'] = wire_raw[276:308].hex()
    stats = fields(rdata('pnr_stats', 80),
        'initialized mounted busy fault last_sequence calls reads writes syncs lower_calls lower_completed_sectors allocation_calls allocation_failures heap_live heap_peak heap_blocks heap_blocks_peak locks_live locks_peak diagnostics'.split())
    source = fields(rdata('pnr_nest_source', 1892)[:36], 'api lease owner epoch busy faulted last_sequence opened closed'.split())
    regs = summary['registers']
    callback_ops = None
    saved_return = None
    if case['boundary'] == BEFORE:
        callback_ops = list(struct.unpack('<5I', m.read(regs[1], 20)))
    else:
        require(not regs[13] & 3, 'unaligned stopped callback stack')
        saved_return = word(regs[13]+4)
    return dict(basic=basic, route=ndata('active_route', 1)[0], direction=nword('tree_direction'),
        recovery=nword('tree_recovery'), recovery_request=nword('recovery_request'),
        root=cstring(ndata('tree_top', 256)), guest_root=cstring(ndata('guest_root', 32)),
        guest_path=cstring(ndata('inbound', 832)[540:796]), tree=tree, lease=lease,
        current_task=word(0x1149a060), execute_task=word(0x1149a068),
        task_preemption=m.read(task+0x1b, 1)[0], drive_owner=word(drive+0x14),
        drive_owner_depth=word(drive+0x18), drive_volume=word(drive+8), sync=sync,
        destination=dest, journal=journal, commit=commit, wire=wire, resident_stats=stats,
        source=source, resident_route=rword('pnr_nest_route'), lifecycle=rword('lifecycle'),
        authorization_in_progress=rword('nest_authorization_commit'),
        expected_api=ri.object('api.0', 60), expected_lease=function(ri, 'nest_lease'),
        expected_commit=function(ri, 'nest_journal_commit'),
        expected_finish=function(ri, 'nest_journal_finish_barrier'),
        tree_address=ni.object('tree', 632), root_address=ni.object('tree_top', 256),
        callback_ops=callback_ops, expected_ops=[function(ni, n) for n in
            ('tree_next', 'poll', 'tree_admit', 'guest_prune_directory', 'guest_prune_file')],
        saved_callback_return=saved_return)


def check_boundary(view, case, summary):
    """Fail closed on unrelated first hit. Never skip it or resume the cut CPU."""
    model_summary(summary, case['boundary'])
    b, t, l, s, d, j, c, w = (view[k] for k in
        ('basic', 'tree', 'lease', 'sync', 'destination', 'journal', 'commit', 'wire'))
    require(view['route'] == view['resident_route'] == j['route'] == 1 and view['direction'] == 2 and
        view['root'] == ROOT and view['guest_root'] == QUEUE and
        b['last_transfer']['active'] == 1 and b['last_transfer']['direction'] == 2,
        'unrelated Nest route/root/direction hit')
    require(b['host']['authority_header_valid'] and b['host']['roots_legal'] and
        b['host']['source_enabled'] and b['host']['destination_enabled'] and b['host']['fixed_route'] == 1 and
        b['retained_handoff']['valid'], 'actual captured root/authority binding is invalid')
    queue, documents = b['host']['queue_path'], b['host']['documents_path']
    require(d['root'] == documents and d['tree_target'] == documents+ROOT and
        j['root'] == queue and j['name'] == ROOT, 'receipts belong to a different source/target')
    storage = read_json(checked(case['storage']))['storage']
    total = sum(x['content']['bytes'] for x in case['files'])
    orders = [x for x in expected_trees(case) if x['digest'] == d['digest'] == j['digest'] and
              x['inventory'] == t['inventory']]
    require(len(orders) == 1 and t['files'] == 2 and t['directories'] == 1 and t['bytes'] == total,
        'not the complete exact two-file test tree')
    order = orders[0]['order']
    require(l['active'] == l['drive_acquired'] == l['owner_entered'] == l['preemption_changed'] == 1 and
        l['stage'] == 4 and l['result'] == l['release_fault'] == l['teardown_transferred'] == 0 and
        l['task'] == view['current_task'] == view['execute_task'] == view['drive_owner'] and
        view['task_preemption'] == 0 and view['drive_owner_depth'] == 1 and view['drive_volume'] == l['volume'],
        'current native exclusive ownership is not intact')
    require(all(s[k] == l[k] for k in ('task', 'mount', 'drive', 'volume', 'handle')) and
        s['commit_called'] == 1 and s['result'] == s['commit_status'] == s['release_fault'] == s['lock_status'] == s['vfs_release'] == 0 and
        s['list_lock'] == s['drive_lock'] == s['list_release'] == s['drive_release'] == 1,
        'guest full-volume sync did not succeed for the current lease')
    stats, source = view['resident_stats'], view['source']
    require(stats['initialized'] == stats['mounted'] == 1 and stats['busy'] == stats['fault'] == 0 and
        view['lifecycle'] == 2 and source['busy'] == source['faulted'] == 0 and source['opened'] == source['closed'] and
        source['lease'] == view['expected_lease'] and source['owner'] == 0 and source['epoch'] == 83,
        'resident returned with fault, busy operation or retained source descriptor')
    require(d['api'] == j['api'] == view['expected_api'] and d['lease'] == j['lease'] == view['expected_lease'] and
        j['commit'] == view['expected_commit'] and j['finish_barrier'] == view['expected_finish'] and
        d['owner'] == j['owner'] == 0 and d['epoch'] == j['epoch'] == c['epoch'] == 83 and
        d['busy'] == 0 and d['state'] == 5 and d['durable'] == 1 and
        d['fd'] == -1 and d['native_status'] == 0 and d['tree_active'] == d['tree_failed'] == d['cursor_live'] == d['recovery'] == 0 and
        d['tree_expected'] == d['tree_completed'] == 2,
        'target publish/ownership receipt is incomplete')
    require(j['phase'] == 3 and j['active'] == 1 and j['faulted'] == j['cleanup_only'] == 0 and
        j['direction'] == j['kind'] == 2 and j['bytes'] == total and j['entries'] == 3 and
        j['writer'] == j['reader'] == -1 and j['opened'] == j['closed'] and j['uuid'] == storage['uuid'] and
        view['authorization_in_progress'] == 0, 'journal does not authorize this complete test tree')
    require(w['sequence'] == d['last_sequence'] == b['last_transfer']['target_sequence'] and w['sequence'] > 0 and
        w['status'] == w['native_status'] == 0 and w['state'] == 5 and w['source_delete_allowed'] == 1,
        'guest reply is stale or has no source deletion authority')
    require(c['state'] == 2 and c['result'] == 0 and 0 <= c['descriptor'] <= 65535 and
        0 <= c['anchor_descriptor'] <= 65535 and c['descriptor'] != c['anchor_descriptor'] and
        c['file'] != c['anchor_file'] and
        all(not c[k] & 3 and 0x11000000 <= c[k] <= 0x110fb000-size
            for k, size in (('file', 2), ('anchor_file', 2), ('context', 0x224))) and
        c['file_flags'] & 4 and c['policy'] == 0xfa7 and
        c['flush_after'] == ((c['flush_before']+1) & 0xffffffff) and
        c['completion_after'] == ((c['completion_before']+1) & 0xffffffff) and
        c['controller'] & 0x20 and c['nand'] & 0xc1 == 0x40,
        'actual resident journal writer/volume barrier failed')
    roots = hashlib.sha256(bytes.fromhex(storage['uuid']) + queue.encode()+b'\0' +
        b'phoeNirvana Nest route 1\0' + struct.pack('<I', 1) + documents.encode()+b'\0').digest()
    require(j['roots'] == j['route_roots'] == roots.hex(), 'journal route/source/target domain mismatch')
    record = bytes.fromhex(j['record'])
    require(len(record) == 544 and record == bytes.fromhex(j['readback']) and
        hashlib.sha256(record[:512]).digest() == record[512:] and
        struct.unpack_from('<5I', record, 12) == (2, 2, total, 3, 1) and
        record[32:48] == bytes.fromhex(storage['uuid']) and record[64:96] == roots and
        record[128:160].hex() == j['digest'] and record[160:416] == ROOT.encode()+bytes(256-len(ROOT)),
        'immutable journal record/readback is not this exact tree')
    base = queue[:-5] + '.pnnest-2-' + hashlib.sha256(roots+ROOT.encode()+b'\0').hexdigest() + '-'
    require(j['base'] == base and
        all(len(bytes.fromhex(h)) == 32 and any(bytes.fromhex(h)) for h in j['heads'][:3]) and
        j['previous'] == j['heads'][2], 'immutable journal chain/lookup identity differs')
    regs = summary['registers']
    if case['boundary'] == BEFORE:
        require(view['recovery'] == view['recovery_request'] == 0 and w['operation'] == 9 and
            t['entries'] == 3 and t['depth'] == 0 and t['path'] == ROOT and
            view['guest_path'] == QUEUE+'/'+ROOT and regs[0] == view['tree_address'] and
            regs[2] == 0 and regs[3] == view['root_address'] and view['callback_ops'] == view['expected_ops'],
            'not before cleanup of the newly published two-file tree')
        require(struct.unpack_from('<3I', record) == (0x314a4e50, 1, 3) and
            j['authorization_mask'] == 0 and j['path'] == base+'2.jrn' and
            record[416:448].hex() == j['heads'][1] and record[512:].hex() == j['heads'][2] and
            record[48:64].hex() == j['stamp'] and struct.unpack_from('<I', record, 48)[0] == 83 and
            0 < struct.unpack_from('<I', record, 52)[0] <= w['sequence'],
            'new durable publication record differs')
        removed = None
    else:
        removed = order[0]
        require(view['recovery'] == 1 and view['recovery_request'] == 2 and w['operation'] == 35 and
            w['digest'] == j['digest'] and regs[0] == 0 and t['entries'] == 2 and t['depth'] == 0 and
            t['path'] == ROOT+'/'+removed and t['name'] == removed and
            view['guest_path'] == QUEUE+'/'+ROOT+'/'+removed and
            0x116ff7d8 <= (view['saved_callback_return'] & ~1) < 0x116ff9fc and view['saved_callback_return'] & 1,
            'not the first successfully synced file in current recovery')
        require(struct.unpack_from('<3I', record) == (0x31414e50, 1, 5) and
            j['authorization_mask'] == 1 and j['path'] == base+'a.jrn' and
            record[416:448].hex() == j['heads'][2] and
            struct.unpack_from('<2I', record, 48) == (83, w['sequence']),
            'new recovery authorization is absent or belongs to another transaction')
    return dict(boundary=case['boundary'], stop_pc=STOP_PCS[case['boundary']], route=1, direction=2,
        source_root=QUEUE+'/'+ROOT, target_root=documents+ROOT, files=case['files'],
        native_enumeration_order=order, complete_target_digest=j['digest'], source_inventory=t['inventory'],
        deleted_file_with_successful_sync=removed, still_unvisited_file=order[1] if removed else None,
        active_native_lease=l, guest_sync=s, resident_commit=c,
        journal_record_sha256=hashlib.sha256(record).hexdigest(), journal_path=j['path'],
        fresh_recovery_authorization=case['boundary'] == AFTER,
        verified_readonly_bytes=b['verified_readonly_bytes'],
        cold_reopen_and_independent_GET_still_required=True,
        whole_system_recovery_qualified=False, ordinary_clean=False, snapshot_resume_permitted=False)


def invocation(inputs, case, output, keys, touches):
    """Only existing passive stop/watch flags and bounded ordinary UI inputs."""
    out = Path(output)
    argv = [inputs['binary']['path'], '--model', 'cm-cas', '--cm-identity-profile',
        'observed-cm-cas-20261205', '--max-guest-us', str(BUDGET['guest_seconds']*1000000),
        '--max-instructions', str(BUDGET['instructions']), '--max-wall-seconds', str(BUDGET['wall_seconds']),
        '--no-instruction-tail', '--trace-limit', '0', '--io-trace-limit', '0', '--watch-pc-limit', '1',
        '--stop-on-bad', '--stop-on-fault', '--trace', str(out/'trace.jsonl'),
        '--summary', str(out/'summary.json'), '--frame', str(out/'frame.ppm'),
        '--snapshot-out', str(out/'stop-readonly.snp'), '--snapshot-in', inputs['snapshot']['path'],
        '--usb-protocol', 'native', '--stop-pc', hex(STOP_PCS[case['boundary']])]
    for pc in WATCHES:
        argv += ['--watch-pc', hex(pc)]
    for row in keys:
        argv += ['--key-at-us', *map(str, row)]
    for row in touches:
        argv += ['--touch-at-us', *map(str, row)]
    environment = dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(out/'media.raw'), PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],
        PN_NAND_AUDIT=str(out/'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(out/'final.delta'), LD_PRELOAD=inputs['fixed_time']['path'])
    return argv, environment


def check_trace_and_inputs(path, summary, case, keys, touches):
    require(Path(path).stat().st_size <= BUDGET['log_bytes'], 'bounded passive trace')
    expected = list(WATCHES[:1] if case['boundary'] == BEFORE else WATCHES)
    seen = []
    with Path(path).open('rb') as f:
        for line in f:
            require(len(line) <= 65536 and line.endswith(b'\n'), 'complete bounded trace line')
            row = json.loads(line)
            require(not row['kind'].startswith('injected-'), 'state injection in passive trace')
            if row['kind'] == 'pc-watch':
                require(row.get('hit') == 1 and row.get('width') == 2 and row.get('pc') in expected,
                    'unexpected project boundary observation')
                seen.append(row['pc'])
                if row['pc'] == 0x11700818:
                    require(row['registers'][0] == 0, 'actual prune sync returned an error')
    require(seen == expected, 'boundary observations missing, repeated or out of order')
    require(summary['pc_watches'] == [dict(pc=p, hits=int(p in expected), records=int(p in expected)) for p in WATCHES],
        'an unrelated earlier tree/callback reached a shared boundary')
    expected_keys = [dict(requested_ns=us*1000, row=r, col=c, pressed=bool(down)) for us, r, c, down in keys]
    actual_keys = summary.get('timed_key_events', [])
    require(len(actual_keys) == len(expected_keys) and all(type(x.get('applied')) is bool and
        {k:v for k,v in x.items() if k != 'applied'} == y for x, y in zip(actual_keys, expected_keys)),
        'actual ordinary keypad plan differs')
    actual_touches = summary.get('timed_touch_events', [])
    require(len(actual_touches) == len(touches), 'actual ordinary touch plan differs')
    for actual, (us, x, y, contact, down) in zip(actual_touches, touches):
        require(set(actual) == {'requested_ns', 'x', 'y', 'contact', 'down', 'applied'} and
            actual['requested_ns'] == us*1000 and abs(actual['x']-x) <= 1e-7 and abs(actual['y']-y) <= 1e-7 and
            actual['contact'] is bool(contact) and actual['down'] is bool(down) and type(actual['applied']) is bool,
            'actual ordinary touch input differs')
    require(any(x['applied'] for x in actual_keys+actual_touches), 'no ordinary action reached the guest')


def cold_ancestry(parent_path, cold_pin, prior_result):
    """Only JSON ancestry edges; current parent is independently fully parsed."""
    current = pin(parent_path)
    visited = set()
    lineage = []
    for _ in range(64):
        require(current['sha256'] not in visited, 'cyclic ordinary cold ancestry')
        visited.add(current['sha256'])
        result = read_json(checked(current, MIB))
        plan = read_json(checked(result['plan']))
        reader_for(result.get('schema')).gate(result, plan)
        lineage.append(current)
        require(result.get('forced_stop') is None and plan.get('CPU_only_reset') is None and
            all(result['inputs'][k] == prior_result['inputs'][k] for k in ('binary', 'boot1', 'fixed_time')),
            'cold ancestry model/reset identity differs')
        if current == cold_pin:
            require(result['schema'] == 'si34-wfi-stock-segment/1' and plan.get('cold_boot1') is True and
                'snapshot' not in result['inputs'] and 'parent' not in result['inputs'] and
                result['inputs']['nand'] == prior_result['paired_state']['media'],
                'cold Boot1 must inherit only the first cut exported committed media')
            argv = plan['argv']
            require('--snapshot-in' not in argv and '--load' not in argv and '--set-reg' not in argv and
                '--redirect-pc' not in argv and argv.count('--entry') == 1 and
                argv[argv.index('--entry')+1] == '0' and argv.count('--boot1') == 1 and
                argv[argv.index('--boot1')+1] == result['inputs']['boot1']['path'],
                'cold ancestor is not an original Boot1 start')
            return lineage
        previous_pin = result['inputs'].get('parent')
        require(previous_pin is not None, 'specified cold Boot1 is not an ancestor')
        previous = read_json(checked(previous_pin, MIB))
        require(result['inputs'].get('snapshot') == previous.get('paired_state', {}).get('snapshot') and
            result['inputs']['nand'] == previous.get('paired_state', {}).get('media'),
            'ordinary ancestry SNP/media pair differs')
        current = previous_pin
    raise ValueError('ordinary cold ancestry exceeds the bounded 64-segment chain')
