"""CM PN0106 cold evidence. Bounded reads; no device or CPU execution."""
import collections
import gzip
import hashlib
import json
from pathlib import Path
import struct

from standard_cold_installation import check, MEDIA_BYTES

PAGE, PAGES, BLOCK, BLOCKS = 2112, 65536, 135168, 1024
TAG = (0x44494e50, 1, 32, 2, 0x10000101, 2, 0x8c001cc4, 0)


def exact(stream, count):
    check(0 <= count <= BLOCK, 'bounded binary read')
    data = stream.read(count)
    check(len(data) == count, 'truncated binary input')
    return data


def delta_records(stream):
    check(exact(stream, 8) == b'PNDELTA1', 'delta magic')
    page, pages, log, count = struct.unpack('<4I', exact(stream, 16))
    check((page, pages, log) == (PAGE, PAGES, 6) and count <= BLOCKS, 'delta geometry')
    previous = -1
    for _ in range(count):
        index, = struct.unpack('<I', exact(stream, 4))
        check(previous < index < BLOCKS, 'delta block order/range')
        yield index, exact(stream, BLOCK)
        previous = index
    check(not stream.read(1), 'delta trailing bytes')


def delta_identity(base, delta):
    oldhash, newhash = hashlib.sha256(), hashlib.sha256()
    blocks = []
    with open(base, 'rb') as src, open(delta, 'rb') as changes:
        records = iter(delta_records(changes)); item = next(records, None)
        for index in range(BLOCKS):
            old = exact(src, BLOCK); new = old
            if item is not None and item[0] == index:
                new = item[1]
                blocks.append(dict(index=index, sha256=hashlib.sha256(new).hexdigest()))
                item = next(records, None)
            oldhash.update(old); newhash.update(new)
        check(item is None and not src.read(1), 'source media length')
    return dict(bytes=MEDIA_BYTES, source_sha256=oldhash.hexdigest(), final_sha256=newhash.hexdigest(), blocks=blocks)


def audit_rows(rows, delta, cp15_reader, cold, initial_dirty=()):
    allowed = {'audit-start','initialize','deinitialize','snapshot-resume-begin','nand-command',
        'mutation-intent','mutation-committed','save-changes-attempt','save-changes-blocked',
        'snapshot-suspend','summary','cp15-write-site','cp15-write-run','smc-write-site',
        'cp15-run-coverage','delta-export-complete','audit-coverage'}
    sequence = 0; pending = None; counts = collections.Counter(); single = {}; changed=set()
    for row in rows:
        kind = row['kind']; check(kind in allowed, 'unknown NAND audit event: '+kind)
        counts[kind] += 1
        if 'seq' in row:
            sequence += 1
            check(row['seq'] == sequence, 'NAND audit sequence gap')
        if kind in ('audit-start','summary','cp15-run-coverage','delta-export-complete','audit-coverage'):
            check(kind not in single, 'duplicate audit finalization'); single[kind] = row
        if pending is not None:
            check(kind == 'mutation-committed', 'uncommitted or reordered mutation')
        if kind == 'mutation-intent':
            check(row['operation'] in ('program','erase') and row['write_enabled'] is True,
                  'unsupported mutation')
            check(0 <= row['row'] < PAGES and 0 <= row['column'] < PAGE and
                  row['block'] == row['row'] >> 6 and row['raw_offset'] == row['row']*PAGE+row['column'] and
                  0 < row['bytes'] <= MEDIA_BYTES-row['raw_offset'], 'mutation geometry')
            if row['operation'] == 'program':
                check(row['bytes'] <= PAGE-row['column'], 'program beyond page')
            else:
                check(row['row'] % 64 == row['column'] == 0 and row['bytes'] == BLOCK, 'erase alignment')
            pending = row
        elif kind == 'mutation-committed':
            check(pending is not None and row['row'] == pending['row'] and row['pc_raw'] == pending['pc_raw'] and
                  row['seq'] == pending['seq']+1 and
                  (row['value'],row['state']) == {'program':(0x10,0x80),'erase':(0xd0,0x60)}[pending['operation']],
                  'NAND commit differs')
            if pending['operation'] == 'program':
                check(row['column'] == pending['column'], 'program column differs')
            counts[pending['operation']] += 1; pending = None
            changed.add(row['row'] >> 6)
    check(pending is None and counts['mutation-intent'] == counts['mutation-committed'], 'incomplete mutation')
    if cold:
        check(counts['snapshot-resume-begin'] == counts['deinitialize'] == 0 and counts['initialize'] == 1,
              'cold audit inherited controller state')
        initialize=next(r for r in rows if r['kind'] == 'initialize')
        check(initialize['seq'] == 1 and initialize['pc_raw'] == 0 and initialize['value'] == 1 and
              all(initialize[k] == 0 for k in ('state','row','column','dirty_blocks')),
              'cold initialization does not start at the original empty controller')
    else:
        # Actual flash_resume -> close/deinitialize -> initialize; no fabricated
        # controller reset is supplied. Restrict these to the pre-CPU prefix.
        prefix = [r for r in rows if r['kind'] in ('snapshot-resume-begin','deinitialize','initialize')]
        check([r['kind'] for r in prefix] == ['snapshot-resume-begin','deinitialize','initialize'] and
              [r['seq'] for r in prefix] == [1,2,3] and all(r['pc_raw'] == 0 for r in prefix),
              'ordinary resume lifecycle differs')
    check(set(single) == {'audit-start','summary','cp15-run-coverage','delta-export-complete','audit-coverage'},
          'incomplete audit footer')
    check(single['summary']['program_attempts'] == counts['program'] and
          single['summary']['erase_attempts'] == counts['erase'], 'mutation summary differs')
    check(single['summary']['dirty_blocks'] == single['delta-export-complete']['dirty_blocks'] == len(delta['blocks']) and
          single['delta-export-complete']['raw_block_bytes'] == BLOCK, 'audit/delta export differs')
    check((not cold or not initial_dirty) and
          sorted(set(initial_dirty) | changed) == [r['index'] for r in delta['blocks']],
          'exported dirty blocks differ from inherited flags and actual committed writes')
    cp15 = cp15_reader(rows)
    check(cp15['passed'] is True and single['audit-coverage']['maximum_sites_per_map'] == 65536,
          'incomplete bounded CP15/NAND audit')
    return dict(complete=True, ordered=True, counts=dict(counts), CP15=cp15,
                actual_fresh_initialize=cold, dirty_set_matches_mutations=True,
                intermediate_guest_write_payloads_not_replayed=True, accepted_pair_created=False)


def read_rows(path, max_bytes=64 << 20):
    opener = gzip.open if Path(path).suffix == '.gz' else open
    total = 0; rows = []
    with opener(path, 'rt') as stream:
        for line in stream:
            total += len(line)
            check(len(line) <= 65536 and total <= max_bytes and len(rows) < 250000, 'audit/trace bound exceeded')
            rows.append(json.loads(line))
    return rows


def cpu_identity(cpu, summary):
    check(len(cpu) == 204,'serialized CPU length')
    regs=list(struct.unpack_from('<16I',cpu))
    cpsr,=struct.unpack_from('<I',cpu,64)
    for shift,flag in zip((31,30,29,28),cpu[68:72]):
        check(flag in (0,1),'invalid serialized flags');cpsr |= flag << shift
    check(regs == summary['registers'] and regs[15] == summary['pc'] and cpsr == summary['cpsr'] and
          struct.unpack_from('<II',cpu,72) == (summary['control'],summary['ttbr']), 'CPU/summary mismatch')
    return dict(all_16_registers_equal=True,CPSR_equal=True,CP15_equal=True)


def initial_dirty_blocks(snapshot):
    with gzip.open(snapshot,'rb') as stream:
        header=exact(stream,1064)
        check(struct.unpack_from('<II',header) == (0xcafebee0,0x504e0106) and
              struct.unpack_from('<8I',header,1032) == TAG, 'CM parent snapshot identity')
        nand=exact(stream,4232);flags=nand[49:49+2048]
        check(set(flags) <= {0,1} and not any(flags[1024:]),'parent dirty flags')
    return [i for i in range(BLOCKS) if flags[i]]


def header_paths(header, expected_boot1, expected_media):
    """Read original serialized paths without converting the snapshot header."""
    check(len(header) == 1064, 'snapshot header length')
    found = {}
    for name,offset,expected in (('Boot1',8,expected_boot1),('NAND',520,expected_media)):
        field = header[offset:offset+512]
        check(b'\0' in field, 'unterminated serialized '+name+' path')
        try:
            value = field.split(b'\0',1)[0].decode('utf-8')
        except UnicodeDecodeError as error:
            raise ValueError('invalid serialized '+name+' path encoding') from error
        check(value == str(expected), 'serialized '+name+' path differs from invocation')
        found[name] = value
    return dict(paths=found, header_modified=False,
        media_path_semantics='readonly initial child during guest; same owned path materialized after exit')


def snapshot_pair(snapshot, source_media, final_media, delta, summary, boot1_path):
    """Full source+delta+SNP-overlay+final equality, and current CPU/CP15.

    Exact x86_64 PN0106 layout of the frozen 119a model: cpu.h packed/aligned4,
    arm_state=204, CPSR64/68..71, control72 and TTBR76. Other versions rejected.
    Devices are retained verbatim, not converted or newly qualified for resume.
    """
    block_map = {r['index']: r['sha256'] for r in delta['blocks']}
    with gzip.open(snapshot, 'rb') as sn, open(source_media, 'rb') as old, open(final_media, 'rb') as final:
        header = exact(sn, 1064)
        check(struct.unpack_from('<II', header) == (0xcafebee0,0x504e0106) and
              struct.unpack_from('<8I',header,1032) == TAG, 'CM PN0106 identity differs')
        serialized_paths = header_paths(header,boot1_path,final_media)
        nand = exact(sn, 4232)
        check(struct.unpack_from('<BBHB3xI',nand) == (0xec,0xa1,PAGE,6,PAGES), 'NAND snapshot geometry')
        flags = nand[49:49+2048]
        check(set(flags) <= {0,1} and not any(flags[1024:]), 'dirty flags invalid')
        check([i for i in range(BLOCKS) if flags[i]] == sorted(block_map), 'snapshot/delta dirty set differs')
        ext = struct.unpack('<4I', exact(sn,16))
        check(ext[:2] == (0x31434e50,1) and ext[2] <= 5 and ext[3] == 0, 'unknown NAND controller')
        for index in range(BLOCKS):
            source = exact(old, BLOCK); actual = exact(final, BLOCK)
            if flags[index]:
                overlay = exact(sn, BLOCK)
                check(overlay == actual and hashlib.sha256(overlay).hexdigest() == block_map[index],
                      'snapshot NAND overlay differs')
            else:
                check(actual == source, 'non-dirty block changed')
        check(not old.read(1) and not final.read(1), 'full media length differs')
        cpu = exact(sn,204); exact(sn,4)
        cpu_identity(cpu,summary)
        check(struct.unpack('<I',exact(sn,4))[0] == 32 << 20, 'CM RAM size differs')
        start = sn.tell()
        while sn.read(65536):
            check(sn.tell()-start <= 68 << 20, 'oversize snapshot device tail')
        check(sn.tell()-start >= 65 << 20, 'truncated memory/device tail')
    return dict(full_media_bytes=MEDIA_BYTES, all_overlay_blocks_compared=True, gzip_CRC_verified=True,
        all_16_registers_equal=True, CPSR_equal=True, CP15_equal=True,
        serialized_controller_known=True, device_resume_qualification_extended=False,
        full_RAM_file_created=False, serialized_paths=serialized_paths)
