"""Pure validation of new ordinary UI outputs; no historical receipt rewriting."""
import hashlib
import os
from pathlib import Path
import stat
import struct

from host_evidence_resolver import FIELDS, exact, file_read, parse_json, require

MIB = 1024 * 1024
MEDIA_BYTES = 138412032
BLOCK_BYTES = 135168
BLOCKS = 1024


def pin(path, limit=MEDIA_BYTES):
    p = Path(path)
    require(p.is_absolute() and p.resolve(strict=True) == p, 'canonical artifact required')
    before = p.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= limit, 'bounded regular artifact')
    digest = hashlib.sha256()
    with p.open('rb') as stream:
        while data := stream.read(MIB):
            digest.update(data)
    row = dict(path=str(p), bytes=before.st_size, sha256=digest.hexdigest())
    result = file_read(row, limit)[0]
    require({k: getattr(before, k) for k in FIELDS} == result['stat'],
            'artifact changed while pinned')
    return result


def json_file(path, limit=MIB):
    row = pin(path, limit)
    _, data = file_read(row, limit, True)
    return row, parse_json(data)


def read_audit(path, allow_empty=False):
    row = pin(path, 128*MIB)
    _, data = file_read(row, 128*MIB, True)
    require((data or allow_empty) and (not data or data.endswith(b'\n')), 'JSONL must end at a complete record')
    lines = data.splitlines()
    require((len(lines) > 0 or allow_empty) and len(lines) <= 1000000 and all(x for x in lines),
            'bounded nonempty JSONL records')
    events = [parse_json(line) for line in lines]
    require(all(type(x) is dict and type(x.get('kind')) is str for x in events), 'audit event shape')
    return row, events


def summary_gate(summary, seconds):
    require(type(summary) is dict and summary['stop_reason'] == 'guest-time-limit',
            'ordinary guest time limit must complete')
    require(type(summary['unsupported_accesses']) is int and summary['unsupported_accesses'] == 0,
            'unsupported access')
    require(type(summary['fault_state']) is dict and all(type(summary['fault_state'][key]) is int and
            summary['fault_state'][key] == 0 for key in ('address', 'data_status', 'instruction_status')),
            'CPU fault')
    require(summary['usb_actions'] == [], 'this request admits zero USB actions')
    require(summary['usb_actions_started'] is False and summary['os_transfer_progress'] == -2 and
            summary['usb_host']['pending_actions'] == 0 and summary['usb_host']['sending'] is False,
            'unexpected native USB transfer')
    require(all(type(summary[k]) is int and summary[k] == 0 for k in
                ('machine_resets','scheduler_resets','reset_fraction_ns')) and
            type(summary['halted_exception']) is int and summary['halted_exception'] == -1,
            'reset or halted exception')
    require(type(summary['exception_counts']) is list and len(summary['exception_counts']) == 8 and
            all(type(x) is int and x >= 0 for x in summary['exception_counts']) and
            all(summary['exception_counts'][i] == 0 for i in (0,1,3,4)), 'exception count evidence')
    require(type(seconds) is int and 1 <= seconds <= 90, 'bounded ordinary UI')
    require(type(summary['guest_elapsed_ns']) is int and summary['guest_elapsed_ns'] >= seconds*1000000000 and
            type(summary['instructions']) is int and 0 <= summary['instructions'] <= 12000000000,
            'actual duration/instruction budget evidence')
    # Keep the old stop condition. Do not invent guest clock field semantics.
    return dict(clean_model_segment=True, expected_stop_reason='guest-time-limit',
                requested_guest_seconds=seconds, USB_all_actions_complete=True, USB_action_count=0)


def delta_index(path):
    row = pin(path, MEDIA_BYTES+BLOCKS*4+24)
    indices = {}
    with Path(path).open('rb') as stream:
        header = stream.read(24)
        require(len(header) == 24 and header[:8] == b'PNDELTA1', 'PNDELTA header')
        page, pages, log, count = struct.unpack_from('<4I', header, 8)
        require((page, pages, log) == (2112, 65536, 6) and count <= BLOCKS,
                'PNDELTA geometry')
        require(row['bytes'] == 24+count*(4+BLOCK_BYTES), 'PNDELTA exact length')
        for _ in range(count):
            raw = stream.read(4)
            require(len(raw) == 4, 'PNDELTA truncated index')
            index, = struct.unpack('<I', raw)
            require(index < BLOCKS and (not indices or index > next(reversed(indices))),
                    'PNDELTA ascending unique indices')
            indices[index] = stream.tell()
            require(len(stream.read(BLOCK_BYTES)) == BLOCK_BYTES, 'PNDELTA truncated block')
        require(stream.read(1) == b'', 'PNDELTA trailing bytes')
    require(exact(file_read(row, row['bytes'])[0], row), 'delta changed while indexed')
    return row, indices


def mutation_gate(events, indices, inherited_indices, cp15_validator, committed_validator):
    coverage = cp15_validator(events)
    require(coverage.get('passed') is True, 'complete original CP15 coverage required')
    commits = [x for x in events if x['kind'] == 'mutation-committed']
    intents = committed_validator(events, len(commits), True)
    require(all(type(x['row']) is int and 0 <= x['row'] < 65536 and
                x['operation'] in ('program', 'erase') and x['write_enabled'] is True for x in intents),
            'bounded committed NAND intent')
    exports = [x for x in events if x['kind'] == 'delta-export-complete']
    require(len(exports) == 1, 'one complete delta export')
    require(exact(exports[0],dict(kind='delta-export-complete',dirty_blocks=len(indices),raw_block_bytes=135168)),
            'delta export footer differs from actual bytes')
    sequence = [x['seq'] for x in events if 'seq' in x]
    require(sequence and all(type(x) is int for x in sequence) and
            sequence == list(range(1,len(sequence)+1)), 'complete global NAND event sequence')
    summaries = [x for x in events if x['kind'] == 'summary']
    require(len(summaries) == 1 and summaries[0]['seq'] == sequence[-1] and
            type(summaries[0]['dirty_blocks']) is int and summaries[0]['dirty_blocks'] == len(indices) and
            type(summaries[0]['program_attempts']) is int and summaries[0]['program_attempts'] ==
                sum(x['operation']=='program' for x in intents) and
            type(summaries[0]['erase_attempts']) is int and summaries[0]['erase_attempts'] ==
                sum(x['operation']=='erase' for x in intents), 'NAND final summary differs')
    require(set(indices) == set(inherited_indices) | {x['row']//64 for x in intents},
            'exported dirty set differs from inherited flags plus actual commits')
    return dict(CP15_audit_coverage=coverage, NAND_audit_complete=True,
                NAND_mutation_intents=len(intents), NAND_commits=len(commits),
                NAND_intent_commit_order_valid=True, exported_blocks=list(indices),
                inherited_dirty_blocks=list(inherited_indices),
                newly_committed_blocks=sorted({x['row']//64 for x in intents}))


def materialize_owned(child, child_before, delta, indices):
    """Only called after process, source, summary and complete audit gates."""
    require(exact(file_read(child_before, MEDIA_BYTES)[0], child_before), 'child changed before materialization')
    require(child_before['bytes'] == MEDIA_BYTES and child_before['stat']['st_nlink'] == 1 and
            child_before['stat']['st_mode'] & 0o222 == 0, 'one readonly independently owned child')
    owner_fd = os.open(child, os.O_RDONLY | os.O_NOFOLLOW)
    validated_owner = False
    try:
        st = os.fstat(owner_fd)
        require((st.st_dev, st.st_ino, st.st_nlink, st.st_size) ==
                (child_before['stat']['st_dev'], child_before['stat']['st_ino'], 1, MEDIA_BYTES),
                'owned child replaced before writable transition')
        validated_owner = True
        os.fchmod(owner_fd, 0o600)
        fd = os.open(child, os.O_RDWR | os.O_NOFOLLOW)
        try:
            st = os.fstat(fd)
            require((st.st_dev, st.st_ino, st.st_nlink, st.st_size) ==
                (child_before['stat']['st_dev'], child_before['stat']['st_ino'], 1, MEDIA_BYTES),
                'owned child inode replaced')
            with Path(delta['path']).open('rb') as source:
                for index, offset in indices.items():
                    source.seek(offset)
                    data = source.read(BLOCK_BYTES)
                    require(len(data) == BLOCK_BYTES, 'delta truncated during materialization')
                    pos = 0
                    while pos < len(data):
                        n = os.pwrite(fd, data[pos:], index*BLOCK_BYTES+pos)
                        require(n > 0, 'short child write')
                        pos += n
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        try:
            if validated_owner:
                os.fchmod(owner_fd, 0o444)
        finally:
            os.close(owner_fd)
    require(exact(file_read(delta, delta['bytes'])[0], delta), 'delta changed during materialization')
    final = pin(child)
    require((final['stat']['st_dev'],final['stat']['st_ino'],final['stat']['st_nlink'],
             final['stat']['st_mode'] & 0o777) ==
            (child_before['stat']['st_dev'],child_before['stat']['st_ino'],1,0o444),
            'owned child name or inode changed after materialization')
    return final


def media_compare(source, child, delta, indices):
    require(source['bytes'] == child['bytes'] == MEDIA_BYTES, 'full media geometry')
    with Path(source['path']).open('rb') as original, Path(child['path']).open('rb') as final, \
            Path(delta['path']).open('rb') as patch:
        for index in range(BLOCKS):
            before = original.read(BLOCK_BYTES)
            require(len(before) == BLOCK_BYTES, 'source media truncated')
            if index in indices:
                patch.seek(indices[index]); expected = patch.read(BLOCK_BYTES)
            else:
                expected = before
            require(len(expected) == BLOCK_BYTES and final.read(BLOCK_BYTES) == expected,
                    'final media differs from source plus exported delta')
        require(not original.read(1) and not final.read(1), 'media EOF')
    for row in (source, child, delta):
        require(exact(file_read(row, row['bytes'])[0], row), 'media proof input changed')
    return dict(full_source_delta_child_bytes_equal=True, bytes_compared=MEDIA_BYTES,
                source=source, child=child, delta=delta)
