"""Bounded CX PN0206 evidence readers; no CPU, filesystem service or installation.

The old PN0005 is a source of committed media blocks only. Its CPU/device state
is never converted or handed to the new model. No CM snapshot/VFS parser is used.
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct

from verify_cx64_original_baseline import header, nand_layout, pin, require
from cx64_public_abi import Memory, SERVICES, RAW_SHA

PAGE, PAGES, LOG = 2112, 65536, 6
BLOCK = PAGE << LOG
BLOCKS = PAGES >> LOG
MEDIA_BYTES = PAGE * PAGES
MEDIA_SHA = '9cc1e1064f022a3f81694d17a7485b551a5304b3ae01a7ea09d8a604ac3f94e2'
TAG = (0x44495843, 1, 32, 0x100, 5, 0x4000000, 0, 1)
# Exact archived PN0005 bytes after the NAND overlay, starting with arm_state.
SERIALIZED_CPU_AND_DEVICES = 202396922 - 134227088


def exact(stream, count):
    require(0 <= count <= 0x40a0000, 'unbounded input read')
    data = stream.read(count)
    require(len(data) == count, 'truncated serialized input')
    return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def reconstruct(factory, old_snapshot, destination, expected_blocks):
    """Create one independent media file. Never emit or rewrite a snapshot."""
    destination = Path(destination)
    require(not destination.exists() and not destination.is_symlink(), 'output already exists')
    before = [pin(factory), pin(old_snapshot)]
    changed, hashed = [], hashlib.sha256()
    with gzip.open(old_snapshot, 'rb') as snap, open(factory, 'rb') as base, destination.open('xb') as out:
        header(snap)
        flags = nand_layout(exact(snap, 4232))
        for index in range(BLOCKS):
            old = exact(base, BLOCK)
            data = exact(snap, BLOCK) if flags[index] else old
            out.write(data)
            hashed.update(data)
            if flags[index]:
                changed.append(dict(block=index, sha256=digest(data), different_from_base=data != old))
        require(not base.read(1), 'oversize factory media')
        # Read the whole original member to verify gzip length/CRC. The bytes
        # following the overlay are neither interpreted as new state nor copied.
        tail = 0
        while True:
            chunk = snap.read(65536)
            if not chunk:
                break
            tail += len(chunk)
            require(tail <= SERIALIZED_CPU_AND_DEVICES, 'oversize historical snapshot tail')
        require(tail == SERIALIZED_CPU_AND_DEVICES, 'historical snapshot tail length differs')
        require(changed == expected_blocks and hashed.hexdigest() == MEDIA_SHA,
                'reconstructed endpoint differs from exact observed media')
        out.flush()
        os.fsync(out.fileno())
    destination.chmod(0o444)
    require(before == [pin(factory), pin(old_snapshot)], 'historical sources changed')
    require(destination.stat().st_nlink == 1, 'new media must have one link')
    require(all((Path(p['path']).stat().st_dev, Path(p['path']).stat().st_ino) !=
                (destination.stat().st_dev, destination.stat().st_ino) for p in before), 'media inode alias')
    result = pin(destination)
    require(result['bytes'] == MEDIA_BYTES and result['sha256'] == MEDIA_SHA, 'new media reread differs')
    return dict(schema='cx64-historical-media-reconstruction/1', sources=before,
                modified_blocks=changed, output=result, source_inputs_unchanged=True,
                snapshot_emitted_or_converted=False, CPU_or_device_state_transferred=False)


def delta_records(stream):
    require(exact(stream, 8) == b'PNDELTA1', 'delta magic differs')
    page, pages, log, count = struct.unpack('<4I', exact(stream, 16))
    require((page, pages, log) == (PAGE, PAGES, LOG) and count <= BLOCKS, 'delta geometry differs')
    previous = -1
    for _ in range(count):
        index, = struct.unpack('<I', exact(stream, 4))
        require(previous < index < BLOCKS, 'delta block index duplicate, unordered or outside geometry')
        yield index, exact(stream, BLOCK)
        previous = index
    require(not stream.read(1), 'trailing delta bytes')


def delta_identity(base_path, delta_path):
    """Hash full base+delta without creating a second full-media file."""
    blocks, before, after = [], hashlib.sha256(), hashlib.sha256()
    with open(base_path, 'rb') as base, open(delta_path, 'rb') as delta:
        records = iter(delta_records(delta)); next_record = next(records, None)
        for index in range(BLOCKS):
            old = exact(base, BLOCK); new = old
            if next_record is not None and next_record[0] == index:
                new = next_record[1]
                blocks.append(dict(index=index, sha256=digest(new)))
                next_record = next(records, None)
            before.update(old); after.update(new)
        require(next_record is None and not base.read(1), 'unconsumed media/delta')
    return dict(base_sha256=before.hexdigest(), final_sha256=after.hexdigest(),
                bytes=MEDIA_BYTES, dirty_blocks=blocks)


def apply_validated_delta(owned_media, delta_path, expected):
    """Only after model exit and full validation; update its single owned file.

    The immutable factory+PN0005 sources retain the old media. An interrupted
    host application is not accepted; reconstruction+delta can reproduce it.
    """
    require(pin(owned_media)['sha256'] == expected['base_sha256'], 'owned base changed')
    require(delta_identity(owned_media, delta_path) == expected, 'delta changed before application')
    require(Path(owned_media).stat().st_nlink == 1, 'owned media link count differs')
    Path(owned_media).chmod(0o600)
    try:
        with open(owned_media, 'r+b') as out, open(delta_path, 'rb') as delta:
            for index, data in delta_records(delta):
                out.seek(index * BLOCK); out.write(data)
            out.flush(); os.fsync(out.fileno())
    finally:
        Path(owned_media).chmod(0o444)
    result = pin(owned_media)
    require(result['bytes'] == MEDIA_BYTES and result['sha256'] == expected['final_sha256'],
            'reconstructed final media differs')
    return result


def audit(path, delta):
    pending = None; intents = commits = 0; seq = 0
    single = {}; cp_sites = cp_runs = cp_run_hooks = 0
    allowed = {'audit-start','initialize','nand-command','mutation-intent','mutation-committed',
               'save-changes-attempt','save-changes-blocked','snapshot-suspend','summary',
               'cp15-write-site','cp15-write-run','smc-write-site','cp15-run-coverage',
               'delta-export-complete','audit-coverage'}
    with open(path) as stream:
        for line in stream:
            require(len(line) <= 16384, 'oversize audit record')
            event = json.loads(line); kind = event['kind']
            require(kind in allowed, 'unsupported or incomplete cold audit: '+kind)
            if 'seq' in event:
                require(event['seq'] == seq+1, 'audit sequence gap'); seq += 1
            if kind in ('audit-start','summary','cp15-run-coverage','delta-export-complete','audit-coverage'):
                require(kind not in single, 'duplicate audit finalization'); single[kind] = event
            if kind == 'mutation-intent':
                require(pending is None and event['operation'] in ('program','erase') and
                        event['write_enabled'] is True, 'overlap or disabled mutation')
                require(0 <= event['row'] < PAGES and 0 <= event['column'] < PAGE and
                        event['block'] == event['row'] >> LOG and
                        event['raw_offset'] == event['row']*PAGE+event['column'] and
                        0 < event['bytes'] <= MEDIA_BYTES-event['raw_offset'], 'mutation outside geometry')
                pending = event; intents += 1
            elif kind == 'mutation-committed':
                require(pending is not None and event['row'] == pending['row'] and
                        event['value'] == {'program':0x10,'erase':0xd0}[pending['operation']],
                        'unordered or mismatched NAND commit')
                pending = None; commits += 1
            elif kind == 'cp15-write-site':
                require(event['count'] > 0, 'empty CP15 site'); cp_sites += event['count']
            elif kind == 'cp15-write-run':
                require(event['encoding'] == 'mva-u32-step1024-v1' and event['insn'] == 0xee080f37 and
                        event['stride'] == 1024 and 0 < event['count'] <= 1 << 22 and
                        event['first_value'] % 1024 == 0 and
                        event['last_value'] == event['first_value']+1024*(event['count']-1) <= 0xffffffff and
                        event['observation'] == 'pre-effect-hook', 'invalid CP15 run')
                cp_runs += 1; cp_run_hooks += event['count']
    require(pending is None and intents == commits, 'incomplete NAND mutation')
    require(set(single) == {'audit-start','summary','cp15-run-coverage','delta-export-complete','audit-coverage'},
            'incomplete audit finalization')
    require(single['audit-start']['schema'] == 'cx64-nand-audit/1-mva-runs', 'wrong audit profile')
    coverage = single['audit-coverage']; cp = single['cp15-run-coverage']; summary = single['summary']
    require(coverage['complete'] is True and coverage['overflow'] is False and
            coverage['maximum_sites_per_map'] == 65536, 'incomplete audit coverage')
    require(cp['pending_hooks'] == 0 and cp['run_records'] == cp_runs and
            cp['compressed_hooks'] == cp_run_hooks and cp['observed_hooks'] == cp_run_hooks+cp_sites,
            'CP15 coverage accounting differs')
    require(summary['program_attempts']+summary['erase_attempts'] == intents and
            summary['dirty_blocks'] == single['delta-export-complete']['dirty_blocks'] == len(delta['dirty_blocks']) and
            single['delta-export-complete']['raw_block_bytes'] == BLOCK, 'delta/audit accounting differs')
    return dict(complete=True, intents=intents, commits=commits, ordered=True,
                CP15_complete=True, CP15_pre_effect_hooks=cp['observed_hooks'], finalization=single)


def snapshot(path, media_path, boot1_path, summary, delta):
    before = pin(path)
    with gzip.open(path, 'rb') as stream:
        head = exact(stream, 1032)
        require(struct.unpack_from('<II', head) == (0xcafebee0, 0x504e0206), 'not independent PN0206')
        for chunk, expected in ((head[8:520],str(boot1_path)),(head[520:1032],str(media_path))):
            require(b'\0' in chunk and chunk.split(b'\0',1)[0].decode() == expected, 'snapshot input path differs')
        require(struct.unpack('<8I', exact(stream, 32)) == TAG, 'CX identity tag differs')
        nand = exact(stream, 4232); flags = nand_layout(nand)
        ext = struct.unpack('<4I', exact(stream, 16))
        require(ext[:2] == (0x31434e50,1) and 0 <= ext[2] <= 3 and ext[3] == 0, 'unknown controller state')
        controller = dict(known=True, remaining_address_bytes=ext[2], row=struct.unpack_from('<I',nand,2100)[0],
            column=struct.unpack_from('<I',nand,2104)[0], address_state=nand[2108],
            buffer_position=struct.unpack_from('<i',nand,4224)[0], state=struct.unpack_from('<i',nand,4228)[0],
            raw_page_bytes=PAGE, page_count=PAGES)
        require(controller == summary['cx_nand_controller'], 'controller snapshot/summary mismatch')
        blocks = [dict(index=i,sha256=digest(exact(stream,BLOCK))) for i in range(BLOCKS) if flags[i]]
        require(blocks == delta['dirty_blocks'], 'snapshot/delta dirty block bytes differ')
        cpu_start = stream.tell(); cpu = exact(stream,204); events = struct.unpack('<I',exact(stream,4))[0]
        require(list(struct.unpack_from('<16I',cpu)) == summary['registers'] and
                struct.unpack_from('<I',cpu,60)[0] == summary['pc'], 'snapshot CPU/summary mismatch')
        control, ttbr = struct.unpack_from('<II',cpu,72)
        require((control,ttbr) == (summary['control'],summary['ttbr']), 'snapshot CP15 mismatch')
        require(struct.unpack('<I',exact(stream,4))[0] == 64 << 20, 'snapshot RAM size differs')
        memory = Memory(exact(stream,0x40a0000),control,ttbr)
        expected_end = cpu_start + SERIALIZED_CPU_AND_DEVICES
        while stream.read(65536):
            require(stream.tell() <= expected_end, 'oversize serialized device state')
        require(stream.tell() == expected_end, 'incomplete serialized device state')
    require(pin(path) == before, 'snapshot changed during observation')
    return memory, dict(snapshot=before, complete_gzip_and_length=True, controller=controller,
        dirty_blocks_match=True, cpu_events=events, decompressed_bytes=expected_end,
        actual_emulator_resume_tested=False)


def stock_code(memory, raw_path):
    raw = Path(raw_path).read_bytes()
    require(len(raw) == 11163876 and digest(raw) == RAW_SHA, 'original CX raw differs')
    require(memory.virtual(0x10000020,4) == struct.pack('<I',0x102f0a10), 'CX stock signature differs')
    ranges = []
    for number, name, address, _ in SERVICES:
        data = memory.virtual(address,64)
        require(data == raw[address-0x10000000:address-0x10000000+64], 'CX service code differs: '+name)
        ranges.append(dict(number=number,name=name,address=address,bytes=64,sha256=digest(data)))
    return dict(original_signature_equal=True, original_service_entries=ranges,
                full_functions_or_VFS_qualified=False, r914_dispatch_qualified=False)


def clean_summary(s):
    require((s['model'],s['product'],s['ram_mib'],s['sram_bytes']) == ('cx',0x100,64,0x20000), 'wrong model tuple')
    require(s['cx_profile'] == dict(name='cx31-noncas-features05-r1',format=0x504e0206,
        cold_boot=True,legacy_snapshot_executed=False,hardware_qualified=False), 'wrong cold profile')
    require(s['stop_reason'] == 'guest-time-limit' and 0 < s['instructions'] <= 12000000000 and
            60000000000 <= s['guest_elapsed_ns'] <= 60010000000, 'cold bound/stop differs')
    require(s['unsupported_accesses'] == 0 and s['halted_exception'] == -1 and
            not any(s['fault_state'].values()) and s['machine_resets'] == 0, 'fault/unsupported/reset')
    require(not s['timed_key_events'] and not s['timed_touch_events'] and not s['usb_actions'] and
            s['usb_actions_started'] is False and not s['pc_watches'], 'unexpected guest input')
    require(s['clock_phase']['continuity_known'] is True and
            s['cx_nand_controller']['known'] is True, 'unknown controller/phase')


def trace(path):
    configs = []; forbidden = []
    with open(path) as stream:
        for line in stream:
            require(len(line) <= 32768, 'oversize trace record')
            event = json.loads(line)
            if event['kind'] == 'configuration': configs.append(event)
            if event['kind'] in ('bad-access','unsupported-cx-machine-reset','exception-fault'):
                forbidden.append(event)
    require(len(configs) == 1 and not forbidden, 'trace configuration or forbidden event')
    c = configs[0]
    require((c['model'],c['product'],c['features'],c['asic_user_flags'],c['ram_mib'],c['entry']) ==
            ('cx',0x100,5,0,64,0) and c['initial_state'] == 'synthetic-reset' and
            c['bootrom_supplied'] is True and c['nand_supplied'] is True and c['nand_bytes'] == MEDIA_BYTES,
            'not the fixed fresh Boot1 configuration')
    return dict(configuration=c, forbidden_events=0, all_MMIO_complete_claimed=False)
