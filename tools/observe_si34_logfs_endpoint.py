#!/usr/bin/env python3
"""Read accepted ordinary CM endpoints through their real native/private tables.

No guest execution, media reconstruction, RAW RAM output, or device mutation.
LOGFS directory sizes are live native metadata, not a cold-durability claim.
NAND program/erase completions and PNSC generations are separate quantities.
"""
import argparse
import collections
import hashlib
import io
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
from verify_si2_runtime_state import Snapshot, pin, require, RAW_SHA

BASE = 0x10000000
SERVICE_FIELDS = ('initialized mounted busy fault last_sequence calls reads writes syncs '
                  'lower_calls lower_completed_sectors allocation_calls allocation_failures '
                  'heap_live heap_peak heap_blocks heap_blocks_peak locks_live locks_peak diagnostics').split()
CODE = {
    'mount_lookup_20_entries_40_bytes': (0x1049abe8, 0x1049ac78),
    'device_mount_context_setter': (0x1049607c, 0x104960e4),
    'device_context_getter': (0x10496140, 0x10496224),
    'device_context_setter': (0x10496224, 0x10496308),
    'native_LOGFS_mount': (0x10080320, 0x10080514),
    'native_LOGFS_record_init': (0x1007e270, 0x1007e2c8),
    'native_directory_size_to_dstat': (0x1007e818, 0x1007e8d0),
    'native_LFTL_open': (0x10081344, 0x10081448),
    'native_stdio_FILE_descriptor': (0x10424bf4, 0x10424c28),
}


class Memory:
    """Cache at most 512 KiB, keyed by physical page, not gzip file page."""
    def __init__(self, snapshot):
        self.snapshot = Snapshot(snapshot, dict(nand=4232, arm=204, cpu_events=4))
        self.pages = {}; self.walks = {}

    def physical(self, address, count):
        require(0 < count <= 4096, 'bounded physical read')
        if BASE <= address < address+count <= BASE+0x2000000:
            offset = self.snapshot.ram_offset-BASE
        elif 0xa4000000 <= address < address+count <= 0xa4020000:
            offset = self.snapshot.memory_offset+0x2080000-0xa4000000
        else: raise ValueError('outside retained CM RAM/SRAM')
        result = bytearray()
        while count:
            page = address & ~4095; take = min(count, 4096-(address & 4095))
            if page not in self.pages:
                require(len(self.pages) < 128, 'bounded snapshot cache exceeded')
                self.snapshot.f.seek(offset+page); self.pages[page] = self.snapshot.exact(4096)
            result.extend(self.pages[page][address-page:address-page+take]); address += take; count -= take
        return bytes(result)

    def p32(self, address): return struct.unpack('<I', self.physical(address, 4))[0]

    def pa(self, address, ttbr):
        table = ttbr & ~16383; first = table+4*(address >> 20); d = self.p32(first)
        row = dict(ttbr=table, va_page=address & ~4095, l1_address=first, l1=d)
        if d & 3 == 2: result = (d & 0xfff00000) | (address & 0xfffff)
        else:
            require(d & 3 == 1, 'unknown first-level descriptor')
            second = (d & ~1023)+4*((address >> 12) & 255); q = self.p32(second)
            require(q & 3 in (1, 2), 'unknown second-level descriptor')
            result = ((q & ~65535) | (address & 65535)) if q & 3 == 1 else ((q & ~4095) | (address & 4095))
            row.update(l2_address=second, l2=q)
        row['physical_page'] = result & ~4095; self.walks[(table, address & ~4095)] = row
        return result

    def read(self, address, count, ttbr=0xa4004000):
        require(0 < count <= 4096, 'bounded virtual read'); result = bytearray()
        while count:
            take = min(count, 4096-(address & 4095))
            result.extend(self.physical(self.pa(address, ttbr), take)); address += take; count -= take
        return bytes(result)

    def words(self, address, count, ttbr=0xa4004000):
        return list(struct.unpack('<'+'I'*count, self.read(address, 4*count, ttbr)))


def nand_counts(path):
    pending = None; attempts = collections.Counter(); committed = collections.Counter()
    rows = collections.defaultdict(set); block_sets = collections.defaultdict(set)
    predicted = collections.Counter(); extents = collections.Counter(); summary = coverage = None; records = 0
    for line in path.open():
        event = json.loads(line); records += 1
        if event['kind'] == 'mutation-intent':
            require(pending is None and event['operation'] in ('program', 'erase') and
                    event.get('write_enabled') is True, 'unexpected NAND intent')
            pending = event; attempts[event['operation']] += 1
        elif event['kind'] == 'mutation-committed':
            require(pending is not None and event['seq'] == pending['seq']+1 and
                    event['row'] == pending['row'] and event['pc_raw'] == pending['pc_raw'], 'unmatched NAND completion')
            kind = pending['operation']; require(event['value'] == (0x10 if kind == 'program' else 0xd0), 'NAND command differs')
            require(event['state'] == (0x80 if kind == 'program' else 0x60), 'NAND controller phase differs')
            if kind == 'program':
                require(0 <= pending['column'] < 2112 and pending['bytes'] == 2112-pending['column'] and
                        event['column'] == pending['column'], 'NAND program extent differs')
                extents[(pending['column'],pending['bytes'])] += 1
            else: require(pending['bytes'] == 2112*64 and pending['column'] == 0 and pending['row'] % 64 == 0, 'NAND erase extent differs')
            committed[kind] += 1; rows[kind].add(pending['row']); block_sets[kind].add(pending['block'])
            predicted[kind] += pending['predicted_changed_bytes']; pending = None
        elif event['kind'] == 'summary': summary = event
        elif event['kind'] == 'audit-coverage': coverage = event
    require(pending is None and summary and coverage and coverage['complete'] and not coverage['overflow'], 'incomplete NAND audit')
    require(attempts == committed and summary['program_attempts'] == attempts['program'] and
            summary['erase_attempts'] == attempts['erase'], 'NAND totals disagree')
    return dict(records=records, program_attempts=attempts['program'], block_erase_attempts=attempts['erase'],
                completed_page_programs=committed['program'], completed_block_erases=committed['erase'],
                completed_mutation_events=sum(committed.values()),
                page_program_extents=[dict(column=c,bytes=n,count=k)for (c,n),k in sorted(extents.items())],
                unique_program_rows=len(rows['program']), unique_erased_blocks=len(block_sets['erase']),
                predicted_changed_bytes=dict(predicted), command_counts=summary['commands'],
                interpretation='mutation-committed is one NAND operation completion, not a PNSC journal transaction; predictions are audit-model byte changes, not physical write amplification')


def observe(run_path, runtime_path):
    run = json.loads(run_path.read_text()); runtime = json.loads(runtime_path.read_text())
    admission = None
    if run.get('schema') == 'si34-ordinary-lifecycle-segment/2':
        from si34_ordinary_endpoint_admission import admit_schema2
        admission = admit_schema2(run_path, run)
    require(run['schema'] in ('si34-ordinary-lifecycle-segment/1', 'si34-ordinary-lifecycle-segment/2') and run['accepted'] and run['clean'] and
            run['returncode'] == 0 and run['NAND_audit_complete'], 'accepted ordinary endpoint required')
    snapshot = Path(run['paired_state']['snapshot']['path']); require(pin(snapshot) == run['paired_state']['snapshot'], 'snapshot changed')
    require(run['summary']['ttbr'] == 0xa4004000 and run['summary']['ram_mib'] == 32, 'common native CM endpoint required')
    raw_path = Path(runtime['stock_raw']['path']); raw = raw_path.read_bytes()
    require(pin(raw_path) == runtime['stock_raw'] and runtime['stock_raw']['sha256'] == RAW_SHA, 'original CM24 identity')
    capsule_path = Path(runtime['bound_capsule']['path']); require(pin(capsule_path) == runtime['bound_capsule'], 'capsule pin')
    capsule = json.loads(capsule_path.read_text()); elf_path = Path(capsule['initial_elf']['path'])
    require(pin(elf_path) == capsule['initial_elf'], 'resident ELF pin')
    audit_path = run_path.parent/'nand.jsonl'
    reader = Path(__file__).with_name('verify_si2_runtime_state.py')
    before = [pin(p) for p in (run_path, snapshot, runtime_path, raw_path, capsule_path, elf_path, audit_path, reader)]
    memory = Memory(snapshot); memory.snapshot.f.seek(memory.snapshot.layout['cpu_offset']+72)
    require(struct.unpack('<2I', memory.snapshot.exact(8)) == (run['summary']['control'], run['summary']['ttbr']), 'CPU summary differs')
    require(memory.snapshot.layout['snapshot_pc'] == run['summary']['pc'], 'PC summary differs')
    code = []
    for name, (lo, hi) in CODE.items():
        expected = raw[lo-BASE:hi-BASE]; require(memory.read(lo, hi-lo) == expected, 'original code differs: '+name)
        code.append(dict(name=name, start=lo, bytes=hi-lo, sha256=hashlib.sha256(expected).hexdigest()))
    require(struct.unpack_from('<I', raw, 0x1049ac74-BASE)[0] == 0x114cc7d8 and
            struct.unpack_from('<I', raw, 0x104960dc-BASE)[0] == 0x114cbb58, 'native table literals differ')
    drivers = []
    for index in range(10):
        address = 0x114cc288+136*index; data = memory.read(address, 136); w = struct.unpack('<34I', data)
        if w[2] & 1: drivers.append(dict(address=address, name=data[:8].split(b'\0')[0].decode(),
                                       flags=w[2], mount=w[6], format=w[26]))
    log_driver = [r for r in drivers if r['name'] == 'LOGFS']; require(len(log_driver) == 1, 'one registered LOGFS required')
    log_driver = log_driver[0]; require((log_driver['mount'], log_driver['format']) == (0x10080320, 0x1007e49c), 'LOGFS callbacks differ')
    mounts = []
    for index in range(20):
        address = 0x114cc7d8+40*index; data = memory.read(address, 40); w = struct.unpack('<10I', data)
        if w[3] & 1: mounts.append(dict(address=address, ops=w[0], driver=w[1], descriptor=w[2], flags=w[3],
            references=w[4], letter_index=w[5] & 65535, device_id=w[5] >> 16,
            letter=data[32:34].split(b'\0')[0].decode(), device_name=data[34:40].split(b'\0')[0].decode()))
    log_mount = [r for r in mounts if r['letter_index'] == 11]; require(len(log_mount) == 1, 'L: mount required')
    log_mount = log_mount[0]
    require(log_mount['driver'] == log_driver['address'] and log_mount['ops'] == log_driver['address']+20 and
            log_mount['letter'] == 'L' and log_mount['device_name'] == 'pnlog', 'L: driver/device chain differs')
    def device(index):
        require(0 <= index < 40, 'device index bounds'); address = 0x114cbb58+36*index
        data = memory.read(address, 36); w = struct.unpack('<9I', data)
        require(w[0] & 1, 'device is not registered')
        return dict(id=index, address=address, flags=w[0], mount_context=w[1], context=w[4],
                    descriptor=w[5], name=data[28:36].split(b'\0')[0].decode())
    log_device = device(log_mount['device_id']); require(log_device['descriptor'] == log_mount['descriptor'] and log_device['name'] == 'pnlog', 'pnlog descriptor differs')
    require(memory.words(log_device['descriptor'], 5) == [0x10081344,0x100812f8,0x10080e90,0x10081174,0x100805c8], 'original LFTL operations differ')
    lftl = memory.read(log_device['context'], 36); geometry = struct.unpack_from('<4I', lftl)
    parent = device(struct.unpack_from('<H', lftl, 32)[0])
    require(geometry == (0,16,64,2048) and lftl[16:32].split(b'\0')[0] == b'LOG' and
            parent['name'] == 'pnraw' and parent['context'] == 0x114fb63c, 'LFTL geometry/parent differs')
    require(memory.words(parent['descriptor'], 5) == [0x114f9f60,0x114f9f90,0x114f9fec,0x114fa1ac,0x114fa0dc], 'raw operations differ')
    backing, prepared, created = memory.words(0x114fb63c, 3)
    require(backing and prepared == 1 and created == 0, 'backing not prepared')
    context = log_device['mount_context']; header = memory.words(context, 6)
    require(header[0] == 1 and header[1] & 65535 == log_device['id'] and header[2] == 2048 and
            header[4:] == [16,63], 'LOGFS mounted context differs')
    files = []
    for index in range(64):
        address = context+24+352*index; data = memory.read(address, 352)
        require(struct.unpack_from('<I', data)[0] == index, 'LOGFS slot identity')
        name = data[4:260].split(b'\0')[0]
        if name:
            require(len(name) <= 255, 'bounded LOGFS name')
            files.append(dict(slot=index, address=address, name=name.decode('ascii'),
                              bytes=struct.unpack_from('<I',data,340)[0],
                              time_word=struct.unpack_from('<I',data,332)[0], record_sha256=hashlib.sha256(data).hexdigest()))
    logger_file = memory.words(0x11459494, 1)[0]
    logger = dict(FILE=logger_file, closed=memory.words(0x113d6670,1)[0], events=memory.words(0x1147fa58,1)[0],
                  task_state=memory.read(0x114aeca8,1)[0], cleanup=memory.words(0x114aecf8,1)[0])
    if logger_file: logger.update(fd=memory.words(logger_file+4,1)[0], buffer_pending=memory.words(logger_file+16,1)[0])
    private = runtime['private_ttbr']; elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    sy = {s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    def initial(name):
        sym=sy[name]; section=elf.get_section(sym['st_shndx']); off=sym['st_value']-section['sh_addr']
        return section.data()[off:off+sym['st_size']]
    for name in ('pnr3_write','pnst_write','pnr3_layout'):
        data=initial(name); require(0<len(data)<=4096 and memory.read(sy[name]['st_value'],len(data),private)==data,'resident code/layout differs: '+name)
    layout=memory.words(sy['pnr3_layout']['st_value'],6,private)
    service=dict(zip(SERVICE_FIELDS,memory.words(sy['pnr_stats']['st_value'],20,private)))
    base=sy['pnr_format3']['st_value']+layout[1]; tx=memory.words(base,18,private)
    require(layout[1:4]==[0,64,40], 'transaction ABI differs')
    transaction=dict(state=tx[8],busy=tx[9],generation=tx[10],slot=tx[11],last_lba=tx[12],last_count=tx[13],
                     last_txid=tx[16]+(tx[17]<<32),service_state=memory.words(base+layout[4],1,private)[0],
                     last_core_error=struct.unpack('<i',memory.read(base+layout[5],4,private))[0])
    config=memory.words(sy['pnr_configuration']['st_value'],14,private)
    counts=nand_counts(audit_path); require(counts['completed_mutation_events']==run['commits']==run['mutation_intents'], 'runner NAND counts differ')
    observed_pages=len(memory.pages); walks=list(memory.walks.values()); memory.snapshot.finish()
    require(before==[pin(p['path'])for p in before], 'read-only inputs changed')
    result = dict(schema='si34-ordinary-native-LOGFS-endpoint/1', passed=True, inputs=before,
                snapshot_layout=memory.snapshot.layout, maximum_retained_page_cache_bytes=observed_pages*4096,
                pagewalks=walks, original_code=code, drivers=drivers, mounts=mounts,
                LOGFS_mount=log_mount, LOGFS_device=log_device, raw_parent=parent,
                LFTL_geometry=dict(start_block=0,blocks=16,pages_per_block=64,page_bytes=2048,label='LOG'),
                backing=dict(FILE=backing,prepared=prepared,created=created),LOGFS_context=dict(address=context,header=header),
                directory=files, logger=logger, resident_service=service, PNSC_transaction=transaction,
                resident_configuration=dict(uuid=struct.pack('<4I',*config[6:10]).hex(),protocol=config[10],sectors=config[11]),
                NAND=counts, segment_guest_ns=run['summary']['guest_elapsed_ns'],
                physical_execution=False,guest_execution=False,guest_memory_modified=False,media_read_or_reconstructed=False,
                limits=['Endpoint native directory metadata is not independent media readback or cold durability.',
                        'PNSC last_txid/generation includes the preinstalled disk history; it is not NAND completion count.',
                        'No operation timing can be inferred from NAND sequence numbers; segment time also includes UI waits.',
                        'Other application writes contribute to NAND totals; they are not attributed exclusively to LOGFS.',
                        'created=0 at endpoint alone does not count earlier formatter calls.'],tool=pin(__file__))

    if admission is not None:
        result['endpoint_admission'] = admission.finish()
        result['media_read_or_reconstructed'] = True
        result['media_reconstructed'] = False
        result['media_read_scope'] = 'Current pair full content hash only; no independent filesystem readback.'
    return result


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('run','runtime','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args(); result=observe(args.run,args.runtime)
    with args.output.open('x')as stream:json.dump(result,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(report=pin(args.output),directory=result['directory'],NAND=result['NAND'],PNSC=result['PNSC_transaction'])))
