"""Read-only PN0106 pairing and output checks for the exact 119a model.

Layout follows the pinned original sources, not a new snapshot format. The
unparsed peripheral tail is consumed and hashed through strict gzip EOF; its
length must match the actual same-model parent. No RAM is written to disk.
"""
import hashlib
import json
from pathlib import Path, PurePosixPath
import struct
import zlib

from host_evidence_resolver import exact, file_read, identity, parse_json, require
import host_new_ui_outputs as outputs

MIB = 1024*1024
MODEL_SHA = '119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a'
SOURCE_CONTRACT = {
 'core-usb-pmu-pl022-v2/cpu.h': (3381,'598ced3d9bf874fa66082d2acce1d98ec01ceaef1d8a396ce7988a3ad025cb14'),
 'core-usb-pmu-pl022-v2/cpu.cpp': (11909,'837ac6f0dbf748d68e2b65e7537bd668fff41600f33d5f91f317147fa8871e90'),
 'core-usb-pmu-pl022-v2/emu.h': (3766,'21ecb81d5475488135891f4b1baa405cf152119c7a54be8bc65f05cbf827d857'),
 'core-usb-pmu-pl022-v2/emu.cpp': (15098,'62c6ce431c9f7cefe6157de6de5bb883ed6ef1bd566ba5f4708b9d92b98ca600'),
 'core-usb-pmu-pl022-v2/flash.cpp': (56980,'cd7139eff2c7e522d0f5a9ae5691601e2caaf0b81ff5fd49b40bb5c732b9bdaf'),
 'core-usb-pmu-pl022-v2/flash.h': (3966,'2be9cf9bbee3f11ac9400f3bb02bc949253a57bf2bcacf40ec0746500c879374'),
 'core-usb-pmu-pl022-v2/mem.c': (20302,'a5e6ed6ccc1e74f67e8616061db846ae27b5fc1fc4c15c0d576b590ea60d7e3a'),
 'core-usb-pmu-pl022-v2/mem.h': (2700,'a84194fdb7861cfb5e2032e5edd1f837bb52b5eb65bca4ff11917a255bf775b7'),
 'core-usb-pmu-pl022-v2/cm_identity_profile.h': (1645,'bf6a659f3aec988b865ded7000b8cb687e975c074e54f0c8b5d8bcae9f7bb024'),
 'headless-usb-pmu-pl022-v2/main.cpp': (79872,'deb4680b55cd2d360b125c2fef6a64b7ed60a7c2482a25c92cc1de98fd4a863b'),
}
READER_SHA = 'd1bed7fe22d278c3454ed745a177b9410c2dbf35bf3c1e618f97605ca524f723'
BLOCK_BYTES = 135168
RAM_BYTES = 32*MIB
MEMORY_BYTES = 65*MIB
MAX_TAIL = 7*MIB  # 65MiB memory plus this is stricter than the old 40MiB remainder.
MAX_INFLATED = 220*MIB
IDENTITY_TAG = bytes.fromhex('504e49440100000020000000020000000101001002000000c41c008c00000000')
FRAME_HEADER = b'P6\n320 240\n255\n'


def actual_role(request, original):
    rows = [x for x in request['read_set']['inputs'] if exact(identity(x['original']), identity(original))]
    require(len(rows) == 1, 'exact role absent from full preparation read set')
    row = rows[0]['actual']
    require(exact(file_read(row, row['bytes'])[0], row), 'prepared role changed')
    return row


def validate_sources(request):
    require(request['bindings']['model']['actual']['sha256'] == MODEL_SHA and
            request['host_profile']['snapshot']['files']['model']['sha256'] == MODEL_SHA,
            'paired reader only supports exact 119a')
    transition = request.get('historical_parent_observation',request['parent_observation'])['original_model_check']
    comp_pin = actual_role(request, transition['historical_reports']['comparison'])
    comp = parse_json(file_read(comp_pin, MIB, True)[1])
    require({x['path'] for x in comp['changed']} ==
            {'core-usb-pmu-pl022-v2/nand_audit.inc', 'core-usb-pmu-pl022-v2/mva_runs.inc'},
            'unreviewed model source transition')
    result = []
    for relative, (size, sha) in SOURCE_CONTRACT.items():
        original = dict(path=str(PurePosixPath(comp['new_build'])/relative), bytes=size, sha256=sha)
        result.append(actual_role(request, original))
    reader = [x for x in request['implementation_sources'] if
              x['path'].endswith('/tools/si34_launcher_handoff/read_stock_vfs.py')]
    require(len(reader) == 1 and reader[0]['bytes'] == 10620 and reader[0]['sha256'] == READER_SHA,
            'original PN0106 layout reader not bound')
    file_read(reader[0], MIB)
    return result+[reader[0]]


class StrictGzip:
    """One gzip member, CRC/ISIZE checked, no appended padding or second member."""
    def __init__(self, stream, limit=MAX_INFLATED):
        self.stream, self.limit = stream, limit
        self.codec = zlib.decompressobj(16+zlib.MAX_WBITS)
        self.buffer = bytearray()
        self.total = 0
        self.eof = False
        self.digest = hashlib.sha256()
        self.pending = b''

    def _fill(self):
        if self.eof:
            return
        compressed = self.pending or self.stream.read(65536)
        require(compressed, 'truncated gzip stream')
        block = self.codec.decompress(compressed, 65536)
        self.total += len(block)
        require(self.total <= self.limit, 'snapshot expansion limit')
        self.digest.update(block); self.buffer.extend(block)
        require(not self.codec.unused_data, 'gzip trailing bytes or second member')
        self.pending = self.codec.unconsumed_tail
        if self.codec.eof:
            require(not self.pending and self.stream.read(1) == b'', 'compressed EOF differs')
            self.eof = True

    def read(self, count):
        while len(self.buffer) < count and not self.eof:
            self._fill()
        value = bytes(self.buffer[:count]); del self.buffer[:count]
        return value

    def take(self, count):
        result = self.read(count)
        require(len(result) == count, 'short PN0106 snapshot')
        return result

    def hash_bytes(self, count):
        h = hashlib.sha256()
        while count:
            take = min(count, 65536); h.update(self.take(take)); count -= take
        return h.hexdigest()


def u32(value):
    return type(value) is int and 0 <= value < 2**32


def cpu_fields(cpu, summary):
    require(len(cpu) == 208, 'packed 204-byte ARM state plus cpu_events')
    regs = list(struct.unpack_from('<16I', cpu))
    low, = struct.unpack_from('<I', cpu, 64)
    flags = cpu[68:72]
    require(low < 2**28 and set(flags) <= {0,1}, 'CPSR low28 and boolean flags')
    cpsr = low | sum(value << bit for value,bit in zip(flags,(31,30,29,28)))
    control,ttbr = struct.unpack_from('<2I', cpu, 72)
    fault = dict(address=struct.unpack_from('<I',cpu,88)[0], data_status=cpu[84], instruction_status=cpu[85])
    require(type(summary['registers']) is list and len(summary['registers']) == 16 and
            all(u32(x) for x in summary['registers']) and exact(regs, summary['registers']),
            'all 16 CPU registers must match summary')
    require(all(u32(summary[k]) for k in ('pc','cpsr','control','ttbr')) and
            (regs[15],cpsr,control,ttbr) == (summary['pc'],summary['cpsr'],summary['control'],summary['ttbr']),
            'CPU PC/CPSR/CP15 differs from actual summary')
    require(exact(fault, summary['fault_state']), 'CPU fault fields differ from summary')
    events, = struct.unpack_from('<I',cpu,204)
    if 'interrupt_state' in summary:
        require(type(summary['interrupt_state']['cpu_events']) is int and
                events == summary['interrupt_state']['cpu_events'], 'CPU events differ')
    return dict(registers=regs, cpsr=cpsr, control=control, ttbr=ttbr, fault_state=fault,
                cpu_events=events, cpu_state_sha256=hashlib.sha256(cpu[:204]).hexdigest())


def controller(nand):
    require(len(nand) == 4232, 'exact nand_state size')
    # chips[large] is {0xec,0xa1,0x840,6,0x10000} in the pinned flash.cpp.
    require((nand[0],nand[1],struct.unpack_from('<H',nand,2)[0],nand[4],
             struct.unpack_from('<I',nand,8)[0]) == (0xec,0xa1,2112,6,65536),
            'exact large CM NAND chip and geometry')
    row,col = struct.unpack_from('<2I',nand,2100)
    pos,state = struct.unpack_from('<2i',nand,4224)
    require(row < 65536 and col <= 2112 and 0 <= pos <= 2112 and
            (state != 0x80 or col+pos <= 2112), 'controller state cannot be resumed by original model')
    require(nand[48] in (0,1), 'boolean NAND writable state')
    return dict(row=row, column=col, buffer_position=pos, state=state, writable=bool(nand[48]))


def inspect(snapshot, summary, paths, overlay_reader, expected_tail=None):
    row = outputs.pin(snapshot, 64*MIB)
    with Path(snapshot).open('rb') as raw:
        stream = StrictGzip(raw)
        header = stream.take(1064)
        require(struct.unpack_from('<II',header) == (0xcafebee0,0x504e0106), 'PN0106 magic/version')
        require(header[1032:] == IDENTITY_TAG, 'original CM identity tag')
        for role, data in (('boot1',header[8:520]), ('NAND',header[520:1032])):
            require(b'\0' in data, 'serialized path missing terminator')
            value, padding = data.split(b'\0',1)
            require(not any(padding) and value.decode('utf-8') == paths[role], 'serialized path binding')
        nand = stream.take(4232)
        nand_fields = controller(nand)
        flags = nand[49:49+2048]
        require(set(flags) <= {0,1} and not any(flags[1024:]), 'NAND dirty flags')
        indices = [i for i,v in enumerate(flags[:1024]) if v]
        extension = list(struct.unpack('<4I',stream.take(16)))
        # The real flash_resume source rejects >3. The historical VFS reader's
        # wider <=5 check is not used to widen this new runtime gate.
        require(extension[:2] == [0x31434e50,1] and extension[2] <= 3 and extension[3] == 0,
                'exact NAND controller extension')
        overlays = []
        for index in indices:
            data = stream.take(BLOCK_BYTES)
            require(data == overlay_reader(index), 'SNP overlay differs from paired media/delta')
            overlays.append(dict(index=index,sha256=hashlib.sha256(data).hexdigest()))
        cpu = cpu_fields(stream.take(208), summary)
        require(struct.unpack('<I',stream.take(4))[0] == RAM_BYTES, 'CM 32MiB RAM size')
        boot_sha = stream.hash_bytes(0x80000)
        ram_sha = stream.hash_bytes(RAM_BYTES)
        remaining_memory_sha = stream.hash_bytes(MEMORY_BYTES-0x80000-RAM_BYTES)
        tail_bytes = 0; tail_hash = hashlib.sha256()
        while block := stream.read(65536):
            tail_bytes += len(block); require(tail_bytes < MAX_TAIL, 'bounded peripheral tail')
            tail_hash.update(block)
        require(stream.eof and stream.codec.eof, 'strict gzip EOF')
        require(expected_tail is None or tail_bytes == expected_tail, 'same-model peripheral tail length changed')
        inflated_bytes, inflated_sha = stream.total, stream.digest.hexdigest()
    require(exact(file_read(row, row['bytes'])[0], row), 'snapshot changed while verified')
    return dict(snapshot=row, dirty_indices=indices, overlays=overlays, NAND_extension=extension,
        NAND_controller=nand_fields, complete_memory_record_bytes=MEMORY_BYTES,
        remaining_memory_sha256=remaining_memory_sha,
        CPU=cpu, boot1_region_sha256=boot_sha, RAM_bytes=RAM_BYTES, RAM_sha256=ram_sha,
        tail_bytes=tail_bytes, tail_sha256=tail_hash.hexdigest(), tail_semantics_decoded=False,
        decompressed_bytes=inflated_bytes, decompressed_sha256=inflated_sha,
        gzip_single_member_CRC_ISIZE_and_EOF_verified=True,
        full_overlay_bytes_compared=True, RAM_materialized_to_disk=False)


def inspect_parent(request):
    parent_pin = request.get('parent_result_actual') or actual_role(request, request['original_parent'])
    parent = parse_json(file_read(parent_pin, 2*MIB, True)[1])
    media = request['bindings']['NAND']['actual']
    with Path(media['path']).open('rb') as original:
        def block(index):
            original.seek(index*BLOCK_BYTES); return original.read(BLOCK_BYTES)
        record = inspect(request['bindings']['snapshot']['actual']['path'], parent['summary'],
            request['snapshot_host_binding']['serialized_paths'], block)
    require(exact(file_read(media,media['bytes'])[0], media), 'parent media changed')
    return record


def inspect_final(path, summary, request, delta, indices, parent):
    with Path(delta['path']).open('rb') as patch:
        def block(index):
            require(index in indices, 'snapshot dirty block absent from delta')
            patch.seek(indices[index]); return patch.read(BLOCK_BYTES)
        record = inspect(path, summary,
            dict(boot1=request['bindings']['boot1']['actual']['path'], NAND=request['future']['child']),
            block, expected_tail=parent['tail_bytes'])
    require(record['dirty_indices'] == list(indices), 'all exported blocks must be in snapshot')
    require(exact(file_read(delta,delta['bytes'])[0], delta), 'delta changed during SNP proof')
    return record


def compare_materialized(pair, child):
    with Path(child['path']).open('rb') as stream:
        for block in pair['overlays']:
            stream.seek(block['index']*BLOCK_BYTES)
            data = stream.read(BLOCK_BYTES)
            require(len(data) == BLOCK_BYTES and hashlib.sha256(data).hexdigest() == block['sha256'],
                    'materialized child disagrees with exact SNP overlay')
    require(exact(file_read(child,child['bytes'])[0], child) and
            exact(file_read(pair['snapshot'],pair['snapshot']['bytes'])[0],pair['snapshot']), 'pair changed')


def frame(path):
    row = outputs.pin(path, len(FRAME_HEADER)+320*240*3)
    _, data = file_read(row,row['bytes'],True)
    require(data[:len(FRAME_HEADER)] == FRAME_HEADER and len(data) == len(FRAME_HEADER)+320*240*3,
            'exact P6 320x240 RGB frame and EOF')
    return row


def validate_outputs(segment, summary, request):
    trace_pin, trace = outputs.read_audit(segment/'trace.jsonl', allow_empty=True)
    forbidden = {'scheduler-phase-real-reset','observed-sample','tail-instruction','instruction',
                 'key-event','touch-event'}
    require(not any(x['kind'] in forbidden or 'unsupported' in x['kind'] for x in trace),
            'unexpected reset/probe/unsupported trace')
    cpu_errors = [x for x in trace if x['kind'] == 'cpu-exception' and x.get('vector') in (0,1,3,4)]
    require(not cpu_errors, 'exception trace contradicts clean summary')
    applied = [x for x in trace if x['kind'] == 'observed-frame']
    times = request['expanded_inputs']['frames_us']
    require(len(applied) == len(times), 'missing/extra frame trace records')
    rows = [frame(segment/'final.ppm')]
    for i, us in enumerate(times):
        event = applied[i]
        require(type(event['index']) is int and event['index'] == i and
                type(event['requested_ns']) is int and event['requested_ns'] == us*1000 and
                type(event['applied_ns']) is int and us*1000 <= event['applied_ns'] <= summary['guest_elapsed_ns'] and
                type(event['step']) is int and 0 <= event['step'] <= summary['instructions'],
                'frame trace request binding')
        stem = segment/('frame-%03d'%i)
        rows.append(frame(stem.with_suffix('.ppm')))
        jp, rec = outputs.json_file(stem.with_suffix('.json'))
        require(all(type(rec[k]) is int for k in ('requested_ns','applied_ns','instructions',
                    'unsupported_accesses','halted_exception','machine_resets','scheduler_resets','guest_elapsed_ns')),
                'frame integer fields')
        require(rec['schema'] == 'phoeNirvana-continuous-observation-v1' and rec['checkpoint'] is False and
                rec['requested_ns'] == event['requested_ns'] and rec['applied_ns'] == event['applied_ns'] and
                rec['instructions'] == event['step'] and rec['unsupported_accesses'] == 0 and
                rec['halted_exception'] == -1 and rec['machine_resets'] == rec['scheduler_resets'] == 0,
                'frame metadata/trace disagreement')
        require(rec['guest_elapsed_ns'] == event['applied_ns'] and all(type(rec['fault_state'][k]) is int and
                rec['fault_state'][k] == 0 for k in ('address','data_status','instruction_status')),
                'frame fault/time disagreement')
        rows.append(jp)
    expected = {Path(x['path']).name for x in rows}
    require({x.name for x in segment.glob('*.ppm')} == {x for x in expected if x.endswith('.ppm')} and
            {x.name for x in segment.glob('frame-*.json')} == {x for x in expected if x.endswith('.json')},
            'unexpected frame artifacts')
    require(not any(x.name.endswith('.part') for x in segment.iterdir()), 'partial model output')
    delivered_inputs(summary, trace, request['expanded_inputs'])
    return dict(trace=trace_pin, trace_records=len(trace), frame_artifacts=rows,
                EOF_verified=True, requested_UI_events_delivered=True, visual_outcome_reviewed=False)


def delivered_inputs(summary, trace, expanded):
    for kind, planned, summary_key in (('key',expanded['keys'],'timed_key_events'),
                                        ('touch',expanded['touch'],'timed_touch_events')):
        events = [x for x in trace if x['kind'] == 'guest-time-'+kind+'-event']
        recorded = summary[summary_key]
        require(type(recorded) is list and len(events) == len(recorded) == len(planned),
                'requested UI input count differs')
        for args, row, event in zip(planned, recorded, events):
            if kind == 'key':
                us,r,c,pressed = args
                want = dict(requested_ns=us*1000,row=r,col=c,pressed=bool(pressed))
            else:
                us,x,y,contact,down = args
                # The original parser uses strtof then prints %.9g.
                f32 = lambda n:json.loads(format(struct.unpack('<f',struct.pack('<f',n))[0], '.9g'))
                want = dict(requested_ns=us*1000,x=f32(x),y=f32(y),contact=bool(contact),down=bool(down))
            require(exact(row,dict(want,applied=True)) and
                    exact({k:event[k] for k in want},want) and
                    type(event['applied_ns']) is int and want['requested_ns'] <= event['applied_ns'] <= summary['guest_elapsed_ns'] and
                    type(event['step']) is int and 0 <= event['step'] <= summary['instructions'],
                    'actual requested UI delivery differs')
