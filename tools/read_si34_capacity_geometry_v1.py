#!/usr/bin/env python3
"""Read one original fixed-capacity PN0306 pair; qualify NAND for cold Boot1 only.

The original v4/v5 gates and results are not changed or translated. The exact
serialized size comes from the suspend routines of the pinned fc837b93 model:
68,175,274 fixed bytes + 135,168 bytes per cumulative dirty NAND block (0..1024).
65 MiB is its fixed model memory record, not the guest's 32 MiB SDRAM size.

This observer never starts a model, returns CPU/RAM for execution, or grants
snapshot continuation. An accepted NAND remains subject to a separate ordinary
cold-Boot1 execution plan and that runner's own resource and identity checks.
"""
import argparse
import hashlib
import importlib
import json
from pathlib import Path
import struct
import zlib

SCHEMA = 'si34-pn0306-capacity-geometry-read/1'
MODEL_SHA = 'fc837b93de6950b0881916eb8af7589fac0f08c0acbc45de319462651962d5d2'
BOOT_SHA = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
IDENTITY = (0x44494e50, 1, 32, 2, 0x10000101, 2, 0x8c001cc4, 0)
BLOCK, BLOCKS = 2112 * 64, 1024
NAND_BYTES = BLOCK * BLOCKS
RAM_BYTES, SRAM_BYTES, MEMORY_BYTES = 32 << 20, 0x20000, 65 << 20
PROTECTED_BYTES = BLOCK * 32
PROTECTED_SHA = 'e649a1b4b66cac3d1302bb5bb72b5c74e11949ff691be32565ef774d78eba8b0'
CHUNK = 65536
TAIL = (
    ('misc_suspend', 4515), ('keypad_suspend', 124), ('usb_suspend', 40),
    ('lcd_suspend', 1588), ('des_suspend', 420), ('sha256_suspend', 96),
    ('serial_suspend', 6), ('interrupt_suspend', 160), ('serial_cx_suspend', 12),
    ('cx2_suspend', 309), ('usb_cx2_suspend', 4376), ('sched_suspend', 152),
    ('pn_usbmode_suspend', 32), ('pn_pl022_suspend', 256),
    ('pn_pwm_suspend', 32), ('pn_phase_suspend', 64),
    ('pn_cm_dma_suspend', 80), ('pn_cm_sleep_suspend', 48),
)
FIXED_BYTES = 1064 + 4248 + 208 + 4 + MEMORY_BYTES + sum(n for _, n in TAIL)
MAX_SERIALIZED_BYTES = FIXED_BYTES + NAND_BYTES
MISC = ('memctl_cx', 'gpio', 'timer', 'fastboot', 'watchdog', 'rtc', 'pmu',
        'timer_cx', 'hdq1w', 'led', 'adc')
MISC_SIZES = (12, 48, 102, 4096, 12, 8, 24, 72, 1, 20, 120)
# Separate pins: no historical SOURCE_HASHES table is edited. Imports below
# happen only after these original files have been checked, and only for gates.
ORIGINAL_SOURCES = {
    'read_si34_power_endpoint.py': 'f077bd6eaa2626d90807a9d809d6e326d1278eb0afc1e40ff90eb7734252ad0f',
    'read_si34_power_endpoint_v3.py': 'eb554c643bb45513b6ab69a0001ce418ec64e74b30603a74b84246ca0330407b',
    'read_si34_power_endpoint_v4.py': '855741088f3fcf7d7bc9c9563a762d149c8896d07b9b004d2e521392f6ee7b99',
    'read_si34_power_endpoint_v5.py': '6e53f2c60ce63df176122947e65180a77726ec6bbc9742ef59b020a113671193',
    'review_si34_cm_power_functional.py': '7161caf4d1c90c937cfb9e80100ed3563b95ec5ad2e947390fb81013a4d2b71d',
    'si34_lifecycle_stock.py': '1a807c7929c2e25e08827e5338bb1644786d84e69b9ee8527adcd8c7d7001bf8',
    'si34_compact_ordinary_media.py': '7f35a691dd47ab1e7753d8d76265cc3f49c3f1915361a1f9c6b3ea0b763ec17a',
    'si34_fixed_seed_usb.py': '62d78b1b9c139a2d6b7d3259abc48572d34a14d1cbfa9ebe89757109a803454c',
    'si34_fixed_product_usb.py': '1c2e98759b360e223d9977f45959d9d6bb0ee722edebba5c1b4dc36233ff40c8',
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pin(path):
    p = Path(path)
    require(p.is_file() and not p.is_symlink(), 'regular original file required: ' + str(p))
    h = hashlib.sha256()
    with p.open('rb') as f:
        for data in iter(lambda: f.read(CHUNK), b''):
            h.update(data)
    return dict(path=str(p.resolve()), bytes=p.stat().st_size, sha256=h.hexdigest())


def checked(row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'} and
            type(row['bytes']) is int and row['bytes'] >= 0, 'exact original pin required')
    require(pin(row['path']) == row, 'original input changed: ' + row['path'])
    return Path(row['path'])


def exact(stream, count):
    require(0 <= count <= BLOCK, 'bounded read required')
    data = stream.read(count)
    require(len(data) == count, 'truncated original record')
    return data


class SingleGzip:
    """One gzip member, bounded output chunks, exact EOF and trailer checking."""
    def __init__(self, stream, maximum=MAX_SERIALIZED_BYTES):
        self.stream, self.maximum = stream, maximum
        self.position, self.produced = 0, 0
        self.sha256 = hashlib.sha256()
        self.buffer = bytearray()
        self.complete = False
        self.chunks = self._chunks()

    def _chunks(self):
        codec, pending = zlib.decompressobj(31), b''
        while not codec.eof:
            data = pending or self.stream.read(CHUNK)
            require(data, 'truncated gzip member or trailer')
            try:
                output = codec.decompress(data, CHUNK)
            except zlib.error as error:
                raise ValueError('invalid gzip stream, CRC or ISIZE') from error
            pending = codec.unconsumed_tail
            self.produced += len(output)
            require(self.produced <= self.maximum, 'gzip output exceeds exact geometry length')
            if codec.eof:
                require(not codec.unused_data and not self.stream.read(1),
                        'second gzip member or trailing compressed bytes')
            if output:
                yield output
        self.complete = True

    def read(self, count):
        require(0 <= count <= BLOCK, 'bounded decompression read required')
        while len(self.buffer) < count:
            data = next(self.chunks, None)
            if data is None:
                break
            self.buffer.extend(data)
        data = bytes(self.buffer[:count])
        del self.buffer[:count]
        self.position += len(data)
        self.sha256.update(data)
        return data

    def finish(self, expected):
        require(self.position == expected and not self.buffer,
                'serialized size differs from exact geometry')
        require(next(self.chunks, None) is None and self.complete,
                'extra decompressed bytes or incomplete gzip trailer')
        require(self.produced == expected, 'decompressed length differs')


def dirty_indices(controller):
    require(len(controller) == 4232 and
            struct.unpack_from('<BBHB3xI', controller) == (0xec, 0xa1, 2112, 6, 65536),
            'exact CM NAND geometry required')
    flags = controller[49:2097]
    require(set(flags) <= {0, 1} and not any(flags[BLOCKS:]), 'invalid NAND dirty directory')
    return [i for i, value in enumerate(flags[:BLOCKS]) if value]


def serialized_length(count):
    require(type(count) is int and 0 <= count <= BLOCKS, 'dirty count outside physical NAND')
    return FIXED_BYTES + count * BLOCK


def delta_blocks(stream):
    require(exact(stream, 8) == b'PNDELTA1', 'original delta signature required')
    page, pages, shift, count = struct.unpack('<4I', exact(stream, 16))
    require((page, pages, shift) == (2112, 65536, 6) and count <= BLOCKS,
            'original delta geometry differs')
    previous = -1
    for _ in range(count):
        index = struct.unpack('<I', exact(stream, 4))[0]
        require(previous < index < BLOCKS, 'delta indices must be unique, ascending and in range')
        previous = index
        yield index, exact(stream, BLOCK)
    require(not stream.read(1), 'trailing delta bytes')


def compare_media(before, after, overlay):
    """Compare all 1024 blocks, including those absent from the dirty directory."""
    iterator = iter(overlay)
    current = next(iterator, None)
    source_hash, output_hash, protected_hash = (hashlib.sha256() for _ in range(3))
    indices = []
    for index in range(BLOCKS):
        source, actual = exact(before, BLOCK), exact(after, BLOCK)
        source_hash.update(source)
        expected = source
        if current is not None and current[0] == index:
            require(len(current[1]) == BLOCK, 'complete overlay block required')
            expected = current[1]
            indices.append(index)
            current = next(iterator, None)
        require(actual == expected, 'source + delta differs from complete NAND at block ' + str(index))
        output_hash.update(actual)
        if index < 32:
            require(actual == source, 'protected NAND prefix changed')
            protected_hash.update(actual)
    require(current is None and not before.read(1) and not after.read(1),
            'NAND or overlay exceeds exact physical geometry')
    return dict(source_sha256=source_hash.hexdigest(), media_sha256=output_hash.hexdigest(),
                protected_sha256=protected_hash.hexdigest(), dirty_blocks=indices)


def cpu_state(data, summary):
    require(len(data) == 208, 'complete CPU and event record required')
    registers = list(struct.unpack_from('<16I', data))
    low, flags = struct.unpack_from('<I', data, 64)[0], data[68:72]
    require(low < 1 << 28 and set(flags) <= {0, 1}, 'invalid CPSR fields')
    cpsr = low | sum(value << bit for value, bit in zip(flags, (31, 30, 29, 28)))
    control, ttbr = struct.unpack_from('<2I', data, 72)
    fault = dict(address=struct.unpack_from('<I', data, 88)[0],
                 data_status=data[84], instruction_status=data[85])
    events = struct.unpack_from('<I', data, 204)[0]
    require(registers == summary['registers'] and registers[15] == summary['pc'] and
            cpsr == summary['cpsr'] and (control, ttbr) == (summary['control'], summary['ttbr']) and
            fault == summary['fault_state'], 'CPU/CP15/fault metadata differs')
    irq = summary.get('interrupt_state', {})
    require(('cpu_events' not in irq or events == irq['cpu_events']) and
            ('cpu_pending' not in irq or data[200] == irq['cpu_pending']),
            'CPU event/interrupt metadata differs')
    return dict(PC=registers[15], CPSR=cpsr, CPSR_low28=low, control=control, ttbr=ttbr,
                cpu_events=events, fault_state=fault, CPU_SHA256=digest(data[:204]))


def hash_region(stream, count, *also):
    h = hashlib.sha256()
    while count:
        data = exact(stream, min(CHUNK, count))
        h.update(data)
        for other in also:
            other.update(data)
        count -= len(data)
    return h.hexdigest()


def check_tail(tail, summary):
    # The entire fixed tail is consumed in declared order. Compare extension
    # identities, known state and metadata; do not infer electrical behavior.
    headers = {'pn_usbmode_suspend': (0x4d554e50, 1, 32),
               'pn_pl022_suspend': (0x53534e50, 1, 256),
               'pn_pwm_suspend': (0x57504e50, 1, 32),
               'pn_phase_suspend': (0x48504e50, 1, 64)}
    for name, expected in headers.items():
        require(struct.unpack_from('<3I', tail[name]) == expected, 'device extension header differs: ' + name)
    mode = struct.unpack('<8I', tail['pn_usbmode_suspend'])
    require(mode[5] == 3 and mode[6:] == (0, 0) and
            all(x['known'] for x in summary['usbmode']) and
            list(mode[3:5]) == [x['value'] for x in summary['usbmode']], 'USBMODE metadata differs')
    pl = struct.unpack('<64I', tail['pn_pl022_suspend'])
    require(pl[3] == pl[5] == 1 and pl[14] <= 1 and pl[15] == pl[21] == 0 and
            not any(pl[38:]) and (pl[9], pl[10], pl[11], pl[12], pl[13]) ==
            tuple(summary['pl022'][k] for k in ('cr0', 'cr1', 'cpsr', 'imsc', 'dmacr')),
            'PL022 known fields or metadata differ')
    pwm = struct.unpack('<8I', tail['pn_pwm_suspend'])
    require(pwm[3] == 1 and pwm[4] in (1, 2) and pwm[6:] == (0, 0) and
            pwm[5] == summary['pwm']['value'] and summary['pwm']['full_word_known'], 'PWM metadata differs')
    phase = struct.unpack('<16I', tail['pn_phase_suspend'])
    require(phase[3] == 1 and not any(phase[9:]) and summary['scheduler_phase']['known'] and
            phase[5] == summary['scheduler_phase']['ticks'] and
            struct.unpack_from('<i', tail['pn_phase_suspend'], 16)[0] == summary['scheduler_phase']['cycle_delta'],
            'scheduler phase metadata differs')
    dma, sleep = tail['pn_cm_dma_suspend'], tail['pn_cm_sleep_suspend']
    require(struct.unpack_from('<4I', dma) == (0x414d4443, 1, 64, 0) and
            struct.unpack_from('<4I', sleep) == (0x504c5343, 1, 32, 0), 'DMA/sleep extension differs')
    dw, sw = struct.unpack_from('<16I', dma, 16), struct.unpack_from('<8I', sleep, 16)
    require(dw[0] == sw[0] == 1 and sw[1] in (0, 1) and sw[2] in (0, 1),
            'DMA/sleep state is unknown or malformed')
    power = summary['cm_power_functional']
    require((sw[1], sw[2], sw[3], sw[5], sw[6], sw[7]) == tuple(power[k] for k in
            ('sleep_armed', 'wake_pending', 'wake_reason', 'sleep_entries', 'ON_wakes', 'masked_ON_edges')),
            'sleep metadata differs')


def narrow_scope(result, plan):
    if result['schema'] == 'si34-wfi-stock-segment/4':
        contract, receipt = plan.get('USB_contract') or {}, result.get('seed_transfer') or {}
        require(contract.get('mode') == 'fixed-seed' and receipt.get('phase') == 'verify-get' and
                receipt.get('capacity_mib') in (32, 48, 64) and
                receipt.get('complete_full_readback_verified') is True and
                receipt.get('ordinary_continuation_allowed') is True,
                'geometry v1 only admits completed fixed 32/48/64 seed GETs')
        return receipt['capacity_mib']
    require(result['schema'] == 'si34-wfi-stock-segment/5', 'original v4 or v5 result required')
    context = result.get('product_context') or {}
    require(context.get('capacity_mib') in (32, 48, 64) and context == plan.get('product_context'),
            'original fixed product context required')
    return context['capacity_mib']


def protected_audit(path, indices):
    intents, commits, pending, exports, sequence = 0, 0, None, 0, 0
    require(indices == sorted(set(indices)) and all(type(i) is int and 0 <= i < BLOCKS for i in indices),
            'actual unique delta directory required for audit')
    exported = set(indices)
    with path.open('rb') as stream:
        while True:
            line = stream.readline(CHUNK + 1)
            if not line:
                break
            require(len(line) <= CHUNK and line.endswith(b'\n'), 'bounded original NAND audit line required')
            row = json.loads(line)
            if 'seq' in row:
                require(type(row['seq']) is int and row['seq'] > sequence, 'nonmonotone NAND audit sequence')
                sequence = row['seq']
            if row['kind'] == 'mutation-intent':
                offset, count = row.get('raw_offset'), row.get('bytes')
                require(pending is None and type(offset) is int and type(count) is int and
                        PROTECTED_BYTES <= offset < offset + count <= NAND_BYTES and
                        row.get('operation') in ('program', 'erase') and row.get('write_enabled') is True,
                        'mutation overlaps protected prefix or lacks exact safe range')
                require(all(type(row.get(k)) is int for k in ('seq', 'row', 'column', 'block', 'pc_raw')) and
                        0 <= row['row'] < 65536 and 0 <= row['column'] < 2112 and
                        row['block'] == row['row'] // 64 and offset == row['row'] * 2112 + row['column'],
                        'NAND mutation row/column/offset geometry differs')
                require((row['operation'] == 'program' and count <= 2112 - row['column']) or
                        (row['operation'] == 'erase' and row['row'] % 64 == 0 and
                         row['column'] == 0 and count == BLOCK), 'NAND program/erase geometry differs')
                pending = row
                intents += 1
            elif row['kind'] == 'mutation-committed':
                require(pending is not None and row.get('seq') == pending['seq'] + 1 and
                        row.get('row') == pending['row'] and row.get('pc_raw') == pending['pc_raw'] and
                        (row.get('value'), row.get('state')) ==
                        ((0x10, 0x80) if pending['operation'] == 'program' else (0xd0, 0x60)) and
                        (pending['operation'] == 'erase' or row.get('column') == pending['column']),
                        'commit does not match the immediately preceding NAND intent')
                require(pending['block'] in exported, 'committed NAND block missing from delta')
                pending = None
                commits += 1
            elif row['kind'] == 'delta-export-complete':
                require(pending is None and row.get('dirty_blocks') == len(indices) and
                        row.get('raw_block_bytes') == BLOCK, 'delta export footer differs')
                exports += 1
            elif pending is not None:
                raise ValueError('observation interrupts a NAND mutation pair')
    require(pending is None and intents == commits and exports == 1, 'incomplete NAND mutation/export sequence')
    return dict(intents=intents, commits=commits, exact_mutation_pairs=True,
                export_directory_verified=True, protected_prefix_touched=False)


def read_endpoint(result_path):
    """Return a separate read-only receipt; never a snapshot execution endpoint."""
    result_pin = pin(result_path)
    result = json.loads(Path(result_path).read_text())
    plan = json.loads(checked(result['plan']).read_text())
    schema = result.get('schema')
    require(schema in ('si34-wfi-stock-segment/4', 'si34-wfi-stock-segment/5'), 'original v4/v5 schema required')
    sources = [pin(Path(__file__).with_name(name)) for name in ORIGINAL_SOURCES]
    require(all(row['sha256'] == ORIGINAL_SOURCES[Path(row['path']).name] for row in sources),
            'original gate/parser dependency changed')
    gate_module = importlib.import_module('read_si34_power_endpoint_v' + schema[-1])
    require(Path(gate_module.__file__).resolve() == Path(__file__).with_name(gate_module.__name__ + '.py').resolve(),
            'original gate must come from the paired source directory')
    gate_module.gate(result, plan)  # Unchanged original gate precedes the new byte parser.
    capacity = narrow_scope(result, plan)
    tracked = [result_pin, result['plan'], pin(__file__), *sources]

    def track(row):
        path = checked(row)
        if row not in tracked:
            tracked.append(row)
        return path

    for row in result['inputs'].values():
        track(row)
    for name in ('runner', 'preserved_runner'):
        track(plan[name])
    for collection in ('contract_sources', 'preserved_contract_sources'):
        for row in plan[collection].values():
            track(row)
    for row in result['USB_readbacks']:
        track(row['actual'])
    snapshot, media = (track(result['paired_state'][k]) for k in ('snapshot', 'media'))
    before = track(result['inputs']['nand'])
    materialized = result['materialized_media']
    require(materialized['after'] == result['paired_state']['media'] and
            materialized['applied_only_after_guest_terminated'] is True and
            materialized['before']['path'] == str(media) and
            all(materialized['before'][k] == result['inputs']['nand'][k] for k in ('bytes', 'sha256')),
            'original before/source/after materialization differs')
    for path in (before, media):
        require(path.stat().st_size == NAND_BYTES and not path.stat().st_mode & 0o222, 'exact read-only NAND required')
    delta = track(materialized['delta'])
    audit_pin = result['NAND_audit']['source']
    audit_path = track(audit_pin)
    # These sizes are independently present in the exact executable. The model
    # pin also binds every suspend routine that defines the fixed table above.
    from elftools.elf.elffile import ELFFile
    with track(result['inputs']['binary']).open('rb') as stream:
        require(result['inputs']['binary']['sha256'] == MODEL_SHA, 'fixed model required')
        symbols = ELFFile(stream).get_section_by_name('.symtab')
        require(tuple(symbols.get_symbol_by_name(n)[0]['st_size'] for n in MISC) == MISC_SIZES and
                symbols.get_symbol_by_name('pn_cm_dma')[0]['st_size'] == 64 and
                symbols.get_symbol_by_name('pn_cm_sleep')[0]['st_size'] == 32, 'model record sizes differ')
    with snapshot.open('rb') as compressed, delta.open('rb') as delta_file, before.open('rb') as source, media.open('rb') as nand:
        stream = SingleGzip(compressed)
        header = exact(stream, 1064)
        require(struct.unpack_from('<II', header) == (0xcafebee0, 0x504e0306) and
                struct.unpack_from('<8I', header, 1032) == IDENTITY, 'original PN0306 identity differs')
        for raw, expected in ((header[8:520], Path(result['inputs']['boot1']['path'])), (header[520:1032], media)):
            require(b'\0' in raw and Path(raw.split(b'\0')[0].decode()).resolve() == expected.resolve(),
                    'original snapshot filename differs')
        indices = dirty_indices(exact(stream, 4232))
        expected_length = serialized_length(len(indices))
        stream.maximum = expected_length
        extension = struct.unpack('<4I', exact(stream, 16))
        require(extension[:2] == (0x31434e50, 1) and extension[2] <= 5 and extension[3] == 0,
                'original NAND controller extension differs')
        require(delta.stat().st_size == 24 + len(indices) * (4 + BLOCK), 'exact delta length differs')
        delta_iterator = iter(delta_blocks(delta_file))

        def overlay():
            for index in indices:
                block = exact(stream, BLOCK)
                require(next(delta_iterator, None) == (index, block), 'original SNP/delta block mismatch')
                yield index, block
            require(next(delta_iterator, None) is None, 'extra cumulative delta block')

        media_check = compare_media(source, nand, overlay())
        require(media_check['dirty_blocks'] == materialized['completed_exported_blocks'] == indices and
                media_check['source_sha256'] == result['inputs']['nand']['sha256'] and
                media_check['media_sha256'] == result['paired_state']['media']['sha256'] and
                media_check['protected_sha256'] == PROTECTED_SHA, 'full NAND identity or protected prefix differs')
        audit = protected_audit(audit_path, indices)
        require(audit['intents'] == result['mutation_intents'] and audit['commits'] == result['commits'],
                'protected-range audit count differs')
        state = cpu_state(exact(stream, 208), result['summary'])
        require(struct.unpack('<I', exact(stream, 4))[0] == RAM_BYTES, 'actual guest SDRAM size differs')
        memory_offset, memory_hash = stream.position, hashlib.sha256()
        require(hash_region(stream, 0x80000, memory_hash) == BOOT_SHA, 'serialized Boot1 differs')
        state['RAM_SHA256'] = hash_region(stream, RAM_BYTES, memory_hash)
        state['SRAM_SHA256'] = hash_region(stream, SRAM_BYTES, memory_hash)
        hash_region(stream, MEMORY_BYTES - 0x80000 - RAM_BYTES - SRAM_BYTES, memory_hash)
        require(stream.position == memory_offset + MEMORY_BYTES, 'fixed model memory record differs')
        tail, sections = {}, []
        for name, count in TAIL:
            start = stream.position
            tail[name] = exact(stream, count)
            sections.append(dict(name=name, offset=start, bytes=count, sha256=digest(tail[name])))
        check_tail(tail, result['summary'])
        stream.finish(expected_length)
        expanded_sha = stream.sha256.hexdigest()
    failure_path = Path(result_path).parent / 'STRICT-READ-FAILURE.json'
    historical_failure = track(pin(failure_path)) if failure_path.exists() else None
    require(all(pin(row['path']) == row for row in tracked), 'original observation input changed')
    return dict(schema=SCHEMA, reader=pin(__file__), result=result_pin, original_plan=result['plan'],
        source_schema_verified=schema, original_gate_called_unchanged=True, capacity_mib=capacity,
        original_input_pins=result['inputs'], verified_current_inputs=tracked,
        fixed_model=result['inputs']['binary'], fixed_bytes=FIXED_BYTES, block_bytes=BLOCK,
        physical_blocks=BLOCKS, dirty_blocks=indices, maximum_format_bytes=MAX_SERIALIZED_BYTES,
        decompressed_bytes=expected_length, decompressed_sha256=expanded_sha,
        geometry_derived_length_verified=True, single_gzip_member_CRC_ISIZE_EOF_verified=True,
        all_NAND_blocks_compared_to_input_and_delta=True, all_dirty_blocks_compared_to_SNP=True,
        protected_prefix=dict(bytes=PROTECTED_BYTES, sha256=PROTECTED_SHA, source_equal=True, segment_audit=audit),
        state=state, guest_RAM_bytes=RAM_BYTES, SRAM_bytes=SRAM_BYTES, model_memory_bytes=MEMORY_BYTES,
        model_memory_sha256=memory_hash.hexdigest(), complete_device_sections=sections,
        source_result_not_transformed=True, input_files_unchanged=True, old_byte_parser_used=False,
        historical_reader_failure=pin(historical_failure) if historical_failure else None,
        old_reader_result_not_overridden=True, cold_boot1_NAND_input_qualified=True,
        qualified_NAND=result['paired_state']['media'], snapshot_execution_resume_permitted=False,
        execution_resume_permitted=False, guest_execution=False, guest_memory_modified=False,
        physical_execution=False, filesystem_or_installation_qualified=False, whole_system_qualified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--result', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists(), 'new separate receipt path required')
    report = read_endpoint(args.result)
    with args.output.open('x') as output:
        json.dump(report, output, indent=2)
        output.write('\n')
    print(json.dumps(dict(receipt=pin(args.output), cold_boot1_NAND_input_qualified=True,
                         snapshot_execution_resume_permitted=False, guest_execution=False)))


if __name__ == '__main__':
    main()
