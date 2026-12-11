#!/usr/bin/env python3
"""Execute unmodified CM24 SetFont/Unicode rendering with relocated metadata.

The fixture decodes one complete font bitmap into a separate cache. Comparison
uses copied accepted endpoint RAM, not host font rendering. No runtime is patched
and this component run does not prove renderer lifetime/IRQ closure or RAM gain.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE, font_records, pin, require
from verify_si2_runtime_state import Snapshot

CODE, SOURCE, METADATA, CACHE = 0x20000000, 0x21000000, 0x22000000, 0x23000000
STACK, STOP, TEXT = 0x24000000, 0x25000000, 0x26000000
SETFONT, WIDTH, DRAW = 0x103DFD78, 0x103DFAE0, 0x103DF0F0
ENDPOINT_SHA = '4b9dcc501235b6c94881d5697b531323c2ffb619c08f85f3bb462e5815102dd1'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('raw', 'snapshot', 'package', 'codec-result', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    a = parser.parse_args()
    from elftools.elf.elffile import ELFFile
    import unicorn as un
    from unicorn import arm_const as ar
    snapshot_pin = pin(a.snapshot)
    require(snapshot_pin['sha256'] == ENDPOINT_SHA, 'exact accepted owner Home endpoint required')
    snap = Snapshot(a.snapshot, dict(nand=4232, arm=204, cpu_events=4))
    ram = b''.join(snap.physical(BASE + off, 65536) for off in range(0, 32 << 20, 65536))
    snap.finish()
    raw = a.raw.read_bytes()
    fonts = font_records(raw)
    package = json.loads((a.package / 'FONT-BANKS.json').read_text())
    decoder = 'pnfb_decode_lz4' if package.get('codec', 'rle') == 'lz4hc' else 'pnfb_decode'
    compressed = (a.package / 'font-banks.pnfb').read_bytes()
    require(hashlib.sha256(compressed).hexdigest() == package['encoded']['sha256'], 'package bytes')
    codec = json.loads(a.codec_result.read_text())
    require(codec.get('passed') is True and codec['raw']['sha256'] == pin(a.raw)['sha256'], 'codec verification binding')
    elf_path = Path(codec['elf']['path'])
    require(pin(elf_path) == codec['elf'], 'codec ELF changed')
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols = {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    regs = [getattr(ar, 'UC_ARM_REG_R' + str(i)) for i in range(12)]
    invalid = []
    def new_machine():
        machine = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
        machine.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        machine.mem_map(BASE, 32 << 20)
        machine.mem_write(BASE, ram)
        for address, size in ((CODE, 0x10000), (SOURCE, 0x30000), (METADATA, 0x100000),
                              (CACHE, 0x100000), (STACK, 0x10000), (STOP, 0x1000), (TEXT, 0x1000)):
            machine.mem_map(address, size)
        for segment in elf.iter_segments():
            if segment['p_type'] == 'PT_LOAD' and segment['p_filesz'] and CODE <= segment['p_vaddr'] < CODE + 0x10000:
                machine.mem_write(segment['p_vaddr'], segment.data())
        def bad(uc, access, address, size, value, ignored):
            invalid.append(dict(pc=uc.reg_read(ar.UC_ARM_REG_PC), access=access, address=address, bytes=size))
            return False
        machine.hook_add(un.UC_HOOK_MEM_INVALID, bad)
        return machine
    def call(machine, address, *arguments):
        sp = STACK + 0xff00
        machine.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
        machine.reg_write(ar.UC_ARM_REG_SP, sp)
        machine.reg_write(ar.UC_ARM_REG_LR, STOP)
        for reg, value in zip(regs[4:], range(0xaca00004, 0xaca0000c)):
            machine.reg_write(reg, value)
        for i, value in enumerate(arguments):
            if i < 4:
                machine.reg_write(regs[i], value)
            else:
                machine.mem_write(sp + 4 * (i - 4), struct.pack('<I', value))
        machine.emu_start(address, STOP, count=25000000, timeout=10000000)
        require(machine.reg_read(ar.UC_ARM_REG_PC) == STOP, 'native call did not return')
        require(machine.reg_read(ar.UC_ARM_REG_SP) == sp and
            [machine.reg_read(r) for r in regs[4:]] == list(range(0xaca00004, 0xaca0000c)), 'native ABI')
        return machine.reg_read(ar.UC_ARM_REG_R0)
    def u32(machine, address):
        return struct.unpack('<I', machine.mem_read(address, 4))[0]
    def framebuffer(machine):
        port = u32(machine, 0x1149381c)
        bitmap = u32(machine, port)
        stride = struct.unpack('<H', machine.mem_read(bitmap + 10, 2))[0]
        width, height, table = (u32(machine, bitmap + x) for x in (12, 16, 32))
        require((width, height, stride) == (320, 240, 640), 'native render bitmap dimensions')
        pointers = [u32(machine, table + 4 * i) for i in range(height)]
        require(all(BASE <= p <= BASE + len(ram) - stride for p in pointers), 'render row outside CM32')
        return b''.join(bytes(machine.mem_read(p, stride)) for p in pointers)
    rows = []
    for native, packed in zip(fonts, package['fonts']):
        require(all(native[k] == packed[k] for k in native), 'font manifest binding')
        original, relocated = new_machine(), new_machine()
        offset = native['address'] - BASE
        # Match the original endpoint's mutable Unicode cache as well as its
        # immutable tables. Substituting pristine d4/d8 caches is not equivalent:
        # the native missing-glyph path can use the last selected Unicode bank.
        metadata = bytearray(ram[offset:offset + native['metadata_bytes']])
        struct.pack_into('<I', metadata, 0x94, CACHE - METADATA)
        relocated.mem_write(METADATA, bytes(metadata))
        decoded_bytes = native['bytes'] - native['metadata_bytes']
        relocated.mem_write(CACHE, b'\xa5' * (decoded_bytes + 32))
        for bank in packed['banks']:
            chunk = compressed[bank['offset']:bank['offset'] + bank['bytes']]
            relocated.mem_write(SOURCE, chunk)
            require(call(relocated, symbols[decoder], SOURCE, len(chunk),
                CACHE + bank['id'] * native['bank_bytes'], native['bank_bytes']) == 0, 'ARM font decode')
        require(bytes(relocated.mem_read(CACHE, decoded_bytes)) ==
            raw[offset + native['metadata_bytes']:offset + native['bytes']], 'whole bitmap equality')
        # Representative text plus a valid Unicode character from each bank.
        values = [ord(c) for c in 'A1π∑√−中文']
        for bank in range(native['bank_count']):
            items = [r for r in native['unicode_ranges'] if r['bank'] == bank and r['last'] > 0]
            require(items, 'bank has no Unicode mapping')
            values.append(max(1, items[0]['first']))
        text = struct.pack('<' + 'H' * (len(values) + 1), *values, 0)
        outcomes = []
        for machine, font in ((original, native['address']), (relocated, METADATA)):
            before_frame = framebuffer(machine)
            machine.mem_write(TEXT, text)
            setfont = call(machine, SETFONT, font)
            width = call(machine, WIDTH, TEXT, 0, len(values), 1)
            draw = call(machine, DRAW, TEXT, 0, len(values), 0)
            after_frame = framebuffer(machine)
            outcomes.append(dict(setfont_return=setfont, width_return=width, draw_return=draw,
                frame_sha256=hashlib.sha256(after_frame).hexdigest(),
                changed_frame_bytes=sum(a != b for a,b in zip(before_frame, after_frame))))
        if outcomes[0] != outcomes[1] or outcomes[0]['changed_frame_bytes'] == 0:
            a.output.parent.mkdir(parents=True, exist_ok=True)
            with a.output.open('x') as stream:
                stream.write(json.dumps(dict(schema='si34-font-native-render-component-failure/1',
                    passed=False, font=native, outcomes=outcomes, prior_cases=rows,
                    invalid_memory_accesses=invalid, tool=pin(__file__),
                    native_allocator_reclaimed_bytes=0), indent=2) + '\n')
            raise ValueError('native relocated render/metrics differs or rendered nothing: ' +
                             native['name'] + ' ' + str(outcomes))
        require(bytes(relocated.mem_read(CACHE + decoded_bytes, 32)) == b'\xa5' * 32, 'cache overrun')
        rows.append(dict(font=native['name'], codepoints=values, banks_represented=native['bank_count'],
            decoded_bitmap_bytes=decoded_bytes, original=outcomes[0], relocated=outcomes[1],
            framebuffer_and_metrics_identical=True, native_calls_unmodified=True))
    require(not invalid, 'invalid native memory access')
    max_bitmap = max(f['bytes'] - f['metadata_bytes'] for f in fonts)
    report = dict(schema='si34-font-native-render-component/1', passed=True,
        raw=pin(a.raw), snapshot=snapshot_pin, snapshot_layout=snap.layout,
        codec_verification=pin(a.codec_result), package=pin(a.package / 'FONT-BANKS.json'),
        tool=pin(__file__), cases=rows, original_SetFont_and_Unicode_renderer_executed=True,
        real_native_framebuffer_bytes_compared=True, service_shims=False,
        invalid_memory_accesses=invalid, maximum_whole_font_bitmap_cache_bytes=max_bitmap,
        bounded_whole_font_cache_bytes=(max_bitmap + 4095) & ~4095,
        component_storage_reduction_upper_bound_bytes=package['original_font_span_bytes'] -
            package['retained_metadata_bytes'] - package['compressed_bitmap_bytes'] -
            ((max_bitmap + 4095) & ~4095) - package['candidate_directory_bytes'],
        fixture_extra_memory_is_not_guest_capacity=True, full_guest_boot=False,
        runtime_modified=False, native_allocator_reclaimed_bytes=0,
        existing_mutable_font_metadata_preserved=True,
        complete_static_closure=False, cache_lifetime_or_IRQ_safety_proven=False,
        integration_blockers=['Full-font cache pointer lifetime under every indirect renderer callback.',
            'Every font-header relocation root, including constructed addresses.',
            'Eviction while another task/IRQ holds row pointers is not admitted.',
            'New native pool registration and allocation from released CM32 pages.'])
    a.output.parent.mkdir(parents=True, exist_ok=True)
    with a.output.open('x') as stream:
        stream.write(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(passed=True, fonts=len(rows),
        cache_bytes=report['bounded_whole_font_cache_bytes'],
        potential_storage_reduction_bytes=report['component_storage_reduction_upper_bound_bytes'],
        native_allocator_reclaimed_bytes=0)))


if __name__ == '__main__':
    main()
