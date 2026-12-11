#!/usr/bin/env python3
"""Inventory original-address font page ownership; never patch a runtime.

Chinese remains uncompressed. Each other font retains its original header,
mutable row tables and an independently decodable compressed bitmap prefix.
Only complete pages following that prefix are candidate native-pool extents.
The resulting plan is conditional on initialization and borrow closure.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE, FONT_START, FONT_END, pack, pin, require, lz4_functions
from si34_memory_font_render import ENDPOINT_SHA
from verify_si2_runtime_state import Snapshot

ROOT = Path(__file__).resolve().parents[1]
PAGE = 4096
COMMON_TTBR, PRIVATE_TTBR = 0xa4004000, 0x1153c000


def up(value, alignment=PAGE):
    return (value + alignment - 1) & -alignment


def intervals(pages):
    result = []
    for address in sorted(set(pages)):
        if result and result[-1]['end'] == address:
            result[-1]['end'] += PAGE
            result[-1]['bytes'] += PAGE
        else:
            result.append(dict(start=address, end=address + PAGE, bytes=PAGE))
    return result


class Memory:
    def __init__(self, ram, sram):
        self.regions = ((BASE, ram), (0xa4000000, sram))

    def read(self, address, count):
        for base, data in self.regions:
            if base <= address and address + count <= base + len(data):
                return data[address - base:address - base + count]
        raise ValueError('unbacked physical table read: ' + hex(address))

    def word(self, address):
        return struct.unpack('<I', self.read(address, 4))[0]

    def walk(self, ttbr):
        """4 KiB samples with exact native descriptor widths, including aliases."""
        words = struct.unpack('<4096I', self.read(ttbr, 16384))
        pages, tables = {}, []
        for section, descriptor in enumerate(words):
            kind = descriptor & 3
            if not kind:
                continue
            require(kind in (1, 2), 'unexpected fine L1 in pinned endpoint')
            if kind == 2:
                for index in range(256):
                    pages[(section << 20) + index * PAGE] = (
                        (descriptor & 0xfff00000) + index * PAGE,
                        descriptor & 0xfffff, 'section')
                continue
            address = descriptor & 0xfffffc00
            entries = struct.unpack('<256I', self.read(address, 1024))
            tables.append(dict(virtual=section << 20, physical=address,
                descriptor=descriptor, bytes=1024,
                sha256=hashlib.sha256(self.read(address, 1024)).hexdigest(),
                types=dict(collections.Counter(word & 3 for word in entries))))
            for index, entry in enumerate(entries):
                kind = entry & 3
                if not kind:
                    continue
                require(kind in (1, 2), 'unexpected tiny L2 in pinned endpoint')
                if kind == 1:
                    require(all(item == entry for item in entries[index & ~15:(index & ~15) + 16]),
                        'large page lacks sixteen identical descriptors')
                    physical = (entry & 0xffff0000) + (index & 15) * PAGE
                    attributes = entry & 0xffff
                else:
                    physical, attributes = entry & 0xfffff000, entry & 0xfff
                pages[(section << 20) + index * PAGE] = (physical, attributes,
                    'large' if kind == 1 else 'small')
        runs = []
        for virtual, (physical, attributes, kind) in sorted(pages.items()):
            if runs and runs[-1]['end'] == virtual and runs[-1]['physical'] + runs[-1]['bytes'] == physical \
                    and runs[-1]['attributes'] == attributes and runs[-1]['kind'] == kind:
                runs[-1]['end'] += PAGE
                runs[-1]['bytes'] += PAGE
            else:
                runs.append(dict(start=virtual, end=virtual + PAGE, physical=physical,
                    bytes=PAGE, attributes=attributes, kind=kind))
        return pages, dict(ttbr=ttbr, l1_sha256=hashlib.sha256(self.read(ttbr, 16384)).hexdigest(),
            descriptor_types=dict(collections.Counter(word & 3 for word in words)),
            l2_tables=tables, mapping_runs=runs)

    def table_candidates(self):
        """Structural inventory, explicitly not proof of every future TTBR."""
        candidates, empty = [], []
        for base, data in self.regions:
            for offset in range(0, len(data), 16384):
                words = struct.unpack_from('<4096I', data, offset)
                active = [word for word in words if word & 3]
                if not active:
                    empty.append(base + offset)
                    continue
                if any(word & 3 == 3 or (word & 3 == 2 and word & 0xff000) for word in active):
                    continue
                try:
                    for word in active:
                        if word & 3 == 1:
                            self.read(word & 0xfffffc00, 1024)
                except ValueError:
                    continue
                address = base + offset
                candidate = dict(address=address, active_descriptors=len(active),
                    types=dict(collections.Counter(word & 3 for word in active)))
                try:
                    _, table = self.walk(address)
                    candidate.update(pinned_page_format_consistent=True,
                        mapping_runs=table['mapping_runs'])
                except ValueError as error:
                    candidate.update(pinned_page_format_consistent=False, rejection=str(error))
                candidates.append(candidate)
        return dict(nonempty_structural_candidates=candidates,
            empty_aligned_regions_count=len(empty),
            empty_regions_are_not_claimed_free=True,
            scan_scope='every 16 KiB-aligned location in captured CM32 SDRAM and 128 KiB SRAM',
            does_not_exclude_transient_or_future_copied_tables=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('raw', 'snapshot', 'runtime', 'output'):
        ap.add_argument('--' + name, type=Path, required=True)
    args = ap.parse_args()
    source = pin(args.snapshot)
    require(source['sha256'] == ENDPOINT_SHA, 'accepted owner endpoint binding')
    raw = args.raw.read_bytes()
    fonts, _, encoded = pack(raw, 'lz4hc')
    runtime = json.loads(args.runtime.read_text())
    require(runtime['private_ttbr'] == PRIVATE_TTBR, 'private table identity')
    snapshot = Snapshot(args.snapshot, dict(nand=4232, arm=204, cpu_events=4))
    ram = b''.join(snapshot.physical(BASE + offset, 65536) for offset in range(0, 32 << 20, 65536))
    snapshot.f.seek(snapshot.memory_offset + 0x80000 + (32 << 20))
    sram = snapshot.exact(65536) + snapshot.exact(65536)
    snapshot.finish()
    memory = Memory(ram, sram)
    common, common_report = memory.walk(COMMON_TTBR)
    private, private_report = memory.walk(PRIVATE_TTBR)
    _, decode = lz4_functions()
    all_bitmap_pages, released_pages, rows = [], [], []
    for font in fonts:
        start = font['address'] + font['metadata_bytes']
        end = font['address'] + font['bytes']
        complete = list(range(up(start), end & -PAGE, PAGE))
        all_bitmap_pages += complete
        prefix, banks = bytearray(), []
        for bank in font['banks']:
            block = encoded[bank['offset']:bank['offset'] + bank['bytes']]
            expected = raw[start - BASE + bank['id'] * font['bank_bytes']:
                           start - BASE + (bank['id'] + 1) * font['bank_bytes']]
            require(decode(block, len(expected)) == expected, 'placed LZ4 bank round trip')
            banks.append(dict(id=bank['id'], address=start + len(prefix), bytes=len(block),
                decoded_bytes=len(expected), decoded_sha256=bank['decoded_sha256'],
                encoded_sha256=bank['encoded_sha256']))
            prefix.extend(block)
            prefix.extend(bytes((-len(prefix)) & 3))
        require(len(prefix) <= end - start, 'compressed prefix exceeds original bitmap')
        # The Chinese font is cheaper to retain than to give a permanent 638976-byte cache.
        retained = font['id'] == 1
        release_start, release_end = up(start + len(prefix)), end & -PAGE
        eligible = [] if retained else list(range(release_start, release_end, PAGE))
        released_pages += eligible
        for address in complete:
            require(common.get(address, (None,))[0] == address, 'font page not native identity-mapped')
        rows.append(dict(id=font['id'], name=font['name'], header=font['address'],
            record_end=end, metadata_end=start, metadata_bytes=font['metadata_bytes'],
            original_bitmap_bytes=end - start, complete_bitmap_pages=len(complete),
            complete_bitmap_start=up(start), complete_bitmap_end=end & -PAGE,
            retain_original_bitmap=retained,
            compressed_prefix_bytes=len(prefix), prefix_start=start,
            prefix_sha256=hashlib.sha256(prefix).hexdigest(), banks=banks,
            candidate_pool=None if retained else dict(start=release_start, end=release_end,
                bytes=release_end - release_start, native_empty_payload=release_end - release_start - 40)))
    require(len(all_bitmap_pages) == len(set(all_bitmap_pages)) == 1444, 'bitmap page ownership/count')
    released = set(released_pages)
    require(len(released) == len(released_pages) and released <= set(all_bitmap_pages), 'pool page exclusivity')
    aliases = [dict(virtual=va, physical=value[0]) for va, value in common.items()
               if value[0] in released and va != value[0]]
    private_aliases = [dict(virtual=va, physical=value[0]) for va, value in private.items()
                       if value[0] in released]
    require(not aliases and not private_aliases, 'candidate font physical page alias')
    pools = [row['candidate_pool'] for row in rows if row['candidate_pool']]
    total, count = sum(pool['bytes'] for pool in pools), len(pools)
    require(total == 3649536 and count == 74, 'original-address segment capacity')
    budgets = []
    for normal_caches in range(2, 7):
        # DMC's allocation header is 16 bytes; initial pool sentinel cost is 40.
        caches = normal_caches * 253952
        overhead = normal_caches * 16
        budgets.append(dict(normal_caches=normal_caches, chinese_original_bitmap_retained=True,
            cache_payload_bytes=caches, cache_native_header_bytes=overhead,
            candidate_native_empty_payload_bytes=total - count * 40,
            conditional_net_native_payload_bytes=total - count * 40 - caches - overhead,
            module_control_budget_bytes=16384,
            module_budget_source='existing reserved 0x116c6000..0x116ca000, no extra heap credit',
            module_fit_not_yet_proven=True))
    scatter_plans = []
    require(max(font['bank_count'] for font in fonts[1:]) == 2 and
        max(font['bank_bytes'] for font in fonts[1:]) == 125990, 'non-Chinese bank bounds')
    for caches in (1, 2, 4):
        segments = [dict(pool, font=row['id']) for row in rows
                    if (pool := row['candidate_pool']) is not None]
        buffers = []
        for index,size in enumerate([126976]*(caches*2)+[65536,61440]):
            # Best-fitting original-address extent, keeping the larger extents
            # available to ordinary malloc where the chosen cache count allows.
            chosen = min((segment for segment in segments if segment['bytes'] >= size + PAGE),
                         key=lambda segment: (segment['bytes'], segment['start']))
            buffers.append(dict(slot=index // 2, bank=index % 2,
                role='normal' if index < caches * 2 else 'original-metric-bytes', address=chosen['start'],
                bytes=size, owning_original_font=chosen['font']))
            chosen['start'] += size
            chosen['bytes'] -= size
            chosen['native_empty_payload'] = chosen['bytes'] - 40
        scatter_plans.append(dict(normal_cache_slots=caches, banks_per_slot=2,
            guaranteed_static_buffer_bytes=caches * 253952 + 126976, buffers=buffers,
            original_metric_bytes_cache=126976,
            native_pool_extents=segments, pool_count=len(segments),
            conditional_native_free_payload=sum(segment['bytes']-40 for segment in segments),
            largest_conditional_native_payload=max(segment['bytes']-40 for segment in segments),
            extra_original_heap_allocation_bytes=0,
            cache_available_before_native_heap_initialization=True,
            decoder_and_scatter_SetFont_bank_selector_hooks_not_yet_linked=True,
            all_pinned_or_nonlocal_exception_behavior_not_yet_proven=True))
    c2_sites = []
    for offset in range(0, len(raw), 4):
        word = struct.unpack_from('<I', raw, offset)[0]
        # ARM coprocessor register transfer, p15 op1=0, CRn=c2 CRm=c0 op2=0.
        if word & 0x0fef0fff == 0x0e020f10:
            address = BASE + offset
            c2_sites.append(dict(address=address, word=hex(word),
                operation='read' if word & (1 << 20) else 'write',
                inside_font_data=FONT_START <= address < FONT_END))
    scopes = [(0x100fb374, 0x100fb4d4, 'native common-table accessor and descriptor replacement'),
              (0x10106d74, 0x10106f60, 'power restore-copy loop and L1/SRAM backup'),
              (0x101072e4, 0x101074d8, 'power restore TTBR call and native backup allocations'),
              (0x101079a8, 0x101079e0, 'original TTBR setter'),
              (0x1042b360, 0x1042b558, 'boot L1 initialization'),
              (0x11500e70, 0x11500e94, 'driver mapping update'),
              (0x11501044, 0x11501068, 'driver move of c0000000 mapping to e0000000'),
              (0x1150111c, 0x11501138, 'driver c0000000 mapping restore'),
              (0x11501dec, 0x11501e08, 'driver 17f00000 mapping replacement')]
    report = dict(schema='si34-font-original-address-page-plan/1', raw=pin(args.raw),
        snapshot=source, runtime=pin(args.runtime), snapshot_layout=snapshot.layout,
        tool=pin(__file__), model_mmu_source=pin(ROOT/'models/firebird/core-usb-pmu-pl022-v2/mmu.c'),
        gateway_source=pin(ROOT/'src/si3_runtime/gateway.S'), fonts=rows,
        all_font_span_page_bytes=up(FONT_END) - (FONT_START & -PAGE),
        all_complete_bitmap_page_bytes=len(all_bitmap_pages) * PAGE,
        retained_metadata_and_boundary_page_bytes=up(FONT_END) - (FONT_START & -PAGE) - len(all_bitmap_pages) * PAGE,
        released_candidate_pages=len(released), candidate_pool_count=count,
        candidate_pool_bytes=total, candidate_native_empty_payload_bytes=total-count*40,
        largest_candidate_empty_payload_bytes=max(pool['native_empty_payload'] for pool in pools),
        conditional_cache_budgets=budgets,
        static_scatter_cache_plans=scatter_plans,
        placement='Each non-Chinese font keeps independently decoded banks in its own original bitmap prefix, '
            '4-byte bank alignment; pool starts at the next complete page and ends before the record boundary page.',
        initial_and_busy_cache_obligations=[
            'No compressed image may start native drawing until a decoder and guaranteed storage are available.',
            'Ordinary malloc is not guaranteed during early SetFont; lazy malloc is insufficient for reclaim stage.',
            'Original-backing fallback must be replaced before a font pool is registered.',
            'All pinned slots, a suspended/reentrant renderer and nonlocal unwind need a bounded correct path.',
            'Ordinary malloc policy must measure medium/small-first routing, fragmentation and large default-pool retention.',
            'The native pool-list observer bound must explicitly support 7+74 pools; this does not establish a native OS count limit.'],
        common_table=common_report, private_table=private_report,
        common_nonidentity_aliases_of_candidate_pages=aliases,
        private_aliases_of_candidate_pages=private_aliases,
        table_scan=memory.table_candidates(), original_c2_transfer_word_candidates=c2_sites,
        pinned_mmu_control_regions=[dict(start=s, end=e, role=role,
            sha256=hashlib.sha256(raw[s-BASE:e-BASE]).hexdigest()) for s,e,role in scopes],
        power_copy_witness=dict(control_block=0x113f724c, l1_backup_pointer_offset=0x110,
            source_l1=COMMON_TTBR, bytes=0x4000, copy_call=0x10106e1c,
            restore_copy_call=0x10106d98, ttbr_set_call=0x10107330,
            ttbr_value_source='[0x90030000+0x0c], transient boot/restore state; not equated with control_block+0x0c',
            transient_restore_value_not_yet_closed=True),
        mmu_change_required_for_recommended_plan=False,
        virtual_contiguous_alternative='Would require split native sections, every temporary/restore TTBR, '
            'cache/TLB maintenance and all native DMA VA-to-PA assumptions; not selected.',
        runtime_modified=False, native_allocator_reclaimed_bytes=0,
        dynamic_lifetime_and_initialization_proven=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output/'PLAN.json').write_text(json.dumps(report, indent=2)+'\n')
    table = ['| Font | Original complete bitmap extent | Candidate native pool | Pool bytes |',
             '| --- | --- | --- | ---: |']
    for row in rows:
        pool = row['candidate_pool']
        table.append('| ' + row['name'] + ' | `0x%08x..0x%08x` | ' %
            (row['complete_bitmap_start'], row['complete_bitmap_end']) +
            ('retained Chinese bitmap | 0 |' if pool is None else
             '`0x%08x..0x%08x` | %d |' % (pool['start'], pool['end'], pool['bytes'])))
    (args.output/'SEGMENTS.md').write_text('\n'.join(table)+'\n')
    print(json.dumps(dict(candidate_pools=count, candidate_pool_bytes=total,
        normal_two_cache_net=budgets[0]['conditional_net_native_payload_bytes'],
        normal_four_cache_net=budgets[2]['conditional_net_native_payload_bytes'],
        native_allocator_reclaimed_bytes=0)))


if __name__ == '__main__':
    main()
