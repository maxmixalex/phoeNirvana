#!/usr/bin/env python3
"""Bind the static OS inventory to one exact candidate's physical reservations.

The old inventory's private-tail assumptions are replaced, not inherited. Every
module and canary interval is derived from the candidate runtime and checked
against its actual offline image. This is not a live allocator or lifetime proof.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from si34_memory_fontbanks import BASE, pin, require


def pinned(record):
    path = Path(record['path'])
    actual = pin(path)
    require(all(actual[k] == record[k] for k in ('bytes', 'sha256')), 'input identity: ' + str(path))
    return path


def region(start, end, role, certainty, **extra):
    require(start < end, 'positive region')
    return dict(start=start, end=end, bytes=end-start, role=role,
                certainty=certainty, reclamation='retained', **extra)


def exact_partition(rows, lo, hi):
    require(rows[0]['start'] == lo and rows[-1]['end'] == hi, 'partition endpoints')
    require(all(a['end'] == b['start'] for a, b in zip(rows, rows[1:])), 'partition gap or overlap')
    require(sum(r['bytes'] for r in rows) == hi-lo, 'partition byte sum')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('base-report', 'runtime', 'output'):
        ap.add_argument('--' + name, type=Path, required=True)
    a = ap.parse_args()
    static = json.loads(a.base_report.read_text())
    runtime = json.loads(a.runtime.read_text())
    image_path = pinned(runtime['model_image'])
    image = image_path.read_bytes()
    inputs = [pin(a.base_report), pin(a.runtime), pin(image_path)]
    require(static['schema'] == 'si34-OS-static-and-native-ownership/1', 'base report schema')
    require(runtime['resident_reservation_kib'] == 1792, 'this inventory pins the 1792 KiB family')
    lo, hi = runtime['reserved_start'], runtime['reserved_end']
    table_end = lo + runtime['table_bytes']
    core_end = table_end + runtime['capsule_bytes']
    require(lo == 0x1153c000 and hi == 0x116fc000 and core_end == 0x116c2000,
            'pinned private core extent')
    require(len(image) == hi-BASE and runtime['private_ttbr'] == lo, 'image/TTBR extent')
    content = lambda start, end: image[start-BASE:end-BASE]
    require(hashlib.sha256(content(lo, table_end)).hexdigest() == runtime['table_sha256'],
            'actual private page table bytes')
    pages = sorted(runtime['physical_pages'], key=lambda x: x['pa'])
    require(len(pages) == 383 and pages[0]['pa'] == table_end and
            pages[-1]['pa'] + pages[-1]['bytes'] == core_end, 'capsule page endpoints')
    for i, p in enumerate(pages):
        require(p['bytes'] == 4096 and p['pa'] == table_end+i*4096, 'contiguous owned capsule pages')
        require(hashlib.sha256(content(p['pa'], p['pa']+p['bytes'])).hexdigest() == p['sha256'],
                'actual capsule page identity')

    rows = [region(lo, table_end, 'Private TTBR and page tables', 'runtime table extent and SHA-256'),
            region(table_end, core_end, 'Same-CPU stock31 resident capsule', 'all 383 physical page hashes')]
    modules = sorted(runtime['native_modules'], key=lambda x: x['physical_start'])
    require(len({m['id'] for m in modules}) == len(modules), 'unique module IDs')
    module_rows, gaps = [], []
    cursor = core_end
    canary = runtime['tail_canary']['value']
    require(canary == 0xa7, 'known canary byte')

    def gap(start, end, kind):
        if start == end:
            return
        require(content(start, end) == bytes([canary])*(end-start), 'every actual canary byte')
        row = region(start, end, kind, 'derived complement; every runtime-image byte is 0xA7',
                     canary_value=canary, allocator_available=False)
        rows.append(row)
        gaps.append(row)

    font_details = None
    for m in modules:
        start, end = m['physical_start'], m['physical_start']+m['bytes']
        require(cursor <= start < end <= hi and start % 4096 == 0 and end % 4096 == 0,
                'nonoverlapping native module pages within reservation')
        gap(cursor, start, 'Canary gap between retained modules; not allocator RAM')
        manifest_path = pinned(m['manifest'])
        keys = [key for key in ('page', 'pages', 'binary') if key in m]
        require(len(keys) == 1, 'exactly one native module image')
        module_path = pinned(m[keys[0]])
        require(module_path.stat().st_size == m['bytes'] and content(start, end) == module_path.read_bytes(),
                'module pages equal exact frozen binary')
        inputs += [pin(manifest_path), pin(module_path)]
        row = region(start, end, m['id'] + ' (full reserved pages, including padding)',
                     'runtime.native_modules and exact frozen binary bytes',
                     module_id=m['id'], manifest=m['manifest'], binary=m[keys[0]])
        rows.append(row)
        module_rows.append(row)
        cursor = end
        if m['id'] == 'native-font-pages-cm24-v1':
            fm = json.loads(manifest_path.read_text())
            original_path = pinned(static['raw'])
            original = original_path.read_bytes()
            inputs.append(pin(original_path))
            plan_path = pinned(fm['plan'])
            inputs.append(pin(plan_path))
            plan = json.loads(plan_path.read_text())
            fs, fe = static['fonts64']['start'], static['fonts64']['end']
            occupied = []
            for p in fm['font_prefixes']:
                require(hashlib.sha256(content(p['address'], p['address']+p['bytes'])).hexdigest() == p['after_sha256'],
                        'compressed prefix bytes')
                occupied.append(region(p['address'], p['address']+p['bytes'],
                    'Compressed original font-page streams', 'frozen prefix SHA-256'))
            for p in fm['fixed_storage']:
                require(not any(content(p['address'], p['address']+p['bytes'])), 'zero initialized fixed font storage')
                occupied.append(region(p['address'], p['address']+p['bytes'],
                    'Fixed font ' + p['role'], 'frozen fixed-storage extent; offline zero initialization'))
            for p in fm['pool_initialization']:
                require(hashlib.sha256(content(p['address'], p['address']+p['bytes'])).hexdigest() == p['after_sha256'],
                        'initial candidate pool bytes')
                occupied.append(region(p['address'], p['address']+p['bytes'],
                    'Conditional supplemental pool ' + p['font'],
                    'frozen full-page extent; zero initialization alone is not reclamation',
                    reclamation_state='conditional-native-registration', allocator_qualified=False))
            subrows = []
            pos = fs
            for p in sorted(occupied, key=lambda x: x['start']):
                require(pos <= p['start'] < p['end'] <= fe, 'font resource disjoint ownership')
                if pos < p['start']:
                    require(content(pos, p['start']) == original[pos-BASE:p['start']-BASE],
                            'retained original font/slack bytes')
                    subrows.append(region(pos, p['start'], 'Retained original font bytes / packing slack',
                        'outside compressed prefixes, fixed buffers and conditional pools; not reclaimed'))
                subrows.append(p)
                pos = p['end']
            if pos < fe:
                require(content(pos, fe) == original[pos-BASE:fe-BASE], 'retained final font/slack bytes')
                subrows.append(region(pos, fe, 'Retained original font bytes / packing slack',
                    'outside compressed prefixes, fixed buffers and conditional pools; not reclaimed'))
            exact_partition(subrows, fs, fe)
            require(len(fm['pool_initialization']) == 74 and
                    sum(p['bytes'] for p in fm['font_prefixes']) == plan['encoded_bytes'] and
                    plan['conditional_native_free_payload'] == m['conditional_native_free_payload'] and
                    plan['largest_supplemental_payload'] == m['largest_supplemental_payload'],
                    'font ownership summary matches exact plan')
            font_details = dict(module_manifest=m['manifest'], plan=pin(plan_path),
                physical_font_partition=subrows, pool_registration_enabled=m['pool_registration_enabled'],
                conditional_pool_count=len(fm['pool_initialization']),
                conditional_native_free_payload=m['conditional_native_free_payload'],
                largest_supplemental_payload=m['largest_supplemental_payload'],
                original_font_record_span_bytes=fe-fs, compressed_stream_bytes=plan['encoded_bytes'],
                fixed_controls_bytes=plan['controls_bytes'], fixed_cache_bytes=plan['cache_bytes'],
                initial_pool_extent_bytes=sum(p['bytes'] for p in fm['pool_initialization']),
                native_allocator_reclaimed_bytes_qualified=0,
                offline_initialization_does_not_prove_runtime_registration=True)

    gap(cursor, hi, 'Tail canary after final retained module; not allocator RAM')
    require(runtime['tail_canary']['address'] == cursor and runtime['tail_canary']['bytes'] == hi-cursor,
            'runtime tail canary exact extent')
    require(runtime['used_resident_bytes'] == cursor-lo,
            'used_resident_bytes is high-water span including intermodule canary gaps')
    exact_partition(rows, lo, hi)
    whole = [dict(p) for p in static['physical_CM32_partition'] if p['end'] <= lo]
    whole += rows
    whole += [dict(p) for p in static['physical_CM32_partition'] if p['start'] >= hi]
    for p in whole:
        if p['start'] == static['fonts64']['start'] and font_details:
            p['role'] = 'Repacked 75-font resource area; retained metadata/Chinese, streams, fixed cache and conditional pools'
            p['certainty'] = 'exact frozen font module plan; detailed nonoverlapping physical partition attached'
    exact_partition(whole, BASE, BASE+(32<<20))
    report = dict(schema='si34-exact-candidate-physical-ownership/1',
        inputs=inputs, tool=pin(__file__), candidate_runtime=pin(a.runtime), candidate_image=pin(image_path),
        candidate_name=a.runtime.parent.parent.name, original_static_inventory=pin(a.base_report),
        supersedes_only_static_private_tail_assumptions=True,
        physical_CM32_partition=whole, private_reservation_partition=rows,
        module_bytes=sum(p['bytes'] for p in module_rows),
        canary_bytes=sum(p['bytes'] for p in gaps),
        capsule_pages_verified=len(pages),
        capsule_kinds=dict(Counter(p['kind'] for p in pages)),
        runtime_used_span_includes_canary_gaps=True, font_resources=font_details,
        stock31_comparison_unchanged=True,
        code_rodata_BSS_driver_unknowns_unchanged=static['not_proven'],
        native_allocator_reclaimed_bytes_qualified=0,
        offline_image_verified=True, live_snapshot_inspected=False, model_executed=False,
        physical_execution_allowed=False, sources_modified=False)
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output/'OWNERSHIP.json').write_text(json.dumps(report, indent=2)+'\n')
    text = ['# 候选固定版本的物理 RAM 归属', '',
        f"候选：`{report['candidate_name']}`；runtime SHA-256：`{report['candidate_runtime']['sha256']}`。", '',
        '此表替换旧静态清点中私有尾部的预留假定。模块范围来自当前候选的 `native_modules`，逐字节核对冻结二进制；所有间隙及末尾 canary 也逐字节核对。', '',
        '| 起点 | 终点（不含） | 字节 | 归属 |', '| --- | --- | ---: | --- |']
    text += [f"| `{p['start']:#010x}` | `{p['end']:#010x}` | {p['bytes']:,} | {p['role']} |" for p in whole]
    text += ['', f"当前模块占 {report['module_bytes']:,} B；模块间隙与末尾 canary 合计 {report['canary_bytes']:,} B，全部在原 1792 KiB 私有预留内。`used_resident_bytes` 是包含间隙的高水位跨度，不能当作模块字节之和。", '',
        'code/rodata 精细边界、驱动独占数据与 init-only 生命周期未知项保持原记录；字体增加和原生 BSS 边界结论不变。该离线图不代表活跃内存池统计或系统验收。']
    if font_details:
        text += ['', f"字体区内另有 {font_details['compressed_stream_bytes']:,} B 压缩流、{font_details['fixed_controls_bytes']:,} B 控制区、{font_details['fixed_cache_bytes']:,} B 固定缓存，以及 {font_details['conditional_pool_count']} 个待原生注册的分散区域；完整精确区间在 JSON 的 `font_resources.physical_font_partition`。", '',
            f"条件有效 payload 合计 {font_details['conditional_native_free_payload']:,} B，最大单池 payload {font_details['largest_supplemental_payload']:,} B；两者均不等于已获得普通 cold UI 验收的收益。"]
    text += ['', '**此只读归属图记录的正式回收收益仍为 0 B。**']
    (a.output/'OWNERSHIP.zh-CN.md').write_text('\n'.join(text)+'\n')
    require(all(pin(p['path']) == p for p in inputs), 'all source inputs unchanged')
    print(json.dumps(dict(candidate=report['candidate_name'], regions=len(whole),
        module_bytes=report['module_bytes'], canary_bytes=report['canary_bytes'],
        native_allocator_reclaimed_bytes_qualified=0)))


if __name__ == '__main__':
    main()
