#!/usr/bin/env python3
"""Read-only CM24/stock31 storage and RAM ownership inventory.

Native initialization literals identify RW and zero-initialization boundaries.
They are not an ELF section map, and neither zero bytes nor missing trace hits
authorize reclaiming code, drivers, data, or alignment gaps.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

from si34_memory_fontbanks import BASE,RAW_SHA,font_records,pin,require
from si3_memory_layout import layout

STOCK_SHA='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'


def font_inventory(raw):
    out=[]
    for match in re.finditer(b'NU__FONT',raw):
        offset=match.start()-60
        if offset<0:continue
        name=raw[offset+4:offset+36].split(b'\0')[0]
        if not name.startswith(b'tinspire'):continue
        size,bitmap,pixels=[struct.unpack_from('<I',raw,offset+x)[0] for x in (0x48,0x8c,0x94)]
        require(0x100<bitmap<pixels<size<=len(raw)-offset,'font record ownership')
        out.append(dict(name=name.decode('ascii'),start=BASE+offset,end=BASE+offset+size,
            bytes=size,metadata_bytes=pixels,pixel_bytes=size-pixels,
            bits_per_pixel=struct.unpack_from('<H',raw,offset+bitmap+24)[0],
            pixel_sha256=hashlib.sha256(raw[offset+pixels:offset+size]).hexdigest()))
    require(all((a['end']+3)&~3==b['start'] for a,b in zip(out,out[1:])),'packed font chain')
    return dict(count=len(out),start=out[0]['start'],end=out[-1]['end'],
        span_bytes=out[-1]['end']-out[0]['start'],records=out)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ('raw','stock31','runtime','capsule','stock31-memory','os64-memory','output'):
        ap.add_argument('--'+n,type=Path,required=True)
    a=ap.parse_args();raw=a.raw.read_bytes();old=a.stock31.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==RAW_SHA and hashlib.sha256(old).hexdigest()==STOCK_SHA,'exact source pair')
    require(len(font_records(raw))==75,'existing strict CM24 font parser')
    runtime=json.loads(a.runtime.read_text());capsule=json.loads(a.capsule.read_text())
    native31=json.loads(a.stock31_memory.read_text());native64=json.loads(a.os64_memory.read_text())
    require(runtime['resident_reservation_kib']==1792 and runtime['reserved_end']==0x116fc000,'owner1792 layout')
    word=lambda data,p:struct.unpack_from('<I',data,p-BASE)[0]
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    init=[]
    for name,data,zero,copy,values in [
        ('CM24',raw,(0x1042b0a4,0x1042b0c0),(0x1042b078,0x1042b0a4),
            (0x1042ae50,0x1042ae54,0x1042ae5c,0x1042ae60,0x1042ae64)),
        ('stock31',old,(0x102dcb10,0x102dcb2c),(0x102dcae4,0x102dcb10),
            (0x102dc5f0,0x102dc5f4,0x102dc5f8,0x102dc5fc,0x102dc600))]:
        descriptors=[dict(address=p,value=word(data,p)) for p in values]
        routines=[]
        for label,(lo,hi) in [('zero-initialize',zero),('conditional-RW-copy',copy)]:
            routines.append(dict(role=label,start=lo,end=hi,
                sha256=hashlib.sha256(data[lo-BASE:hi-BASE]).hexdigest(),
                instructions=[dict(address=i.address,mnemonic=i.mnemonic,operands=i.op_str)
                    for i in md.disasm(data[lo-BASE:hi-BASE],lo)]))
        init.append(dict(image=name,literals=descriptors,routines=routines,
            BSS_start=descriptors[0]['value'],BSS_end=descriptors[1]['value'],
            load_source=descriptors[2]['value'],RW_start=descriptors[3]['value'],RW_end=descriptors[4]['value'],
            initial_copy_condition='flag1042ae58=0' if name=='CM24' else 'load_source>=RAM_BASE, so skip ROM-to-RAM copy'))
    require(word(raw,0x1042ae58)==0 and [(x['BSS_start'],x['BSS_end']) for x in init]==
        [(0x113ca000,0x114f8668),(0x10b00000,0x10bc1218)],'native BSS exact boundaries')
    fonts64,fonts31=font_inventory(raw),font_inventory(old)
    old_by_name={f['name']:f for f in fonts31['records']}
    common=[dict(name=f['name'],old_bytes=old_by_name[f['name']]['bytes'],new_bytes=f['bytes'],
        old_bpp=old_by_name[f['name']]['bits_per_pixel'],new_bpp=f['bits_per_pixel'],
        pixels_identical=f['pixel_sha256']==old_by_name[f['name']]['pixel_sha256'])
        for f in fonts64['records'] if f['name'] in old_by_name]
    rows=[]
    def part(start,end,role,certainty,reclaim='retained'):
        require(start<end and (not rows or rows[-1]['end']==start),'contiguous top-level partition')
        rows.append(dict(start=start,end=end,bytes=end-start,role=role,certainty=certainty,reclamation=reclaim))
    boundaries=[
        (BASE,0x10c57d08,'Mixed code/RO constants/resources prefix; code-versus-rodata internal split unknown','native RW-load boundary; not an ELF section map'),
        (0x10c57d08,0x10c57e10,'Load-to-RW boundary gap','extent known, contents not exclusive dead ownership'),
        (0x10c57e10,fonts64['start'],'Initialized RW before tinspire fonts','native copy descriptors'),
        (fonts64['start'],fonts64['end'],'75 built-in fonts including mutable metadata and bitmap pixels','strict complete font parser'),
        (fonts64['end'],0x113c9c2c,'Other initialized RW: tables, globals, descriptors and unclassified resources','native copy descriptors'),
        (0x113c9c2c,0x113ca000,'RW-to-BSS alignment gap','not assumed free'),
        (0x113ca000,0x114f8668,'Native zero-initialized BSS','exact original ARM zero loop'),
        (0x114f8668,0x11534000,'Post-BSS static reservation / padding, exact users not yet classified','preserved, no dead-code conclusion'),
        (0x11534000,0x11538000,'Existing CM24 boot/hardware compatibility code and state','reset1042aee0 and startup branches enter this range'),
        (0x11538000,0x1153c000,'SI3/4 shared gateway and compatibility reservation','runtime ELF/reservation manifest'),
        (0x1153c000,0x116c2000,'Private page tables and same-CPU stock31 resident capsule','owner used_resident_bytes=1597440'),
        (0x116c2000,0x116ca000,'Native return/save/font module reservation','authorized bounded module slots'),
        (0x116ca000,0x116fc000,'Remaining private reservation canary; excluded from native allocator','not application free RAM')]
    for values in boundaries:part(*values)
    expected=layout(runtime['reserved_end'])
    for x in expected['fixed_partition_pools']:part(int(x['start'],16),int(x['end'],16),x['name']+' fixed partitions','existing native PART layout')
    for x in expected['dynamic_pools'][:3]:part(int(x['start'],16),int(x['end'],16),x['name']+' native dynamic pool','existing native DYNA layout')
    part(0x11ef0000,0x11f00000,'Active stack alias physical backing / reserved64KiB','existing page-table inventory; not assumed free')
    part(0x11f00000,0x12000000,'nocache native pool; contains USB child pool','nested pool ownership, do not sum child capacity')
    require(sum(r['bytes'] for r in rows)==32<<20,'whole physical CM32 partition')
    old_rows=[]
    for start,end,role in [
        (BASE,0x10921610,'Mixed code/RO constants/resources prefix'),
        (0x10921610,0x10921718,'Load-to-RW boundary gap'),
        (0x10921718,fonts31['start'],'Initialized RW before tinspire fonts'),
        (fonts31['start'],fonts31['end'],'35 built-in tinspire fonts'),
        (fonts31['end'],0x10afaee0,'Other initialized RW'),
        (0x10afaee0,0x10b00000,'RW-to-BSS alignment gap'),
        (0x10b00000,0x10bc1218,'Native zero-initialized BSS'),
        (0x10bc1218,0x11ec0000,'Native SYSMEM, including nested/special allocations'),
        (0x11ec0000,0x11ed0000,'Reserved64KiB; exact ownership not classified here'),
        (0x11ed0000,0x11fd0000,'nocache pool, including nested USB pool'),
        (0x11fd0000,0x12000000,'Top192KiB reservation; exact ownership not classified here')]:
        require(start<end and (not old_rows or old_rows[-1]['end']==start),'contiguous stock31 partition')
        old_rows.append(dict(start=start,end=end,bytes=end-start,role=role,reclamation='retained'))
    native_sys=next(p['descriptor'] for p in native31['pools'] if p['descriptor']['name']=='SYSMEM')
    require(int(native_sys['start'],16)+native_sys['bytes']==0x11ec0000,'stock31 exact SYSMEM endpoint')
    annotations=[
        dict(role='Nucleus dynamic pool core',anchors=[0x103a8eec,0x103a92b8,0x103a9404],decision='required native allocator/locks; retained'),
        dict(role='Native libc fixed/dynamic allocation ABI',anchors=[0x104210e8,0x10421120,0x10421458],decision='only dynamic malloc BL is intercepted; free and partitions execute original code'),
        dict(role='Newer-OS FlashFX device constructor replaced',anchors=[0x104a9580],decision='one entry hook does not close remaining FlashFX code, callbacks, globals, failure/unmount/power users'),
        dict(role='Native Reliance driver/file layer',anchors=[0x104cbea0,0x104cc42c,0x104e0d9c],decision='OS6.4 still executes native files/rename/delete/flush; interface replacement does not remove REL'),
        dict(role='Display and bitmap/font code',anchors=[0x103df0f0,0x103dfd78,0x103e1018,0x103ffa14,0x10432390],decision='required native renderer, synchronization, Unicode and error paths retained'),
        dict(role='Power/MMU paths',anchors=[0x10106d94,0x10106e1c,0x10107330,0x101079a8],decision='sleep/restore changes mappings; initialization-looking code cannot be assumed once-only'),
        dict(role='Native BSS objects',anchors=[0x113f724c,0x11415bb4,0x11458c24,0x11482568,0x11486a5c,0x1149a8f0],decision='power state, USB descriptors, Display semaphore, native pools and graphics globals remain live')]
    pools=lambda report:[dict(descriptor=x['descriptor'],layout=x.get('layout'),
        free=x.get('validated_total_free_payload'),largest=x.get('validated_largest_free_payload'),
        consistent=x.get('free_list_consistent'),reason=x.get('reason')) for x in report['pools']]
    report=dict(schema='si34-OS-static-and-native-ownership/1',raw=pin(a.raw),stock31=pin(a.stock31),
        tool=pin(__file__),runtime=pin(a.runtime),capsule=pin(a.capsule),initialization=init,
        physical_CM32_partition=rows,stock31_physical_CM32_partition=old_rows,driver_and_ABI_annotations=annotations,
        fonts64=fonts64,fonts31=fonts31,common_font_comparison=common,
        source_raw_size_delta=len(raw)-len(old),font_span_delta=fonts64['span_bytes']-fonts31['span_bytes'],
        font_fraction_of_raw_size_delta=(fonts64['span_bytes']-fonts31['span_bytes'])/(len(raw)-len(old)),
        source_images_have_different_BSS_materialization=True,
        private_resident=dict(retained_stock31_code_ranges=capsule['retained_code_ranges'],
            heap=runtime['heap'],locks=runtime['locks'],table_bytes=runtime['table_bytes'],
            capsule_bytes=runtime['capsule_bytes'],used_bytes=runtime['used_resident_bytes'],
            logical_VA_ranges_are_not_additional_physical_capacity=True,
            pages_by_permission={p:sum(x['permissions']==p for x in capsule['pages']) for p in
                sorted(set(x['permissions'] for x in capsule['pages']))}),
        prior_native_endpoints=dict(stock31=dict(source=pin(a.stock31_memory),pools=pools(native31)),
            os64=dict(source=pin(a.os64_memory),pools=pools(native64)),
            overlapping_child_pools_must_not_be_summed=True,endpoints_are_not_highwater_or_identical_workloads=True),
        not_proven=['Complete function/code-versus-rodata section boundaries',
            'Exclusive inactive FlashFX/USB/hardware-driver code and data closure',
            'Init-only reclaim across reset, error, suspend, restore and indirect callbacks',
            'Every BSS object owner and retained pointer',
            'Special stock31 FBSSYSM allocation/extent semantics'],
        trace_absence_is_not_reclaim_evidence=True,no_image_or_snapshot_modified=True,native_allocator_reclaimed_bytes=0)
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'OWNERSHIP.json').write_text(json.dumps(report,indent=2)+'\n')
    lines=['# SI3/4 OS 内存归属（静态只读清点）','',
        '32 MiB 物理地址已无重叠地列完；部分用途明确标为未知。地址覆盖完整不等于所有消费者闭合，也不意味着未知区可回收。','',
        '| 起点 | 终点（不含） | 字节 | 归属 |','| --- | --- | ---: | --- |']
    lines += [f"| `{r['start']:#010x}` | `{r['end']:#010x}` | {r['bytes']:,} | {r['role']} |" for r in rows]
    lines += ['', '原厂3.1与CM24的字体对照：','', '| 镜像 | 字体数 | 字体跨度 | 字体像素格式 |',
        '| --- | ---: | ---: | --- |',f"| 3.1 | {fonts31['count']} | {fonts31['span_bytes']:,} | 全部1bpp |",
        f"| CM24 / 6.4 | {fonts64['count']} | {fonts64['span_bytes']:,} | 中文1bpp，其余74个4bpp |",'',
        f"字体跨度增加 {report['font_span_delta']:,} B，占两份原始输入大小差的 {100*report['font_fraction_of_raw_size_delta']:.2f}%。两份 raw 的 BSS materialization 不同，不能把 raw 文件差直接当实际可用 RAM 差。",'',
        '中文637,472 B像素逐字节相同；元数据仍有差异，不能整条记录互换。所有语言、样式和原生处理路径保留。','',
        '新OS的FlashFX构造入口被替换，只能证明接口改接；并没有建立余下驱动/异常/卸载/电源路径和独占状态的完整闭包。原厂3.1的Reliance/FlashFX/FIM/NTM仍在私有常驻物理页中实际执行。初始化zero-loop定义BSS用途，初始零值不能当作空闲。', '',
        '**产品已回收原生 allocator RAM 仍为0 B；字体候选和冷启动验收由独立证据记录。**']
    (a.output/'OWNERSHIP.zh-CN.md').write_text('\n'.join(lines)+'\n')
    print(json.dumps(dict(font_span_delta=report['font_span_delta'],regions=len(rows),physical_bytes=32<<20,native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
