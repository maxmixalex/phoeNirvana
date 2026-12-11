#!/usr/bin/env python3
"""Freeze/build the optional CM24 ordinary-UI Python GC backing allocator.

It reserves no new OS pool and reclaims no bytes. A nonblocking, genuine PSMEM
allocation is attempted before the complete existing original allocator path.
The selected size is carried locally to the unchanged native gc_init.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess

from si34_memory_fontbanks import BASE, RAW_SHA, pin, require

ROOT=Path(__file__).resolve().parents[1]
MODULE_BASE,MODULE_BYTES=0x116c4000,4096
ALLOC_HOOK,SIZE_HOOK=0x114ff01c,0x10374a98
LEGACY_STATS=['calls','preferred_attempts','preferred_successes','original_fallback_calls',
       'original_fallback_successes','original_fallback_failures','last_preferred_status',
       'last_pointer','last_selected_bytes','nondefault_size_bypasses','non_PSMEM_or_unready_bypasses']
STATS=LEGACY_STATS+['tier0_attempts','tier0_successes','tier1_attempts','tier1_successes',
    'tier2_attempts','tier2_successes','reserve_skips']
RESERVE_BYTES=524288
PLACEMENT_STATS=['calls','hints_applied','already_best','bypasses','no_fit_or_invalid_scan',
    'scanned_nodes','last_head','last_selected_header','last_request_bytes',
    'last_free_before','last_free_after','last_native_status','no_memory',
    'other_error','lowest_observed_free_after','completed']
PLACEMENT_NODE_LIMIT=256


def allocation_tiers(preferred):
    require(preferred%4096==0 and 262144<=preferred<=1048576,'preferred arena bound/alignment')
    return [n for n in dict.fromkeys([preferred,786432,524288]) if 262144<n<=preferred]


def config_text(preferred,adaptive=True,placement=False):
    require(preferred%4096==0 and 262144<=preferred<=1048576,'preferred arena bound/alignment')
    text='#define PNPY_PREFERRED_BYTES '+hex(preferred)+'\n'
    if not adaptive:return text
    tiers=allocation_tiers(preferred)
    text+='#define PNPY_RESERVE_BYTES '+hex(RESERVE_BYTES)+'\n'
    text+='#define PNPY_TIER_COUNT '+str(len(tiers))+'\n'
    for i,n in enumerate(tiers+[0]*(3-len(tiers))):text+='#define PNPY_TIER_'+str(i)+' '+hex(n)+'\n'
    if placement:
        text+='#define PNPY_BEST_FIT_HINT 1\n#define PNPY_PLACEMENT_NODE_LIMIT '+str(PLACEMENT_NODE_LIMIT)+'\n'
    return text


def linker_text():
    return ('ENTRY(pnpy_arena_alloc)\nSECTIONS {\n . = 0x116c4000;\n'
        ' .text : { *(.text*) *(.rodata*) }\n . = ALIGN(4);\n'
        ' .data : { *(.data*) } .bss : { *(.bss*) *(COMMON) }\n'
        ' ASSERT(. <= 0x116c5000, "Python arena module exceeds reservation")\n}\n')


def decode_elf(data):
    from elftools.elf.elffile import ELFFile
    elf=ELFFile(io.BytesIO(data))
    require(elf['e_machine']=='EM_ARM' and elf['e_entry']==MODULE_BASE,'ARM module entry')
    symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()if s.name}
    out=bytearray(MODULE_BYTES);used=0;occupied=[]
    for seg in elf.iter_segments():
        if seg['p_type']!='PT_LOAD' or not seg['p_memsz']:continue
        start=seg['p_vaddr'];end=start+seg['p_memsz']
        require(MODULE_BASE<=start<end<=MODULE_BASE+MODULE_BYTES,'ELF module span')
        require(not any(start<hi and lo<end for lo,hi in occupied),'overlapping ELF load ranges')
        occupied.append((start,end));off=start-MODULE_BASE
        out[off:off+seg['p_filesz']]=seg.data();used=max(used,end-MODULE_BASE)
    require(symbols.get('pnpy_arena_alloc')==MODULE_BASE and
        MODULE_BASE<=symbols.get('pnpy_stats',0)<=MODULE_BASE+MODULE_BYTES-44,'module symbols')
    return bytes(out),symbols,used


def hooks(raw,symbols):
    require(struct.unpack_from('<I',raw,ALLOC_HOOK-BASE)[0]==0xebb8a8af,'existing checked arena allocator call')
    require(struct.unpack_from('<I',raw,SIZE_HOOK-BASE)[0]==0xe5941000,'original arena-size load')
    offset=symbols['pnpy_arena_alloc']-ALLOC_HOOK-8
    require(offset%4==0 and -(1<<25)<=offset<(1<<25),'ARM BL range')
    return [dict(address=ALLOC_HOOK,before=0xebb8a8af,
        after=0xeb000000|((offset>>2)&0xffffff),target=symbols['pnpy_arena_alloc'],
        symbol='pnpy_arena_alloc',kind='BL'),
        dict(address=SIZE_HOOK,before=0xe5941000,after=0xe1a01007,
        kind='mov r1,r7',local_selected_size=True)]


def contract(module):
    require(module['schema'] in ('si34-native-python-arena-module/1','si34-native-python-arena-module/2',
        'si34-native-python-arena-module/3') and
        module['module_start']==MODULE_BASE and module['module_bytes']==MODULE_BYTES,
        'Python module identity/span')
    for item in module['frozen_sources']:
        require(pin(item['path'])==item,'frozen source binding')
    require(pin(module['raw']['path'])==module['raw'] and module['raw']['sha256']==RAW_SHA,'exact raw binding')
    for key in ('object','elf','binary','config','linker'):
        require(pin(module[key]['path'])==module[key],key+' binding')
    preferred=module['preferred_bytes'];adaptive=not module['schema'].endswith('/1')
    placement=module['schema'].endswith('/3')
    require(Path(module['config']['path']).read_text()==config_text(preferred,adaptive,placement),'generated config')
    require(Path(module['linker']['path']).read_text()==linker_text(),'generated linker')
    blob,symbols,used=decode_elf(Path(module['elf']['path']).read_bytes())
    require(blob==Path(module['binary']['path']).read_bytes() and symbols==module['symbols'] and
        used==module['used_bytes'],'ELF/binary/symbol reconstruction')
    require(module['hooks']==hooks(Path(module['raw']['path']).read_bytes(),symbols),'independent native hook reconstruction')
    require(module['original_fallback_bytes']==262144 and module['stats_fields']==(STATS if adaptive else LEGACY_STATS) and
        module['native_allocator_reclaimed_bytes']==0 and module['global_heap_size_modified'] is False,
        'Python allocation policy')
    if adaptive:
        require(module['allocation_tiers_bytes']==allocation_tiers(preferred) and
            module['PSMEM_preferred_reserve_bytes']==RESERVE_BYTES and
            module['allocation_overhead_allowance_bytes']==64 and
            module['reserve_is_contiguous_space_guarantee'] is False,'bounded adaptive allocation policy')
    if placement:
        require(pin(module['placement_object']['path'])==module['placement_object'],'placement object binding')
        require(module['placement']==placement_policy(),'bounded native placement contract')
        require(MODULE_BASE<=symbols.get('pnpy_place_allocate',0)<MODULE_BASE+MODULE_BYTES and
            MODULE_BASE<=symbols.get('pnpy_placement_stats',0)<=MODULE_BASE+MODULE_BYTES-4*len(PLACEMENT_STATS),
            'placement function/counter bounds')
    spans=[]
    for name,fields in counter_regions(module):
        start=symbols[name];end=start+4*len(fields)
        require(MODULE_BASE<=start<end<=MODULE_BASE+MODULE_BYTES and
            not any(start<hi and lo<end for lo,hi in spans),'mutable counter bounds/overlap')
        spans.append((start,end))
    return blob


def placement_policy():
    return dict(kind='best-fit-search-cursor-hint',experimental=True,default_capacity_unchanged=True,
        maximum_free_nodes=PLACEMENT_NODE_LIMIT,stats_fields=PLACEMENT_STATS,
        native_allocate=0x103a9404,native_protect=0x1042c188,native_unprotect=0x1042c1f0,
        native_stack_check=0x1042bf50,pool=0x11482568,pool_protection_offset=12,
        search_cursor_offset=52,only_allocator_metadata_write='validated existing search cursor',
        original_links_counters_split_merge_free_unchanged=True,
        native_protection_released_before_original_allocator=True,nested_protection_bypassed=True,
        preemption_can_change_selected_extent=True,atomic_reservation=False,
        live_arena_relocation=False,live_arena_release=False)


def counter_regions(module):
    """The only mutable regions excluded from live static-code observations."""
    regions=[('pnpy_stats',module['stats_fields'])]
    if module['schema'].endswith('/3'):
        regions.append(('pnpy_placement_stats',module['placement']['stats_fields']))
    return regions


def observation_image(data,module):
    """Reset declared counters in a host copy; never write the supplied guest RAM."""
    blob=contract(module);checked=bytearray(data)
    for name,fields in counter_regions(module):
        address=module['symbols'][name];count=4*len(fields)
        checked[address-BASE:address-BASE+count]=blob[address-MODULE_BASE:address-MODULE_BASE+count]
    return checked


def load_module(path):
    module=json.loads(Path(path).read_text());contract(module);return module


def apply_python_arena(data,module,*,reservation_start,reservation_end,canary_value):
    blob=contract(module);start=MODULE_BASE;end=start+len(blob)
    require(reservation_start<=start<end<=reservation_end and end<=BASE+len(data),'Python reservation bounds')
    require(data[start-BASE:end-BASE]==bytes([canary_value])*len(blob),'Python page is not unused canary')
    out=bytearray(data)
    for patch in module['hooks']:
        off=patch['address']-BASE
        require(struct.unpack_from('<I',data,off)[0]==patch['before'],'Python original hook differs')
        struct.pack_into('<I',out,off,patch['after'])
    out[start-BASE:end-BASE]=blob
    verify_python_arena(out,module)
    return bytes(out),module['hooks']


def verify_python_arena(data,module):
    blob=contract(module)
    require(bytes(data[MODULE_BASE-BASE:MODULE_BASE-BASE+len(blob)])==blob,'Python module bytes differ')
    for patch in module['hooks']:
        require(struct.unpack_from('<I',data,patch['address']-BASE)[0]==patch['after'],'Python hook differs')
    raw=Path(module['raw']['path']).read_bytes()
    for lo,hi in [(0x103743e4,0x10374424),(0x10379844,0x103798dc),
                  (0x1013a834,0x1013a85c),(0x10373d1c,0x10373d24),(0x1132b4f4,0x1132b4f8)]:
        require(bytes(data[lo-BASE:hi-BASE])==raw[lo-BASE:hi-BASE],'preserved Python ABI site differs')
    for lo,hi in [(0x10374a54,0x10374cbc),(0x114ff00c,0x114ff04c)]:
        expected=bytearray(raw[lo-BASE:hi-BASE])
        for patch in module['hooks']:
            if lo<=patch['address']<hi:struct.pack_into('<I',expected,patch['address']-lo,patch['after'])
        require(bytes(data[lo-BASE:hi-BASE])==expected,'initializer or existing failure cleanup changed')
    return dict(passed=True,module_start=MODULE_BASE,module_bytes=MODULE_BYTES,
        hooks_checked=2,preferred_bytes=module['preferred_bytes'],fallback_bytes=262144,
        selected_size_local=True,original_gc_init_and_destructor_preserved=True,
        other_initializer_preserved=True,native_allocator_reclaimed_bytes=0,
        ordinary_UI_qualified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','compiler','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--preferred-bytes',type=int,default=1048576)
    p.add_argument('--placement',choices=('native','best-fit-hint'),default='native',
        help='experimental bounded native search-cursor placement; unchanged capacities')
    a=p.parse_args();placement=a.placement=='best-fit-hint'
    config=config_text(a.preferred_bytes,placement=placement)
    require(pin(a.raw)['sha256']==RAW_SHA,'exact raw input required')
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    source=a.output/'source';source.mkdir()
    frozen=[]
    adjacent=Path(__file__).resolve().parent
    assembly=adjacent/'cm24_python_arena.S'
    helper=adjacent/'si34_memory_fontbanks.py'
    if not assembly.exists():assembly=ROOT/'src/compat/cm24_python_arena.S'
    if not helper.exists():helper=ROOT/'tools/si34_memory_fontbanks.py'
    placement_source=adjacent/'cm24_python_placement.c'
    if not placement_source.exists():placement_source=ROOT/'src/compat/cm24_python_placement.c'
    for src in [assembly,Path(__file__),helper]+([placement_source]if placement else []):
        dst=source/src.name;shutil.copyfile(src,dst);frozen.append(pin(dst))
    raw_path=source/'CM24.raw';shutil.copyfile(a.raw,raw_path)
    config_path=source/'python-arena-config.h';config_path.write_text(config)
    linker=source/'python-arena.ld';linker.write_text(linker_text())
    elf_path=a.output/'python-arena.elf'
    object_path=a.output/'python-arena.o'
    commands=[[str(a.compiler.resolve()),'-mcpu=arm926ej-s','-marm','-ffreestanding',
        '-I'+str(source),'-c',str(source/'cm24_python_arena.S'),'-o',str(object_path)]]
    objects=[str(object_path)]
    if placement:
        placement_object=a.output/'python-placement.o';objects.append(str(placement_object))
        commands.append([str(a.compiler.resolve()),'-mcpu=arm926ej-s','-marm','-std=c11','-Os',
            '-ffreestanding','-fno-builtin','-fno-common','-fno-unwind-tables',
            '-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
            '-I'+str(source),'-c',str(source/'cm24_python_placement.c'),'-o',str(placement_object)])
    commands.append([str(a.compiler.resolve()),'-mcpu=arm926ej-s','-marm','-nostdlib',
        '-Wl,--build-id=none','-Wl,-T,'+str(linker),*objects,'-o',str(elf_path)])
    log=[]
    for cmd in commands:
        r=subprocess.run(cmd,capture_output=True,text=True);log.append(r.stdout+r.stderr)
        (a.output/'build.log').write_text(''.join(log))
        require(r.returncode==0,'Python module compile failed: '+r.stderr)
    blob,symbols,used=decode_elf(elf_path.read_bytes())
    binary=a.output/'python-arena.bin';binary.write_bytes(blob)
    manifest=dict(schema='si34-native-python-arena-module/'+('3'if placement else '2'),raw=pin(raw_path),frozen_sources=frozen,
        origin_raw=pin(a.raw),compiler=pin(a.compiler),compile_commands=commands,config=pin(config_path),
        linker=pin(linker),object=pin(object_path),elf=pin(elf_path),binary=pin(binary),symbols=symbols,used_bytes=used,
        module_start=MODULE_BASE,module_bytes=MODULE_BYTES,preferred_bytes=a.preferred_bytes,
        allocation_tiers_bytes=allocation_tiers(a.preferred_bytes),PSMEM_preferred_reserve_bytes=RESERVE_BYTES,
        reserve_is_contiguous_space_guarantee=False,allocation_overhead_allowance_bytes=64,
        original_fallback_bytes=262144,hooks=hooks(raw_path.read_bytes(),symbols),stats_fields=STATS,
        global_heap_size_modified=False,native_allocator_reclaimed_bytes=0,
        arena_owner='original PSMEM DMC allocation with native header/free ABI',
        preferred_attempt_nonblocking=True,original_allocation_failure_path_preserved=True,
        local_register_contract='Initializer saves caller r7; chosen bytes in r7 until gc_init; r7 first subsequent explicit write at 0x10374bb8.',
        ordinary_UI_qualified=False,physical_hardware=False)
    if placement:manifest.update(placement_object=pin(placement_object),placement=placement_policy())
    contract(manifest)
    path=a.output/'MODULE.json';path.write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps(dict(module=pin(path),used_bytes=used,preferred_bytes=a.preferred_bytes,hooks=2)))


if __name__=='__main__':main()
