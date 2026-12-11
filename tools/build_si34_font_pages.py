#!/usr/bin/env python3
"""Build/apply/verify a controlled original-address independent-font-page module.

The default candidate registers no allocator pools. --enable-pools adds lazy
native registration at the existing dynamic malloc call. Neither flag certifies
ordinary cold UI, complete consumers or reclaimed product RAM by itself.
"""
import argparse
import ast
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import shutil

from si34_memory_fontbanks import BASE,pin,require
from si34_font_page_codec import make_plan,include
from si34_font_pages_component import wrappers

ROOT=Path(__file__).resolve().parents[1]
MODULE_BASE,MODULE_BYTES=0x116c6000,16384
MALLOC_CALL=0x10421160


def bound_file(binding):
    path=Path(binding['path']);require(pin(path)==binding,'font page artifact binding')
    return path.read_bytes()


def pool_initialization(raw,plan,prefixes,fixed,retained):
    """Initialize only fully encoded final pool pages, not allocator capacity."""
    out=[];excluded=[(r['address'],r['address']+r['bytes']) for r in prefixes+fixed+retained]
    for f in plan['fonts']:
        address,count=f['start'],f['bytes'];end=address+count
        require(address%4096==0 and count>0 and count%4096==0,'pool initialization page alignment')
        require(f['complete_start']<=address<end<=f['complete_end'],'pool initialization leaves own bitmap')
        require(all(plan['page_map'][(p-plan['map_start'])//4096] for p in range(address,end,4096)),
            'pool initialization overwrites unencoded original page')
        require(not any(address<b and a<end for a,b in excluded),'pool initialization overlaps retained/prefix/fixed/other pool')
        excluded.append((address,end))
        out.append(dict(font=f['font'],address=address,bytes=count,value=0,
            before_sha256=hashlib.sha256(raw[address-BASE:end-BASE]).hexdigest(),
            after_sha256=hashlib.sha256(bytes(count)).hexdigest()))
    return out


def contract(module):
    require(module['schema']=='si34-native-font-pages-module/1' and
        module['module_start']==MODULE_BASE and module['module_bytes']==MODULE_BYTES and
        module['native_allocator_reclaimed_bytes']==0,'font page module contract')
    blob=bound_file(module['binary']);streams=bound_file(module['streams'])
    require(len(blob)==MODULE_BYTES,'module reservation length')
    require(len(module['hooks'])==26 and len(module['font_prefixes'])==74,'pinned hook/prefix counts')
    source_root=Path(module['binary']['path']).parent/'source'
    require(module.get('frozen_sources'),'frozen source inventory required')
    for source in module['frozen_sources']:
        require(Path(source['path']).is_relative_to(source_root),'unfrozen module source path')
        bound_file(source)
    frozen_paths={x['path'] for x in module['frozen_sources']}
    for source in module['sources']:
        require(source['path'] in frozen_paths,'compiled source missing from frozen inventory')
        bound_file(source)
    require(str(source_root/'src/compat/cm24_font_bank.h') in frozen_paths,'decoder header is not frozen')
    for name in ('raw','tool','generated_directory','linker'):
        require(Path(module[name]['path']).is_relative_to(source_root),'unfrozen '+name)
        bound_file(module[name])
    raw=bound_file(module['raw']);plan,writes=make_plan(raw)
    require(plan==json.loads(bound_file(module['plan'])),'independent font ownership recomputation')
    require(streams==b''.join(data for _,data in writes),'independent compressed page recomputation')
    cursor=0;prefixes=[]
    for address,data in writes:
        prefixes.append(dict(address=address,bytes=len(data),stream_offset=cursor,
            before_sha256=hashlib.sha256(raw[address-BASE:address-BASE+len(data)]).hexdigest(),
            after_sha256=hashlib.sha256(data).hexdigest()))
        cursor+=len(data)
    require(module['font_prefixes']==prefixes,'font prefix ownership/order/hash differs')
    fixed=[dict(role=role,address=plan[role+'_address'],bytes=plan[role+'_bytes'],
        before_sha256=hashlib.sha256(raw[plan[role+'_address']-BASE:plan[role+'_address']-BASE+plan[role+'_bytes']]).hexdigest())
        for role in ('controls','cache')]
    require(module['fixed_storage']==fixed,'fixed cache/control ownership differs')
    retained=[];cursor=plan['map_start']
    for block in plan['blocks']:
        address=block['address']
        if address>cursor:retained.append((cursor,address-cursor))
        cursor=address+4096
    if cursor<plan['map_end']:retained.append((cursor,plan['map_end']-cursor))
    require(module['retained_regions']==[dict(address=p,bytes=n,
        sha256=hashlib.sha256(raw[p-BASE:p-BASE+n]).hexdigest()) for p,n in retained],
        'retained font/Chinese/edge inventory differs')
    require(module['pool_initialization']==pool_initialization(raw,plan,prefixes,fixed,module['retained_regions']),
        'pool startup initialization differs from final encoded ownership')
    from elftools.elf.elffile import ELFFile
    elf=ELFFile(io.BytesIO(bound_file(module['elf'])))
    require(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','ARM ELF identity')
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    require(symbols==module['symbols'],'ELF symbol table differs')
    rebuilt=bytearray(MODULE_BYTES);used=0;ranges=[]
    for segment in elf.iter_segments():
        if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
        start=segment['p_vaddr'];end=start+segment['p_memsz'];count=segment['p_filesz']
        require(MODULE_BASE<=start<end<=MODULE_BASE+MODULE_BYTES and count<=segment['p_memsz'],'ELF load ownership')
        require(not any(start<b and a<end for a,b in ranges),'ELF overlapping loads');ranges.append((start,end))
        rebuilt[start-MODULE_BASE:start-MODULE_BASE+count]=segment.data();used=max(used,end-MODULE_BASE)
    require(bytes(rebuilt)==blob and used==module['used_bytes'],'ELF/binary/BSS disagreement')
    _,expected=wrappers(raw)
    expected.append(dict(address=MALLOC_CALL,before=0xeb000000|(((0x103a9404-MALLOC_CALL-8)>>2)&0xffffff),
        symbol='pnv_malloc',link=True))
    for hook in expected:
        offset=symbols[hook['symbol']]-hook['address']-8
        require(offset%4==0 and -(1<<25)<=offset<(1<<25),'native branch encoding range')
        hook['after']=(hook['before']&0xf0000000)|0x0a000000|((offset>>2)&0xffffff)
        if hook.get('link'):hook['after']|=0x01000000
        hook['target']=symbols[hook['symbol']]
    require(module['hooks']==expected,'independently reconstructed 26 native hooks')
    return blob,streams


def freeze_sources(output,raw_path):
    """Freeze the builder's transitive local Python imports and actual C inputs."""
    source=output/'source';source.mkdir();todo=[Path(__file__).resolve()];seen=set()
    while todo:
        path=todo.pop()
        if path in seen:continue
        seen.add(path);destination=source/'tools'/path.name;destination.parent.mkdir(exist_ok=True)
        shutil.copyfile(path,destination)
        tree=ast.parse(path.read_text())
        for node in ast.walk(tree):
            names=[]
            if isinstance(node,ast.Import):names=[a.name.split('.')[0] for a in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:names=[node.module.split('.')[0]]
            for name in names:
                local=ROOT/'tools'/(name+'.py')
                if local.is_file():todo.append(local.resolve())
    target=source/'src/compat';target.mkdir(parents=True)
    for name in ('cm24_font_pages.c','cm24_font_bank.c','cm24_font_bank.h'):
        shutil.copyfile(ROOT/'src/compat'/name,target/name)
    shutil.copyfile(raw_path,source/'CM24.raw')
    return source


def apply_font_pages(data,module,*,reservation_start,reservation_end,canary_value):
    blob,streams=contract(module)
    require(reservation_start<=MODULE_BASE and MODULE_BASE+MODULE_BYTES<=reservation_end,
        'font page module leaves reservation')
    require(MODULE_BASE+MODULE_BYTES<=BASE+len(data),'font page module leaves runtime')
    require(data[MODULE_BASE-BASE:MODULE_BASE-BASE+MODULE_BYTES]==bytes([canary_value])*MODULE_BYTES,
        'font module region is not unused canary')
    out=bytearray(data);edits=[]
    for patch in module['hooks']:
        offset=patch['address']-BASE
        require(struct.unpack_from('<I',data,offset)[0]==patch['before'],'font page hook original differs')
        struct.pack_into('<I',out,offset,patch['after']);edits.append(patch)
    for region in module['font_prefixes']:
        start=region['address']-BASE;count=region['bytes'];offset=region['stream_offset']
        require(hashlib.sha256(data[start:start+count]).hexdigest()==region['before_sha256'],
            'font prefix original bytes differ')
        block=streams[offset:offset+count]
        require(len(block)==count and hashlib.sha256(block).hexdigest()==region['after_sha256'],'font prefix stream')
        out[start:start+count]=block
    for region in module['fixed_storage']:
        start=region['address']-BASE;count=region['bytes']
        require(hashlib.sha256(data[start:start+count]).hexdigest()==region['before_sha256'],
            'font fixed cache/control original bytes differ')
        out[start:start+count]=bytes(count)
    for region in module['pool_initialization']:
        start=region['address']-BASE;count=region['bytes']
        require(hashlib.sha256(data[start:start+count]).hexdigest()==region['before_sha256'],
            'pool startup original bytes differ')
        out[start:start+count]=bytes(count)
    out[MODULE_BASE-BASE:MODULE_BASE-BASE+MODULE_BYTES]=blob
    require(verify_font_pages(out,module)['passed'],'font page post-apply verification')
    return bytes(out),edits


def verify_font_pages(data,module):
    blob,streams=contract(module)
    require(bytes(data[MODULE_BASE-BASE:MODULE_BASE-BASE+MODULE_BYTES])==blob,'font page module bytes differ')
    for patch in module['hooks']:
        require(struct.unpack_from('<I',data,patch['address']-BASE)[0]==patch['after'],'font page hook differs')
    for region in module['font_prefixes']:
        start=region['address']-BASE;count=region['bytes'];offset=region['stream_offset']
        require(bytes(data[start:start+count])==streams[offset:offset+count],'font compressed prefix differs')
    for region in module['fixed_storage']:
        start=region['address']-BASE;count=region['bytes']
        require(bytes(data[start:start+count])==bytes(count),'font cache/control startup bytes differ')
    for region in module['pool_initialization']:
        start=region['address']-BASE;count=region['bytes']
        require(bytes(data[start:start+count])==bytes(count),'font pool startup bytes differ')
    # Pinned immutable/initial mutable font bytes outside complete virtual pages
    # must still be original; runtime guards never relocate these addresses.
    for region in module['retained_regions']:
        start=region['address']-BASE
        require(hashlib.sha256(data[start:start+region['bytes']]).hexdigest()==region['sha256'],
            'retained font metadata/Chinese/edge changed')
    return dict(passed=True,module_start=MODULE_BASE,module_bytes=MODULE_BYTES,
        hooks_checked=len(module['hooks']),prefixes_checked=len(module['font_prefixes']),
        retained_regions_checked=len(module['retained_regions']),new_VA_mapping=False,
        initialized_pool_bytes=sum(x['bytes'] for x in module['pool_initialization']),
        initialization_is_not_allocator_reclamation=True,
        pool_registration_enabled=module['pool_registration_enabled'],
        conditional_native_free_payload=module['conditional_native_free_payload'],
        largest_supplemental_payload=module['largest_supplemental_payload'],
        native_allocator_reclaimed_bytes=0,cold_boot_acceptance_required=True)


def build(raw_path,compiler,output,enable_pools=False):
    from elftools.elf.elffile import ELFFile
    raw=raw_path.read_bytes();plan,writes=make_plan(raw)
    output.mkdir(parents=True,exist_ok=False)
    frozen=freeze_sources(output,raw_path)
    (output/'PLAN.json').write_text(json.dumps(plan,indent=2)+'\n')
    directory=frozen/'font-pages.inc';directory.write_text(include(plan))
    asm,hooks=wrappers(raw);assembly=frozen/'loads.S';assembly.write_text(asm)
    linker=frozen/'pages.ld';linker.write_text('ENTRY(pnv_read)\nSECTIONS { . = 0x116c6000;\n'
        '.text : { *(.text*) *(.rodata*) } . = ALIGN(4); .data : { *(.data*) }\n'
        '.bss : { *(.bss*) *(COMMON) } ASSERT(. <= 0x116ca000,"font page module exceeds reserve") }\n')
    elf_path=output/'pages.elf'
    sources=[frozen/'src/compat/cm24_font_pages.c',frozen/'src/compat/cm24_font_bank.c',assembly]
    cmd=[str(compiler),'-mcpu=arm926ej-s','-marm','-Os','-ffreestanding','-fno-builtin',
        '-fno-common','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fstack-usage',
        '-Wall','-Wextra','-Werror','-nostdlib','-I'+str(frozen),'-DPNV_STARTUP_ENABLE='+str(int(enable_pools)),
        '-Wl,-T,'+str(linker),'-Wl,--build-id=none',*[str(p) for p in sources],'-o',str(elf_path)]
    r=subprocess.run(cmd,capture_output=True,text=True);(output/'build.log').write_text(r.stdout+r.stderr)
    require(r.returncode==0,'font pages compile: '+r.stderr)
    elf=ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    binary=bytearray(MODULE_BYTES);used=0
    for segment in elf.iter_segments():
        if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
        start=segment['p_vaddr'];end=start+segment['p_memsz']
        require(MODULE_BASE<=start<end<=MODULE_BASE+MODULE_BYTES,'font module segment')
        binary[start-MODULE_BASE:start-MODULE_BASE+segment['p_filesz']]=segment.data()
        used=max(used,end-MODULE_BASE)
    binary_path=output/'pages.bin';binary_path.write_bytes(binary)
    expected=0xeb000000|(((0x103a9404-MALLOC_CALL-8)>>2)&0xffffff)
    require(struct.unpack_from('<I',raw,MALLOC_CALL-BASE)[0]==expected,'native malloc dynamic call')
    hooks.append(dict(address=MALLOC_CALL,before=expected,symbol='pnv_malloc',link=True))
    for hook in hooks:
        offset=symbols[hook['symbol']]-hook['address']-8
        require(offset%4==0 and -(1<<25)<=offset<(1<<25),'font page hook range')
        hook['after']=(hook['before']&0xf0000000)|0x0a000000|((offset>>2)&0xffffff)
        if hook.get('link'):hook['after']|=0x01000000
        hook['target']=symbols[hook['symbol']]
    packed=bytearray();prefixes=[]
    for address,data in writes:
        prefixes.append(dict(address=address,bytes=len(data),stream_offset=len(packed),
            before_sha256=hashlib.sha256(raw[address-BASE:address-BASE+len(data)]).hexdigest(),
            after_sha256=hashlib.sha256(data).hexdigest()))
        packed.extend(data)
    streams=output/'page-streams.bin';streams.write_bytes(packed)
    fixed=[dict(role=role,address=plan[role+'_address'],bytes=plan[role+'_bytes'],
        before_sha256=hashlib.sha256(raw[plan[role+'_address']-BASE:plan[role+'_address']-BASE+plan[role+'_bytes']]).hexdigest())
        for role in ('controls','cache')]
    retained=[];cursor=plan['map_start']
    for block in plan['blocks']:
        address=block['address']
        if address>cursor:retained.append((cursor,address-cursor))
        cursor=address+4096
    if cursor<plan['map_end']:retained.append((cursor,plan['map_end']-cursor))
    retained=[dict(address=p,bytes=n,
        sha256=hashlib.sha256(raw[p-BASE:p-BASE+n]).hexdigest()) for p,n in retained]
    manifest=dict(schema='si34-native-font-pages-module/1',raw=pin(frozen/'CM24.raw'),compiler=pin(compiler),
        tool=pin(frozen/'tools'/Path(__file__).name),sources=[pin(p) for p in sources],generated_directory=pin(directory),
        frozen_sources=[pin(p) for p in sorted(frozen.rglob('*')) if p.is_file()],original_raw=pin(raw_path),
        linker=pin(linker),compile_command=cmd,elf=pin(elf_path),binary=pin(binary_path),streams=pin(streams),
        module_start=MODULE_BASE,module_bytes=MODULE_BYTES,used_bytes=used,symbols=symbols,hooks=hooks,
        font_prefixes=prefixes,fixed_storage=fixed,retained_regions=retained,
        pool_initialization=pool_initialization(raw,plan,prefixes,fixed,retained),
        plan=pin(output/'PLAN.json'),pool_registration_enabled=enable_pools,
        conditional_native_free_payload=plan['conditional_native_free_payload'],
        largest_supplemental_payload=plan['largest_supplemental_payload'],
        font_header_or_row_relocation=False,new_VA_mapping=False,Chinese_original_retained=True,
        cache_borrowed_pointers=False,heap_needed_for_decode=False,
        initialization='first ordinary dynamic malloc after exact PSMEM descriptor11482568 is created and published through11330390; early SYS and concurrent/reentrant requests use original pool',
        native_allocator_reclaimed_bytes=0,full_cold_boot_accepted=False,complete_consumer_closure_proven=False,
        product_complete=False,dynamic_tests_required=['complete native ROP scalar reads and source identity',
            'bounded critical section and task/nonlocal boundaries','ordinary Launcher cold boot and UI/app/language regressions'])
    (output/'MODULE.json').write_text(json.dumps(manifest,indent=2)+'\n')
    contract(manifest)
    return manifest


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','compiler','output'):ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--enable-pools',action='store_true');a=ap.parse_args()
    m=build(a.raw,a.compiler,a.output,a.enable_pools)
    print(json.dumps(dict(module=str(a.output/'MODULE.json'),used_bytes=m['used_bytes'],
        pool_registration_enabled=a.enable_pools,conditional_native_free_payload=m['conditional_native_free_payload'],
        native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
