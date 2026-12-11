#!/usr/bin/env python3
"""Build an audited non-reclaiming native font-cache module for CM24.

The apply/verify helpers are intended for the unified candidate builder. They
require a reserved canary-filled region, exact original hook words, and pinned
module bytes. This tool never modifies an input runtime or NAND image itself.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess

from si34_memory_fontbanks import BASE, font_records, pin, require

ROOT=Path(__file__).resolve().parents[1]
MODULE_BASE, MODULE_BYTES = 0x116C6000, 0x4000
HOOKS = ((0x103dfd78,'pnfc_setfont_entry'),(0x103dfe40,'pnfc_setfont_valid'),
         (0x103df0f0,'pnfc_unicode_entry'),(0x103e1018,'pnfc_bitmap_entry'),
         (0x103de644,'pnfc_stroke_entry'))


def elf_image(path):
    from elftools.elf.elffile import ELFFile
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    require(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM',
            'font module must be ARM32 LE ELF')
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    binary=bytearray(MODULE_BYTES);occupied=bytearray(MODULE_BYTES);used=0;loads=[]
    for segment in elf.iter_segments():
        if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
        start,end=segment['p_vaddr'],segment['p_vaddr']+segment['p_memsz']
        require(MODULE_BASE<=start<end<=MODULE_BASE+MODULE_BYTES and
                0<=segment['p_filesz']<=segment['p_memsz'],'font module load bounds')
        offset=start-MODULE_BASE
        require(not any(occupied[offset:end-MODULE_BASE]),'overlapping font module loads')
        occupied[offset:end-MODULE_BASE]=bytes([1])*segment['p_memsz']
        binary[offset:offset+segment['p_filesz']]=segment.data()
        used=max(used,end-MODULE_BASE)
        loads.append(dict(start=start,end=end,flags=segment['p_flags']))
    require(elf['e_entry']==symbols['pnfc_setfont_entry'],'font module entry differs')
    for _,symbol in HOOKS:
        address=symbols[symbol]
        require(address%4==0 and any(x['flags']&1 and x['start']<=address<x['end'] for x in loads),
                'font hook target is not executable')
    return bytes(binary),symbols,used


def expected_hooks(raw,symbols):
    result=[]
    for address,symbol in HOOKS:
        before=struct.unpack_from('<I',raw,address-BASE)[0]
        destination=symbols[symbol];offset=destination-address-8
        require(offset%4==0 and -(1<<25)<=offset<(1<<25),'ARM font hook out of range')
        result.append(dict(address=address,before=before,
            after=0xea000000|((offset>>2)&0xffffff),target=destination,symbol=symbol))
    return result


def module_bytes(module):
    path=Path(module['binary']['path'])
    require(pin(path)==module['binary'],'font module binary binding')
    blob=path.read_bytes()
    require(module['schema']=='si34-native-font-cache-module/1' and
        module['module_start']==MODULE_BASE and len(blob)==MODULE_BYTES and
        module['module_bytes']==MODULE_BYTES and module['native_allocator_reclaimed_bytes']==0,
        'font module contract')
    require(module['runtime_stage']=='non-reclaiming-copy-cache' and
            module['font_header_relocation'] is False and module['compressed_pack_resident'] is False and
            module['new_native_pool_registered'] is False and module['product_complete'] is False and
            module['cache_policy']['original_backing_retained'] is True,'font qualification scope')
    for spec in (module['raw'],module['elf'],module['generated_directory'],module['linker'],*module['sources']):
        require(pin(spec['path'])==spec,'font module input binding: '+spec['path'])
    raw=Path(module['raw']['path']).read_bytes();font_records(raw)
    binary,symbols,used=elf_image(module['elf']['path'])
    require(blob==binary and symbols==module['symbols'] and used==module['used_bytes'],
            'font module ELF differs from binary or metadata')
    require(module['hooks']==expected_hooks(raw,symbols),'font hook set differs from exact original and ELF')
    return blob


def apply_font_cache(data, module, *, reservation_start, reservation_end, canary_value):
    blob=module_bytes(module);start=module['module_start'];end=start+len(blob)
    require(reservation_start<=start<end<=reservation_end,'font module leaves reservation')
    require(end<=BASE+len(data),'font module leaves image')
    require(data[start-BASE:end-BASE]==bytes([canary_value])*len(blob),'font module region is not unused canary')
    out=bytearray(data);edits=[]
    for patch in module['hooks']:
        address=patch['address'];offset=address-BASE
        require(struct.unpack_from('<I',data,offset)[0]==patch['before'],'font hook original word differs')
        struct.pack_into('<I',out,offset,patch['after']);edits.append(patch)
    out[start-BASE:end-BASE]=blob
    require(verify_font_cache(out,module)['passed'],'font module post-apply verification')
    return bytes(out),edits


def verify_font_cache(data,module):
    blob=module_bytes(module);start=module['module_start']
    require(bytes(data[start-BASE:start-BASE+len(blob)])==blob,'font module image bytes differ')
    for patch in module['hooks']:
        require(struct.unpack_from('<I',data,patch['address']-BASE)[0]==patch['after'],'font hook differs')
    return dict(passed=True,module_start=start,module_bytes=len(blob),hooks_checked=len(module['hooks']),
        original_font_backing_retained=True,native_allocator_reclaimed_bytes=0,
        cache_policy=module['cache_policy'],cold_runtime_stage='non-reclaiming-copy-cache')


def apply_font_module(image,original,module_path,used_end,reserved_end):
    path=Path(module_path).resolve(strict=True);module=json.loads(path.read_text())
    require(pin(module['raw']['path'])['sha256']==hashlib.sha256(original).hexdigest(),
            'font module and runtime original differ')
    require(used_end<=MODULE_BASE and
            image[used_end-BASE:MODULE_BASE-BASE]==bytes([0xa7])*(MODULE_BASE-used_end),
            'font preceding reserved gap is not unused')
    output,hooks=apply_font_cache(image,module,reservation_start=used_end,
                                reservation_end=reserved_end,canary_value=0xa7)
    image[:]=output
    return dict(id='native-font-cache-cm24-v1',physical_start=MODULE_BASE,bytes=MODULE_BYTES,
        manifest=pin(path),mapping='native-common-TTBR-identity',private_mapping=False,
        hooks=hooks,preceding_canary=dict(start=used_end,end=MODULE_BASE,value=0xa7),
        original_font_backing_retained=True,native_allocator_reclaimed_bytes=0)


def verify_font_module(row,image,used_end,reserved_end):
    require(row['id']=='native-font-cache-cm24-v1' and row['physical_start']==MODULE_BASE and
        row['bytes']==MODULE_BYTES and row['mapping']=='native-common-TTBR-identity' and
        row['private_mapping'] is False and row['original_font_backing_retained'] is True and
        row['native_allocator_reclaimed_bytes']==0 and MODULE_BASE+MODULE_BYTES<=reserved_end,
        'native font module reservation or scope differs')
    require(row['preceding_canary']==dict(start=used_end,end=MODULE_BASE,value=0xa7) and
        used_end<=MODULE_BASE and image[used_end-BASE:MODULE_BASE-BASE]==bytes([0xa7])*(MODULE_BASE-used_end),
        'native font module gap differs')
    spec=row['manifest'];require(pin(spec['path'])==spec,'native font manifest binding')
    module=json.loads(Path(spec['path']).read_text())
    require(row['hooks']==module['hooks'],'native font hook metadata differs')
    verify_font_cache(image,module)
    return MODULE_BASE+MODULE_BYTES


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','compiler','output'):parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args()
    raw=a.raw.read_bytes();fonts=font_records(raw)
    a.output.mkdir(parents=True,exist_ok=False)
    directory=a.output/'font-directory.inc'
    rows=[]
    for f in fonts:
        rows.append([f['address'],f['metadata_bytes'],f['bytes']-f['metadata_bytes'],
            f['row_table_offset'],f['height'],f['row_stride'],f['bank_count']])
    directory.write_text('static const struct font_entry font_directory[75] = {\n'+
        ''.join(' {'+','.join(hex(v)+'u' for v in row)+'},\n' for row in rows)+'};\n')
    linker=a.output/'font-cache.ld'
    linker.write_text('ENTRY(pnfc_setfont_entry)\nSECTIONS {\n . = 0x116c6000;\n'
        ' .text : { *(.text*) *(.rodata*) }\n . = ALIGN(4);\n'
        ' .data : { *(.data*) } .bss : { *(.bss*) *(COMMON) }\n'
        ' ASSERT(. <= 0x116ca000, "font cache module exceeds reservation")\n}\n')
    elf_path=a.output/'font-cache.elf'
    saved=a.output/'source';saved.mkdir()
    sources=[]
    for name in ('cm24_font_cache.S','cm24_font_cache.c'):
        target=saved/name;shutil.copyfile(ROOT/'src/compat'/name,target);sources.append(target)
    cmd=[str(a.compiler),'-mcpu=arm926ej-s','-marm','-Os','-ffreestanding','-fno-builtin',
        '-fno-common','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fstack-usage',
        '-Wall','-Wextra','-Werror','-nostdlib','-I'+str(a.output),'-Wl,-T,'+str(linker),
        '-Wl,--build-id=none',*[str(p) for p in sources],'-o',str(elf_path)]
    result=subprocess.run(cmd,text=True,capture_output=True)
    (a.output/'build.log').write_text(result.stdout+result.stderr)
    require(result.returncode==0,'font cache compilation failed: '+result.stderr)
    binary,symbols,used=elf_image(elf_path)
    binary_path=a.output/'font-cache.bin';binary_path.write_bytes(binary)
    hooks=expected_hooks(raw,symbols)
    manifest=dict(schema='si34-native-font-cache-module/1',raw=pin(a.raw),compiler=pin(a.compiler),
        tool=pin(__file__),sources=[pin(p) for p in sources],generated_directory=pin(directory),
        linker=pin(linker),compile_command=cmd,elf=pin(elf_path),binary=pin(binary_path),
        module_start=MODULE_BASE,module_bytes=MODULE_BYTES,used_bytes=used,symbols=symbols,hooks=hooks,
        cache_policy=dict(chinese_slots=1,chinese_slot_capacity=638976,normal_slots=2,
            normal_slot_capacity=253952,maximum_heap_bytes=1146880,allocate_lazily=True,
            current_font_pinned_until_next_SetFont=True,renderers_hold_additional_borrows=True,
            allocation_or_borrow_failure_uses_original_font=True,original_backing_retained=True),
        runtime_stage='non-reclaiming-copy-cache',font_header_relocation=False,
        compressed_pack_resident=False,new_native_pool_registered=False,
        native_allocator_reclaimed_bytes=0,product_complete=False,
        unknown_paths_preserve_original_font_bytes=True,
        dynamic_tests_required=['all native font frames/metrics','SetPort current pin',
            'borrow exhaustion fallback','actual ordinary cold Launcher Home and applications',
            'IRQ/scheduler traces and error/default-font paths'])
    (a.output/'MODULE.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps(dict(module=str(a.output/'MODULE.json'),used_bytes=used,
        reserved_bytes=MODULE_BYTES,hooks=len(hooks),maximum_cache_heap_bytes=1146880,
        native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
