#!/usr/bin/env python3
"""Build a fresh conservative CX original-service address space, without a guest.

Retain every original image byte and its full zero-initialized BSS prefix. No
live heap/handle/lock state and no CM measured page closure may seed this image.
This is a candidate address space; complete native initialization is unproven.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
from verify_cx64_original_baseline import pin,require
from stock31_abi import PROFILES
BASE=0x10000000;PREFIX_END=0x10c00000


def build(build_path,output):
    build_path=Path(build_path).resolve();b=json.loads(build_path.read_text());out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    require(b.get('platform')=='cx' and b['physical_backend'] and b['container_format']==3,'only explicit CX physical format3')
    for key in('source','elf','profile_image'):require(pin(b[key]['path'])==b[key],'resident build input changed')
    require(b['source']['sha256']==PROFILES['cx']['raw_sha256'],'wrong original CX')
    raw=Path(b['source']['path']).read_bytes();profile=Path(b['profile_image']['path']).read_bytes();expected=bytearray(raw)
    for patch in b['patches']:
        at=patch['address']-BASE;before=bytes.fromhex(patch['before']);after=bytes.fromhex(patch['after'])
        require(expected[at:at+len(before)]==before and len(before)==len(after)==8,'wrong exact original patch')
        expected[at:at+8]=after
    require(bytes(expected)==profile,'profile contains unrecorded bytes')
    def literal(pc):
        ins=struct.unpack_from('<I',raw,pc-BASE)[0]
        require(ins&0x0fff0000==0x051f0000,'not original negative ARM literal load')
        at=pc+8-(ins&4095);value=struct.unpack_from('<I',raw,at-BASE)[0]
        return dict(instruction=pc,instruction_word=ins,literal=at,value=value)
    # Original reset .data-copy and .bss-clear loops provide the bounds.
    bounds={name:literal(pc)for name,pc in dict(data_start=0x102f0e54,data_end=0x102f0e58,bss_start=0x102f0e70,bss_end=0x102f0e74).items()}
    require([bounds[n]['value']for n in ('data_start','data_end','bss_start','bss_end')]==
        [0x108cca9c,BASE+len(raw),0x10aac000,0x10b6fc78],'original data/BSS initialization differs')
    original=profile+bytes(PREFIX_END-BASE-len(profile));data_page=bounds['data_start']['value']&~4095
    pages={};permissions={};kinds={}
    for va in range(BASE,PREFIX_END,4096):
        pages[va]=original[va-BASE:va-BASE+4096]
        permissions[va]='rx'if va<data_page else'rwx'if va==data_page else'rw'
        kinds[va]='original-prefix'
    e=ELFFile(io.BytesIO(Path(b['elf']['path']).read_bytes()));segments=[]
    for seg in e.iter_segments():
        if seg['p_type']!='PT_LOAD' or not seg['p_memsz']:continue
        va,fs,ms=seg['p_vaddr'],seg['p_filesz'],seg['p_memsz'];end=(va+ms+4095)&~4095
        require(va%4096==0 and fs<=ms and ((0x11000000<=va<end<=0x110fb000)or(0x11e00000<=va<end<=0x11e10000)),'resident segment bounds')
        perm=''.join(c for bit,c in ((4,'r'),(2,'w'),(1,'x'))if seg['p_flags']&bit)
        require(perm in('rx','rw'),'unexpected resident permissions')
        data=seg.data()+bytes(end-va-fs)
        for a in range(va,end,4096):
            require(a not in pages,'overlapping original/private pages');pages[a]=data[a-va:a-va+4096];permissions[a]=perm;kinds[a]='resident-code'if'x'in perm else'private'
        segments.append(dict(va=va,file_bytes=fs,memory_bytes=ms,rounded_end=end,permissions=perm))
    for va in range(0x110fc000,0x11100000,4096):pages[va]=bytes(4096);permissions[va]='rw';kinds[va]='private-stack'
    require(0x110fb000 not in pages and b['mapping']['data_hi']<=0x110fb000,'stack guard mapped')
    blob=bytearray();rows=[]
    for va,data in sorted(pages.items()):
        rows.append(dict(va=va,bytes=4096,offset=len(blob),permissions=permissions[va],kind=kinds[va],sha256=hashlib.sha256(data).hexdigest()));blob.extend(data)
    blob_path=out/'pages.bin';blob_path.write_bytes(blob);s=b['symbols']
    capsule=dict(schema='phoe-cx64-initial-resident-capsule/1',target='cx',page_bytes=4096,pages=rows,
        image=dict(file=blob_path.name,bytes=len(blob),sha256=hashlib.sha256(blob).hexdigest()),
        build_receipt=pin(build_path),initial_profile_image=b['profile_image'],initial_elf=b['elf'],original_source=b['source'],
        original_initialization_bounds=bounds,retained_original_prefix=dict(start=BASE,end=PREFIX_END),
        original_BSS_and_padding_zero=True,no_live_objects_or_CM_page_closure=True,
        entry=s['pnr_service_entry'],transport=s['pnr_model_transport'],lower_buffer=s['pnr_lower_buffer'],configuration=s['pnr_configuration'],
        configuration_layout=b['configuration_layout'],stats=s['pnr_stats'],physical_stats=s['pnr_physical31_stats'],stack_top=0x11100000,
        shared=dict(lo=0x11538000,hi=0x1153c000),epoch=83,container_format=3,outer_sectors=59008,physical_backend=True,
        device_regions=b['device_regions'],heap=dict(va=s['heap'],bytes=786432,block_header_bytes=16,block_magic=0x314b4c42,alignment=16),
        locks=dict(va=s['locks'],entries=128,entry_bytes=12),elf_segments=segments,
        unmapped_linker_gap=dict(lo=b['mapping']['data_hi'],hi=0x110fc000,guard_page=0x110fb000),
        initialization_executed=False,complete_dependency_closure=False,OS64_runtime_qualified=False,physical_execution=False,source=pin(__file__))
    if 'storage_binding'in b:capsule.update(storage_binding=b['storage_binding'],storage_identity=b['storage_identity'])
    (out/'capsule.json').write_text(json.dumps(capsule,indent=2)+'\n');return capsule


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=build(a.build,a.output);print(json.dumps(dict(pages=len(r['pages']),bytes=r['image']['bytes'])))
if __name__=='__main__':main()
