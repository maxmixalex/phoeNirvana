#!/usr/bin/env python3
"""Validate an explicit smaller initial resident image; never resize a live heap."""
import hashlib
import struct

BASE, RESERVE = 0x10000000, 0x1153c000
EXPERIMENTAL_KIB, EXPERIMENTAL_END = 1648, 0x116d8000
MIN_GUARD = 8192


def require(value,message):
    if not value:raise ValueError(message)


def verify_extent(image,end,ttbr,table_bytes,physical_pages,modules,used_end):
    """Inspect actual initial bytes and every declared occupied physical span."""
    require(end==EXPERIMENTAL_END and len(image)==end-BASE,'explicit1648KiB image extent')
    require(ttbr==RESERVE and table_bytes>0 and table_bytes%4096==0,
        'private page-table extent')
    require(0<len(physical_pages)<=512,'bounded complete capsule page set')
    spans=[('private-tables',ttbr,ttbr+table_bytes)]
    for i,page in enumerate(physical_pages):
        start=page['pa'];size=page['bytes'];stop=start+size
        require(size==4096 and not(start&4095),'capsule physical page alignment')
        require(hashlib.sha256(image[start-BASE:stop-BASE]).hexdigest()==page['sha256'],
            'compiled capsule page bytes')
        spans.append(('capsule-'+str(i),start,stop))
    for module in modules:
        start=module['physical_start'];size=module['bytes'];stop=start+size
        require(size>0 and not(start&4095) and not(size&4095),'native module page extent')
        binary=module.get('binary')
        if binary is not None:
            require(binary['bytes']==size and hashlib.sha256(image[start-BASE:stop-BASE]).hexdigest()==binary['sha256'],
                'compiled native module bytes: '+module['id'])
        spans.append((module['id'],start,stop))
    spans.sort(key=lambda x:x[1])
    for i,(name,start,stop)in enumerate(spans):
        require(RESERVE<=start<stop<=end-MIN_GUARD,'occupied extent enters final guard: '+name)
        if i:
            previous=spans[i-1][2]
            require(previous<=start,'overlapping occupied resident extents')
            require(image[previous-BASE:start-BASE]==bytes([0xa7])*(start-previous),
                'unclassified non-canary resident gap')
    require(spans and max(hi for _,_,hi in spans)==used_end,'actual highest occupied address')
    require(end-used_end>=MIN_GUARD and image[used_end-BASE:end-BASE]==bytes([0xa7])*(end-used_end),
        'complete final guard must remain initial canary')
    require(struct.unpack_from('<I',image,0x1042ae90-BASE)[0]==end,
        'native allocator excludes entire new initial reservation')
    return dict(schema='si34-experimental-resident-tail-layout/1',experimental=True,
        resident_kib=EXPERIMENTAL_KIB,reserved_start=RESERVE,reserved_end=end,
        occupied_high=used_end,minimum_tail_guard_bytes=MIN_GUARD,actual_tail_guard_bytes=end-used_end,
        occupied_extents=[dict(name=n,start=lo,end=hi,
            sha256=hashlib.sha256(image[lo-BASE:hi-BASE]).hexdigest())for n,lo,hi in spans],
        allocator_first_free_literal=0x1042ae90,only_before_native_pool_initialization=True,
        product_admission_changed=False,ordinary_UI_qualified=False,native_reclaimed_bytes_qualified=0)


def verify_runtime_tail(runtime,image):
    require(runtime['resident_reservation_kib']==EXPERIMENTAL_KIB,'experimental reservation metadata')
    require(runtime['capsule_bytes']==4096*len(runtime['physical_pages']),'complete capsule byte count')
    if 'table_sha256'in runtime:
        start=runtime['private_ttbr']-BASE
        require(hashlib.sha256(image[start:start+runtime['table_bytes']]).hexdigest()==runtime['table_sha256'],
            'compiled private page-table bytes')
    result=verify_extent(image,runtime['reserved_end'],runtime['private_ttbr'],runtime['table_bytes'],
        runtime['physical_pages'],runtime['native_modules'],RESERVE+runtime['used_resident_bytes'])
    require(runtime.get('experimental_resident_tail')==result,'experimental tail contract differs')
    return result
