#!/usr/bin/env python3
"""Bind the complete resident initialization and replacement ABI to exact CX3.1."""
import hashlib
import struct

from stock31_abi import extract
from stock31_physical_abi import recover, normalize, generate as physical_header
from verify_cx64_original_baseline import pin, require

REPLACEMENTS = {
    'pnr_allocate': ((0x103807f4,0x103b67f0),(0x10396d0c,0x103ccd08)),
    'pnr_free': ((0x10380860,0x103b748c),(0x10396d78,0x103cd9a4)),
    'pnr_os_allocate': ((0x10272ea8,),(0x10277ad0,)),
    'pnr_lock_create': ((0x103b8904,0x102718f4),(0x103cee1c,0x1027651c)),
    'pnr_lock_destroy': ((0x103b88dc,0x10271a98),(0x103cedf4,0x102766c0)),
    'pnr_lock_acquire': ((0x103b8878,0x102719c4),(0x103ced90,0x102765ec)),
    'pnr_lock_release': ((0x103b8850,0x1027187c),(0x103ced68,0x102764a4)),
    'pnr_diagnostic': ((0x1037f578,),(0x10395a90,)),
    'pnr_deny': ((0x10395294,),(0x103ab7ac,)),
    'pnr_physical31_deny_format': ((0x103930c8,),(0x103a95e0,)),
}
INITIALIZATION = {'VFS_INIT':(0x1036d870,0x10383d88),'REL_INIT':(0x10394e78,0x103ab390)}


def _hits(data,shape):
    positions=[];at=data.find(shape)
    while at>=0:
        if at%4==0:positions.append(at+0x10000000)
        at=data.find(shape,at+1)
    return positions


def recover_resident(cm_path,cx_path):
    from pathlib import Path
    physical=recover(cm_path,cx_path)['cx'];rel=extract(cx_path,'cx')
    raws=[Path(p).read_bytes()for p in (cm_path,cx_path)];normalized=[normalize(r)for r in raws]
    replacements={};initialization={}
    for name,pair in REPLACEMENTS.items():
        shapes=[normalized[0][a-0x10000000:a-0x10000000+96]for a in pair[0]]
        # The two allocator wrappers are byte-shape aliases. Validate the full
        # exact-image match set in each image instead of picking the first hit.
        for index in (0,1):
            actual=set(a for shape in shapes for a in _hits(normalized[index],shape))
            require(actual==set(pair[index]),name+' original entry set changed or ambiguous')
        replacements[name]=dict(cm_entries=list(pair[0]),cx_entries=list(pair[1]),
            original_CX_entries=[dict(address=a,bytes=96,sha256=hashlib.sha256(raws[1][a-0x10000000:a-0x10000000+96]).hexdigest(),before_patch_8=raws[1][a-0x10000000:a-0x10000000+8].hex())for a in pair[1]],
            entire_matching_entry_set_verified=True)
    for name,pair in INITIALIZATION.items():
        shape=normalized[0][pair[0]-0x10000000:pair[0]-0x10000000+96]
        require(all(_hits(normalized[i],shape)==[pair[i]]for i in (0,1)),name+' initialization binding differs')
        initialization[name]=dict(address=pair[1],bytes=96,sha256=hashlib.sha256(raws[1][pair[1]-0x10000000:pair[1]-0x10000000+96]).hexdigest())
    require(initialization['REL_INIT']['address']==rel['table']['entries'][0],'REL constructor initialization disagrees')
    return dict(schema='stock31-complete-resident-ABI/1',target='cx',reference_cm=pin(cm_path),physical=physical,REL=rel,
        initialization=initialization,replacements=replacements,
        physical_initialization_executed=False,private_heap_lock_lifecycle_qualified=False,
        resident_closure_qualified=False,Launcher_handoff_qualified=False,OS64_runtime_qualified=False)


def generate(descriptor):
    require(descriptor['target']=='cx','only independent CX resident selection')
    rel=descriptor['REL']
    return physical_header(descriptor['physical'])+'\n'.join([
        *['#define PNR31_'+name+' '+hex(row['address'])+'u'for name,row in descriptor['initialization'].items()],
        '#define PN_STOCK31_SIGNATURE '+hex(rel['signature'])+'u',
        '#define PN_STOCK31_PRODUCT '+hex(rel['product'])+'u',
        '#define PN_STOCK31_RAM '+str(rel['RAM_bytes'])+'u',
        *['#define PN_STOCK31_'+name.upper()+' '+hex(row['address'])+'u'for name,row in rel['functions'].items()],''])
