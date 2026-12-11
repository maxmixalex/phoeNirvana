#!/usr/bin/env python3
"""Bind the optional Python arena allocator to a native_modules reservation row."""
import hashlib
from pathlib import Path

from build_si34_python_arena import (MODULE_BASE, MODULE_BYTES, load_module,
    apply_python_arena, verify_python_arena)
from si34_cm24_return import BASE, RAW_SHA, check, checked_pin, pin

END=MODULE_BASE+MODULE_BYTES


def load(path):
    module=load_module(Path(path).resolve(strict=True))
    check(module['raw']['sha256']==RAW_SHA,'Python arena exact CM24 source')
    return module


def row_for(path,module,used_end):
    row=dict(id='native-python-arena-cm24-v'+module['schema'].rsplit('/',1)[1],physical_start=MODULE_BASE,
        bytes=MODULE_BYTES,entry=module['symbols']['pnpy_arena_alloc'],
        manifest=pin(path),binary=module['binary'],symbols=module['symbols'],hooks=module['hooks'],
        preferred_bytes=module['preferred_bytes'],original_fallback_bytes=module['original_fallback_bytes'],
        preceding_canary=dict(start=used_end,end=MODULE_BASE,value=0xa7),
        mapping='native-common-TTBR-identity',private_mapping=False,
        native_allocator_reclaimed_bytes=0,ordinary_UI_qualified=False,whole_system_accepted=False)
    if not module['schema'].endswith('/1'):
        row.update(allocation_tiers_bytes=module['allocation_tiers_bytes'],
            PSMEM_preferred_reserve_bytes=module['PSMEM_preferred_reserve_bytes'],
            allocation_overhead_allowance_bytes=module['allocation_overhead_allowance_bytes'],
            reserve_check='pre-attempt total-free counter; not an atomic quota or contiguous-space guarantee')
    if module['schema'].endswith('/3'):
        row['placement']=module['placement']
    return row


def apply_arena(image,original,module_path,used_end,reserved_end):
    check(hashlib.sha256(original).hexdigest()==RAW_SHA,'Python arena requires exact original CM24 image')
    check(used_end<=MODULE_BASE<END<=reserved_end and len(image)==reserved_end-BASE,
        'Python arena overlaps or leaves resident layout')
    check(image[used_end-BASE:MODULE_BASE-BASE]==bytes([0xa7])*(MODULE_BASE-used_end),
        'preceding Python gap is not unused canary')
    module=load(module_path)
    patched,_=apply_python_arena(image,module,reservation_start=used_end,
        reservation_end=reserved_end,canary_value=0xa7)
    image[:]=patched
    row=row_for(module_path,module,used_end)
    check(verify_arena(row,image,used_end,reserved_end)==END,'Python arena candidate verification')
    return row


def verify_arena(row,image,used_end,reserved_end):
    check(used_end<=MODULE_BASE<END<=reserved_end and len(image)==reserved_end-BASE,
        'Python arena leaves reserved extent')
    manifest=checked_pin(row['manifest']);module=load(manifest)
    check(row==row_for(manifest,module,used_end),'Python arena row does not identify exact module')
    check(image[used_end-BASE:MODULE_BASE-BASE]==bytes([0xa7])*(MODULE_BASE-used_end),
        'preceding Python gap changed')
    check(verify_python_arena(image,module)['passed'],'Python arena image differs')
    return END
