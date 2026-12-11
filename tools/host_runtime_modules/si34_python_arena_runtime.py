"""Ported frozen predicates. All file reads use the explicit evidence argument."""
from pathlib import Path
from host_runtime_modules.build_si34_python_arena import MODULE_BASE, MODULE_BYTES, load_module, verify_python_arena
from host_runtime_modules.si34_cm24_return import BASE, RAW_SHA, check, checked_pin, pin
END = MODULE_BASE + MODULE_BYTES

def load(evidence, path):
    module = load_module(evidence, Path(path))
    check(evidence, module['raw']['sha256'] == RAW_SHA, 'Python arena exact CM24 source')
    return module

def row_for(evidence, path, module, used_end):
    row = dict(id='native-python-arena-cm24-v' + module['schema'].rsplit('/', 1)[1], physical_start=MODULE_BASE, bytes=MODULE_BYTES, entry=module['symbols']['pnpy_arena_alloc'], manifest=pin(evidence, path), binary=module['binary'], symbols=module['symbols'], hooks=module['hooks'], preferred_bytes=module['preferred_bytes'], original_fallback_bytes=module['original_fallback_bytes'], preceding_canary=dict(start=used_end, end=MODULE_BASE, value=167), mapping='native-common-TTBR-identity', private_mapping=False, native_allocator_reclaimed_bytes=0, ordinary_UI_qualified=False, whole_system_accepted=False)
    if module['schema'].endswith('/2'):
        row.update(allocation_tiers_bytes=module['allocation_tiers_bytes'], PSMEM_preferred_reserve_bytes=module['PSMEM_preferred_reserve_bytes'], allocation_overhead_allowance_bytes=module['allocation_overhead_allowance_bytes'], reserve_check='pre-attempt total-free counter; not an atomic quota or contiguous-space guarantee')
    return row

def verify_arena(evidence, row, image, used_end, reserved_end):
    check(evidence, used_end <= MODULE_BASE < END <= reserved_end and len(image) == reserved_end - BASE, 'Python arena leaves reserved extent')
    manifest = checked_pin(evidence, row['manifest'])
    module = load(evidence, manifest)
    check(evidence, row == row_for(evidence, manifest, module, used_end), 'Python arena row does not identify exact module')
    check(evidence, image[used_end - BASE:MODULE_BASE - BASE] == bytes([167]) * (MODULE_BASE - used_end), 'preceding Python gap changed')
    check(evidence, verify_python_arena(evidence, image, module)['passed'], 'Python arena image differs')
    return END
