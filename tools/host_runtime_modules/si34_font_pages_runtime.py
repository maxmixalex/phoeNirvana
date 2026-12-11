"""Ported frozen predicates. All file reads use the explicit evidence argument."""
import json
from pathlib import Path
from host_runtime_modules.build_si34_font_pages import MODULE_BASE, MODULE_BYTES, contract, verify_font_pages
from host_runtime_modules.si34_cm24_return import BASE, RAW_SHA, check, checked_pin, pin
END = MODULE_BASE + MODULE_BYTES

def load(evidence, path):
    path = Path(path)
    module = json.loads(evidence.read_text(path))
    contract(evidence, module)
    check(evidence, module['raw']['sha256'] == RAW_SHA and type(module['pool_registration_enabled']) is bool, 'exact CM24 font source and explicit allocator mode required')
    return module

def row_for(evidence, path, module, used_end):
    return dict(id='native-font-pages-cm24-v1', physical_start=MODULE_BASE, bytes=MODULE_BYTES, manifest=pin(evidence, path), binary=module['binary'], streams=module['streams'], symbols=module['symbols'], hooks=module['hooks'], pool_registration_enabled=module['pool_registration_enabled'], conditional_native_free_payload=module['conditional_native_free_payload'], largest_supplemental_payload=module['largest_supplemental_payload'], preceding_canary=dict(start=used_end, end=MODULE_BASE, value=167), mapping='native-common-TTBR-identity', private_mapping=False, native_allocator_reclaimed_bytes_qualified=0, whole_system_accepted=False)

def verify_pages(evidence, row, image, used_end, reserved_end):
    check(evidence, used_end <= MODULE_BASE < END <= reserved_end and len(image) == reserved_end - BASE, 'font pages leave their reserved extent')
    manifest = checked_pin(evidence, row['manifest'])
    module = load(evidence, manifest)
    check(evidence, row == row_for(evidence, manifest, module, used_end), 'font page metadata does not identify the exact module')
    check(evidence, image[used_end - BASE:MODULE_BASE - BASE] == bytes([167]) * (MODULE_BASE - used_end), 'preceding font gap changed')
    check(evidence, verify_font_pages(evidence, image, module)['passed'], 'font page image differs')
    return END
