#!/usr/bin/env python3
"""Bind a font-page experiment to the ordinary candidate's reserved module map."""
import hashlib
import json
from pathlib import Path

from build_si34_font_pages import (MODULE_BASE, MODULE_BYTES, apply_font_pages,
                                   contract, verify_font_pages, verify_boot_pool_image)
from si34_cm24_return import BASE, RAW_SHA, check, checked_pin, pin

END = MODULE_BASE + MODULE_BYTES


def load(path):
    path = Path(path).resolve(strict=True)
    module = json.loads(path.read_text())
    contract(module)
    check(module['raw']['sha256'] == RAW_SHA and
          type(module['pool_registration_enabled']) is bool,
          'exact CM24 font source and explicit allocator mode required')
    return module


def row_for(path, module, used_end):
    row=dict(id='native-font-pages-cm24-v1', physical_start=MODULE_BASE,
        bytes=MODULE_BYTES, manifest=pin(path), binary=module['binary'],
        streams=module['streams'], symbols=module['symbols'], hooks=module['hooks'],
        pool_registration_enabled=module['pool_registration_enabled'],
        conditional_native_free_payload=module['conditional_native_free_payload'],
        largest_supplemental_payload=module['largest_supplemental_payload'],
        preceding_canary=dict(start=used_end, end=MODULE_BASE, value=0xa7),
        mapping='native-common-TTBR-identity', private_mapping=False,
        native_allocator_reclaimed_bytes_qualified=0, whole_system_accepted=False)
    if module.get('boot_frame_pool'):row['boot_frame_pool']=module['boot_frame_pool']
    return row


def apply_pages(image, original, module_path, used_end, reserved_end,*,paired_boot_display=None):
    check(hashlib.sha256(original).hexdigest() == RAW_SHA,
          'font pages require exact original CM24 image')
    check(used_end <= MODULE_BASE < END <= reserved_end and
          len(image) == reserved_end-BASE, 'font pages overlap the resident layout')
    check(image[used_end-BASE:MODULE_BASE-BASE] == bytes([0xa7])*(MODULE_BASE-used_end),
          'preceding font gap is not unused canary')
    module = load(module_path)
    if module.get('boot_frame_pool'):
        check(paired_boot_display is not None and
              module['boot_frame_pool']['manifest']==pin(paired_boot_display),
              'boot frame allocator requires its exact paired display module')
    patched, _ = apply_font_pages(image, module, reservation_start=used_end,
        reservation_end=reserved_end, canary_value=0xa7)
    image[:] = patched
    row = row_for(module_path, module, used_end)
    check(verify_pages(row, image, used_end, reserved_end,check_boot_pair=False) == END,
          'font page candidate verification failed')
    return row


def verify_pages(row, image, used_end, reserved_end,*,check_boot_pair=True):
    check(used_end <= MODULE_BASE < END <= reserved_end and
          len(image) == reserved_end-BASE, 'font pages leave their reserved extent')
    manifest = checked_pin(row['manifest'])
    module = load(manifest)
    check(row == row_for(manifest, module, used_end),
          'font page metadata does not identify the exact module')
    check(image[used_end-BASE:MODULE_BASE-BASE] == bytes([0xa7])*(MODULE_BASE-used_end),
          'preceding font gap changed')
    check(verify_font_pages(image, module)['passed'], 'font page image differs')
    if check_boot_pair:verify_boot_pool_image(module,image)
    return END
