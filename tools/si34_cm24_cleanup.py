#!/usr/bin/env python3
"""Exact-CM24 compatibility fix: clear owned pointers before native cleanup free.

This is an offline builder helper. It writes no device, installation, or boot
state. Call apply_cleanup_patch(image, original_raw) after validating the same
original raw used to derive the image. All guards run before any image change.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

BASE = 0x10000000
RAW_BYTES = 22249472
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
START, END = 0x10364504, 0x10364584
BODY_SHA = '3d1bda9305328deffdb787205206590264596a2c173be373e50de7a743a26e99'
FREE_START, FREE_END = 0x104210e8, 0x10421120
FREE_SHA = '3a0b657d5ef9b62fbda083a6594c64d56d3b9ea6239019fed18644ed77a109f8'
FIELDS = (0x1c, 0x20, 0x24, 0x28, 0x2c)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def patchset(original_raw):
    """Produce a patch only for the exact observed CM-C CAS OS image."""
    if len(original_raw) != RAW_BYTES or sha(original_raw) != RAW_SHA:
        raise ValueError('cleanup compatibility requires the exact verified CM24 original raw')
    body = original_raw[START-BASE:END-BASE]
    free = original_raw[FREE_START-BASE:FREE_END-BASE]
    if sha(body) != BODY_SHA or sha(free) != FREE_SHA:
        raise ValueError('cleanup/free prerequisite differs')
    patches = []
    for index, field in enumerate(FIELDS):
        address = START + 0x14 + index*0x10
        before = struct.pack('<II', 0xe3500000, 0x0a000000)  # cmp r0,0; beq next
        # r1 is caller-scratch; neither instruction changes NZCV. The existing
        # ldr r0 and bl free remain. Native free(NULL) pushes/pops r4/lr and
        # `subs r4,r0,#0`, then returns, preserving the required zero-test flags.
        after = struct.pack('<II', 0xe3a01000, 0xe5841000 | field)
        if original_raw[address-BASE:address-BASE+8] != before:
            raise ValueError('cleanup site does not match exact instructions')
        patches.append(dict(address=address, before=before.hex(), after=after.hex(),
            pointer_field=field, reason='clear this owned pointer before the original free call'))
    return dict(schema='si34-cm24-cleanup-compat/1', id='cm24-clear-owned-cleanup-pointers-v1',
        original_raw=dict(bytes=len(original_raw),sha256=sha(original_raw)),
        function=dict(address=START,bytes=END-START,sha256=BODY_SHA),
        null_safe_free=dict(address=FREE_START,bytes=FREE_END-FREE_START,sha256=FREE_SHA),
        patches=patches, changed_instruction_bytes=40,
        unchanged=['function entry/return and stack frame','r4-r11 preservation',
                   'original five free call destinations','original final state clearing',
                   'all allocator and pool sizing code'],
        abi=dict(scratch_register='r1',no_new_flag_setting_instructions=True,
                 existing_null_free_sets_the_original_zero_test_flags=True),
        physical_launch_authorized=False)


def apply_cleanup_patch(image, original_raw):
    """Apply to a builder-derived bytearray; reject all changed preconditions."""
    if not isinstance(image, bytearray):
        raise TypeError('builder image must be a bytearray')
    receipt = patchset(original_raw)
    if len(image) < len(original_raw):
        raise ValueError('builder image is shorter than the verified original')
    for lo, hi in ((START,END),(FREE_START,FREE_END)):
        if image[lo-BASE:hi-BASE] != original_raw[lo-BASE:hi-BASE]:
            raise ValueError('builder altered cleanup/free prerequisite before compatibility patch')
    before = sha(image)
    for p in receipt['patches']:
        offset=p['address']-BASE
        image[offset:offset+8]=bytes.fromhex(p['after'])
    receipt['builder_image_before_sha256']=before
    receipt['builder_image_after_sha256']=sha(image)
    receipt['patched_function_sha256']=sha(image[START-BASE:END-BASE])
    receipt['helper_sha256']=sha(Path(__file__).read_bytes())
    return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--original-raw',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();original=a.original_raw.read_bytes();image=bytearray(original)
    receipt=apply_cleanup_patch(image,original)
    receipt['diagnostic_only']=True
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:json.dump(receipt,f,indent=2);f.write('\n')
    print(json.dumps(dict(output=str(a.output),patched_function_sha256=receipt['patched_function_sha256'])))


if __name__=='__main__':main()
