#!/usr/bin/env python3
"""Omit only the pinned native successful File Sent modal.

The original event handler has already completed its success updates before
calling this text builder. Operation 1 chooses File Sent; operation 4 chooses
File Deleted. Redirect only the former branch to the original builder cleanup.
No transfer, status, error, cancellation, queue or persistence code is replaced.
This helper contains project code and exact-input hashes, not firmware assets.
"""
import hashlib
from pathlib import Path

BASE = 0x10000000
RAW_BYTES = 22249472
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
SITE = 0x102f2f64
BEFORE = bytes.fromhex('1200000a')  # BEQ 102f2fb4: select File Sent title.
AFTER = bytes.fromhex('0100000a')   # BEQ 102f2f70: original builder free.
GUARDS = (
    (0x1002f9ec, 0x1002fcb0, '9952fbffdbd1cdef2bbd3064d27146ce5f22f1618a2db07c395452acbd4367cc'),
    (0x102f2ec8, 0x102f2fe0, 'e938640aabe781bfffd121b3f6df0b4fd3fb02b1cbdfc32303e0e9f58141f747'),
    (0x10041648, 0x100416fc, 'e48cac9f31e9e3791de08196afdc401eed80698a5b47ecc14ed8823502d1156a'),
    (0x1030263c, 0x10302690, 'e44ee6459ccb6d4c827acf816e6cf40158f5106f63cd282af7a5adb1163101a7'),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def apply_usb_sent_notice(image, original_raw):
    """Validate the success guard, dispatcher and cleanup before any mutation."""
    if not isinstance(image, bytearray):
        raise TypeError('builder image must be a bytearray')
    if len(original_raw) != RAW_BYTES or sha(original_raw) != RAW_SHA:
        raise ValueError('File Sent policy requires the exact verified CM24 input')
    if len(image) < RAW_BYTES:
        raise ValueError('builder image is shorter than the original')
    for start, end, digest in GUARDS:
        old = original_raw[start-BASE:end-BASE]
        if sha(old) != digest or image[start-BASE:end-BASE] != old:
            raise ValueError('File Sent prerequisite differs at %08x' % start)
    if image[SITE-BASE:SITE-BASE+4] != BEFORE:
        raise ValueError('File Sent conditional branch preimage differs')
    before_sha = sha(image)
    image[SITE-BASE:SITE-BASE+4] = AFTER
    return dict(schema='si34-cm24-quiet-usb-sent-notice/1',
                id='cm24-successful-file-sent-no-modal-v1',
                original_raw=dict(bytes=RAW_BYTES, sha256=RAW_SHA),
                patches=[dict(address=SITE, before=BEFORE.hex(), after=AFTER.hex(),
                              original_destination=0x102f2fb4,
                              destination=0x102f2f70, condition='EQ after CMP r5,#1')],
                guarded_ranges=[dict(start=a, end=b, sha256=s) for a,b,s in GUARDS],
                actual_changed_bytes=1, rewritten_instruction_bytes=4,
                original_handler=0x1002fc34, original_success_status=1,
                original_operation=1, original_builder=0x102f2ec8,
                original_cleanup=0x1030263c, original_modal=0x10041648,
                preserved=['original event status and success updates',
                           'negative-status error handling and cancellation',
                           'other operations, including File Deleted',
                           'original text-builder allocation and cleanup',
                           'USB transfer, task, queue and storage operations'],
                ordinary_USB_qualified=False, physical_execution=False,
                builder_image_before_sha256=before_sha,
                builder_image_after_sha256=sha(image),
                helper_sha256=sha(Path(__file__).read_bytes()))
