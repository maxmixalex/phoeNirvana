#!/usr/bin/env python3
"""Retag exact native USB lifecycle diagnostics, without changing USB actions.

Offline builder helper for the pinned CM24 input. The original NavNet logger
uses severity 1/2 for several normal lifecycle messages. They become its INFO
severity 3, so the native component-6 INFO policy can reject them before log
allocation. The original logger, error mask, filesystem and flush remain.
No firmware data, device operation or runtime snapshot is distributed here.
"""
import hashlib
from pathlib import Path
import struct

BASE = 0x10000000
RAW_BYTES = 22249472
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
WRAPPER, WRAPPER_END = 0x100cf68c, 0x100cf738
WRAPPER_SHA = 'a144a817695047cf03662a20fb37b191786ced2571b0978fa5dc3c0e82e5afe0'
LEVEL_TABLE = 0x10b18a48
LEVELS = (0, 1, 0x4000, 2, 0, 0)

# address of MOV r0,#severity, following BL, old severity, guarded context SHA,
# and the reviewed lifecycle meaning. Context begins 48 bytes before MOV and
# ends just after the instruction following BL. The unconditional MOV changes
# no flags. Its only value consumer is the original logging wrapper call.
SITES = (
    (0x100bb2fc, 0x100bb304, 2, 'd270d83f4596e3da2fbedac4318eb0fd7866855a2f7f8a9c051884dac03557be',
     'build identification'),
    (0x100bb340, 0x100bb354, 1, '69b0ace1e944e3243d120b1a4a7852668dd59796862b3150c62d06806092c7fc',
     'already initialized API routine exit'),
    (0x100c9d28, 0x100c9d34, 1, '47cc2bfe07464ac8f5059441837783b7e7a31205ca5645a5c185f0b72efcebba',
     'sync handler close notification'),
    (0x100d50d4, 0x100d50e4, 2, 'ff028bcc8256cfe60dd812bf5c6e13030f134b9896a18f24ec87aacd829ac34f',
     'node queues and threads removed'),
    (0x100d5da0, 0x100d5db0, 2, 'e1a770af9ee4d65cfc8982aed95a3f6cf68afa94aec43c540869571c02ae5e7a',
     'connection manager shutdown completed'),
    (0x100d6000, 0x100d600c, 2, '49b9aadcd92b9cf36f6fa295ae3ec1cb754b9e8784d6afeb0c5b26b9ec24b2c4',
     'waiting for normal node thread shutdown'),
    (0x100d6070, 0x100d6078, 2, '3bf1badf4927727d15bfdde494a858672c05347cbeb9a1f4c6ba8c0863eefc49',
     'node receive and transmit threads joined'),
    (0x100d60a4, 0x100d60ac, 2, 'cb6ff26c8c5dd4dc46f240f05e442f6a1a4d1e0f027bbab9ee4de189a3ef8476',
     'remote connection removed'),
    (0x100da40c, 0x100da41c, 2, '3c25963ddedc2201ae91c35ff6b881cbadf721f1cdc334c6a8c299c3a41929ee',
     'stream shutdown begins; per-packet cancellation warning retained'),
    (0x100da4b8, 0x100da4cc, 2, 'd32101ce4c46223f41809b883d31528a876c46ecea3161a04dc1e4d18d40c5db',
     'stream shutdown finished; per-packet cancellation warning retained'),
    (0x100dc3fc, 0x100dc414, 2, '6cb5591a37fe1a9c183ca7ef9a014f982da5c10e8f24def22e887e5af6b21b16',
     'local receive thread finished'),
    (0x100dd418, 0x100dd42c, 2, '71a3f6f9276cd3df0c54ead054ae477d73da00ec62887bfe5fc1972d5c96c484',
     'remote receive thread finished'),
    (0x100dd5e4, 0x100dd5f4, 1, '37a8fdcb5a00fb68d7a3e04e8938ee65b3a6937364c8716e0b8ed4c657427ae8',
     'receive thread stops for disconnected status; IO failure records retained'),
    (0x100ddc90, 0x100ddcb4, 2, 'fe53065f133f7b4273e65f5ee52c43aa6ec653b615c5121f706cbe2586c54e74',
     'transmit hold queue thread finished'),
    (0x100de598, 0x100de5a8, 1, '5595d34b9f1d656bf550be476e23267a25198abe04af0a251a16ee9420014a46',
     'non-null stream listener released by original destroy/free path'),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def apply_usb_log_policy(image, original_raw):
    """Validate every prerequisite before the first write to a derived image."""
    if not isinstance(image, bytearray):
        raise TypeError('builder image must be a bytearray')
    if len(original_raw) != RAW_BYTES or sha(original_raw) != RAW_SHA:
        raise ValueError('USB log policy requires the exact verified CM24 input')
    if len(image) < len(original_raw):
        raise ValueError('builder image is shorter than the original')
    guarded = [(WRAPPER, WRAPPER_END, WRAPPER_SHA)]
    guarded.extend((site-48, call+8, digest) for site, call, old, digest, reason in SITES)
    for start, end, digest in guarded:
        original = original_raw[start-BASE:end-BASE]
        if sha(original) != digest or image[start-BASE:end-BASE] != original:
            raise ValueError('USB log policy prerequisite differs at %08x' % start)
    table = struct.pack('<6I', *LEVELS)
    if (original_raw[LEVEL_TABLE-BASE:LEVEL_TABLE-BASE+24] != table or
            image[LEVEL_TABLE-BASE:LEVEL_TABLE-BASE+24] != table):
        raise ValueError('original NavNet log severity mapping differs')
    patches = []
    for site, call, old, digest, reason in SITES:
        before = struct.pack('<I', 0xe3a00000 | old)
        instruction = struct.unpack_from('<I', original_raw, call-BASE)[0]
        expected_call = 0xeb000000 | (((WRAPPER-call-8)//4) & 0xffffff)
        if original_raw[site-BASE:site-BASE+4] != before or instruction != expected_call:
            raise ValueError('original severity or logging call differs')
        patches.append(dict(address=site, call=call, before=before.hex(),
                            after=struct.pack('<I', 0xe3a00003).hex(),
                            old_wrapper_severity=old, new_wrapper_severity=3,
                            old_native_level_bit=LEVELS[old], new_native_level_bit=2,
                            context_sha256=digest, reason=reason))
    before = sha(image)
    for patch in patches:
        at = patch['address']-BASE
        image[at:at+4] = bytes.fromhex(patch['after'])
    return dict(schema='si34-cm24-usb-lifecycle-log-policy/1',
                id='cm24-usb-lifecycle-info-v1',
                original_raw=dict(bytes=RAW_BYTES, sha256=RAW_SHA),
                patches=patches, rewritten_instruction_bytes=4*len(patches),
                wrapper=dict(address=WRAPPER, bytes=WRAPPER_END-WRAPPER,
                             sha256=WRAPPER_SHA, original_level_mapping=list(LEVELS)),
                requires_native_component6_info_policy=True,
                diagnostic_tradeoff='These 15 lifecycle records are INFO; with component-6 INFO disabled they are not persisted. Other severity-1/2 callsites are unchanged.',
                unchanged=['USB operations, state transitions and return codes',
                           'native logger producer, queue and file flush',
                           'native severity mapping and component error mask',
                           'real per-packet cancellation and join failure warnings',
                           'storage service, NAND scope and durability boundaries'],
                builder_image_before_sha256=before,
                builder_image_after_sha256=sha(image),
                helper_sha256=sha(Path(__file__).read_bytes()),
                physical_launch_authorized=False)
