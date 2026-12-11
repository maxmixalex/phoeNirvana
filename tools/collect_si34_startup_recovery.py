#!/usr/bin/env python3
"""Read-only CM24 startup file-readiness and recovery-boundary evidence.

Names below are descriptive labels unless an embedded source path is cited.
The whole-image reference scan is syntactic; it does not close indirect calls,
prove readiness-event coverage, or install/execute a startup recovery hook.
"""
import argparse
import array
import hashlib
import json
from pathlib import Path
import struct

from verify_si2_runtime_state import pin
from verify_si34_native_heap_probe import RAW_SHA, BASE

RANGES = {
    'phoenixinit_gui_entry_and_FS_ready': (0x1002f474, 0x1002f7ec),
    'POSIX_filesystem_init': (0x10493b54, 0x10493df0),
    'native_file_init_wrapper': (0x104953ac, 0x1049540c),
    'REL_device_and_A_mount_init': (0x10495664, 0x104957f8),
    'file_user_release': (0x10499678, 0x1049983c),
    'file_user_register': (0x1049983c, 0x10499970),
    'ready_bit2_set': (0x1002e744, 0x1002e758),
    'ready_bit2_wait': (0x1002e82c, 0x1002e85c),
    'resource_and_log_mount_init': (0x1002ea9c, 0x1002eb70),
    'documents_path_getter': (0x100219c0, 0x100219cc),
    'path_buffers_copy_entries': (0x100240a8, 0x100240f0),
    'CM24_existing_diagnostic_continuations': (0x11537aac, 0x11537cc0),
}
TARGETS = {
    'gui_init': 0x1002f474, 'POSIX_init': 0x10493b54,
    'native_init_wrapper': 0x104953ac, 'REL_A_init': 0x10495664,
    'VFS_mount': 0x1049a088, 'file_user_register': 0x1049983c,
    'file_user_release': 0x10499678, 'FS_ready_set_bit2': 0x1002e744,
    'FS_ready_wait_bit2': 0x1002e82c, 'resource_log_init': 0x1002ea9c,
    'logger_resume_gate': 0x100adb9c, 'copy_two_path_buffers': 0x100240a8,
    'copy_documents_buffer': 0x100240dc, 'documents_buffer': 0x113cf3b4,
}


def main():
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    raw_pin = pin(args.raw)
    if raw_pin['sha256'] != RAW_SHA:
        raise ValueError('exact original CM24 raw required')
    raw = args.raw.read_bytes()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    words = array.array('I')
    words.frombytes(raw[:len(raw)//4*4])
    references = {hex(value): dict(name=name, direct_ARM_branch_candidates=[], aligned_pointer_candidates=[])
                  for name, value in TARGETS.items()}
    for index, word in enumerate(words):
        pc = BASE+4*index
        if hex(word) in references:
            references[hex(word)]['aligned_pointer_candidates'].append(hex(pc))
        if word & 0x0e000000 == 0x0a000000:
            delta = word & 0xffffff
            if delta & 0x800000:
                delta -= 0x1000000
            target = pc+8+4*delta
            if hex(target) in references:
                references[hex(target)]['direct_ARM_branch_candidates'].append(hex(pc))
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    listing, slices = [], []
    for name, (lo, hi) in RANGES.items():
        data = raw[lo-BASE:hi-BASE]
        slices.append(dict(name=name, start=hex(lo), end=hex(hi), bytes=len(data),
                           sha256=hashlib.sha256(data).hexdigest()))
        listing.append(name)
        for pc in range(lo, hi, 4):
            instruction = next(md.disasm(raw[pc-BASE:pc-BASE+4], pc), None)
            if instruction is None:
                listing.append(f'{pc:08x}: .word {words[(pc-BASE)//4]:08x}')
                continue
            text = f'{pc:08x}: {instruction.mnemonic} {instruction.op_str}'
            word = words[(pc-BASE)//4]
            if word & 0x0f7f0000 == 0x051f0000:
                address = pc+8+(1 if word & (1 << 23) else -1)*(word & 4095)
                if BASE <= address <= BASE+len(raw)-4:
                    value = words[(address-BASE)//4]
                    text += f' ; literal [{address:08x}]={value:08x}'
                    if BASE <= value < BASE+len(raw):
                        string = raw[value-BASE:value-BASE+160].split(b'\0')[0]
                        if string and all(32 <= ch < 127 for ch in string):
                            text += ' '+repr(string)
            listing.append(text)
        listing.append('')
    mount_table = []
    for address in range(0x11332084, 0x113320c4, 4):
        value = struct.unpack_from('<I', raw, address-BASE)[0]
        string = raw[value-BASE:value-BASE+32].split(b'\0')[0] if BASE <= value < BASE+len(raw) else b''
        mount_table.append(dict(address=hex(address), value=hex(value),
            pointed_ASCII=string.decode() if string and all(32 <= ch < 127 for ch in string) else None))
    asm = out/'original-startup-slices.asm.txt'
    asm.write_text('\n'.join(listing)+'\n')
    report = dict(schema='si34-startup-recovery-static-boundary/1', original=raw_pin,
        source_string='../device/src/phoenixinit.c', ranges=slices, syntactic_references=references,
        original_init_table=mount_table, documents_buffer=hex(0x113cf3b4),
        documents_buffer_initially_zero=raw[0x113cf3b4-BASE:0x113cf4b4-BASE] == bytes(256),
        candidate=dict(callsite=hex(0x1002f524), original_callee=hex(0x10493b54),
            successful_return_before=hex(0x1002f528), ready_event_set_call=hex(0x1002f538),
            ready_event=hex(0x11458c00), ready_bits=2, logger_resume_call=hex(0x1002f5a0)),
        conclusions=[
            'The original POSIX filesystem initialization call precedes the original FS-ready event bit2 publication.',
            'The earlier mount loop is unsuitable for the existing POSIX adapter: the POSIX map initialization happens later in 10493b54.',
            'After init returns success, startup has initialized A/REL, POSIX descriptor mapping, console streams, and the AIO worker/queue.',
            'Resource/log mount initialization occurs after the ready event publication; logger resume gate is later still.',
            'A wrapper around the original 1002f524 BL can run after successful native init and before publishing ready, without editing scheduler entries.',
            'The exact wait-bit2 wrapper has no direct ARM branch or aligned pointer candidate in this scan; event publication alone is NOT proof that all clients wait.',
            'get_documents_dir returns a mutable 256-byte buffer, initially zero in raw; its actual value at this early boundary requires a normal cold-boot observation.',
            'The ordinary GUI logger/known-handle lease cannot simply be reused at this early startup phase.',
        ], all_FS_clients_wait_for_bit2_proved=False, exact_boundary_observed_in_model=False,
        startup_recovery_hook_installed=False, startup_recovery_executed=False,
        initial_browse_open_recovery_qualified=False, whole_OS_namespace_qualification=False,
        listing=pin(asm), tool=pin(__file__), original_unchanged=pin(args.raw) == raw_pin)
    (out/'RESULT.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(report=pin(out/'RESULT.json'), slices=len(slices), hook_installed=False)))


if __name__ == '__main__':
    main()
