#!/usr/bin/env python3
"""Observe the actual display owner in an accepted ordinary CM endpoint.

This is a read-only evidence reader. It does not resume a model, alter a saved
state, or equate sampled frames with continuous physical-panel observations.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from build_si34_boot_display import load_module, BASE, START, END, FRAME, FRAME_BYTES
from si34_launcher_handoff.read_stock_vfs import read_ram
from si34_lifecycle_stock import pin


FIELDS = ('phase', 'frame', 'control', 'last_tick', 'updates', 'io_calls',
          'takeover_count', 'release_count', 'temporary_cleared', 'reason',
          'timing0', 'timing1', 'timing2', 'timing3', 'vcomp_updates',
          'blank_copies', 'blank_redraws', 'content_handoffs', 'copy_refusals')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checked(row):
    require(pin(row['path']) == row, 'changed input: '+row['path'])
    return Path(row['path'])


def observe(run_path, runtime_path, expect_released):
    run = json.loads(run_path.read_text())
    require(run['schema'] == 'si34-ordinary-lifecycle-segment/1' and
            run['accepted'] and run['clean'] and run['paired_state'],
            'accepted paired ordinary endpoint required')
    checked(run['plan'])
    snapshot = checked(run['paired_state']['snapshot'])
    checked(run['paired_state']['media'])
    runtime = json.loads(runtime_path.read_text())
    rows = [row for row in runtime['native_modules']
            if row['id'] == 'native-boot-display-cm24-v1']
    require(len(rows) == 1, 'one native display module required')
    module_path = checked(rows[0]['manifest'])
    module, expected, symbols = load_module(module_path)
    before = [pin(p) for p in (run_path, runtime_path, snapshot, module_path)]
    data, serialized = read_ram(snapshot, run['summary'])
    state_address = symbols['pnna_state']
    elf = ELFFile(io.BytesIO(checked(module['elf']).read_bytes()))
    state_symbols = elf.get_section_by_name('.symtab').get_symbol_by_name('pnna_state')
    fields = FIELDS+('animation_frame',) if module.get('ABI') == 2 else FIELDS
    require(len(state_symbols) == 1 and state_symbols[0]['st_size'] == 4*len(fields),
            'native state ABI differs')
    state_size = 4*len(fields)
    require(START <= state_address < state_address+state_size <= END,
            'state outside compiled display module')
    actual = bytes(data[START-BASE:END-BASE])
    offset = state_address-START
    require(actual[:offset] == expected[:offset] and
            actual[offset+state_size:] == expected[offset+state_size:],
            'active display code, constants or reserved guard differs')
    for hook in module['patches']:
        address = hook['address']
        require(data[address-BASE:address-BASE+4] == bytes.fromhex(hook['after']),
                'active native display hook differs')
    state = dict(zip(fields, struct.unpack_from('<'+str(len(fields))+'I',
                                               data, state_address-BASE)))
    require(state['phase'] in range(5), 'invalid display phase')
    temporary = bytes(data[FRAME-BASE:FRAME-BASE+FRAME_BYTES])
    released_extent = temporary == bytes([0xa7])*FRAME_BYTES
    release_contract = (state['phase'] == 4 and state['frame'] == 0 and
                        state['takeover_count'] == 1 and state['release_count'] == 1 and
                        state['temporary_cleared'] == 1 and state['reason'] == 3 and
                        state['content_handoffs'] == 1 and state['copy_refusals'] == 0 and
                        state['blank_copies'] == state['blank_redraws'] and released_extent)
    if expect_released:
        require(release_contract, 'display did not hand off normally to first native content')
    require(before == [pin(row['path']) for row in before], 'read-only input changed')
    return dict(schema='si34-ordinary-boot-display-observation/1', passed=True,
                inputs=before, tool=pin(__file__), snapshot_layout=serialized,
                state_address=state_address, state_bytes=state_size, state=state,
                active_code_constants_hooks_and_guard_match=True,
                active_runtime_binding='display module and exact native hooks only',
                temporary_frame=dict(address=FRAME, bytes=FRAME_BYTES,
                    sha256=hashlib.sha256(temporary).hexdigest(),
                    entire_reserved_extent_restored_to_A7=released_extent),
                normal_content_handoff_observed=release_contract,
                expected_released=expect_released, guest_executed=False,
                snapshot_or_RAM_modified=False, physical_panel_qualified=False,
                continuous_animation_qualified=False, whole_system_qualified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('run', 'runtime', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--expect-released', action='store_true')
    args = parser.parse_args()
    report = observe(args.run, args.runtime, args.expect_released)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(json.dumps(dict(output=pin(args.output), state=report['state'],
        normal_content_handoff=report['normal_content_handoff_observed'])))


if __name__ == '__main__':
    main()
