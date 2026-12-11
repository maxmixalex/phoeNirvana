#!/usr/bin/env python3
"""Pin the observed CM24 save-error chain; execute and modify no guest state."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct

from si34_cm24_cleanup import BASE, RAW_BYTES, RAW_SHA
from verify_si2_runtime_state import Snapshot, pin, require, same_pin

WATCHES = {
    0x1005BBE0: 'native_document_writer_entry',
    0x10361C98: 'archive_open',
    0x1005BC78: 'archive_open_return',
    0x103619E4: 'Document_xml_archive_write_entry',
    0x1005BD20: 'compression_buffer_init_return',
    0x1005BAFC: 'deflate_init_wrapper_entry',
    0x1005BB40: 'deflate_init_native_return',
    0x1005BD28: 'deflate_init_wrapper_return',
    0x1005BDE0: 'content_write_return',
    0x10361984: 'archive_close',
    0x1005BE88: 'native_document_writer_return',
}


def analyze(run, raw, baseline, fresh_failure):
    run = run.resolve(strict=True)
    result = json.loads((run / 'result.json').read_text())
    summary = json.loads((run / 'summary.json').read_text())
    require(result['summary'] == summary, 'run summary differs')
    require(same_pin(pin(run / 'invocation.json'), result['invocation']), 'invocation differs')
    data = raw.read_bytes()
    require(len(data) == RAW_BYTES and hashlib.sha256(data).hexdigest() == RAW_SHA,
            'exact observed CM24 input required')
    artifacts = {Path(p['path']).name: p for p in result['artifacts']}
    trace = run / 'trace.jsonl.gz'
    if trace.name in artifacts:
        require(same_pin(pin(trace), artifacts[trace.name]), 'trace changed')
    counts = {p['pc']: p for p in summary['pc_watches']}
    for pc in WATCHES:
        require(pc in counts and counts[pc]['hits'] == counts[pc]['records'] == 1,
                'this diagnostic requires one complete observed native save chain')
    observations = []
    with gzip.open(trace, 'rt') as f:
        for line in f:
            event = json.loads(line)
            if event.get('kind') == 'pc-watch' and event['pc'] in WATCHES:
                require(event['ttbr'] == 0xa4004000, 'not observed native address space')
                observations.append(dict(name=WATCHES[event['pc']], **event))
    require(len(observations) == len(WATCHES), 'trace event count differs')
    event = {row['name']: row for row in observations}
    for key, expected in (
        ('compression_buffer_init_return', 1),
        ('deflate_init_native_return', 0xfffffffc),
        ('deflate_init_wrapper_return', 0),
        ('content_write_return', 0xffffffff),
        ('native_document_writer_return', 1),
    ):
        require(event[key]['registers'][0] == expected, 'different observed failure chain: ' + key)
    writer = event['native_document_writer_entry']
    archive = event['archive_open']
    require(writer['registers'][1] == archive['registers'][0], 'writer/open path pointer differs')
    mode = archive['registers'][1]
    require(data[mode-BASE:mode-BASE+3] == b'wb\0', 'observed mode is not wb')

    # This passive sample precedes writer entry. It proves the prepared path at
    # the later observed argument address at sample time, not an atomic read at
    # the function entry. Keep that temporal distinction in the receipt.
    stem = run / 'sample-002'
    metadata_path = Path(str(stem) + '.json')
    memory_path = Path(str(stem) + '.ram.bin')
    snapshot_path = Path(str(stem) + '.snp')
    for p in (metadata_path, memory_path, snapshot_path):
        require(same_pin(pin(p), artifacts[p.name]), 'passive sample differs: ' + p.name)
    metadata = json.loads(metadata_path.read_text())
    ram = memory_path.read_bytes()
    snapshot = Snapshot(snapshot_path, {'nand': 4232, 'arm': 204, 'cpu_events': 4})
    snapshot.f.seek(snapshot.memory_offset + 0x80000 + (32 << 20))
    sram = snapshot.exact(65536) + snapshot.exact(65536)
    snapshot.finish()

    def physical(address, size):
        if BASE <= address < address+size <= BASE+len(ram):
            return ram[address-BASE:address-BASE+size]
        require(0xa4000000 <= address < address+size <= 0xa4020000,
                'sample observation outside known RAM/SRAM')
        return sram[address-0xa4000000:address-0xa4000000+size]

    def word(address):
        return struct.unpack('<I', physical(address, 4))[0]

    va = writer['registers'][1]
    l1 = word(writer['ttbr'] + (va >> 20)*4)
    require(l1 & 3 == 1, 'expected native coarse page table')
    l2 = word((l1 & ~1023) + ((va >> 12) & 255)*4)
    require(l2 & 3 in (1, 2, 3), 'expected mapped native page')
    pa = ((l2 & ~65535) | (va & 65535)) if l2 & 3 == 1 else ((l2 & ~4095) | (va & 4095))
    prepared_path = physical(pa, min(256, 4096 - (pa & 4095))).split(b'\0')[0]
    require(prepared_path == b'si34persist.tns', 'different prepared path')

    downloaded = run / 'download-save-pressure.tns'
    require(same_pin(pin(downloaded), artifacts[downloaded.name]), 'download changed')
    baseline_data = baseline.read_bytes()
    damaged_data = downloaded.read_bytes()
    require(len(baseline_data) == 1307 and baseline_data.startswith(b'*TIMLP0601') and
            hashlib.sha256(baseline_data).hexdigest() ==
            '629b917c391448d5b0d624cfff4609198925ce21c7110d063a44a4fa7c053530',
            'expected original Calculator document')
    require(len(damaged_data) == 210 and damaged_data.startswith(b'PK\x03\x04'),
            'expected malformed pressure result')
    fresh = json.loads(fresh_failure.read_text())
    return dict(
        schema='si34-CM24-native-save-error-causal-observation/1',
        status='reproduced-data-loss-failure',
        original_raw=pin(raw), run=pin(run/'result.json'), trace=pin(trace),
        trace_pinned_by_original_run=trace.name in artifacts,
        trace_pinned_at_this_inspection=True,
        observer=pin(__file__), original_segment_accepted=result['model_segment_accepted'],
        segment_acceptance_is_not_document_validity=True,
        guest_nanoseconds=summary['guest_elapsed_ns'], guest_instructions=summary['instructions'],
        host_wall_seconds=result['seconds'], observations=observations,
        source_regions=[dict(address=lo, bytes=hi-lo,
            sha256=hashlib.sha256(data[lo-BASE:hi-BASE]).hexdigest()) for lo,hi in (
                (0x1005bbe0,0x1005bee0), (0x1005bafc,0x1005bb54),
                (0x10055a7c,0x10055b54), (0x10028ce0,0x10028d18))],
        file_open=dict(mode='wb', mode_address=mode, path_argument_va=va,
            sample_path=prepared_path.decode('ascii'), sample_physical_address=pa,
            sample_instructions=metadata['instructions'],
            writer_entry_instructions=writer['step'],
            sample_precedes_entry_instructions=writer['step']-metadata['instructions'],
            page_table_descriptors=[l1,l2],
            sample_inputs=[pin(p) for p in (metadata_path,memory_path,snapshot_path)],
            sampled_argument_string_is_not_atomic_entry_memory_capture=True),
        error_propagation=[
            dict(site=0x1005bb40, native_return=-4, wrapper_return=0,
                 caller_site=0x1005bd28, caller_instruction='mov r0, r7', caller_tests_return=False),
            dict(site=0x1005bde0, native_return=-1,
                 caller_instruction='mov r0, sb', caller_tests_return=False),
            dict(site=0x1005be88, native_return=1, result='incorrect success after observed earlier errors'),
        ],
        existing_file=pin(baseline), overwritten_file=pin(downloaded),
        native_fresh_open_failure_receipt=pin(fresh_failure),
        native_fresh_open_failure_status=fresh['findings']['pressure_saved_file_fresh_native_open'],
        conclusions=[
            'Cleanup compatibility prevents repeated frees but does not propagate save errors.',
            'The same requested document is returned as 210 bytes instead of the original 1307 bytes.',
            'The frozen full-sequence regression separately records fresh-OS Unsupported format.',
            'Upper caller 0x10055a7c preserves the writer boolean; USB caller 0x10028cf0 has a false-return branch.',
        ],
        limits=[
            'No completed fix or filename preservation is claimed by this diagnostic.',
            'This observes one exact firmware/model/input identity and one save invocation.',
            'NAND power loss, hardware timing, and atomic durable rename are not established.',
        ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('run','original-raw','baseline-file','fresh-failure-receipt','output'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    report = analyze(args.run, args.original_raw, args.baseline_file, args.fresh_failure_receipt)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as f:
        json.dump(report, f, indent=2); f.write('\n')
    print(json.dumps(dict(output=str(args.output), status=report['status'])))


if __name__ == '__main__':
    main()
