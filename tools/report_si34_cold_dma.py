#!/usr/bin/env python3
"""Bind the actual Boot1 query/gate result to original bytes and complete MMIO."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path

import capstone
from si34_cold_dma_observe import trace_report, write
from si34_reset_run import pin
from validate_si34_usb_cable_model import check, exact


def report(path):
    run = json.loads(path.read_text()); exact(run['request'])
    request = json.loads(Path(run['request']['path']).read_text())
    for role in request['roles'].values(): exact(role)
    for artifact in run['artifacts']: exact(artifact)
    check(run['observation_complete'] and run['inputs_unchanged'] and run['child_unchanged'], 'failed observation')
    root = path.parent; summary = run['summary']
    trace = trace_report(root/'trace.jsonl', summary)
    check(trace == run['trace'] and trace['outcome'] == 'Boot2-handoff-before-first-BC', 'different scoped case')
    raw = Path(request['roles']['boot1']['path']).read_bytes()
    with gzip.open(root/'final.snp', 'rb') as f:
        f.seek(run['snapshot']['layout']['memory_blob_offset']); actual = f.read(len(raw))
    check(actual == raw, 'original complete Boot1 ROM bytes differ in actual final snapshot')
    for watch in trace['static_query_PC_watches']:
        pc = watch['pc']
        check(watch['opcode'] == int.from_bytes(raw[pc:pc+4], 'little'), 'executed watch opcode differs from Boot1')
    query = []; writes = []; gate_counts = Counter(); mmio_count = 0
    with (root/'trace.jsonl').open() as f:
        for line in f:
            e = json.loads(line)
            if e.get('kind') != 'mmio': continue
            mmio_count += 1
            if e['address'] == 0x900b0018:
                gate_counts[(e['pc'], e['write'], e['value'])] += 1
                if e['write']: writes.append(e)
                if e['pc'] == 0xdab8 and not e['write']: query.append(e)
    check(mmio_count == summary['mmio_accesses'], 'not all actual MMIO consumed')
    counts = {e['pc']:e for e in summary['pc_watches']}
    check(len(query) == counts[0xda88]['hits'] == counts[0xdab8]['hits'] == counts[0xdac4]['hits'] == counts[0xdad0]['hits'],
          'query hit counters and complete MMIO disagree')
    check(query and all(e['value'] == 0x08000e5d for e in query), 'unexpected query gate value')
    conditional = [e for e in trace['static_query_PC_watches'] if e['pc'] == 0xdac4]
    check(len(conditional) == counts[0xdac4]['records'] == 8 and
          all(e['opcode'] == 0x0593001c and e['cpsr'] & 0x40000000 == 0 for e in conditional),
          'recorded LDREQ branch condition differs')
    first_set = next(e for e in writes if e['value'] & 0x08000000)
    check(first_set['step'] < query[0]['step'], 'gate not originally written before query')
    dis = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    ranges = []
    for start, end in ((0x4430, 0x4450), (0xda88, 0xdadc)):
        data = raw[start:end]
        ranges.append(dict(start=start, end=end, sha256=hashlib.sha256(data).hexdigest(), hex=data.hex(),
            instructions=[dict(pc=i.address, bytes=i.bytes.hex(), mnemonic=i.mnemonic, operands=i.op_str)
                          for i in dis.disasm(data, start)]))
    return dict(schema='si34-cold-Boot1-DMA-gate-report/1', result=pin(path), request=run['request'],
        tool=pin(__file__), original_Boot1=request['roles']['boot1'], original_Boot1_full_snapshot_byte_equal=True,
        final_PC=hex(summary['pc']), instructions=summary['instructions'], guest_elapsed_ns=summary['guest_elapsed_ns'],
        complete_MMIO_count=mmio_count, BC_accesses=0, unsupported_accesses=0,
        original_gate_first_write=writes[0], original_first_bit27_set_write=first_set,
        PMU_gate_MMIO_counts=[dict(pc=hex(pc), write=w, value=hex(v), count=n) for (pc,w,v),n in sorted(gate_counts.items())],
        query_count=len(query), query_gate_value='0x08000e5d', query_first=query[0], query_last=query[-1],
        conditional_LDREQ_PC='0x0000dac4', bounded_condition_records=conditional,
        full_query_PC_hit_counters=[counts[pc] for pc in (0xda88,0xdab8,0xdac4,0xdad0)],
        bounded_register_trace_is_not_full_instruction_trace=True, original_code_ranges=ranges,
        interpretation='Original Boot1 queries the PMU disable bit and skips the conditional DMA read in this model cold path. Its zero query result is software behavior, not a successful DMA register read.',
        physical_gate_default_or_semantics_proven=False, controller_subtype_established=False,
        DMA_initialization_outside_this_window_excluded=False, original_Off_completed=False,
        no_new_guest_execution=True, whole_system_acceptance=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--result', type=Path, required=True); p.add_argument('--output', type=Path, required=True)
    a = p.parse_args(); write(a.output, report(a.result)); print(json.dumps(pin(a.output)))


if __name__ == '__main__': main()
