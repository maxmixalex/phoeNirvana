#!/usr/bin/env python3
"""Read captured RAM/PTEs and reuse the resident inspector at passive samples.

No guest is executed or memory changed. The native-pool report is an explicit
prior witness, not a substituted private-state check. Invalid one-second heap
observations remain invalid; trace neighbors do not prove their active TTBR.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct

from si3_runtime_evidence import STATS
from si34_resident_state import inspect_private_state
from si34_reset_memory import RAM
from verify_si2_runtime_state import Snapshot, pin, same_pin


def require(ok, why):
    if not ok:
        raise ValueError(why)


def arm_layout(binary):
    from elftools.elf.elffile import ELFFile
    names = ('reg', 'cpsr_low28', 'cpsr_n', 'cpsr_z', 'cpsr_c', 'cpsr_v',
             'control', 'translation_table_base', 'domain_access_control')
    found = []
    with binary.open('rb') as f:
        elf = ELFFile(f)
        require(elf['e_machine'] == 'EM_X86_64' and elf.has_dwarf_info(), 'unknown host model/DWARF')
        for cu in elf.get_dwarf_info().iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag != 'DW_TAG_structure_type' or die.attributes.get('DW_AT_name') is None:
                    continue
                if die.attributes['DW_AT_name'].value != b'arm_state' or 'DW_AT_byte_size' not in die.attributes:
                    continue
                offsets = {}
                for child in die.iter_children():
                    name = child.attributes.get('DW_AT_name')
                    loc = child.attributes.get('DW_AT_data_member_location')
                    if name and loc and name.value.decode() in names:
                        require(type(loc.value) is int, 'nonconstant ARM state offset')
                        offsets[name.value.decode()] = loc.value
                found.append(dict(bytes=die.attributes['DW_AT_byte_size'].value, offsets=offsets))
    require(found and all(x == found[0] for x in found), 'missing/conflicting ARM layout')
    require(found[0]['bytes'] == 204 and set(found[0]['offsets']) == set(names), 'unsupported ARM layout')
    return found[0]


def private_translation(ram, runtime, address):
    l1_address = (runtime['private_ttbr'] & ~0x3fff) + (address >> 20) * 4
    l1 = ram.u32(l1_address)
    row = dict(va=address, l1_address=l1_address, l1=l1, mapped=False)
    if l1 & 3 == 0:
        return row
    require(l1 & 3 == 1, 'private table is not a coarse page table')
    l2_address = (l1 & ~0x3ff) + ((address >> 12) & 255) * 4
    l2 = ram.u32(l2_address)
    row.update(l2_address=l2_address, l2=l2)
    if l2 & 3 == 0:
        return row
    require(l2 & 3 == 2, 'private mapping is not a small page')
    row.update(mapped=True, physical=(l2 & ~4095) | (address & 4095))
    return row


def invalid_context(events, private_ttbr):
    rows = []
    for index, event in enumerate(events):
        if event.get('kind') != 'si2-heap-sample' or event.get('valid') is not False:
            continue
        def nearby(items, predicate):
            return next((dict(trace_index=i, event=x) for i, x in items if predicate(x)), None)
        before = list(enumerate(events[:index]))[::-1]
        after = list(enumerate(events[index+1:], index+1))
        previous = nearby(before, lambda x: 'ttbr' in x)
        following = nearby(after, lambda x: 'ttbr' in x)
        returns = lambda x: x.get('kind') == 'si3-gateway-return' and x.get('layer') == 'address-space'
        rows.append(dict(trace_index=index, original_invalid_record=event,
            previous_explicit_ttbr=previous, next_explicit_ttbr=following,
            previous_emitted_inner_return=nearby(before, returns),
            next_emitted_inner_return=nearby(after, returns),
            both_nearest_ttbr_events_private=bool(previous and following and
                previous['event']['ttbr'] == following['event']['ttbr'] == private_ttbr),
            active_ttbr_at_failed_sample_recorded=False,
            definite_failure_cause_established=False, invalid_record_preserved=True))
    return rows


def inspect(run, witness_path):
    result = json.loads((run/'result.json').read_text())
    invocation_path = run/'invocation.json'
    require(same_pin(pin(invocation_path), result['invocation']), 'invocation changed')
    invocation = json.loads(invocation_path.read_text())
    runtime_pin = invocation['input_roles']['runtime']
    runtime_path = Path(runtime_pin['path'])
    require(same_pin(pin(runtime_path), runtime_pin), 'runtime changed')
    runtime = json.loads(runtime_path.read_text())
    binary_pin = invocation['input_roles']['binary']
    binary = Path(binary_pin['path'])
    require(same_pin(pin(binary), binary_pin), 'model changed')
    require(same_pin(pin(Path(__file__).with_name('si34_resident_state.py')),
                     invocation['input_roles']['private_inspector']), 'private inspector differs from captured run')
    witness = json.loads(witness_path.read_text())
    require(witness['schema'] == 'si34-CM32-passive-native-pool-samples/1', 'wrong pool witness')
    require(same_pin(pin(run/'result.json'), witness['result']), 'pool witness binds another run')
    trace_path = run/'trace.jsonl.gz'
    require(same_pin(pin(trace_path), witness['trace']), 'trace differs from pool witness')
    with gzip.open(trace_path, 'rt') as f:
        events = [json.loads(line) for line in f]
    captures = {x['index']:x for x in events if x.get('kind') == 'observed-sample'}
    layout = arm_layout(binary)
    artifacts = {Path(x['path']).name:x for x in result['artifacts']}
    rows = []
    for prior in witness['samples']:
        paths = [Path(x['path']) for x in prior['pins']]
        require(all(p.parent == run for p in paths), 'sample outside exact run')
        actual = [pin(p) for p in paths]
        require(all(same_pin(a, b) for a, b in zip(actual, prior['pins'])), 'witness sample changed')
        for p, identity in zip(paths[1:], actual[1:]):
            require(p.name in artifacts and same_pin(identity, artifacts[p.name]), 'sample RAM/SNP not pinned by run')
        metadata_pinned = paths[0].name in artifacts
        if metadata_pinned:
            require(same_pin(actual[0],artifacts[paths[0].name]), 'metadata differs from original run pin')
        metadata = json.loads(paths[0].read_text())
        require(metadata == prior['metadata'] and prior['snapshot_ram_equal'], 'prior metadata/RAM witness differs')
        index = int(paths[0].stem.rsplit('-', 1)[1])
        capture = captures[index]
        require(capture['applied_ns'] == metadata['applied_ns'] and
                capture['requested_ns'] == metadata['requested_ns'] and
                capture['step'] == metadata['instructions'], 'sample differs from actual trace')
        data = paths[1].read_bytes()
        require(len(data) == 32 << 20 and hashlib.sha256(data).hexdigest() == actual[1]['sha256'], 'RAM read changed')
        ram = RAM(data)
        snapshot = Snapshot(paths[2], {'nand':4232, 'arm':204, 'cpu_events':4})
        snapshot.f.seek(snapshot.layout['cpu_offset'])
        cpu = snapshot.exact(layout['bytes'])
        offsets = layout['offsets']
        word = lambda name: struct.unpack_from('<I', cpu, offsets[name])[0]
        cpu_state = dict(control=word('control'), ttbr=word('translation_table_base'),
                         domain=word('domain_access_control'), pc=struct.unpack_from('<I', cpu, offsets['reg']+60)[0])
        cpsr = word('cpsr_low28')
        for name, shift in [('cpsr_n',31), ('cpsr_z',30), ('cpsr_c',29), ('cpsr_v',28)]:
            cpsr |= int(bool(cpu[offsets[name]])) << shift
        cpu_state['cpsr'] = cpsr
        require(cpu_state['pc'] == metadata['pc'] and cpsr == metadata['cpsr'], 'CPU/metadata differs')
        start, end = runtime['reserved_start'], runtime['reserved_end']
        for lo, hi in [(0x11538000,0x1153c000), (start,end)]:
            for address in range(lo,hi,65536):
                size = min(65536,hi-address)
                require(snapshot.physical(address,size) == ram.physical(address,size), 'snapshot private/shared bytes differ')
        snapshot.finish()
        ptes = []
        for p in runtime['physical_pages']:
            if p.get('mapped'):
                translation = private_translation(ram,runtime,p['va'])
                require(translation['mapped'] and translation['physical'] == p['pa'], 'actual private PTE differs')
                ptes.append(translation)
        guard = private_translation(ram,runtime,runtime['stack_guard'])
        require(not guard['mapped'], 'stack guard mapped')
        def service_bytes(address,count):
            out = bytearray()
            while count:
                translation = private_translation(ram,runtime,address)
                require(translation['mapped'], 'service VA is unmapped')
                size = min(count,4096-(address&4095))
                out.extend(ram.physical(translation['physical'],size))
                address += size; count -= size
            return bytes(out)
        stats = dict(zip(STATS,struct.unpack('<20I',service_bytes(runtime['service_symbols']['pnr_stats'],80))))
        private = ram.physical(start,end-start)
        state = inspect_private_state(runtime,private,service_bytes,stats)
        tail = runtime['tail_canary']
        changed = sum(x != tail['value'] for x in ram.physical(tail['address'],tail['bytes']))
        gateway = {name:ram.u32(runtime['symbols']['pnsg_'+name]) for name in ('calls','ready','busy','fault','closed')}
        failures = list(state['failures'])
        if changed: failures.append('tail changed')
        if stats['initialized'] != 1 or stats['mounted'] != 1 or stats['busy'] or stats['fault']:
            failures.append('resident not live and quiescent at this sample')
        if gateway['ready'] != 1 or any(gateway[x] for x in ('busy','fault','closed')):
            failures.append('gateway not live and quiescent at this sample')
        if cpu_state['ttbr'] == runtime['private_ttbr']: failures.append('sample CPU still in private TTBR')
        rows.append(dict(index=index,pins=actual,requested_ns=metadata['requested_ns'],applied_ns=metadata['applied_ns'],
            cpu_from_actual_snapshot=cpu_state,actual_snapshot_private_and_shared_equal=True,
            metadata_pinned_by_original_run=metadata_pinned,metadata_bound_to_prior_witness_and_trace=True,
            original_full_RAM_equality_witness_reused=True,private_PTEs_checked=len(ptes),
            private_PTE_record_sha256=hashlib.sha256(json.dumps(ptes,sort_keys=True).encode()).hexdigest(),
            stack_guard=guard,service=stats,gateway=gateway,private_state=state,
            tail=dict(bytes=tail['bytes'],changed_bytes=changed),
            native_pool_globals_in_private_table=[private_translation(ram,runtime,a) for a in (0x11486a5c,0x11486a68)],
            passed=not failures,failures=failures,qualified_resumable_storage_pair=False))
    require(len(rows) == len(list(run.glob('sample-*.json'))), 'sample coverage differs')
    periodic = [x for x in events if x.get('kind') == 'si2-heap-sample']
    sources = [Path(__file__),Path(__file__).with_name('si34_resident_state.py'),
               Path(__file__).with_name('si3_runtime_evidence.py'),Path(__file__).with_name('verify_si2_runtime_state.py'),
               Path(__file__).with_name('si34_reset_memory.py'),
               Path(__file__).resolve().parents[1]/'models/profiles/si2-native-disk/heap_observe.inc',
               Path(__file__).resolve().parents[1]/'models/profiles/si3-resident/gateway_observe.inc']
    return dict(schema='si34-passive-private-resident-review/1',passed=bool(rows) and all(x['passed'] for x in rows),
        run_result=pin(run/'result.json'),invocation=pin(invocation_path),runtime=pin(runtime_path),
        model=pin(binary),source_pins=[pin(x) for x in sources],pool_witness=pin(witness_path),trace=pin(trace_path),
        snapshot_CPU_layout_from_actual_model_DWARF=layout,samples=rows,
        periodic_heap_records=dict(total=len(periodic),valid=sum(x.get('valid') is True for x in periodic),
                                   invalid=sum(x.get('valid') is False for x in periodic)),
        invalid_heap_sample_context=invalid_context(events,runtime['private_ttbr']),
        private_TTBR_at_invalid_sample_proven=False,new_guest_execution=False,guest_memory_changed=False,
        formal_leak_proof=False,multiple_hours_observed=False,
        limits=['These are discrete saved samples during one 600-second run, not a formal leak proof.',
                'Invalid heap records lack their own PC/TTBR; neighboring events establish context only.',
                'Gateway guest_ns fields are durations, not absolute event timestamps.',
                'These passive snapshots have no independent per-sample media resume certificate.'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',type=Path,required=True)
    p.add_argument('--pool-report',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    args = p.parse_args()
    result = inspect(args.run.resolve(strict=True),args.pool_report.resolve(strict=True))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x') as f:
        json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(dict(output=str(args.output),passed=result['passed'],samples=len(result['samples']),
                          periodic_heap_records=result['periodic_heap_records'])))


if __name__ == '__main__':
    main()
