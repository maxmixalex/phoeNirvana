#!/usr/bin/env python3
"""Original four-context Python component on the exact installed PN0306 module.

Only strict endpoint admission and stream position differ from the retained
component. The tested module must equal the actual installed module.

Streams an accepted ordinary idle snapshot into one Uc instance. Native context
construction stops after gc_init and before UI/filesystem setup. Four independent
contexts receive small actual GC allocations, save/restore, and native destruction.
This is not ordinary Editor/Shell execution, a list workload, or GC peak evidence.
"""
import argparse
import gc
import gzip
import json
from pathlib import Path
import resource
import struct

from build_si34_python_arena import contract, counter_regions
from verify_si2_runtime_state import pin, same_pin, read_at, require
from read_si34_power_endpoint_v3 import read_endpoint
from si3_memory_layout import FIXED_TABLE

BASE, RAM_BYTES, CTX = 0x10000000, 32 << 20, 0x11413c14
STACK, STOP = 0x24000000, 0x25000000
LIMIT_KIB = 140 * 1024


def execute(run_path, runtime_path, candidate_path, memory_path):
    run = json.loads(run_path.read_text())
    require(run['schema'] == 'si34-wfi-stock-segment/3', 'actual strict PN0306 v3 endpoint required')
    validated_ram, unused_sram, endpoint = read_endpoint(run_path)
    require(len(validated_ram) == RAM_BYTES, 'actual CM32 memory')
    del validated_ram, unused_sram
    snapshot = Path(run['paired_state']['snapshot']['path'])
    require(same_pin(pin(snapshot), run['paired_state']['snapshot']), 'bound snapshot bytes')
    memory = json.loads(memory_path.read_text())
    require(memory['schema'] == 'si34-pn0306-native-memory/1' and memory['passed'] and
            pin(run_path) in memory['inputs'] and pin(runtime_path) in memory['inputs'] and
            memory['python_owners']['complete_owner_count'] == 0 and
            memory['python_owners']['independent_arena_count'] == 0,
            'matching ordinary endpoint with zero live Python owners')
    runtime = json.loads(runtime_path.read_text())
    rows = [r for r in runtime['native_modules'] if r['id'].startswith('native-python-arena-cm24-')]
    require(len(rows) == 1, 'exact installed Python module')
    installed_path = Path(rows[0]['manifest']['path'])
    require(pin(installed_path) == rows[0]['manifest'], 'installed manifest binding')
    installed = json.loads(installed_path.read_text())
    require(pin(candidate_path) == rows[0]['manifest'], 'only the exact installed Python module is tested')
    candidate = json.loads(candidate_path.read_text())
    old_blob, blob = contract(installed), contract(candidate)
    require(candidate['preferred_bytes'] == 524288 and
            candidate['allocation_tiers_bytes'] == [524288] and
            candidate['original_fallback_bytes'] == 262144 and
            installed['module_start'] == candidate['module_start'] and
            installed['module_bytes'] == candidate['module_bytes'], '512 KiB candidate policy/span')
    sources = [run_path, runtime_path, candidate_path, memory_path, installed_path, snapshot]
    inputs = [pin(p) for p in sources]
    gc.collect()  # module contracts may transiently read the canonical raw file
    import unicorn as un
    from unicorn import arm_const as ar
    m = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    hooks, faults, rows = [], [], []
    blocks = 0

    def check_rss():
        require(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss < LIMIT_KIB,
                'bounded component exceeded 140 MiB RSS stop threshold')

    def read(address, count):
        require(0 < count <= 65536, 'bounded component read')
        return bytes(m.mem_read(address, count))

    def word(address):
        return struct.unpack('<I', read(address, 4))[0]

    def put(address, value):
        m.mem_write(address, struct.pack('<I', value))

    def bad(u, access, address, size, value, ignored):
        faults.append(dict(pc=u.reg_read(ar.UC_ARM_REG_PC), address=address, size=size))
        return False

    def block(u, address, size, ignored):
        nonlocal blocks
        blocks += 1
        if blocks % 4096 == 0:
            check_rss()

    regs = [getattr(ar, 'UC_ARM_REG_R'+str(i)) for i in range(13)]

    def start(address, stop, *args):
        check_rss()
        sp = STACK + 0xff00
        m.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
        m.reg_write(ar.UC_ARM_REG_SP, sp)
        m.reg_write(ar.UC_ARM_REG_LR, STOP)
        for register, value in zip(regs[4:12], range(0xacc00004, 0xacc0000c)):
            m.reg_write(register, value)
        for index, value in enumerate(args):
            require(index < 4, 'bounded register arguments')
            m.reg_write(regs[index], value)
        m.emu_start(address, stop, count=10000000, timeout=10000000)
        require(m.reg_read(ar.UC_ARM_REG_PC) == stop, 'native component bounded stop/return')
        check_rss()
        return sp

    def call(address, *args):
        sp = start(address, STOP, *args)
        require(m.reg_read(ar.UC_ARM_REG_SP) == sp and
                [m.reg_read(r) for r in regs[4:12]] == list(range(0xacc00004, 0xacc0000c)) and
                m.reg_read(ar.UC_ARM_REG_CPSR) & 0xff == 0x13, 'native call stack/callee-saved/CPSR ABI')
        return m.reg_read(regs[0])

    def inventory():
        count, head = word(0x11486a5c), word(0x11486a68)
        require(7 <= count <= 128, 'bounded native pool count')
        at, pools = head, {}
        for _ in range(count):
            require(at not in pools, 'native pool cycle')
            descriptor = struct.unpack('<17I', read(at, 68))
            require(descriptor[5] == 0x44594e41, 'native DYNA descriptor')
            base, size, node = descriptor[8], descriptor[9], descriptor[13]
            first, nodes = node, {}
            for _ in range(4096):
                require(node not in nodes and base <= node <= base+size-24 and node % 4 == 0,
                        'bounded free node')
                w = struct.unpack('<6I', read(node, 24))
                require(w[3] == at and w[2] in (0, 1), 'native node owner/status')
                payload = w[0]-node-16 if w[2] else 0
                require(payload >= 0 and (not w[2] or w[0] <= base+size), 'native free extent')
                nodes[node] = (w[4], w[5], w[0], w[2], payload)
                node = w[4]
                if node == first:
                    break
            else:
                raise ValueError('free-node bound')
            for address, (nxt, previous, _, _, _) in nodes.items():
                require(nxt in nodes and previous in nodes and
                        nodes[nxt][1] == address and nodes[previous][0] == address,
                        'native reciprocal free links')
            require(sum(row[4] for row in nodes.values()) == descriptor[11], 'native free counter')
            pools[at] = dict(free=descriptor[11], nodes=sorted((a, *r[2:]) for a, r in nodes.items()))
            at = descriptor[1]
        require(at == head, 'native descriptor cycle closes')
        fixed = []
        for index in range(6):
            address = FIXED_TABLE+index*88 if index < 5 else 0x1148263c
            w = struct.unpack('<22I', read(address, 88))
            require(w[3] == 0x50415254, 'native fixed partition descriptor')
            fixed.append((address, w[9], w[10]))
        return dict(dynamic=pools, fixed=fixed)

    def gc_info(context):
        table, size, final, begin, end = struct.unpack('<5I', read(context+0x274, 20))
        require(0 < size <= 16384 and table+size == final and final <= begin < end and
                begin % 16 == end % 16 == 0 and end-begin == size*64, 'native GC table geometry')
        h = struct.unpack('<4I', read(table-16, 16))
        require(h[2] == 0 and h[0] >= end and word(h[0]+4) == table-16 and
                word(h[1]) == table-16 and word(h[3]+20) == 0x44594e41,
                'native allocated backing extent and owner')
        counts, longest, run, previous = [0, 0, 0, 0], 0, 0, 0
        for byte in read(table, size):
            for shift in (0, 2, 4, 6):
                state = (byte >> shift) & 3
                require(state != 3 and (state != 2 or previous in (1, 2)), 'idle valid GC states')
                counts[state] += 1
                run = run+1 if state == 0 else 0
                longest = max(longest, run)
                previous = state
        return dict(context=context, backing=table, backing_bytes=h[0]-table, native_owner=h[3],
                    GC_total=end-begin, GC_used=(counts[1]+counts[2])*16,
                    GC_free=counts[0]*16, GC_largest=longest*16,
                    native_requested=struct.unpack('<3I', read(context+0x268, 12)))

    try:
        m.mem_map(BASE, RAM_BYTES)
        # The independent reader already checked full layout, CPU/device tail,
        # NAND pairing and gzip integrity. Stream its verified active RAM span.
        with gzip.open(snapshot, 'rb') as stream:
            stream.seek(endpoint['active_RAM_offset'])
            for offset in range(0, RAM_BYTES, 65536):
                chunk = stream.read(65536)
                require(len(chunk) == 65536, 'truncated previously verified active RAM')
                m.mem_write(BASE+offset, chunk)
                check_rss()
        m.mem_map(STACK, 65536)
        m.mem_map(STOP, 4096)
        live_page = bytearray(read(installed['module_start'], installed['module_bytes']))
        for name, fields in counter_regions(installed):
            offset = installed['symbols'][name]-installed['module_start']
            live_page[offset:offset+4*len(fields)] = old_blob[offset:offset+4*len(fields)]
        require(live_page == old_blob, 'installed static module bytes excluding declared counters')
        for patch in installed['hooks']:
            require(word(patch['address']) == patch['after'], 'installed hook bytes')
            put(patch['address'], patch['before'])
        # These copied-RAM edits are the declared candidate, never original input changes.
        m.mem_write(candidate['module_start'], blob)
        for patch in candidate['hooks']:
            require(word(patch['address']) == patch['before'], 'candidate original hook bytes')
            put(patch['address'], patch['after'])
        code = [(0x10374a54, 0x10374aa8), (0x10373d88, 0x10373d98),
                (0x103749b8, 0x103749d8), (0x1013a834, 0x1013a85c),
                (0x10379234, 0x10379398), (0x10379844, 0x10379d34),
                (0x1038651c, 0x10386538)]
        for begin, end in code:
            expected = bytearray(read_at(candidate['raw']['path'], begin-BASE, end-begin))
            for patch in candidate['hooks']:
                if begin <= patch['address'] < end:
                    struct.pack_into('<I', expected, patch['address']-begin, patch['after'])
            require(read(begin, end-begin) == expected, 'native lifecycle code byte binding')
        require(word(0x1149a060) == word(0x1149a068) == 0, 'idle native task/protection context')
        hooks.append(m.hook_add(un.UC_HOOK_MEM_INVALID, bad))
        hooks.append(m.hook_add(un.UC_HOOK_BLOCK, block))
        before, original_default = inventory(), word(0x1132b4f4)
        for index in range(4):
            sp = start(0x10374a54, 0x10374aa8, 0)
            require(m.reg_read(ar.UC_ARM_REG_SP) == sp-80, 'native constructor stopped after gc_init')
            context = m.reg_read(regs[9])
            empty = gc_info(CTX)
            require(context and empty['backing_bytes'] == 524288 and empty['GC_used'] == 0 and
                    word(0x1132b4f4) == original_default, 'actual 512 KiB backing without global size change')
            pointer = call(0x103798dc, 64, 0)
            require(pointer and empty['backing'] <= pointer < empty['backing']+524288-64,
                    'real native small GC allocation')
            payload = bytes([0x61+index])*64
            m.mem_write(pointer, payload)
            call(0x10373d88, context)
            require(read(context, 0x3a0) == read(CTX, 0x3a0), 'native full context save')
            rows.append(dict(index=index, context=context, allocation=pointer, empty=empty,
                             allocated=gc_info(context)))
        require(len({r['context'] for r in rows}) == len({r['empty']['backing'] for r in rows}) == 4,
                'four distinct native contexts and backing allocations')
        for row in reversed(rows):
            call(0x103749b8, row['context'])
            # Restore tail-calls native mp_stack_ctrl_init: CTX+0 becomes SP-4.
            require(word(CTX) == STACK+0xff00-4 and
                    read(CTX+4, 0x39c) == read(row['context']+4, 0x39c),
                    'native context restore and explicit current-stack-top refresh')
            require(read(row['allocation'], 64) == bytes([0x61+row['index']])*64,
                    'independent saved GC payload retained')
            call(0x10379234, STACK+0xe000)
            info = struct.unpack('<7I', read(STACK+0xe000, 28))
            require(info[:3] == (row['empty']['GC_total'], 64, row['empty']['GC_total']-64),
                    'native gc_info agrees with independent allocation-table scan')
            call(0x10379398, row['allocation'])
            require(gc_info(CTX)['GC_used'] == 0, 'native GC free')
            call(0x10373d88, row['context'])
            call(0x1013a834, row['context'])
        require(inventory() == before, 'all native free extents and fixed counts restored')
        require(not faults and inputs == [pin(p) for p in sources], 'no faults or changed input bytes')
        report = dict(schema='si34-pn0306-python-balanced-component/2', passed=True, inputs=inputs,
                      tool=pin(__file__), endpoint=endpoint, exact_installed_module_only=True,
                      fixture_count=1, Uc_instance_count=1, contexts=rows,
                      total_actual_backing_bytes=4*524288, all_native_extents_and_fixed_counts_restored=True,
                      copied_RAM_only=True, snapshot_inputs_unchanged=True, snapshots_written=0,
                      ordinary_UI_qualified=False, list_workload_executed=False,
                      GC_live_high_water_measured=False, whole_system_qualified=False,
                      stream_chunk_bytes=65536, full_RAM_host_copies=1,
                      admission_RAM_copy_released_before_ARM_execution=True, executed_blocks=blocks,
                      maximum_RSS_stop_KiB=LIMIT_KIB, native_call_timeout_microseconds=10000000)
    finally:
        for hook in hooks:
            m.hook_del(hook)
        hooks.clear()
        m = None
        gc.collect()
    report['hooks_explicitly_deleted_and_Uc_collected'] = True
    report['peak_RSS_KiB'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('run', 'runtime', 'candidate', 'memory', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists(), 'fresh component output required')
    report = execute(args.run, args.runtime, args.candidate, args.memory)
    with args.output.open('x') as f:
        json.dump(report, f, indent=2)
        f.write('\n')
    print(json.dumps(dict(output=pin(args.output), passed=True, fixture_count=1,
                          peak_RSS_KiB=report['peak_RSS_KiB'])))


if __name__ == '__main__':
    main()
