#!/usr/bin/env python3
"""Compare an exact R6 log erase entry with its stateless same-page candidate.

The original erase/commit/progress/clock ARM runs. Native file services and the
PMU clock are explicit fixtures; this is not RTOS, REL, NAND or crash testing.
No runtime file is modified and no whole-system model is started.
"""
import argparse
import collections
import copy
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import arm_const as ar
import build_si34_log_progress as M

PAGE, TOTAL, STOP, SP = 2048, 2097152, 0x1fff0000, 0x18010000
WD, CLOCK = 0x90060000, 0x900b0024
REGS = [getattr(ar, 'UC_ARM_REG_R'+str(i)) for i in range(13)]
FEED_RANGES = ((M.FEED, 0x10338f0c), (0x100022fc, 0x10002304),
               (0x10000ab0, 0x10000b40), (0x104f80f8, 0x104f81ec))
APIS = {0x10424954: 'seek', 0x10424760: 'read', 0x10424bf4: 'write',
        0x10424170: 'flush', 0x1042403c: 'close', 0x104245bc: 'open'}


def run(image, used, spec):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    cpu.mem_map(M.BASE, 0x2000000)
    cpu.mem_write(M.BASE, image)
    for address, size in ((SP-0x10000, 0x10000), (STOP, 4096), (WD, 4096), (CLOCK&~4095, 4096)):
        cpu.mem_map(address, size)
    token = 0x11800000
    def put(address, value): cpu.mem_write(address, struct.pack('<I', value))
    put(M.BACKING, token)
    put(M.PREPARED, spec.get('prepared', 1))
    put(M.PREPARED+4, int(not spec.get('prepared', 1)))
    put(CLOCK, 0xb0002)
    working = bytearray([spec.get('initial', 255)])*TOTAL
    for page in spec.get('nonff_pages', ()):
        working[page*PAGE+spec.get('byte_index', PAGE-1)] = 0x37
    stable = bytearray(working)
    if spec.get('pending_ff'): stable[:64*PAGE] = b'\0'*(64*PAGE)
    state = dict(position=0, length=TOTAL if spec.get('prepared', 1) else 0,
                 mode=None, counts=collections.Counter(), writes=[], reads=[], calls=[],
                 instructions=0, minimum_sp=SP, watchdog=[], commit_entries=[])
    saved = {REGS[i]: 0x51800000+i*0x101 for i in range(4, 12)}
    cpu.reg_write(ar.UC_ARM_REG_CPSR, 0x13|spec.get('IF_mask', 0))
    for reg, value in saved.items(): cpu.reg_write(reg, value)
    cpu.reg_write(ar.UC_ARM_REG_SP, SP)
    cpu.reg_write(ar.UC_ARM_REG_LR, STOP)
    cpu.reg_write(REGS[0], spec.get('first', 0))
    cpu.reg_write(REGS[1], spec.get('count', 1))

    def ret(value=0):
        cpu.reg_write(REGS[0], value & 0xffffffff)
        cpu.reg_write(ar.UC_ARM_REG_PC, cpu.reg_read(ar.UC_ARM_REG_LR))

    def call(machine, address, size, unused):
        state['instructions'] += 1
        state['minimum_sp'] = min(state['minimum_sp'], machine.reg_read(ar.UC_ARM_REG_SP))
        M.check(size == 4, 'component unexpectedly changed ARM state')
        if address == M.FEED:
            state['counts']['progress'] += 1
            state['calls'].append('progress')
        if address == M.COMMIT:
            M.check(machine.reg_read(REGS[0]) == 1, 'original commit must reopen')
            state['commit_entries'].append(address)
        if address not in APIS:
            M.check(M.ERASE <= address < 0x114fa1a0 or M.COMMIT <= address < 0x114f9f48 or
                    M.START <= address < M.START+used or any(lo <= address < hi for lo,hi in FEED_RANGES),
                    'unexpected actual ARM instruction '+hex(address))
            return
        name = APIS[address]
        r0, r1, r2, r3 = [machine.reg_read(reg) for reg in REGS[:4]]
        state['counts'][name] += 1
        state['calls'].append(name)
        fail = spec.get('failure') == name and state['counts'][name] == spec.get('failure_at', 1)
        if name == 'seek':
            M.check(r0 == token and r2 == 0 and r1 <= TOTAL, 'seek ABI/range')
            if not fail: state.update(position=r1, mode=None)
            ret(-1 if fail else 0)
        elif name in ('read', 'write'):
            M.check(r3 == token and r1 == 1 and r2 == PAGE, 'page transfer ABI')
            offset = state['position']
            M.check(0 <= offset <= TOTAL-PAGE, 'page transfer range')
            n = PAGE-1 if fail else PAGE
            if name == 'read':
                M.check(state['mode'] != 'write' and offset+PAGE <= state['length'], 'read needs seek/full file')
                machine.mem_write(r0, bytes(working[offset:offset+n]))
                state['reads'].append(offset//PAGE)
            else:
                M.check(state['mode'] != 'read', 'read-to-write transition needs seek')
                data = bytes(machine.mem_read(r0, n))
                M.check(data == b'\xff'*n, 'erase wrote a non-FF byte')
                working[offset:offset+n] = data
                state['length'] = max(state['length'], offset+n)
                state['writes'].append(offset//PAGE)
            state.update(position=offset+n, mode=name)
            ret(n)
        elif name in ('flush', 'close'):
            M.check(r0 == token, 'original commit FILE')
            # Explicit conservative fixture: fflush alone is not persistence.
            if name == 'close' and not fail: stable[:] = working
            ret(-1 if fail else 0)
        else:
            cstr = lambda p: bytes(machine.mem_read(p, 64)).split(b'\0')[0]
            M.check(cstr(r0) == b'A:/phoe-log.bin' and cstr(r1) == b'r+b', 'original reopen path/mode')
            if not fail: state.update(position=0, mode=None)
            ret(0 if fail else token)

    def write(machine, access, address, size, value, unused):
        if WD <= address < WD+4096:
            M.check(size == 4 and address in (WD, WD+0xc00), 'unexpected watchdog write')
            state['watchdog'].append((address, value))
        else:
            M.check(SP-0x10000 <= address and address+size <= SP or address == M.BACKING and size == 4,
                    'write outside stack/original backing state')

    cpu.hook_add(UC_HOOK_CODE, call)
    cpu.hook_add(UC_HOOK_MEM_WRITE, write)
    cpu.emu_start(M.ERASE, STOP, count=20000000, timeout=15000000)
    M.check(cpu.reg_read(ar.UC_ARM_REG_PC) == STOP, 'bounded component did not return')
    M.check(cpu.reg_read(ar.UC_ARM_REG_SP) == SP and all(cpu.reg_read(r) == v for r,v in saved.items()), 'AAPCS state')
    M.check(cpu.reg_read(ar.UC_ARM_REG_CPSR)&255 == 0x13|spec.get('IF_mask', 0), 'CPU mode/IF mask changed')
    M.check(state['watchdog'] == [(WD+0xc00,0x1acce551),(WD,330000000),(WD+0xc00,0)]*state['counts']['progress'],
            'original progress/clock watchdog sequence differs')
    for lo, hi in ((M.ERASE, 0x114fa1ac), (M.COMMIT, 0x114f9f60), (M.START, M.END), *FEED_RANGES):
        M.check(bytes(cpu.mem_read(lo, hi-lo)) == image[lo-M.BASE:hi-M.BASE], 'executable bytes mutated')
    M.check(bytes(cpu.mem_read(M.PREPARED, 8)) == struct.pack('<II',spec.get('prepared',1),int(not spec.get('prepared',1))),
            'original prepared/created state changed')
    return dict(return_r0=cpu.reg_read(REGS[0]), backing=struct.unpack('<I',cpu.mem_read(M.BACKING,4))[0],
                length=state['length'], counts=dict(state['counts']), write_pages=state['writes'], read_pages=state['reads'],
                calls=state['calls'], original_commit_entries=state['commit_entries'],
                working_sha256=hashlib.sha256(working).hexdigest(), durable_fixture_sha256=hashlib.sha256(stable).hexdigest(),
                AAPCS_preserved=True, executable_bytes_unchanged=True, original_prepared_created_unchanged=True,
                total_stack_highwater=SP-state['minimum_sp'], instructions=state['instructions'],
                actual_original_progress_clock_ARM=True, watchdog_CONTROL_or_INTCLR_written=False)


def specifications():
    return [
        dict(name='fresh-create-original-1024-writes',prepared=0,first=0,count=16,initial=0),
        dict(name='all-FF-keeps-final-commit',initial=255,IF_mask=0xc0),
        dict(name='all-non-FF-keeps-every-write',initial=0),
        dict(name='mixed-pages-last-byte-check',nonff_pages=[0,1,7,31,32,62,63]),
        dict(name='mixed-pages-first-byte-check',nonff_pages=[0,63],byte_index=0),
        dict(name='two-blocks-only-requested-range',first=3,count=2,nonff_pages=[0,192,255,256,319,320]),
        dict(name='already-FF-but-pending-file-data-still-commits',pending_ff=True),
        dict(name='reject-zero-count',count=0),
        dict(name='reject-out-of-range-first',first=16),
        dict(name='reject-overflow-range',first=15,count=2),
        dict(name='initial-seek-failure',failure='seek'),
        dict(name='short-first-write-no-commit',initial=0,failure='write'),
        dict(name='short-later-write-no-commit',initial=0,failure='write',failure_at=3),
        dict(name='flush-error-retains-close-no-reopen',initial=0,failure='flush'),
        dict(name='close-error-no-reopen',initial=0,failure='close'),
        dict(name='reopen-error',initial=0,failure='open'),
        dict(name='short-read-conservative-failure',failure='read',candidate_only=True),
        dict(name='short-read-after-one-real-write',nonff_pages=[0],failure='read',failure_at=2,candidate_only=True),
        dict(name='read-to-write-seek-failure',initial=0,failure='seek',failure_at=2,candidate_only=True),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('module','runtime','output'): parser.add_argument('--'+name,type=Path,required=True)
    args = parser.parse_args()
    out = args.output.resolve(); out.mkdir(parents=True,exist_ok=False)
    module, blob, symbols = M.load_module(args.module)
    M.check(M.skip_variant(module), 'read-verified erase candidate required')
    runtime = json.loads(args.runtime.read_text())
    M.check(M.pin(runtime['model_image']['path']) == runtime['model_image'], 'baseline runtime image pin')
    original = Path(runtime['model_image']['path']).read_bytes()
    raw = Path(module['original']['path']).read_bytes()
    rows = runtime['native_modules']
    indexes = [i for i,row in enumerate(rows) if row['id'] == M.ID]
    M.check(len(indexes) == 1 and runtime['resident_reservation_kib'] == 1868, 'exact 1868 KiB module slot required')
    index = indexes[0]; old = rows[index]
    old_module, old_blob, old_symbols = M.load_module(old['manifest']['path'])
    M.check(not M.skip_variant(old_module), 'baseline must be original 20-byte R6 progress helper')
    M.verify_module(old, original, M.START, runtime['reserved_end'])
    candidate = bytearray(original)
    for patch in old_module['patches']:
        address=patch['address']; candidate[address-M.BASE:address-M.BASE+4]=bytes.fromhex(patch['before'])
    candidate[M.START-M.BASE:M.END-M.BASE] = bytes([0xa7])*(M.END-M.START)
    row = M.apply_module(candidate,raw,args.module,M.START,runtime['reserved_end'])
    M.verify_module(row,candidate,M.START,runtime['reserved_end'])
    M.check(candidate[M.START-M.BASE:M.START-M.BASE+20] == old_blob[:20], 'existing 20-byte helper changed')
    changed = [M.BASE+i for i,(a,b) in enumerate(zip(original,candidate)) if a != b]
    M.check(all(M.ERASE <= x < M.ERASE+4 or M.START+20 <= x < M.END for x in changed), 'unrelated runtime change')
    from si34_launcher_manifest import verify_runtime
    from phoeplatform.storage import checked, verify_binding
    capsule_spec = runtime['bound_capsule']; M.check(M.pin(capsule_spec['path']) == capsule_spec, 'capsule pin')
    capsule = json.loads(Path(capsule_spec['path']).read_text())
    bound = runtime['bound_capsule_image']; M.check(M.pin(bound['path']) == bound, 'bound capsule image pin')
    storage = verify_binding(checked(runtime['storage_binding']))
    prospective = copy.deepcopy(runtime); prospective['native_modules'][index] = row
    integration = verify_runtime(prospective,capsule,candidate,Path(bound['path']).read_bytes(),storage)
    cases = []
    for spec in specifications():
        result = run(bytes(candidate),module['used_bytes'],spec)
        baseline = None if spec.get('candidate_only') else run(original,20,spec)
        if baseline:
            fields = ('return_r0','backing','length','working_sha256','durable_fixture_sha256','original_commit_entries')
            M.check(all(result[k] == baseline[k] for k in fields), 'file/result/commit mismatch: '+spec['name'])
            M.check([x for x in result['calls'] if x in ('flush','close','open')] ==
                    [x for x in baseline['calls'] if x in ('flush','close','open')], 'barrier order mismatch')
            M.check(result['counts'].get('progress',0) == baseline['counts'].get('progress',0), 'progress count mismatch')
        else:
            M.check(result['return_r0'] == 0xffffffff and not result['original_commit_entries'], 'new read error did not fail closed')
        if not spec.get('failure') and result['return_r0'] == 0:
            first = spec.get('first',0)*64; pages = spec.get('count',1)*64
            expected = list(range(first,first+pages)) if not spec.get('prepared',1) or spec.get('initial') == 0 else sorted(
                x for x in spec.get('nonff_pages',()) if first <= x < first+pages)
            M.check(result['write_pages'] == expected, 'unexpected written range')
        cases.append(dict(specification=spec,candidate=result,baseline=baseline,passed=True))
    negatives = []
    for name,address in (('original commit changed',M.COMMIT),('original caller changed',0x114fa20c),
                         ('entry redirect changed',M.ERASE),('old progress changed',M.START),('new helper changed',M.ERASE_HELPER),
                         ('page padding changed',M.END-1),('original prepared changed',M.PREPARED)):
        bad = bytearray(candidate); bad[address-M.BASE] ^= 1
        try: M.verify_module(row,bad,M.START,runtime['reserved_end'])
        except ValueError: negatives.append(dict(name=name,rejected=True))
        else: raise ValueError('negative control accepted: '+name)
    M.check(M.pin(runtime['model_image']['path']) == runtime['model_image'], 'baseline runtime was changed')
    report = dict(schema='si34-log-erase-installed-ARM-component/1',passed=True,case_count=len(cases),
                  tool=M.pin(__file__),module=M.pin(args.module),baseline_runtime=M.pin(args.runtime),
                  baseline_image=runtime['model_image'],original_module=old['manifest'],cases=cases,
                  negative_controls=negatives,in_memory_launcher_verification=integration,
                  in_memory_runtime_diff=dict(changed_bytes=len(changed),allowed_ranges=[[M.ERASE,M.ERASE+4],[M.START+20,M.END]],
                      original_20_byte_progress_identical=True,resident_reservation_kib=1868,other_modules_identical=True,
                      original_commit_code_identical=True,original_global_state_reused=True,immutable_R6_unchanged=True),
                  actual_original_erase_commit_progress_ARM_executed=True,native_file_APIs_are_fixtures=True,
                  original_RTOS_REL_LFTL_not_executed=True,PMU_clock_is_fixture=True,
                  NAND_or_power_loss_qualification=False,actual_workload_performance_measured=False,
                  whole_system_model_executed=False,physical_execution=False,runtime_installed=False)
    path = out/'RESULT.json'; path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=M.pin(path),cases=len(cases),negative_controls=len(negatives),
                         used_bytes=module['used_bytes'],changed_bytes=len(changed),
                         max_stack=max(c['candidate']['total_stack_highwater'] for c in cases))))


if __name__ == '__main__': main()
