#!/usr/bin/env python3
"""Check the exact closing-listener log hook in compiled ARM code.

Executes the original error-name mapper and original level mapping/filter.
The latter has explicit formatting/scheduler fixtures. This proves neither
the state of a previous USB disconnect nor ordinary USB performance.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import unicorn as uc
import unicorn.arm_const as ar
from build_si34_nest import load_module, RAW_SHA
from si34_cm24_return import pin
from verify_si34_usb_log_policy import cpu, REGS, STACK, STOP, native_filter

LOGGER, MAPPER = 0x100cf68c, 0x100ded5c
LISTENER, DISCONNECT = 0x11e04000, 0x10b1cfa8


def error_names(original):
    names = {}
    for error in range(-6, 1):
        machine = cpu(original)
        machine.reg_write(ar.UC_ARM_REG_R0, error & 0xffffffff)
        machine.emu_start(MAPPER, STOP, count=64, timeout=1000000)
        assert machine.reg_read(ar.UC_ARM_REG_PC) == STOP
        pointer = machine.reg_read(ar.UC_ARM_REG_R0)
        value = bytes(machine.mem_read(pointer, 64)).split(b'\0', 1)[0].decode()
        names[error] = dict(pointer=pointer, name=value)
    assert names[-4] == dict(pointer=DISCONNECT, name='TI_CN_ERR_STREAM_DISCONNECT')
    return names


def case(original, module, pages, entry, error, pointer, state, level, flags):
    machine = cpu(original)
    machine.mem_write(module['module_start'], pages)
    machine.mem_write(LISTENER+8, struct.pack('<I', state))
    stack = bytearray(range(96))
    struct.pack_into('<I', stack, 8, pointer)
    machine.mem_write(STACK, bytes(stack))
    machine.reg_write(ar.UC_ARM_REG_R0, level)
    machine.reg_write(ar.UC_ARM_REG_R4, LISTENER)
    machine.reg_write(ar.UC_ARM_REG_LR, 0x100df17c)
    machine.reg_write(ar.UC_ARM_REG_CPSR, flags)
    before = [machine.reg_read(r) for r in REGS]
    writes = []
    machine.hook_add(uc.UC_HOOK_MEM_WRITE,
        lambda m,a,address,size,value,opaque: writes.append((address,size)))
    machine.emu_start(entry, LOGGER, count=64, timeout=1000000)
    assert machine.reg_read(ar.UC_ARM_REG_PC) == LOGGER
    after = [machine.reg_read(r) for r in REGS]
    changed = level == 1 and state == 2 and pointer == DISCONNECT
    assert after[0] == (3 if changed else level)
    assert before[1:] == after[1:]
    assert machine.mem_read(STACK, len(stack)) == stack
    assert machine.mem_read(LISTENER+8, 4) == struct.pack('<I', state)
    assert writes and min(a for a,n in writes) == STACK-12
    assert all(STACK-12 <= a < a+n <= STACK for a,n in writes)
    return dict(error=error, error_name_pointer=pointer, listener_state=state,
                incoming_level=level, outgoing_level=after[0], CPSR=flags,
                only_expected_R0_change=True, R1_R12_SP_LR_CPSR_preserved=True,
                original_varargs_and_listener_unchanged=True,
                temporary_stack_bytes=12, original_logger_tail_called=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original-raw', type=Path, required=True)
    parser.add_argument('--module', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    a = parser.parse_args()
    original = a.original_raw.read_bytes()
    assert hashlib.sha256(original).hexdigest() == RAW_SHA
    module, pages, symbols = load_module(a.module)
    names = error_names(original)
    cases = []
    for state in (0,2,3,4,0xffffffff):
        for error, name in names.items():
            cases.append(case(original,module,pages,symbols['pnnest_cm24_stream_log'],
                              error,name['pointer'],state,1,0x60000013))
    for level in (0,2,3,0xffffffff):
        cases.append(case(original,module,pages,symbols['pnnest_cm24_stream_log'],
                          -4,DISCONNECT,2,level,0x980000d3))
    for flags in (0x13,0xf80000d3,0x20000053):
        cases.append(case(original,module,pages,symbols['pnnest_cm24_stream_log'],
                          -4,DISCONNECT,2,1,flags))
    # A different pointer is not admitted even if its contents imitate the
    # known error name. The exact original mapper is the source of identity.
    cases.append(case(original,module,pages,symbols['pnnest_cm24_stream_log'],
                      None,DISCONNECT+1,2,1,0x60000013))
    filters = [native_filter(original, level) for level in (1,3)]
    assert [r['native_levels'] for r in filters] == [[1],[2]]
    assert [r['reaches_original_log_allocation'] for r in filters] == [True,False]
    result = dict(schema='si34-conditional-stream-log-components/1',passed=True,
                  original=pin(a.original_raw),module=pin(a.module),
                  compiled_elf=module['elf'],hook=module['stream_log_patch'],
                  original_error_mapper_executed=names,cases=cases,
                  original_native_filter=filters,
                  actual_past_producer_listener_state_observed=False,
                  ordinary_USB_performance_qualified=False,physical_execution=False)
    with a.output.open('x') as out:
        json.dump(result,out,indent=2);out.write('\n')
    print(json.dumps(dict(output=str(a.output),ARM_cases=len(cases),
                          running_state3_errors_retained=True,
                          ordinary_USB_performance_qualified=False)))


if __name__ == '__main__':
    main()
