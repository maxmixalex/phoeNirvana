#!/usr/bin/env python3
"""Execute original CM24 notification control flow with explicit UI fixtures.

This checks the real status guard, operation dispatch, conditional branch and
return/cleanup sequence. External formatting, UI and transfer-update services
are fixtures; it is not a USB transfer or whole-machine qualification.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import unicorn as uc
import unicorn.arm_const as ar
from si34_cm24_usb_sent_notice import BASE, SITE, BEFORE, AFTER, GUARDS, apply_usb_sent_notice

STOP, STACK, EVENT = 0x13000000, 0x11ff0000, 0x11e00000
BUILDER, TEXT = 0x11e80000, 0x11e90000
REGS = [getattr(ar, 'UC_ARM_REG_R%d' % n) for n in range(13)]
PRESERVED = REGS[4:12] + [ar.UC_ARM_REG_SP]
SERVICES = {
    0x1002fa14: 'original_event_filter',
    0x1002fa44: 'original_success_update',
    0x1002fab0: 'original_event_update',
    0x1004a964: 'original_notification_mode',
    0x1002f9ec: 'original_error_notice',
    0x10305fbc: 'other_operation_notice',
    0x1032c230: 'original_UTF8_conversion',
    0x10302690: 'builder_allocate',
    0x10425f40: 'original_fill',
    0x1016aebc: 'original_translation',
    0x10302cc4: 'builder_set',
    0x1030359c: 'builder_append',
    0x103021a4: 'builder_text',
    0x10041648: 'modal',
    0x1030263c: 'builder_free',
    0x1032905c: 'original_allocator_free',
}


def execute(data, operation, status, mode=0, filtered=0, allocation=True, null=False):
    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    m.mem_map(BASE, 0x2000000)
    m.mem_map(STOP, 4096)
    m.mem_write(BASE, bytes(data))
    m.reg_write(ar.UC_ARM_REG_CPSR, 0x60000013)
    for i, register in enumerate(REGS):
        m.reg_write(register, 0x11d00000+i*0x1000)
    m.reg_write(ar.UC_ARM_REG_SP, STACK)
    m.reg_write(ar.UC_ARM_REG_LR, STOP)
    m.reg_write(ar.UC_ARM_REG_R0, 0 if null else EVENT)
    initial = [m.reg_read(r) for r in PRESERVED]
    event = bytearray(0x400)
    struct.pack_into('<Bx h', event, 0, operation, status)
    event[0x208:0x20e] = b'folder'
    struct.pack_into('<I', event, 0x308, EVENT+0x320)
    event[0x320:0x32c] = b'r14work.tns\0'
    m.mem_write(EVENT, bytes(event))
    calls, branch, last = [], [], [None]

    def hook(machine, pc, size, opaque):
        if last[0] == SITE:
            branch.append(pc)
        last[0] = pc
        if pc not in SERVICES:
            return
        args = [machine.reg_read(r) for r in REGS[:4]]
        calls.append(dict(address=pc, service=SERVICES[pc], arguments=args))
        if pc == 0x1030263c:
            # Execute the complete original builder destructor. Only its
            # underlying allocator is an external fixture.
            return
        value = 0
        if pc == 0x1002fa14:
            value = filtered
        elif pc == 0x1004a964:
            value = mode
        elif pc == 0x10302690:
            value = BUILDER if allocation else 0
            machine.mem_write(BUILDER, struct.pack('<4I', TEXT, 0, 0, 0))
        elif pc == 0x10425f40:
            machine.mem_write(args[0], bytes([args[1]&255])*args[2])
            value = args[0]
        elif pc == 0x1032c230:
            source = bytes(machine.mem_read(args[1], 256)).split(b'\0')[0]
            encoded = (source.decode('utf-8')+'\0').encode('utf-16le')
            machine.mem_write(args[0], encoded)
            value = args[0]
        elif pc in (0x1016aebc, 0x103021a4):
            value = TEXT
        elif pc in (0x10302cc4, 0x1030359c):
            value = BUILDER
        elif pc == 0x1032905c:
            assert args[0] in (TEXT, BUILDER)
            value = 0x55
        machine.reg_write(ar.UC_ARM_REG_R0, value)
        machine.reg_write(ar.UC_ARM_REG_PC, machine.reg_read(ar.UC_ARM_REG_LR))

    m.hook_add(uc.UC_HOOK_CODE, hook)
    m.emu_start(0x1002fc34, STOP, count=3000, timeout=1000000)
    assert m.reg_read(ar.UC_ARM_REG_PC) == STOP
    assert [m.reg_read(r) for r in PRESERVED] == initial
    assert bytes(m.mem_read(EVENT, len(event))) == bytes(event)
    return dict(calls=calls, conditional_destinations=branch,
                returned_R0=m.reg_read(ar.UC_ARM_REG_R0),
                callee_saved_and_stack_preserved=True, event_unchanged=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original-raw', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    a = parser.parse_args()
    original = a.original_raw.read_bytes()
    image = bytearray(original)
    receipt = apply_usb_sent_notice(image, original)
    changed = [i+BASE for i,(x,y) in enumerate(zip(original,image)) if x != y]
    assert changed == [SITE]
    assert image[SITE-BASE:SITE-BASE+4] == AFTER
    cases = [(op, status, 0, 0, True, False)
             for op in (1,2,4,7,10,255) for status in (-32768,-4,-1,0,1,2)]
    cases += [(1,1,1,0,True,False), (1,1,0,1,True,False),
              (1,1,0,0,False,False), (1,1,0,0,True,True),
              (4,1,0,0,False,False)]
    rows = []
    for op,status,mode,filtered,allocation,null in cases:
        before = execute(original,op,status,mode,filtered,allocation,null)
        after = execute(image,op,status,mode,filtered,allocation,null)
        names = lambda r: [c['service'] for c in r['calls']]
        sent = op==1 and status==1 and not mode and not filtered and allocation and not null
        if sent:
            assert before['conditional_destinations']==[0x102f2fb4]
            assert after['conditional_destinations']==[0x102f2f70]
            assert names(before).count('modal')==1 and 'modal' not in names(after)
            assert names(before).count('builder_free')==names(after).count('builder_free')==1
            # The omitted title lookup/text exposure/modal has no transfer role.
            # Every call preceding the branch and the exact cleanup remain.
            prefix = names(after).index('builder_free')
            assert before['calls'][:prefix] == after['calls'][:prefix]
            cleanup = lambda r: [(c['address'], c['arguments'][0]) for c in r['calls'][-3:]]
            assert cleanup(before) == cleanup(after) == [
                (0x1030263c, BUILDER), (0x1032905c, TEXT), (0x1032905c, BUILDER)]
            assert before['returned_R0'] == after['returned_R0']
        else:
            assert before == after
        rows.append(dict(operation=op,status=status,mode=mode,filtered=filtered,
                         allocation=allocation,null=null,success_modal_omitted=sent,
                         before=before,after=after))
    rejected = []
    for name in ('foreign original','changed success guard','changed operation dispatch',
                 'changed cleanup','already patched'):
        candidate=bytearray(image if name=='already patched' else original)
        raw=original
        if name=='foreign original':raw=original[:20]+b'x'+original[21:]
        if name=='changed success guard':candidate[0x1002fc6c-BASE]^=1
        if name=='changed operation dispatch':candidate[0x1002fb94-BASE]^=1
        if name=='changed cleanup':candidate[0x102f2f74-BASE]^=1
        before=bytes(candidate)
        try:apply_usb_sent_notice(candidate,raw)
        except ValueError:
            assert bytes(candidate)==before
            rejected.append(name)
        else:raise AssertionError('unsafe acceptance: '+name)
    report=dict(schema='si34-usb-sent-notice-components/1',passed=True,
                original_raw=dict(path=str(a.original_raw),sha256=hashlib.sha256(original).hexdigest()),
                patch=receipt,actual_changed_addresses=changed,cases=rows,
                negative_guards=rejected,
                external_services_are_fixtures={pc:name for pc,name in SERVICES.items() if pc!=0x1030263c},
                original_builder_destructor_executed=0x1030263c,
                real_original_status_dispatch_branch_and_epilogues_executed=True,
                ordinary_USB_test=False,physical_execution=False)
    with a.output.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
    print(json.dumps(dict(passed=True,cases=len(rows),actual_changed_bytes=len(changed),
                         guards=len(rejected),output=str(a.output))))


if __name__=='__main__':main()
