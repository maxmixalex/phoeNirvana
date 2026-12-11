#!/usr/bin/env python3
"""Exercise the compiled inner coordinator against an explicit synthetic VFS.

This is a component error matrix, not original-OS execution. The native task,
logger, namespace lease, VFS tables, filesystem callbacks and allocator are
mocks. Every fallible callback in one successful dependency-ordered teardown
is separately failed; each such failure must prevent any later destruction
and leave a receipt which cannot be reused. Ordinary model evidence is separate.
"""
import argparse
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_CPSR)
from build_cx64_return_components import load_component, pin, check, BASE, RANGES
START, END = RANGES['inner']
def load_inner(path): return load_component(path,'inner')
_LAST = None

STOP = 0x10004000
RECEIPT = 0x13ff0000
TASK = 0x114aefbc
VFS = 0x114ccaf8
MOUNTS = 0x114cc7d8
DEVICES = 0x114cb478
A_OPS, ZIP_OPS, LOG_OPS, DAF_OPS = 0x114cc29c, 0x114cc324, 0x114cc3ac, 0x114cc434
ERROR = -81


class Machine:
    def __init__(self, module, fault=None, **options):
        global _LAST
        if _LAST is not None: _LAST.close()
        _LAST = self
        self.manifest, pages, self.symbols = load_inner(module)
        self.u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.u.mem_map(BASE, 64 << 20)
        self.u.mem_write(START, bytes(pages))
        self.events, self.calls, self.fault, self.options = [], 0, fault, options
        self.device_names, self.mount_objects, self.device_objects = {}, {}, {}
        self.put(0x1149a060, TASK)
        self.put(0x1149a068, TASK)
        self.put(0x114fb63c, 0x139f0000)
        self.put(0x114fb640, 1)
        self.put(0x11415f24, 0x139e0000)
        for i in range(8):
            self.put(VFS + 40*i + 12, 0x53454d41)
            self.put(VFS + 40*i + 24, 1)
        close = self.manifest['gateway_close']['address']
        devices = [('fx0', close, 0), ('fx000', close, 1),
            ('pnraw', 0x114f9f90, 0), ('pnlog', 0x100812f8, 1),
            ('zfl04', 0x100821f8, 1), ('zfl07', 0x100821f8, 1),
            ('zfl09', 0x100821f8, 1), ('dfa', 0x100ad604, 0),
            ('dfa00', 0x100ad604, 1)]
        for h, (name, callback, refs) in enumerate(devices):
            d = DEVICES + 44*h
            self.device_names[name] = d
            self.put(d+4, callback)
            self.half(d+20, h)
            self.put(d+24, 1)
            self.put(d+28, refs)
            self.u.mem_write(d+36, name.encode()+b'\0')
            object_ = 0x13900000 + h*0x1000
            self.device_objects[h] = object_
            self.put(object_+0x108, 0x139b0000+h*0x100)
            if name == 'pnlog':
                self.put(object_+0x424, 0x139c0000)
        self.put(A_OPS+8, 0x104caac8)
        self.put(DAF_OPS+8, 0x100ac014)
        for ops, callback in ((A_OPS, 0x104cd368), (ZIP_OPS, 0x10082800),
                              (LOG_OPS, 0x1007e240), (DAF_OPS, 0x100aba84)):
            self.put(ops+0x64, callback)
        graph = [('A', A_OPS, 1), ('E', ZIP_OPS, 4), ('H', ZIP_OPS, 5),
                 ('J', ZIP_OPS, 6), ('K', DAF_OPS, 8), ('L', LOG_OPS, 3)]
        for i, (letter, ops, handle) in enumerate(graph):
            m = MOUNTS + 40*i
            driver = 0x13810000 + [A_OPS, ZIP_OPS, LOG_OPS, DAF_OPS].index(ops)*0x100
            self.put(m, ops)
            self.put(m+4, driver)
            self.put(m+8, DEVICES + handle*44)
            self.put(m+12, 1)
            self.put(m+16, 1)
            self.half(m+20, ord(letter)-ord('A'))
            self.half(m+22, handle)
            self.put(driver+12, self.word(driver+12)+1)
            object_ = 0x13820000 + handle*0x1000
            self.mount_objects[handle] = object_
            self.put(object_, 0x12345678)
            self.put(object_+(0x24 if ops == ZIP_OPS else 0xc), 0x138c0000 + handle*0x100)
            self.put(object_+0x1c, 0x138d0000 + handle*0x100)
            descriptor, array = 0x114cbb58+36*handle, 0x138e0000+handle*0x400
            self.put(descriptor, 1)
            self.put(descriptor+8, array)
            if ops in (A_OPS, ZIP_OPS, LOG_OPS):
                self.put(array, 0x138f0000+handle*0x100)
                self.put(array+252, 0x138f0040+handle*0x100)
        if options.get('foreign_mount'):
            self.put(MOUNTS+6*40+12, 1)
            self.half(MOUNTS+6*40+20, ord('Z')-ord('A'))
        if options.get('wrong_close'):
            self.put(self.device_names['pnlog']+4, 0x10004000)
        if options.get('busy_device'):
            self.put(self.device_names['pnraw']+28, 1)
        self.hook_id = self.u.hook_add(UC_HOOK_CODE, self.hook)

    def word(self, a): return struct.unpack('<I', self.u.mem_read(a, 4))[0]
    def close(self):
        if hasattr(self, "u"):
            self.u.hook_del(self.hook_id)
            self.u.mem_unmap(BASE, 64 << 20)
            del self.u

    def put(self, a, v): self.u.mem_write(a, struct.pack('<I', v & 0xffffffff))
    def half(self, a, v): self.u.mem_write(a, struct.pack('<H', v))
    def ret(self, v=0):
        self.u.reg_write(UC_ARM_REG_R0, v & 0xffffffff)
        self.u.reg_write(UC_ARM_REG_PC, self.u.reg_read(UC_ARM_REG_LR))
    def event(self, name, fallible=True):
        row = dict(name=name, fallible=fallible)
        if fallible:
            self.calls += 1
            row['call'] = self.calls
            if self.calls == self.fault:
                row['failed'] = True
                self.events.append(row)
                return ERROR
        self.events.append(row)
        return 0
    def text(self, a):
        out = bytearray()
        while True:
            ch = self.u.mem_read(a+len(out), 1)[0]
            if not ch: return out.decode('ascii')
            out.append(ch)
            check(len(out) < 32, 'unterminated mock device name')
    def mount(self, n):
        for i in range(20):
            m = MOUNTS+40*i
            if self.word(m+12) & 1 and struct.unpack('<H', self.u.mem_read(m+20, 2))[0] == n:
                return m
        return 0

    def hook(self, u, pc, size, user):
        if pc == STOP:
            u.emu_stop()
            return
        r0, r1, r2 = [u.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
        if pc == 0x1004b704:
            self.ret(0x13801000 if self.options.get('open_doc') else 0)
        elif pc == self.symbols['pnlog_cx64_pause']:
            status = self.event('pause_logger')
            self.put(r0, 1 if status else 2)
            self.put(r0+4, TASK)
            self.put(r0+32, status)
            if not status:
                self.put(0x113d6670, 1)
                self.put(0x1147fa58, 0)
                u.mem_write(0x114aeca8, b'\7')
                self.put(self.symbols['pnlog_cx64_closes'], 1)
            self.ret(status)
        elif pc == self.symbols['pnns_cx64_acquire']:
            status = self.event('acquire_namespace')
            if not status:
                self.put(r0, 1)
                self.put(r0+4, TASK)
            self.ret(status)
        elif pc == self.symbols['pnns_cx64_drop_for_teardown']:
            status = self.event('transfer_namespace')
            if not status:
                self.put(r0, 0)
                self.put(r0+120, 1)
            self.ret(status)
        elif pc == self.symbols['pnfs_cx64_sync']:
            self.ret(self.event('full_namespace_sync'))
        elif pc == 0x1049abe8:
            self.ret(self.mount(r0))
        elif pc == 0x103a7aac:
            check(r1 == 0 and self.word(r0+24) == 1, 'blocking or non-idle semaphore obtain')
            status = self.event('obtain_vfs_'+str((r0-VFS)//40))
            if not status: self.put(r0+24, 0)
            self.ret(status)
        elif pc == 0x103a7964:
            check(self.word(r0+24) == 0, 'release of unheld semaphore')
            status = self.event('release_vfs_'+str((r0-VFS)//40))
            if not status: self.put(r0+24, 1)
            self.ret(status)
        elif pc == 0x10496010:
            status = self.event('get_mount_private_'+str(r0))
            if not status: self.put(r1, self.mount_objects[r0])
            self.ret(status)
        elif pc == 0x1049607c:
            check(r1 == 0, 'mount private not cleared')
            status = self.event('clear_mount_private_'+str(r0))
            if not status: self.mount_objects[r0] = 0
            self.ret(status)
        elif pc == 0x100fd99c:
            self.event('free_zip_archive_'+hex(r0), fallible=False)
            self.ret()
        elif pc == 0x103a8eec:
            self.ret(self.event('free_'+hex(r0)))
        elif pc == 0x10499a70:
            self.ret(self.event('clear_users_'+str(r0)))
        elif pc == 0x104960e4:
            status = self.event('get_user_descriptor_'+str(r0))
            if not status: self.put(r1, 0x114cbb58+36*r0)
            self.ret(status)
        elif pc == 0x104cfe50:
            self.ret(self.event('REL_context'))
        elif pc == 0x104e8590:
            self.ret(self.event('free_REL_cwd_'+hex(r0)))
        elif pc in (0x10082800, 0x1007e240, 0x100aba84):
            self.ret(self.event('release_cwd_'+str(r0)+'_'+hex(r1)))
        elif pc == 0x103a3948:
            check(r0 == 0x114cb454 and r1 in (2, 8) and r2 == 0, 'native filesystem event ABI')
            self.ret(self.event('notify_'+str(r1)))
        elif pc == 0x10495abc:
            name = self.text(r0)
            status = self.event('lookup_device_'+name)
            if not status: self.put(r1, self.device_names.get(name, 0))
            self.ret(status)
        elif pc == 0x10496140:
            check(r2 == 0, 'device private flags')
            status = self.event('get_device_private_'+str(r0))
            if not status: self.put(r1, self.device_objects[r0])
            self.ret(status)
        elif pc == 0x1042403c:
            self.ret(self.event('fclose_'+hex(r0)))
        elif pc == 0x104958cc:
            status = self.event('close_device_'+str(r0))
            if not status and r0 == 2:
                self.put(0x114fb63c, 0)
                self.put(0x114fb640, 0)
            self.ret(status)
        elif pc == 0x10495a54:
            status = self.event('reset_device_'+str((r0-DEVICES)//44))
            if not status:
                self.put(r0+24, 0)
                self.u.mem_write(0x114cbb58+36*((r0-DEVICES)//44), bytes(36))
            self.ret(status)
        elif pc in (0x104caac8, 0x100ac014):
            status = self.event('unmount_driver_'+('A' if pc == 0x104caac8 else 'K'))
            if not status and pc == 0x104caac8: self.put(0x11415f24, 0)
            self.ret(status)
        else:
            check(START <= pc < END, 'unexpected dependency '+hex(pc))

    def call(self, name):
        self.u.reg_write(UC_ARM_REG_CPSR, self.options.get('cpsr', 0x13))
        self.u.reg_write(UC_ARM_REG_SP, 0x13fff000)
        self.u.reg_write(UC_ARM_REG_LR, STOP)
        self.u.reg_write(UC_ARM_REG_R0, RECEIPT)
        self.u.emu_start(self.symbols[name], STOP, count=100000)
        check(self.u.reg_read(UC_ARM_REG_PC) == STOP, 'coordinator did not return')
        value = self.u.reg_read(UC_ARM_REG_R0)
        return value-(1 << 32) if value & 0x80000000 else value

    def run(self):
        for fn in ('quiesce', 'sync', 'detach'):
            result = self.call('pnret_cx64_inner_'+fn)
            if result: return result
        return 0

    def receipt(self):
        values = struct.unpack('<7I2i', self.u.mem_read(RECEIPT, 36))
        return dict(zip(('magic', 'stage', 'task', 'unmounted', 'removed',
            'last_object', 'release_fault', 'result', 'native_status'), values))

    def check_no_retry(self):
        before = list(self.events)
        for fn in ('quiesce', 'sync', 'detach'):
            check(self.call('pnret_cx64_inner_'+fn) == -5801, 'receipt could be reused after attempt')
            check(before == self.events, 'retry reached a native callback')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--module', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    m = Machine(a.module)
    check(m.run() == 0 and m.receipt()['stage'] == 6, 'successful ordered teardown')
    check(m.receipt()['unmounted'] == sum(1 << (ord(c)-65) for c in 'AEHJKL'), 'mount accounting')
    check(m.receipt()['removed'] == 1019, 'device accounting')
    check(all(m.word(DEVICES+i*44+24) == 0 for i in range(9)), 'registered device remains')
    m.check_no_retry()
    baseline, cases = list(m.events), [dict(name='success', passed=True, receipt=m.receipt())]
    for failure in range(1, m.calls+1):
        f = Machine(a.module, fault=failure)
        check(f.run() < 0 and f.receipt()['stage'] & 0x80000000, 'callback failure did not become terminal')
        failed = next(i for i, e in enumerate(f.events) if e.get('failed'))
        # Cleanup may release already-held VFS locks; no subsequent destruction,
        # synchronization, mount transition or device operation may be attempted.
        check(all(e['name'].startswith('release_vfs_') for e in f.events[failed+1:]),
              'failure progressed beyond bounded lock cleanup')
        f.check_no_retry()
        cases.append(dict(name='fault_'+str(failure), failed_at=f.events[failed]['name'],
            passed=True, receipt=f.receipt(), cleanup=f.events[failed+1:]))
    for name, options in [('open_document', dict(open_doc=True)),
        ('foreign_mount', dict(foreign_mount=True)), ('wrong_close', dict(wrong_close=True)),
        ('busy_device', dict(busy_device=True)), ('IRQ_context', dict(cpsr=0x12)),
        ('masked_context', dict(cpsr=0x93))]:
        f = Machine(a.module, **options)
        check(f.run() < 0 and f.receipt()['stage'] & 0x80000000, name+' not rejected')
        f.check_no_retry()
        cases.append(dict(name=name, passed=True, receipt=f.receipt(), events=f.events))
    for bad in (0x0ffffffc, 0x14000000):
        f = Machine(a.module); f.put(MOUNTS+8, bad)
        check(f.run() < 0 and f.receipt()["stage"] & 0x80000000, "outside64MiB object not rejected")
        f.check_no_retry()
        cases.append(dict(name="outside_CX64_"+hex(bad), passed=True, receipt=f.receipt(), events=f.events))
    report = dict(schema='cx64-inner-teardown-ARM-components/1', passed=True,
        compiled_module=pin(a.module), fixture=pin(__file__), cases=cases, baseline=baseline,
        mocked=['TASK/context/paused logger', 'namespace lease', 'full namespace sync',
            'mount/device tables and native filesystem APIs', 'allocator', 'semaphores'],
        original_filesystem_executed=False, media_persistence_proved=False,
        actual_inner_detach_observed=False, completed_exit=False, physical_execution=False)
    with a.output.open('x') as stream: stream.write(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(result=pin(a.output), cases=len(cases), passed=True)))


if __name__ == '__main__':
    try: main()
    finally:
        if _LAST is not None: _LAST.close()
