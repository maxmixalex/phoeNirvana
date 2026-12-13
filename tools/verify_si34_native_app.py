#!/usr/bin/env python3
"""Execute compiled native-open dispatch with explicit OS/loader fixtures.

This checks admission, original-command fallback and descriptor ownership only.
It does not execute a native application or establish Python coexistence.
"""
import argparse
import json
from pathlib import Path
import struct
import unicorn as uc
import unicorn.arm_const as ar
from build_si34_nest import load_module
from si34_cm24_return import pin

BASE, STOP, STACK = 0x10000000, 0x13000000, 0x11ff0000
ROOT, FRAME, BROWSER = 0x11e00000, 0x11e01000, 0x11e02000
ITEM, CONTAINER, TREE = 0x11e03000, 0x11e04000, 0x11e05000
NAME, DOCS, LANGUAGE = 0x11e06000, 0x11e07000, 0x11e08000
FUNCTIONS = (0x104945f0, 0x10492c18, 0x10493df0, 0x10494b54,
             0x10491ca8, 0x1049420c, 0x104948cc, 0x1048e0e0)


def cstring(machine, address):
    data = bytes(machine.mem_read(address, 256))
    return data[:data.index(0)].decode('utf-8')


def case(module, pages, symbols, name, **options):
    machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    machine.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    machine.mem_map(BASE, 0x2000000)
    machine.mem_map(STOP, 4096)
    machine.mem_write(module['module_start'], pages)
    def w(address, value): machine.mem_write(address, struct.pack('<I', value))
    def r(reg): return machine.reg_read(getattr(ar, 'UC_ARM_REG_R%d' % reg))
    w(0x113d0ecc, ROOT); w(ROOT+0x6e4, FRAME); w(FRAME+0x10, BROWSER)
    machine.mem_write(FRAME+0x1c, bytes([options.get('frame_type', 4)]))
    w(BROWSER, 0x10b8b3e4); w(BROWSER+0x374, 1); w(BROWSER+0x378, CONTAINER)
    w(BROWSER+0x37c, options.get('browser_busy', 0))
    w(ITEM, NAME); w(ITEM+4, options.get('directory', 0)); w(CONTAINER+20, TREE)
    machine.mem_write(NAME, options.get('filename', 'nTxt.tns').encode()+b'\0')
    machine.mem_write(DOCS, b'/documents/\0'); machine.mem_write(LANGUAGE, b'en\0')
    w(symbols['pnnest_native_cm24'], options.get('nest_active', 0))
    boot=module.get('ndless_boot')
    if boot:w(boot['phase'],4 if options.get('initializer',1) else 1)
    machine.mem_write(symbols['cm24_native_file_api'], struct.pack('<8I', *FUNCTIONS))
    preserved_regs = [getattr(ar, 'UC_ARM_REG_R%d' % k) for k in range(4, 12)]
    for k, reg in enumerate(preserved_regs): machine.reg_write(reg, 0x12340000+k*4)
    machine.reg_write(ar.UC_ARM_REG_SP, STACK)
    machine.reg_write(ar.UC_ARM_REG_LR, STOP)
    machine.reg_write(ar.UC_ARM_REG_CPSR, 0x60000013)
    command = options.get('command', 0x1b59)
    machine.reg_write(ar.UC_ARM_REG_R0, command)
    before = [machine.reg_read(reg) for reg in preserved_regs]
    calls, opened, closed, writes = [], [], [], []
    expected_path = '/documents/'+options.get('parent', '')+options.get('filename', 'nTxt.tns')
    def hook(m, pc, size, opaque):
        if pc == STOP: return
        value = 0
        if pc == 0x105fb58c:
            assert r(0) == BROWSER and r(1) == 0; value = ITEM
        elif pc == 0x103249b0:
            assert (r(0),r(1),r(2)) == (TREE,ITEM,0)
            m.mem_write(r(3), options.get('parent', '').encode()+b'\0'); value = 1
        elif pc == 0x100219c0: value = DOCS
        elif pc == FUNCTIONS[0]:
            assert cstring(m,r(0)) == expected_path
            data = bytearray(36); struct.pack_into('<I',data,8,0x8000)
            struct.pack_into('<I',data,20,163284); m.mem_write(r(1),bytes(data))
            value = options.get('stat_error',0)
        elif pc == FUNCTIONS[1]:
            assert cstring(m,r(0)) == expected_path and (r(1),r(2)) == (1,0)
            value = options.get('open_result',17)
            if value >= 0: opened.append(value)
        elif pc == FUNCTIONS[2]:
            assert r(0) == 17 and r(2) == 4
            w(r(1),options.get('signature',0x00475250)); value = options.get('read_result',4)
        elif pc == FUNCTIONS[4]:
            assert r(0) == 17; closed.append(r(0)); value = options.get('close_result',0)
        elif pc == 0x1153553c:
            assert opened == closed; value = options.get('initializer',1)
        elif pc == 0x115023f0:
            assert opened == closed and cstring(m,r(0)) == expected_path and r(1) == 0
            value = options.get('loader',0)
        elif pc == 0x10337b7c:
            assert r(0) == command
        elif pc == 0x10061c3c: value = LANGUAGE
        elif pc == 0x10041648:
            assert r(0) == 0
        else: return
        calls.append(pc)
        m.reg_write(ar.UC_ARM_REG_R0, value & 0xffffffff)
        m.reg_write(ar.UC_ARM_REG_PC, m.reg_read(ar.UC_ARM_REG_LR))
    machine.hook_add(uc.UC_HOOK_CODE,hook)
    machine.hook_add(uc.UC_HOOK_MEM_WRITE,lambda m,a,address,size,value,opaque:
                     writes.append((address,size)))
    machine.emu_start(symbols['pnapp_cm24_open_command'],STOP,count=30000,timeout=2000000)
    assert machine.reg_read(ar.UC_ARM_REG_PC) == STOP
    assert [machine.reg_read(reg) for reg in preserved_regs] == before
    assert machine.reg_read(ar.UC_ARM_REG_SP) == STACK
    assert machine.reg_read(ar.UC_ARM_REG_CPSR)&0xdf == 0x13
    assert opened == closed
    assert writes and all(STACK-2048<=a<a+n<=STACK for a,n in writes)
    native = options.get('expected_native',False)
    assert (0x10337b7c not in calls) == native
    initialized=native and not options.get('close_result',0)
    assert (0x1153553c in calls) == (initialized and not boot)
    assert (0x115023f0 in calls) == (initialized and options.get('initializer',1)==1)
    assert (0x10041648 in calls) == options.get('expected_notice',False)
    return dict(name=name,explicit_fixture_calls=[hex(x) for x in calls],
                original_dispatch_called=not native,guarded_initializer_called=initialized and not boot,
                descriptors_closed_before_loader=opened==closed,
                compiled_dispatch_writes_only_its_stack=True,
                preserved_callee_saved_registers_and_SP=True)

def boot_cases(module,pages,symbols):
    boot=module.get('ndless_boot')
    if not boot:return []
    rows=[]
    for initial,success in ((0,1),(1,1),(2,1),(2,0),(3,1),(4,1),(5,1)):
        u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        u.mem_map(BASE,0x2000000);u.mem_map(STOP,4096);u.mem_write(module['module_start'],pages)
        u.mem_write(boot['phase'],struct.pack('<I',initial));calls=[]
        def phase():return struct.unpack('<I',u.mem_read(boot['phase'],4))[0]
        def hook(m,pc,size,opaque):
            if pc!=boot['initializer_continuation']:return
            assert phase()==3 and not(m.reg_read(ar.UC_ARM_REG_CPSR)&0xc0)
            calls.append('explicit_initializer_fixture');m.reg_write(ar.UC_ARM_REG_R0,success)
            m.reg_write(ar.UC_ARM_REG_PC,m.reg_read(ar.UC_ARM_REG_LR))
        u.hook_add(uc.UC_HOOK_CODE,hook)
        def call(entry):
            u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,STACK)
            u.reg_write(ar.UC_ARM_REG_LR,STOP)
            for k in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R%d'%k),0x12340000+k)
            u.emu_start(entry,STOP,count=10000,timeout=2000000)
            assert u.reg_read(ar.UC_ARM_REG_PC)==STOP and u.reg_read(ar.UC_ARM_REG_SP)==STACK
            assert all(u.reg_read(getattr(ar,'UC_ARM_REG_R%d'%k))==0x12340000+k for k in range(4,12))
            return u.reg_read(ar.UC_ARM_REG_R0)
        first=call(boot['boot_entry']);second=call(boot['boot_entry'])
        expected=4 if initial==2 and success else 5 if initial==2 else initial
        assert phase()==expected and len(calls)==(initial==2) and second==0
        assert (first==0)==(initial!=2 or bool(success))
        patch=boot['lazy_gate'];u.mem_write(patch['address'],bytes.fromhex(patch['after']))
        count=len(calls);assert call(patch['address'])==(expected==4) and len(calls)==count and phase()==expected
        rows.append(dict(initial_phase=initial,initializer_success=success,final_phase=phase(),
                         initializer_calls=len(calls),repeat_does_not_initialize=True,lazy_gate_only_checks_enable=True))
    return rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--module',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    a=parser.parse_args();m,p,s=load_module(a.module)
    cases=[('PRG',dict(expected_native=True)),
           ('bFLT',dict(signature=0x544c4662,expected_native=True)),
           ('Zehn',dict(signature=0x6e68655a,expected_native=True)),
           ('UTF8 nested',dict(parent='中文 目录/',filename='程序.tns',expected_native=True)),
           ('project folder readable',dict(parent='phoeNirvana/',expected_native=True)),
           ('ordinary TNS',dict(signature=0x5049)),
           ('other command',dict(command=0x1b58)),('directory',dict(directory=1)),
           ('parent alias',dict(parent='../')),('ambiguous name',dict(filename='x:y.tns')),
           ('native path capacity',dict(parent='a'*242+'/')),
           ('Nest busy',dict(nest_active=1)),('browser busy',dict(browser_busy=1)),
           ('Home not browser',dict(frame_type=0)),('stat failure',dict(stat_error=-1)),
           ('open failure',dict(open_result=-1)),('short read',dict(read_result=3)),
           ('recognized native close failure',dict(close_result=-1,expected_native=True,expected_notice=True)),
           ('initializer refuses',dict(initializer=0,expected_native=True,expected_notice=True)),
           ('loader refuses',dict(loader=0xdead,expected_native=True,expected_notice=True)),
           ('loader handled failure notice',dict(loader=0xbeef,expected_native=True))]
    rows=[case(m,p,s,name,**opts) for name,opts in cases]
    report=dict(schema='si34-native-early-dispatch-components/1',module=pin(a.module),
                source=pin(Path(__file__)),cases=rows,boot_cases=boot_cases(m,p,s),
                component_only=True,whole_system_qualified=False,
                native_application_executed=False,Python_coexistence_qualified=False,
                fixtures='Browser selection, native file I/O, guarded initializer, loader and modal API are explicit fixtures; compiled dispatch/path code executes on ARM926.')
    a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(output=str(a.output),cases=len(rows),boot_cases=len(report['boot_cases']),component_only=True)))


if __name__=='__main__':main()
