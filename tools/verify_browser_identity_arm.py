#!/usr/bin/env python3
"""Execute linked browser identity checks with explicit native file fixtures.

The compiled adapter/core and the original REL lookup wrapper execute as ARM
code. Native path lookup/property results, POSIX stat, lease ownership and
power are fixtures. This checks identity/ABI wiring, not live filesystem
generation reuse, native concurrency or whole-system acceptance.
"""
import argparse
import gc
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
                              UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                              UC_ARM_REG_R3, UC_ARM_REG_SP)
from build_si34_browser import START, load_module
from si34_cm24_return import pin, check

OK, IO, BUSY, CHANGED = 0, -5806, -5807, -5803


class Fixture:
    def __init__(self, manifest, case):
        self.m, page, self.sy = load_module(manifest)
        self.case, self.calls, self.paths, self.ended = case, [], [], False
        self.object = 73
        self.target_reached = False
        self.u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.u.mem_map(0x10000000, 32 * 1024 * 1024)
        self.u.mem_write(0x10000000, Path(self.m['original']['path']).read_bytes())
        sm = json.loads(Path(self.m['save_module']['path']).read_text())
        with Path(sm['elf']['path']).open('rb') as f:
            for seg in ELFFile(f).iter_segments():
                if seg['p_type'] == 'PT_LOAD' and seg['p_filesz']:
                    self.u.mem_write(seg['p_vaddr'], seg.data())
        self.u.mem_write(START, page)
        self.stat_function = self.word(self.m['imports']['cm24_native_file_api']) & ~1
        self.root = case.startswith('root') or case == 'lease_lost'
        self.file = case.startswith('file') or case.startswith('replacement') or case == 'unchanged'
        self.path = '/' if self.root else '/documents/item'
        self.arg, self.out, self.stop = 0x11ffe000, 0x11ffe200, 0x10001000
        self.u.mem_write(self.arg, self.path.encode() + b'\0')
        self.u.mem_write(self.arg + 0x100, b'/documents/destination\0')
        lease = self.sy['lease']
        self.put(self.sy['pnbc_native_cm24'], 1)
        self.put(lease + 24, 0x11801000)
        self.put(lease + 20, 0x11802000)
        self.put(lease + 4, 0x11803000)
        self.put(0x11802008, 0x11801000)
        self.put(0x11802014, 0x11803000)
        self.put(0x11802018, 1)
        self.u.hook_add(UC_HOOK_CODE, self.code)

    def word(self, address):
        return struct.unpack('<I', self.u.mem_read(address, 4))[0]

    def put(self, address, value):
        self.u.mem_write(address, struct.pack('<I', value & 0xffffffff))

    def string(self, address):
        data = bytes(self.u.mem_read(address, 256))
        check(b'\0' in data, 'fixture path termination')
        return data.split(b'\0', 1)[0].decode()

    def ret(self, value=0):
        self.u.reg_write(UC_ARM_REG_R0, value & 0xffffffff)
        self.u.reg_write(UC_ARM_REG_PC, self.u.reg_read(UC_ARM_REG_LR))

    def code(self, unused, address, size, context):
        u, case = self.u, self.case
        r0, r1, r2, r3 = [u.reg_read(x) for x in
                          (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
        if address == self.stop:
            self.ended = True
            u.emu_stop()
        elif address == (self.sy['held'] & ~1):
            self.ret(BUSY if case == 'lease_lost' else OK)
        elif address == (self.sy['poll'] & ~1):
            self.ret()
        elif address == (self.sy['stat_path'] & ~1):
            path = self.string(r0)
            self.paths.append(path)
            if path == '/documents/destination':
                # Detect reaching the post-selection guard without copying
                # anything or manufacturing a successful native transfer.
                self.target_reached = True
                self.ret(IO)
        elif address == 0x104cca6c:
            self.calls.append('attributes')
            attr = 0 if self.file or case == 'root_not_directory' else 16
            u.mem_write(r0, bytes([attr]))
            self.ret()
        elif address == 0x104952e4:
            self.calls.append('current_drive')
            self.ret(1 if case == 'root_wrong_volume' else 0)
        elif address == self.stat_function:
            self.calls.append('posix_stat_ino_zero')
            check(not self.root, 'root must not use the incompatible POSIX findfirst wrapper')
            u.mem_write(r1, bytes(36))
            self.put(r1 + 8, 0x8180 if self.file else 0x41c0)
            self.put(r1 + 20, 7 if self.file else 0)
            self.put(r1 + 28, 11)
            self.put(r1 + 32, 11)
            self.ret(-1 if case == 'directory_stat_error' else 0)
        elif address == 0x104cf76c:
            self.calls.append('canonicalize')
            check(self.string(r0) == self.path and r1 == 1, 'exact path/flag ABI')
            value = '\\x' if case == 'root_noncanonical' else self.path.replace('/', '\\')
            u.mem_write(r2, value.encode() + b'\0')
            self.ret()
        elif address == 0x104d4478:
            # Execute the original wrapper. In particular, its +0x0c object
            # extraction and property call are not replaced with an adapter
            # result fixture.
            self.calls.append('original_exact_lookup')
            check(r0 == 0x11801000, 'lookup must use the owned volume')
        elif address == 0x104de9ac:
            check(r0 == 0x11801000, 'original lookup volume validation')
            self.ret()
        elif address == 0x104d661c:
            self.calls.append('native_path_result_fixture')
            sp = u.reg_read(UC_ARM_REG_SP)
            check(r0 == 0x11801000 and r2 == 0 and r3 == 0 and
                  self.word(sp + 4) == 5, 'original path lookup ABI')
            result = self.word(sp + 8)
            u.mem_write(result, bytes(32))
            obj = 2 if self.root else self.object if self.file else 53
            if case in ('root_wrong_object', 'directory_wrong_object', 'file_wrong_object'):
                obj = 1
            self.put(result + 12, obj)
            self.ret(1 if case in ('root_lookup_error', 'file_lookup_error') else 0)
        elif address == 0x104d6c14:
            self.calls.append('native_object_property_fixture')
            expected = 2 if self.root else self.object if self.file else 53
            if case in ('root_wrong_object', 'directory_wrong_object', 'file_wrong_object'):
                expected = 1
            check(r0 == expected and r1 == 1, 'property must query the exact returned object')
            attr = 0x100 if self.file else 0x1000
            if case == 'directory_wrong_type':
                attr = 0
            elif case == 'file_directory_type':
                attr = 0x1000
            elif case == 'file_volume_label':
                attr = 0x2000
            # Original property 1 writes a 16-bit attribute word.
            u.mem_write(r2, struct.pack('<H', attr))
            self.ret()

    def call(self, name, *args):
        self.ended = False
        self.u.reg_write(UC_ARM_REG_CPSR, 0x13)
        self.u.reg_write(UC_ARM_REG_SP, 0x11ffd000)
        self.u.reg_write(UC_ARM_REG_LR, self.stop)
        for reg, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            self.u.reg_write(reg, value)
        self.u.emu_start(self.sy[name] if isinstance(name, str) else name, 0, count=30000)
        check(self.ended, 'compiled function did not return: ' + str(name))
        value = self.u.reg_read(UC_ARM_REG_R0)
        return value - 2**32 if value & 0x80000000 else value


def identity_case(manifest, case):
    f = Fixture(manifest, case)
    rc = f.call('stat_path', f.arg, f.out)
    success = case in ('root', 'directory', 'file', 'file_stable')
    check((rc == 0) == success, case + ': unexpected result ' + str(rc))
    value = list(struct.unpack('<7I', f.u.mem_read(f.out, 28))) if success else None
    if success:
        expected = 2 if f.root else 73 if f.file else 53
        check(value[2] == expected, case + ': actual object number was not retained')
    if case == 'file_stable':
        check(f.call('stat_path', f.arg, f.out) == 0 and
              list(struct.unpack('<7I', f.u.mem_read(f.out, 28))) == value,
              'repeated lookup changed identity')
    return dict(case=case, result=rc, identity=value, calls=f.calls, passed=True)


def replacement_case(manifest, changed, old=False):
    f = Fixture(manifest, 'replacement' if changed else 'unchanged')
    selected, work, api = f.sy['selected'], f.sy['work'], f.sy['api']
    check(f.call('pnbc_select', selected, api, f.arg, 2) == 0, 'select ordinary file')
    before = list(struct.unpack('<7I', f.u.mem_read(selected + 8, 28)))
    f.object = 74 if changed else 73
    f.paths.clear()
    rc = f.call('pnbc_paste', selected, work, api, f.arg + 0x100)
    rejected = rc == CHANGED and not f.target_reached and f.paths == [f.path]
    check(rejected if changed and not old else rc == IO and f.target_reached,
          'replacement/same-object selection guard result')
    return dict(case='changed_object_same_stat' if changed else 'same_object_same_stat',
                original_identity=before, replacement_object=f.object, result=rc,
                changed_source_rejected_before_target=rejected,
                reached_target_preflight=f.target_reached, paths=f.paths,
                all_native_POSIX_metadata_identical=True, file_payload_IO_performed=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--browser', type=Path, required=True)
    p.add_argument('--reproducer', type=Path)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    cases = ('root', 'root_wrong_object', 'root_noncanonical', 'root_wrong_volume',
             'root_lookup_error', 'root_not_directory', 'lease_lost', 'directory',
             'directory_stat_error', 'directory_wrong_object', 'directory_wrong_type',
             'file', 'file_stable', 'file_wrong_object', 'file_lookup_error',
             'file_directory_type', 'file_volume_label')
    rows = []
    for case in cases:
        rows.append(identity_case(a.browser, case))
        gc.collect()
    rows += [replacement_case(a.browser, True), replacement_case(a.browser, False)]
    f = Fixture(a.browser, 'file')
    conversions = []
    for rel, dos in ((0, 0), (0x100, 0x20), (0x1000, 0x10), (0x1100, 0x30), (0x2000, 8)):
        check(f.call(0x104cf154, rel) == dos, 'original REL/DOS type conversion')
        conversions.append(dict(REL_attributes=rel, DOS_attributes=dos))
    result = dict(schema='browser-native-file-identity-arm/1', module=pin(a.browser),
                  verifier=pin(__file__), cases=rows, passed=True,
                  original_attribute_conversions=conversions,
                  original_lookup_wrapper_executed=True,
                  lower_native_path_and_property_results_are_fixtures=True,
                  POSIX_stat_lease_and_power_are_fixtures=True,
                  object_number_is_not_a_generation=True,
                  object_reuse_after_delete_not_qualified=True,
                  whole_system_qualified=False, physical_execution=False)
    if a.reproducer:
        result['old_ino_zero_reproducer'] = dict(module=pin(a.reproducer),
                                               result=replacement_case(a.reproducer, True, True))
    with a.output.open('x') as f:
        json.dump(result, f, indent=2)
        f.write('\n')
    print(json.dumps(dict(output=pin(a.output), cases=len(rows), passed=True,
                         old_regression_reproduced=bool(a.reproducer))))


if __name__ == '__main__':
    main()
