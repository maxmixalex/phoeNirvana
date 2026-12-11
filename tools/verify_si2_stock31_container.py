#!/usr/bin/env python3
"""Compose stock_container ARM with actual OS3.1 REL on a private logical disk.

Physical FFX/NTM, formatting and hardware are denied. No emu_start is called
from a callback. The original filesystem executes normally between bounded
logical-sector and explicitly declared OS-service boundaries.
"""
from pathlib import Path
import argparse
import collections
import hashlib
import io
import json
import random
import shutil
import struct
import subprocess
import sys
import time
import traceback
import zlib

ROOT = Path(__file__).resolve().parents[1]
RAW_SHA = 'c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
CONTAINER = 'A:\\phoe-test.pnsc'
SECTOR, SECTORS, PREFIX = 2048, 512, 2048
UUID = bytes.fromhex('f51e67c3f122461889cb924146a24cdd')
GENERATION, EPOCH = 11, 71
API = dict(init=0x10394e78, mount=0x10394f60, unmount=0x10395004,
           open=0x10395630, read=0x1039577c, write=0x10395998,
           seek=0x10395c58, flush=0x10396060, close=0x10396164,
           find_first=0x10396a1c, find_next=0x10396c88, find_close=0x10396e34)
ALLOC = {0x103807f4, 0x103b67f0}
FREE = {0x10380860, 0x103b748c}
CREATE = {0x103b8904, 0x102718f4}
DESTROY = {0x103b88dc, 0x10271a98}
ACQUIRE = {0x103b8878, 0x102719c4}
RELEASE = {0x103b8850, 0x1027187c}
READ, WRITE, DISCARD = 0x10371c90, 0x10371d18, 0x10370ebc
FORBID = {0x10395294, 0x1037ab2c, 0x1037c2c0, 0x103731a4,
          0x10373f8c, 0x103743e8, 0x10384d68, 0x10387034, 0x1038b1c4}
HOST_SYNC, STOP, SP = 0x11f00000, 0x11f01000, 0x113fff00
CONTEXT, API_TABLE, OWNER = 0x11000000, 0x11003000, 0x11003100
IDENTITY, FILE_PATH, BINDING = 0x11003200, 0x11003300, 0x11003400
INFO, TEMP_PATH, BUFFER = 0x11004000, 0x11005000, 0x11008000
LOWER_TOKEN = 0x31b10c01


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def envelope():
    h = bytearray(64)
    h[:8] = b'PNSCDSK2'
    struct.pack_into('<6I', h, 8, 2, 64, PREFIX, SECTOR, SECTORS, GENERATION)
    h[32:48] = UUID
    struct.pack_into('<I', h, 56, zlib.crc32(h))
    return bytes(h)+bytes(PREFIX-64)


def build(history, out):
    for name in ('stock_container.c', 'stock_container.h',
                 'rel31_file_service.c', 'rel31_file_service.h'):
        shutil.copyfile(ROOT/'src/stock_container'/name, out/name)
    shutil.copyfile(ROOT/'src/virtual_disk/pnvb_block.h', out/'pnvb_block.h')
    command = [sys.executable, str(history/'recovery/j3-j4-development/tools/run-native.py'),
               '--work', str(history/'recovery/j4-native-rebuild/work'),
               '--writable', str(out), '--', 'arm-none-eabi-gcc', '-std=c11',
               '-mcpu=arm926ej-s', '-marm', '-Os', '-ffreestanding', '-fno-builtin',
               '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
               '-Wall', '-Wextra', '-Werror', '-nostdlib',
               '-Wl,-Ttext=0x11e00000,--entry=pnsc_rel31_configure',
               str(out/'stock_container.c'), str(out/'rel31_file_service.c'),
               '-o', str(out/'stock31.elf')]
    r = subprocess.run(command, capture_output=True, text=True, timeout=60)
    (out/'build.log').write_text(r.stdout+r.stderr)
    if r.returncode:
        raise RuntimeError('ARM thunk build failed: '+r.stderr)
    return dict(command=command, elf_sha256=sha(out/'stock31.elf'),
                sources={p.name:sha(p) for p in out.iterdir() if p.suffix in ('.c', '.h')})


class Machine:
    def __init__(self, history, elf_path, backend, report):
        import unicorn as un
        import unicorn.arm_const as ar
        from elftools.elf.elffile import ELFFile
        self.un, self.ar, self.backend, self.report = un, ar, backend, report
        raw_path = history/'cm21-work/review/nand-physical-model-r1/cm31-snapshot107-main.bin'
        raw = raw_path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == RAW_SHA
        self.raw_path = raw_path
        self.u = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
        self.u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        self.u.ctl_set_tcg_buffer_size(4*1024*1024)
        self.u.mem_map(0x10000000, 0xc00000)
        self.u.mem_write(0x10000000, raw)
        self.u.mem_map(0x11000000, 0x400000)
        self.u.mem_map(0x11df0000, 0x20000)
        self.u.mem_map(0x11f00000, 0x2000)
        elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
        self.symbols = {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
        for segment in elf.iter_segments():
            if segment['p_type'] == 'PT_LOAD' and segment['p_filesz']:
                lo, hi = segment['p_vaddr'], segment['p_vaddr']+segment['p_filesz']
                assert 0x11df0000 <= lo < hi <= 0x11e10000
                self.u.mem_write(lo, segment.data())
        self.regs = [ar.UC_ARM_REG_R0, ar.UC_ARM_REG_R1, ar.UC_ARM_REG_R2, ar.UC_ARM_REG_R3]
        self.saved = [getattr(ar, 'UC_ARM_REG_R'+str(i)) for i in range(4, 12)]
        self.sems, self.allocs, self.free = {}, {}, [(0x11010000, 0x2f0000)]
        self.in_call, self.error = False, None
        self.code_pages, self.bss_read_pages, self.bss_write_pages = set(), set(), set()
        self.minimum_sp = SP
        report.update(calls=[], native_entries=collections.Counter(), shims=collections.Counter(),
                      transport=[], invalid=[], logs=[], heap_highwater=0,
                      original31_REL_executed=False, original31_FFX_executed=False,
                      original_code_bytes_patched=False, recursive_emu_start=False,
                      model_only=True, hardware=False, raw_sha256=RAW_SHA,
                      media='OS6.4-formatted independent strict logical volume; not original stock media')
        hooks = (ALLOC | FREE | CREATE | DESTROY | ACQUIRE | RELEASE | FORBID |
                 set(API.values()) | {READ, WRITE, DISCARD, HOST_SYNC, 0x10272ea8,
                                     0x1037f578, 0x1036d870, 0x1037e1fc})
        for address in hooks:
            self.u.hook_add(un.UC_HOOK_CODE, self.hook, begin=address, end=address)
        self.u.hook_add(un.UC_HOOK_MEM_INVALID, self.invalid)
        self.u.hook_add(un.UC_HOOK_BLOCK, self.block)
        self.u.hook_add(un.UC_HOOK_MEM_READ, self.bss_read, begin=0x10b00000, end=0x10bfffff)
        self.u.hook_add(un.UC_HOOK_MEM_WRITE, self.bss_write, begin=0x10b00000, end=0x10bfffff)

    def word(self, address):
        return struct.unpack('<I', self.u.mem_read(address, 4))[0]

    def put(self, address, value):
        self.u.mem_write(address, struct.pack('<I', value & 0xffffffff))

    def ret(self, value=0):
        self.u.reg_write(self.regs[0], value & 0xffffffff)
        self.u.reg_write(self.ar.UC_ARM_REG_PC, self.u.reg_read(self.ar.UC_ARM_REG_LR))

    def allocate(self, count):
        assert 0 < count <= 0x100000
        count = (count+7) & ~7
        for i, (base, length) in enumerate(self.free):
            if length >= count:
                del self.free[i]
                if length > count:
                    self.free.insert(i, (base+count, length-count))
                self.allocs[base] = count
                self.u.mem_write(base, b'\xcd'*count)
                self.report['heap_highwater'] = max(self.report['heap_highwater'], sum(self.allocs.values()))
                return base
        raise RuntimeError('bounded native heap exhausted')

    def release(self, address):
        if not address:
            return
        assert address in self.allocs
        self.free.append((address, self.allocs.pop(address)))
        merged = []
        for base, count in sorted(self.free):
            if merged and merged[-1][0]+merged[-1][1] == base:
                merged[-1] = (merged[-1][0], merged[-1][1]+count)
            else:
                merged.append((base, count))
        self.free = merged

    def hook(self, uc, pc, size, unused):
        try:
            r = [uc.reg_read(x) for x in self.regs]
            self.report['native_entries'][hex(pc)] += 1
            if pc in FORBID:
                raise RuntimeError('physical FFX/NTM or format boundary denied: '+hex(pc))
            if pc in (READ, WRITE):
                _, lba, count, buffer = r
                assert 0 < count <= 4 and lba < self.backend.sectors and count <= self.backend.sectors-lba
                assert 0x10000000 <= buffer < 0x11400000 and buffer+count*SECTOR <= 0x11400000
                if pc == READ:
                    data = self.backend.read(lba, count)
                    assert len(data) == count*SECTOR
                    uc.mem_write(buffer, data)
                else:
                    data = bytes(uc.mem_read(buffer, count*SECTOR))
                    self.backend.write(lba, data)
                self.report['transport'].append(dict(operation='read' if pc == READ else 'write',
                    lba=lba, count=count, sha256=hashlib.sha256(data).hexdigest()))
                self.ret(count)
                return
            if pc == DISCARD:
                _, lba, count, _ = r
                assert lba <= self.backend.sectors and count <= self.backend.sectors-lba
                self.report['transport'].append(dict(operation='advisory-discard-noop', lba=lba, count=count))
                self.ret()
                return
            if pc == HOST_SYNC:
                assert r[0] == LOWER_TOKEN
                self.backend.sync()
                self.report['transport'].append(dict(operation='sync'))
                self.ret()
                return
            if pc in ALLOC:
                self.report['shims']['bounded allocation'] += 1
                self.ret(self.allocate(r[0]))
                return
            if pc == 0x10272ea8:
                self.report['shims']['OS allocation ABI'] += 1
                self.put(r[1], self.allocate(r[2]))
                self.ret()
                return
            if pc in FREE:
                self.report['shims']['bounded free'] += 1
                self.release(r[0])
                self.ret()
                return
            if pc in CREATE | DESTROY | ACQUIRE | RELEASE:
                self.report['shims']['single-thread semaphore'] += 1
                if pc in CREATE:
                    assert r[0] not in self.sems
                    self.sems[r[0]] = r[2]
                elif pc in DESTROY:
                    assert r[0] in self.sems
                    del self.sems[r[0]]
                elif pc in ACQUIRE:
                    assert self.sems.get(r[0], 0) > 0
                    self.sems[r[0]] -= 1
                else:
                    assert r[0] in self.sems
                    self.sems[r[0]] += 1
                self.ret()
                return
            if pc == 0x1037f578:
                self.report['logs'].append(bytes(uc.mem_read(r[0], 256)).split(b'\0')[0].decode('ascii', 'replace'))
                self.ret()
        except BaseException as exc:
            self.error = repr(exc)
            self.report['hook_failure'] = dict(pc=hex(pc), lr=hex(uc.reg_read(self.ar.UC_ARM_REG_LR)),
                                               args=r, error=self.error, traceback=traceback.format_exc())
            uc.emu_stop()

    def invalid(self, uc, access, address, size, value, unused):
        self.report['invalid'].append(dict(pc=hex(uc.reg_read(self.ar.UC_ARM_REG_PC)),
                                          address=hex(address), access=access, bytes=size))
        return False

    def block(self, uc, address, size, unused):
        for page in range(address & ~4095, (address+size+4095) & ~4095, 4096):
            self.code_pages.add(page)
        self.minimum_sp = min(self.minimum_sp, uc.reg_read(self.ar.UC_ARM_REG_SP))

    def bss_read(self, uc, access, address, size, value, unused):
        self.bss_read_pages.add(address & ~4095)

    def bss_write(self, uc, access, address, size, value, unused):
        self.bss_write_pages.add(address & ~4095)

    def call(self, name, *args, expected=None):
        assert not self.in_call, 'recursive emu_start is forbidden'
        if self.error:
            raise RuntimeError('prior native failure: '+self.error)
        address = self.symbols.get(name, API.get(name)) if isinstance(name, str) else name
        assert address is not None, name
        self.u.reg_write(self.ar.UC_ARM_REG_CPSR, 0x10)
        self.u.reg_write(self.ar.UC_ARM_REG_SP, SP)
        self.u.reg_write(self.ar.UC_ARM_REG_LR, STOP)
        for reg, value in zip(self.saved, range(0xabb00000, 0xabb00008)):
            self.u.reg_write(reg, value)
        for i, value in enumerate(args):
            if i < 4:
                self.u.reg_write(self.regs[i], value & 0xffffffff)
            else:
                self.put(SP+(i-4)*4, value)
        error, start = None, time.monotonic()
        self.in_call = True
        try:
            self.u.emu_start(address, STOP, count=20000000, timeout=5000000)
        except self.un.UcError as exc:
            error = str(exc)
        finally:
            self.in_call = False
        value = self.u.reg_read(self.regs[0])
        record = dict(name=str(name), entry=hex(address), args=args, result=value,
                      completed=self.u.reg_read(self.ar.UC_ARM_REG_PC) == STOP,
                      pc=hex(self.u.reg_read(self.ar.UC_ARM_REG_PC)),
                      ABI=self.u.reg_read(self.ar.UC_ARM_REG_SP) == SP and
                      [self.u.reg_read(x) for x in self.saved] == list(range(0xabb00000, 0xabb00008)),
                      mode=self.u.reg_read(self.ar.UC_ARM_REG_CPSR) & 31,
                      seconds=time.monotonic()-start, error=error or self.error)
        self.report['calls'].append(record)
        if not(record['completed'] and record['ABI'] and record['mode'] == 16 and not record['error']):
            raise RuntimeError(record)
        if expected is not None and value != (expected & 0xffffffff):
            raise RuntimeError(dict(unexpected_native_result=record, expected=expected))
        return value

    def mount(self):
        disk, driver, private = 0x11006000, 0x11007000, 0x11007100
        descriptor, registry, mount = 0x10bbeb9c, 0x10bbed54, 0x10bbe804
        self.put(driver+8, disk)
        self.put(0x10bbeebc, driver)
        self.put(disk+0x28, SECTOR)
        self.call(0x1037e1fc, disk+0x34, self.backend.sectors, expected=1)
        self.u.mem_write(descriptor, struct.pack('<11I', 0x10370274, 0x1037031c, 0x103703f8,
                                               0x103704f4, 0x103706d4, 0, 1, 0, 0, 0, 0))
        self.u.mem_write(descriptor+0x24, b'fx0\0fx\0')
        self.u.mem_write(registry, struct.pack('<7I', 1, 0, 0, 0, private, descriptor, 0)+b'fx0\0'+bytes(4))
        self.u.mem_write(mount, bytes(40))
        self.put(mount+12, 1)
        self.call(0x1036d870, expected=0)
        self.call('init', expected=0)
        self.call('mount', 0, 0, expected=0)
        self.report['original31_REL_executed'] = True

    def path(self, text, address=TEMP_PATH):
        data = text.encode('utf-8')+b'\0'
        assert len(data) <= 160
        self.u.mem_write(address, data)
        return address

    def read_file(self, name, size):
        fd = self.call('open', 0, self.path(name), 0, 0x100)
        assert fd < 0x80000000
        h = hashlib.sha256()
        for offset in range(0, size, 8192):
            count = min(8192, size-offset)
            self.call('read', fd, BUFFER, count, expected=count)
            h.update(bytes(self.u.mem_read(BUFFER, count)))
        self.call('read', fd, BUFFER, 1, expected=0)
        self.call('close', fd, expected=0)
        return h.hexdigest()

    def manifest(self):
        entries, queue = [], ['A:\\']
        while queue:
            directory = queue.pop(0)
            self.u.mem_write(INFO, bytes(0x140))
            status = self.call('find_first', INFO, self.path(directory+'*'))
            if status == 0:
                while True:
                    raw = bytes(self.u.mem_read(INFO, 0x140))
                    base = raw[13:269].split(b'\0')[0].decode('utf-8')
                    if not base or any(x in base for x in '\\/\0'):
                        raise RuntimeError('invalid native directory entry')
                    if base not in ('.', '..'):
                        row = dict(path=directory+base, attr=raw[0x10d],
                                   bytes=struct.unpack_from('<I', raw, 0x120)[0],
                                   metadata_tail_hex=raw[0x10e:0x124].hex())
                        entries.append(row)
                        assert len(entries) <= 10000
                        if row['attr'] & 16:
                            queue.append(row['path']+'\\')
                    status = self.call('find_next', INFO)
                    if status:
                        break
                self.call('find_close', INFO, expected=0)
            assert status == 0xfffff430, hex(status)
        assert len({x['path'].casefold() for x in entries}) == len(entries)
        for row in entries:
            if not(row['attr'] & 16):
                row['sha256'] = self.read_file(row['path'], row['bytes'])
        return sorted(entries, key=lambda row:row['path'])

    def provision(self):
        fd = self.call('open', 0, self.path(CONTAINER), 0x102, 0x100)
        assert fd < 0x80000000
        total = PREFIX+SECTORS*SECTOR
        for offset in range(0, total, 8192):
            size = min(8192, total-offset)
            data = (envelope()+bytes(size-PREFIX)) if offset == 0 else bytes(size)
            self.u.mem_write(BUFFER, data)
            self.call('write', fd, BUFFER, size, expected=size)
        self.call('flush', fd, expected=0)
        self.call('close', fd, expected=0)
        self.backend.sync()

    def bind_wrapper(self):
        self.u.mem_write(CONTEXT, bytes(self.call('pnsc_context_bytes')))
        self.call('pnsc_rel31_configure', API_TABLE, OWNER, HOST_SYNC, LOWER_TOKEN, EPOCH, expected=0)
        self.u.mem_write(IDENTITY, UUID+struct.pack('<II', GENERATION, SECTORS))
        self.path(CONTAINER, FILE_PATH)
        self.call('pnsc_init', CONTEXT, API_TABLE, OWNER, FILE_PATH, IDENTITY, EPOCH,
                  BUFFER, BUFFER+8192, expected=0)
        self.call('pnsc_bind', BINDING, CONTEXT, EPOCH, expected=0)

    def wrapper_readback(self, expected):
        got, want = hashlib.sha256(), hashlib.sha256()
        for lba in range(0, SECTORS, 4):
            self.call('pnsc_transfer', BINDING, 1, lba, BUFFER, 4, expected=0)
            actual = bytes(self.u.mem_read(BUFFER, 8192))
            oracle = b''.join(expected.get(x, bytes(SECTOR)) for x in range(lba, lba+4))
            assert actual == oracle, lba
            got.update(actual)
            want.update(oracle)
        assert got.digest() == want.digest()
        return got.hexdigest()

    def summarize(self):
        self.report.update(raw_unchanged=sha(self.raw_path) == RAW_SHA,
            observed_code_pages=[hex(x) for x in sorted(self.code_pages)],
            observed_code_page_bytes=len(self.code_pages)*4096,
            observed_BSS_read_pages=[hex(x) for x in sorted(self.bss_read_pages)],
            observed_BSS_write_pages=[hex(x) for x in sorted(self.bss_write_pages)],
            observed_stack_depth=SP-self.minimum_sp,
            guest_mapped_bytes=sum(hi-lo+1 for lo, hi, _ in self.u.mem_regions()),
            all_guest_addresses_below_CM_end=all(hi < 0x12000000 for _, hi, _ in self.u.mem_regions()),
            tcg_bytes=4*1024*1024,
            residency_note='Observed workload coverage, not a complete relocatable component closure or hot-boot memory proof')


def run(history, out, backend_cls):
    report = dict(schema='si2-original31-stock-container-composition/1', pass_=False,
                  phases={}, hardware=False, original_stock_volume=False,
                  current_internal_capacity_qualified=False,
                  reported_old_available_space='9.1 MB of115.2 MB at2026-12-06T06:48:29.235Z; not current measurement',
                  container_payload_bytes=SECTORS*SECTOR, container_total_bytes=PREFIX+SECTORS*SECTOR,
                  required_resource_copy_bytes=16272689)
    backend, machine = None, None
    try:
        backend = backend_cls(out/'private.sqlite', trace_path=out/'create-transport.jsonl')
        phase = report['phases']['create'] = {}
        machine = Machine(history, out/'stock31.elf', backend, phase)
        machine.mount()
        before = machine.manifest()
        assert not any(row['path'].casefold() == CONTAINER.casefold() for row in before)
        phase['outside_before'] = before
        backend.enable_mutations('Only new native container provisioning and wrapper writes in independent logical clone')
        machine.provision()
        machine.bind_wrapper()
        expected, patches = {}, []
        rng = random.Random(20261207)
        for index in range(32):
            count = 1+index % 4
            lba = rng.randrange(SECTORS-count+1)
            data = bytes((index*11+i*37+(i >> 8)) & 255 for i in range(count*SECTOR))
            machine.u.mem_write(BUFFER, data)
            machine.call('pnsc_transfer', BINDING, 2, lba, BUFFER, count, expected=0)
            for offset in range(count):
                expected[lba+offset] = data[offset*SECTOR:(offset+1)*SECTOR]
            patches.append(dict(lba=lba, count=count, sha256=hashlib.sha256(data).hexdigest()))
        machine.call('pnsc_transfer', BINDING, 3, 0, 0, 0, expected=0)
        phase['wrapper_readback_sha256'] = machine.wrapper_readback(expected)
        phase['writes'] = patches
        old_transport_count = len(phase['transport'])
        machine.call('pnsc_transfer', BINDING, 1, SECTORS, BUFFER, 1, expected=-1)
        assert len(phase['transport']) == old_transport_count
        machine.call('pnsc_shutdown', CONTEXT, EPOCH, expected=0)
        machine.call('pnsc_transfer', BINDING, 1, 0, BUFFER, 1, expected=-5)
        after = machine.manifest()
        outside = [row for row in after if row['path'] != CONTAINER]
        assert outside == before, 'native non-container namespace changed'
        phase['outside_after'] = outside
        phase['container_entry'] = next(row for row in after if row['path'] == CONTAINER)
        assert phase['container_entry']['bytes'] == PREFIX+SECTORS*SECTOR
        machine.call('unmount', 0, expected=0)
        backend.sync()
        machine.summarize()
        receipt = backend.finish()
        phase['backend_receipt'] = receipt
        assert receipt['ok'] and receipt['source_unchanged'] and not receipt['inspection_errors'], receipt
        phase['pass'] = True
        backend = None
        machine = None
        # A separate Unicorn instance and true readonly database descriptor.
        backend = backend_cls.open_verified(out/'private.sqlite', expected_sha256=receipt['child_sha256'],
                                             readonly=True, trace_path=out/'fresh-transport.jsonl')
        phase = report['phases']['fresh'] = {}
        machine = Machine(history, out/'stock31.elf', backend, phase)
        machine.mount()
        machine.bind_wrapper()
        phase['wrapper_readback_sha256'] = machine.wrapper_readback(expected)
        machine.call('pnsc_shutdown', CONTEXT, EPOCH, expected=0)
        reopened = machine.manifest()
        assert reopened == after, 'fresh native namespace differs'
        phase['manifest_after'] = reopened
        machine.call('unmount', 0, expected=0)
        machine.summarize()
        assert not any(row['operation'] == 'write' for row in phase['transport'])
        fresh_receipt = backend.finish()
        phase['backend_receipt'] = fresh_receipt
        assert fresh_receipt['ok'] and fresh_receipt['source_unchanged'] and not fresh_receipt['inspection_errors'], fresh_receipt
        assert fresh_receipt['child_sha256'] == receipt['child_sha256']
        assert fresh_receipt['child_state'] == receipt['child_state']
        phase['pass'] = True
        backend = None
        report['pass_'] = True
        report['outside_files_preserved'] = True
        report['fresh_ARM_wrapper_reopen_verified'] = True
    except BaseException as exc:
        report['error'] = repr(exc)
        report['traceback'] = traceback.format_exc()
    finally:
        if machine is not None:
            machine.summarize()
        if backend is not None:
            try:
                report['failure_backend_receipt'] = backend.finish()
            except BaseException as exc:
                report['finish_error'] = repr(exc)
        report['limits'] = ['Actual OS3.1 REL file operations composed with native wrapper only',
            'Original physical FFX/NTM never executed; fresh model structures and OS-service shims supplied',
            'Independent logical namespace, not original stock filesystem or hot-boot ownership',
            '1MiB payload test does not qualify64MiB internal capacity or sparse ordinary-file allocation',
            'Observed memory pages are not a proven relocated resident closure']
        (out/'RESULT.json').write_text(json.dumps(report, indent=2)+'\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--historical-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compile-only', action='store_true')
    args = parser.parse_args()
    history = args.historical_root.resolve(strict=True)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiled = build(history, out)
    (out/'BUILD.json').write_text(json.dumps(compiled, indent=2)+'\n')
    if args.compile_only:
        print(json.dumps(dict(compiled=True, native_executed=False, **compiled)))
        return
    sys.path[:0] = [str(history/'recovery/review-python-deps'), str(ROOT/'host')]
    from si2_stock31_backend import Stock31Backend
    started = time.monotonic()
    report = run(history, out, Stock31Backend)
    print(json.dumps(dict(passed=report['pass_'], output=str(out), seconds=time.monotonic()-started,
                         error=report.get('error'))))
    if not report['pass_']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
