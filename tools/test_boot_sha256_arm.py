#!/usr/bin/env python3
"""Bounded ARM926 SHA ABI component test; no firmware, OS, MMIO or device run."""
import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path

import unicorn as un
from unicorn import arm_const as ar
from elftools.elf.elffile import ELFFile

CODE = 0x10000000
INPUT = 0x20000000
STACK = 0x30000000
STACK_BYTES = 0x10000
SP = STACK + STACK_BYTES - 0x100
DATA = 0x40000000
CONTEXT = DATA + 0x100
DIGEST = DATA + 0x500
STOP = 0x50000000
INITIAL = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
           0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)


def pin(path):
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def compile_variants(repo, compiler, out):
    zipdir = repo / 'legacy/CM24/source/boot/compressed/vendor/7zip'
    openssl = zipdir.parent / 'openssl'
    memory = zipdir.parent.parent / 'memory.c'
    adapter = repo / 'src/boot_hash/pn_sha256_armv5.c'
    freestanding = zipdir.parent.parent / 'freestanding'
    sources = [adapter, memory, zipdir/'Sha256.c', zipdir/'Sha256.h',
               zipdir/'7zTypes.h', openssl/'sha256-armv4.S', openssl/'arm_arch.h',
               freestanding/'errno.h', freestanding/'string.h']
    source_pins = [pin(p) for p in sources]
    abi = out/'abi.c'
    abi.write_text('#include <stddef.h>\n#include "Sha256.h"\n'
                   'const unsigned pn_sha_abi[] = {sizeof(CSha256), '
                   'offsetof(CSha256,v.vars.func_UpdateBlocks), '
                   'offsetof(CSha256,v.vars.count), offsetof(CSha256,state), '
                   'offsetof(CSha256,buffer), sizeof(UInt64), sizeof(size_t)};\n')
    linker = out/'component.ld'
    linker.write_text('ENTRY(Sha256_Init)\nSECTIONS {\n . = 0x10000000;\n'
                      ' .text : { *(.text*) }\n .rodata : { *(.rodata*) }\n'
                      ' .data : { *(.data*) }\n .bss : { *(.bss*) *(COMMON) }\n'
                      ' /DISCARD/ : { *(.comment) *(.note*) }\n}\n')
    common = ['-mcpu=arm926ej-s', '-marm', '-Os', '-ffreestanding', '-fno-builtin',
              '-fno-pie', '-fno-stack-protector', '-fno-jump-tables',
              '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
              '-fno-lto', '-DZ7_SFX', '-Wall', '-Wextra', '-Werror',
              '-I'+str(freestanding), '-I'+str(zipdir), '-I'+str(openssl)]
    commands = []
    def run(cmd):
        commands.append(list(map(str, cmd)))
        result = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=40)
        with (out/'compile.log').open('a') as f:
            f.write(result.stdout)
        if result.returncode:
            save(out/'COMMANDS.json', commands)
            raise RuntimeError('component compile/link failed: '+result.stdout[-2400:])
    versions = subprocess.run([compiler, '--version'], capture_output=True, text=True, check=True).stdout
    variants = {}
    for name in ('c_o2', 'armv5'):
        directory = out/name
        directory.mkdir()
        parts = [(abi, []), (memory, ['-DPN_COMPRESSED_FAST_MEMORY'])]
        if name == 'c_o2':
            parts += [(zipdir/'Sha256.c', ['-O2', '-UZ7_SFX'])]
        else:
            parts += [(adapter, []), (openssl/'sha256-armv4.S',
                      ['-D__ARM_ARCH__=5', '-D__ARM_MAX_ARCH__=5'])]
        objects = []
        for src, extra in parts:
            obj = directory/(src.name+'.o')
            run([compiler, *common, *extra, *(['-std=c11'] if src.suffix == '.c' else []),
                 '-c', src, '-o', obj])
            objects.append(obj)
        elf = directory/'sha.elf'
        run([compiler, '-mcpu=arm926ej-s', '-marm', '-nostdlib',
             '-Wl,-T,'+str(linker), *objects, '-lgcc', '-o', elf])
        variants[name] = pin(elf)
    assert source_pins == [pin(p) for p in sources], 'source changed during compilation'
    result = dict(compiler=pin(compiler), compiler_version=versions.splitlines()[0],
                  sources=source_pins, variants=variants, commands=commands,
                  C_baseline='unchanged 7-Zip Sha256.c, compiler -O2 -UZ7_SFX',
                  new_adapter='compiler -Os, OpenSSL software ARMv4 with both architecture limits 5',
                  memory='identical memory.c -Os -DPN_COMPRESSED_FAST_MEMORY for both')
    save(out/'BUILD.json', result)
    return result


class Machine:
    def __init__(self, elf, input_bytes=0x12000, check_instruction_count=False):
        self.u = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
        self.u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        self.u.mem_map(CODE, 0x10000)
        self.u.mem_map(INPUT, input_bytes)
        self.u.mem_map(STACK, STACK_BYTES)
        self.u.mem_map(DATA, 0x1000)
        self.u.mem_map(STOP, 0x1000)
        self.input_bytes = input_bytes
        with Path(elf).open('rb') as f:
            e = ELFFile(f)
            assert e.elfclass == 32 and e.little_endian and e['e_machine'] == 'EM_ARM'
            table = e.get_section_by_name('.symtab')
            self.symbols = {s.name: s['st_value'] for s in table.iter_symbols() if s.name}
            assert not [s.name for s in table.iter_symbols() if s.name and s['st_shndx'] == 'SHN_UNDEF']
            self.loads = []
            self.rx_bytes = 0
            for seg in e.iter_segments():
                if seg['p_type'] != 'PT_LOAD' or not seg['p_memsz']:
                    continue
                addr, length = seg['p_vaddr'], seg['p_memsz']
                assert CODE <= addr < addr+length <= CODE+0x10000
                self.u.mem_write(addr, seg.data())
                self.loads.append((addr, addr+length))
                if seg['p_flags'] & 1:
                    self.rx_bytes += length
        self.abi = struct.unpack('<7I', self.u.mem_read(self.symbols['pn_sha_abi'], 28))
        assert self.abi == (128, 0, 8, 32, 64, 8, 4), self.abi
        self.u.mem_protect(CODE, 0x10000, un.UC_PROT_READ | un.UC_PROT_EXEC)
        self.read_range = None
        self.instructions = 0
        self.code_instructions = 0
        self.count_code = False
        self.enforce_memory = True
        self.error = None
        self.calls = 0
        self.input_reads = 0
        self.u.hook_add(un.UC_HOOK_BLOCK, self.block)
        self.u.hook_add(un.UC_HOOK_MEM_READ, self.read)
        self.u.hook_add(un.UC_HOOK_MEM_WRITE, self.write)
        # Install before the first translation; adding a code hook later
        # leaves previously translated Unicorn blocks without that hook.
        self.code_hook = self.u.hook_add(un.UC_HOOK_CODE, self.code) if check_instruction_count else None

    @staticmethod
    def inside(addr, size, lo, hi):
        return lo <= addr and addr+size <= hi

    def block(self, uc, pc, size, _):
        assert any(lo <= pc and pc+size <= hi for lo, hi in self.loads), ('code bounds', hex(pc), size)
        assert not (pc | size) & 3, 'all compiled code must be ARM state'
        self.instructions += size//4

    def code(self, uc, pc, size, _):
        assert size == 4
        if self.count_code:
            self.code_instructions += 1

    def bad(self, why):
        self.error = why
        self.u.emu_stop()

    def read(self, uc, access, addr, size, value, _):
        if not self.enforce_memory:
            return
        allowed = self.loads + [(CONTEXT, CONTEXT+128), (STACK, STACK+STACK_BYTES)]
        if self.read_range is not None:
            allowed.append(self.read_range)
        if not any(self.inside(addr, size, lo, hi) for lo, hi in allowed):
            self.bad(('read outside declared input/state/stack/code', hex(addr), size, self.read_range))
        if INPUT <= addr < INPUT+self.input_bytes:
            self.input_reads += size

    def write(self, uc, access, addr, size, value, _):
        if not self.enforce_memory:
            return
        if not any(self.inside(addr, size, lo, hi) for lo, hi in
                   ((CONTEXT, CONTEXT+128), (DIGEST, DIGEST+32), (STACK, STACK+STACK_BYTES))):
            self.bad(('write outside context/digest/stack', hex(addr), size))

    def call(self, name, *args, input_range=None, exact_code_count=False):
        self.read_range = input_range
        self.u.reg_write(ar.UC_ARM_REG_CPSR, 0xD3)
        self.u.reg_write(ar.UC_ARM_REG_SP, SP)
        self.u.reg_write(ar.UC_ARM_REG_LR, STOP)
        preserved = {getattr(ar, 'UC_ARM_REG_R'+str(i)): 0x41424300+0x101*i for i in range(4, 12)}
        for register, value in preserved.items():
            self.u.reg_write(register, value)
        for i, value in enumerate(args):
            self.u.reg_write(getattr(ar, 'UC_ARM_REG_R'+str(i)), value)
        before = self.instructions
        self.code_instructions = 0
        if exact_code_count:
            assert self.code_hook is not None
        self.count_code = exact_code_count
        self.u.emu_start(self.symbols[name], STOP, count=30000000)
        self.count_code = False
        assert self.error is None, self.error
        assert self.u.reg_read(ar.UC_ARM_REG_PC) == STOP, ('call did not return', name)
        assert self.u.reg_read(ar.UC_ARM_REG_SP) == SP, ('SP corrupted', name)
        assert self.u.reg_read(ar.UC_ARM_REG_CPSR) & 0xFF == 0xD3, ('CPU mode changed', name)
        assert all(self.u.reg_read(k) == v for k, v in preserved.items()), ('callee-saved register', name)
        count = self.instructions-before
        if exact_code_count:
            assert count == self.code_instructions, (name, count, self.code_instructions)
        self.calls += 1
        return self.u.reg_read(ar.UC_ARM_REG_R0), count

    def prepare(self, data, alignment=0, at=None):
        self.u.mem_write(DATA, b'\xA7'*0x1000)
        self.u.mem_write(INPUT, b'\x5A'*self.input_bytes)
        ptr = INPUT+64+alignment if at is None else at
        assert INPUT <= ptr and ptr+len(data) <= INPUT+self.input_bytes
        if data:
            self.u.mem_write(ptr, data)
        self.call('Sha256_Init', CONTEXT)
        self.function = self.u.mem_read(CONTEXT, 4)
        return ptr

    def guards(self):
        assert bytes(self.u.mem_read(CONTEXT-32, 32)) == b'\xA7'*32
        assert bytes(self.u.mem_read(CONTEXT+128, 32)) == b'\xA7'*32
        assert bytes(self.u.mem_read(DIGEST-32, 32)) == b'\xA7'*32
        assert bytes(self.u.mem_read(DIGEST+32, 32)) == b'\xA7'*32

    def final(self, expected):
        self.call('Sha256_Final', CONTEXT, DIGEST)
        actual = bytes(self.u.mem_read(DIGEST, 32))
        assert actual == hashlib.sha256(expected).digest(), ('digest mismatch', len(expected), actual.hex())
        assert struct.unpack('<Q', self.u.mem_read(CONTEXT+8, 8))[0] == 0
        assert struct.unpack('<8I', self.u.mem_read(CONTEXT+32, 32)) == INITIAL
        assert self.u.mem_read(CONTEXT, 4) == self.function, 'Final must preserve selected implementation'
        self.guards()
        return actual.hex()


def content(length):
    return bytes((73*i+19*(i>>3)+0x5A) & 255 for i in range(length))


def execute(build, out):
    new = Machine(build['variants']['armv5']['path'], check_instruction_count=True)
    rows = []
    for n in (0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 4096):
        data = content(n)
        for alignment in range(4):
            ptr = new.prepare(data, alignment)
            # A zero update deliberately supplies an unmapped pointer.
            supplied = ptr if n else 0x60000000
            new.call('Sha256_Update', CONTEXT, supplied, n,
                     input_range=(ptr, ptr+n) if n else None,
                     exact_code_count=(n == 64 and alignment == 0))
            digest = new.final(data)
            assert bytes(new.u.mem_read(ptr, n)) == data
            rows.append(dict(bytes=n, alignment=alignment, digest=digest))
    incremental = []
    for splits in ((0, 0), (55, 0, 1), (1, 63, 0), (63, 1, 1), (0, 1, 0, 63, 0, 64, 1, 0),
                   (1, 63, 0, 4000, 32)):
        data = content(sum(splits)); ptr = new.prepare(data, 1); offset = 0
        for take in splits:
            new.call('Sha256_Update', CONTEXT, ptr+offset if take else 0x60000000, take,
                     input_range=(ptr+offset, ptr+offset+take) if take else None)
            offset += take
            assert struct.unpack('<Q', new.u.mem_read(CONTEXT+8, 8))[0] == offset
        incremental.append(dict(bytes=len(data), splits=list(splits), digest=new.final(data)))
    # Final resets count/state and preserves the implementation selection.
    empty_after_final = new.final(b'')
    again = b'reuse-after-final\0'; new.u.mem_write(INPUT+64, again)
    new.call('Sha256_Update', CONTEXT, INPUT+64, len(again), input_range=(INPUT+64, INPUT+64+len(again)))
    reuse = new.final(again)
    new.call('Sha256Prepare')
    selections = []
    for algo in (0, 1, 2, 3, 0xFFFFFFFF):
        before = bytes(new.u.mem_read(CONTEXT, 128))
        rc, _ = new.call('Sha256_SetFunction', CONTEXT, algo)
        assert rc == (1 if algo <= 1 else 0)
        if algo > 1:
            assert bytes(new.u.mem_read(CONTEXT, 128)) == before
        selections.append(dict(algo=algo, accepted=bool(rc)))
    boundary = Machine(build['variants']['armv5']['path'], input_bytes=4096)
    data = content(64); ptr = boundary.prepare(data, at=INPUT+4096-64)
    boundary.call('Sha256_Update', CONTEXT, ptr, 64, input_range=(ptr, INPUT+4096))
    boundary_digest = boundary.final(data)
    performance = {}
    data = content(65536)
    for name, spec in build['variants'].items():
        machine = Machine(spec['path'])
        ptr = machine.prepare(data)
        machine.enforce_memory = False
        # Reinitialize for a complete and equal Init+Update+Final count.
        _, init_count = machine.call('Sha256_Init', CONTEXT)
        _, update_count = machine.call('Sha256_Update', CONTEXT, ptr, len(data))
        _, final_count = machine.call('Sha256_Final', CONTEXT, DIGEST)
        actual = bytes(machine.u.mem_read(DIGEST, 32)).hex()
        assert actual == hashlib.sha256(data).hexdigest()
        performance[name] = dict(bytes=len(data), digest=actual, Init=init_count,
                                 Update=update_count, Final=final_count,
                                 total=init_count+update_count+final_count,
                                 ABI_checked_calls=machine.calls,
                                 ELF=spec, loaded_executable_segment_bytes=machine.rx_bytes)
    old, fast = performance['c_o2']['total'], performance['armv5']['total']
    result = dict(schema='phoe-arm926-sha-component/1', passed=True, ABI=list(new.abi),
                  one_shot=rows, incremental=incremental,
                  empty_after_final=empty_after_final, reuse_after_final=reuse,
                  implementation_selection=selections,
                  exact_end=dict(input_bytes=64, end=hex(INPUT+4096),
                                 next_page_unmapped=True, digest=boundary_digest),
                  guards=dict(context=True, digest=True, input_immutable=True,
                              reads_limited_to_each_declared_update=True,
                              callee_saved_R4_R11=True, SP=True, mode=True),
                  counting='ARM basic-block byte lengths/4; cross-checked against per-instruction hook for 64-byte update',
                  performance=performance, instruction_reduction=1-fast/old,
                  old_to_new_instruction_ratio=old/fast,
                  calls_with_ABI_assertions=new.calls+boundary.calls+sum(x['ABI_checked_calls'] for x in performance.values()),
                  scope='Bounded component on Unicorn ARM926; no OS, firmware, MMIO, whole boot or physical qualification',
                  tool=pin(__file__), build=pin(out/'BUILD.json'))
    assert build['sources'] == [pin(x['path']) for x in build['sources']], 'source changed during test'
    save(out/'RESULT.json', result)
    print(json.dumps(dict(passed=True,one_shot=len(rows),incremental=len(incremental),
                          performance=performance,instruction_reduction=result['instruction_reduction'])), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    build = compile_variants(args.repo.resolve(), str(args.compiler.resolve()), args.output.resolve())
    execute(build, args.output.resolve())


if __name__ == '__main__':
    main()
