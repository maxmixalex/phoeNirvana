#!/usr/bin/env python3
"""Exercise original CM24 POSIX name/tree calls in a pinned logical fixture.

Reuses only the initialization portion of an explicitly supplied, hash-pinned
project reference harness. All changes are confined to this process and a new
synthetic logical volume. No existing media or NAND is accessed. Component
single-task fixtures do not establish ordinary GUI/lifecycle qualification.
"""
import argparse
import collections
import contextlib
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import time
import traceback
from types import SimpleNamespace
from elftools.elf.elffile import ELFFile
import unicorn
import unicorn.arm_const as arm

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))
from phoedisk import VirtualDisk
from si2_stock31_service import pin
REFERENCE_SHA = '962d1491df48c1ec72adca472d6e7b970c54c2d5f14e23e30f23ead1c15abc93'
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
J4_SHA = 'a5acac25926f27f8ea01aab2ad941a9d5f09d5dbc05e219f4065c8b322cb9139'
ELF_SHA = '87092f8485d8fcf2cae9120c96ebd5ced4726d2351d06346b77cfc047c543ee5'
SETUP_ELF = None


def signed(value):
    return value - 2**32 if value >= 2**31 else value


def exercise(u, call, state):
    handles = {}
    state['readonly_calls_without_logical_writes'] = 0
    def native(address, *args):
        row = call(address, *args)
        assert row['completed'] and row['ABI_preserved'] and row['error'] is None, row
        readonly = address in (0x104945f0,0x10493df0,0x1049691c,0x104968bc,0x10496850)
        if address == 0x10492c18:
            readonly = args[1] == 1
            if row['return'] < 0x80000000: handles[row['return']] = args[1]
        if address == 0x10491ca8: readonly = handles.pop(args[0], None) == 1
        if readonly:
            assert not row['transport_delta'].get('2'), row
            state['readonly_calls_without_logical_writes'] += 1
        return signed(row['return'])

    def path(value, address=0x30007a00):
        data = value.encode('utf-8') + b'\0'
        assert len(data) <= 256
        u.mem_write(address, data)
        return address

    def mkdir(value):
        return native(0x104cbfdc, path('A:' + value.replace('/', '\\')))

    def rename(old, new):
        return native(0x1049420c, path(old), path(new, 0x30007b00))

    def create(value, data):
        fd = native(0x10492c18, path(value), 0x32, 0o600)
        assert fd >= 0, (value, fd)
        for at in range(0, len(data), 1024):
            chunk = data[at:at+1024]
            u.mem_write(0x30008000, chunk)
            assert native(0x10494b54, fd, 0x30008000, len(chunk)) == len(chunk)
        assert native(0x10491ca8, fd) == 0

    def verify(value, data):
        assert native(0x104945f0, path(value), 0x3000b000) == 0
        metadata = bytes(u.mem_read(0x3000b000, 36))
        assert struct.unpack_from('<I', metadata, 8)[0] & 0xf000 == 0x8000
        assert struct.unpack_from('<I', metadata, 20)[0] == len(data)
        fd = native(0x10492c18, path(value), 1, 0)
        assert fd >= 0
        found = bytearray()
        for at in range(0, len(data), 1024):
            n = min(1024, len(data)-at)
            assert native(0x10493df0, fd, 0x30008000, n) == n
            found.extend(u.mem_read(0x30008000, n))
        assert native(0x10493df0, fd, 0x30008000, 1) == 0
        assert native(0x10491ca8, fd) == 0
        assert found == data
        return hashlib.sha256(found).hexdigest()

    def listing(directory):
        cursor = 0x3000a000
        u.mem_write(cursor, bytes(320))
        rc = native(0x1049691c, cursor, path('A:' + directory.replace('/', '\\') + '\\*'))
        opened = rc == 0
        rows = []
        while rc == 0:
            raw = bytes(u.mem_read(cursor, 320))
            value = raw[13:269].split(b'\0')[0]
            rows.append(dict(name=value.decode('utf-8', errors='strict'), utf8=value.hex(),
                             attributes=raw[0x10d], bytes=struct.unpack_from('<I', raw, 0x120)[0]))
            assert len(rows) <= 64
            rc = native(0x104968bc, cursor)
        assert rc == -3024
        if opened:
            assert native(0x10496850, cursor) == 0
        return [row for row in rows if row['name'] not in ('.', '..')]

    rows = state['name_cases'] = []
    assert mkdir('/documents') == 0
    assert mkdir('/documents/nest') == 0
    for index, name in enumerate(['user notes.tns', '中文笔记.tns', '中文 Notes 1.tns', 'école.tns']):
        data = bytes((i*31+index) & 255 for i in range(2301))
        temporary = '/documents/.pnnest-' + str(index) + '.tmp'
        target = '/documents/' + name
        create(temporary, data)
        assert rename(temporary, target) == 0
        digest = verify(target, data)
        matches = [row for row in listing('/documents') if row['name'] == name]
        assert len(matches) == 1 and matches[0]['bytes'] == len(data)
        assert native(0x10492c18, path(target), 0x32, 0o600) == -1
        errno = native(0x1048e0e0)
        assert struct.unpack('<I', u.mem_read(errno, 4))[0] == 17
        collision = '/documents/.pnnest-collision-' + str(index) + '.tmp'
        create(collision, b'SOURCE KEEP')
        rc = rename(collision, '/documents/' + ''.join(c.upper() if ord(c)<128 else c for c in name))
        assert rc == -1
        verify(collision, b'SOURCE KEEP')
        verify(target, data)
        rows.append(dict(name=name, exact_UTF8_enumeration=True, sha256=digest,
                         native_POSIX_exclusive_conflict=True, case_publication_conflict=rc))
    tree = '/documents/nest/章节 甲'
    assert mkdir(tree) == 0 and mkdir(tree + '/第二节') == 0
    create(tree + '/第二节/嵌套 笔记.tns', b'NESTED KEEP')
    original = listing(tree)
    assert original[0]['name'] == '第二节' and original[0]['attributes'] & 16
    destination = '/documents/章节 甲'
    rc = rename(tree, destination)
    assert rc == 0
    verify(destination + '/第二节/嵌套 笔记.tns', b'NESTED KEEP')
    assert listing(destination) == original
    assert mkdir(tree) == 0
    create(tree + '/later.tns', b'LATER KEEP')
    rc = rename(tree, destination)
    assert rc == -1
    verify(tree + '/later.tns', b'LATER KEEP')
    verify(destination + '/第二节/嵌套 笔记.tns', b'NESTED KEEP')
    rows.append(dict(name='nested Chinese/space directory', original_mkdir=True,
                     whole_tree_rename=True, existing_tree_merge_refused=True))
    assert mkdir('/documents/Existing Folder') == 0
    create('/documents/Existing Folder/keep.tns', b'DIRECTORY KEEP')
    create('/documents/.pnnest-type.tmp', b'FILE KEEP')
    assert rename('/documents/.pnnest-type.tmp', '/documents/Existing Folder') == -1
    verify('/documents/Existing Folder/keep.tns', b'DIRECTORY KEEP')
    verify('/documents/.pnnest-type.tmp', b'FILE KEEP')
    rows.append(dict(name='file versus existing directory', refused=True, contents_preserved=True))
    if SETUP_ELF:
        elf=ELFFile(io.BytesIO(SETUP_ELF.read_bytes()))
        assert elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM'
        symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        for segment in elf.iter_segments():
            if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
            a,n,f=(segment[k] for k in ('p_vaddr','p_memsz','p_filesz'))
            assert 0x30200000<=a<a+n<=0x30204000 and 0<=f<=n
            u.mem_write(a,segment.data()+bytes(n-f))
        def setup(directory, low=0, readonly=False):
            row=call(symbols['setup_probe'],path(directory),low)
            assert row['completed'] and row['ABI_preserved'] and row['error'] is None,row
            counts={k:struct.unpack('<I',u.mem_read(symbols[k],4))[0] for k in
                    ('setup_created','setup_mkdir_calls','setup_sync_calls','setup_poll_calls')}
            if readonly:
                assert not row['transport_delta'].get('2') and not counts['setup_mkdir_calls'] and not counts['setup_sync_calls'],row
            return signed(row['return']),counts
        setup_rows=state['queue_setup_cases']=[]
        assert mkdir('/Setup Documents')==0
        rc,counts=setup('/Setup Documents')
        actual=bytes(u.mem_read(symbols['setup_path'],256)).split(b'\0')[0].decode()
        routed=actual=='/Setup Documents/phoeNirvana/nest';parts=2 if routed else 1
        assert actual in('/Setup Documents/nest','/Setup Documents/phoeNirvana/nest')
        assert rc==0 and counts['setup_created']==parts and counts['setup_mkdir_calls']==parts and counts['setup_sync_calls']==parts
        made=listing('/Setup Documents')
        assert len(made)==1 and made[0]['name']==('phoeNirvana'if routed else'nest') and made[0]['attributes']&16
        if routed:
            made=listing('/Setup Documents/phoeNirvana');assert len(made)==1 and made[0]['name']=='nest'and made[0]['attributes']&16
        rc,counts=setup('/Setup Documents',low=1,readonly=True)
        assert rc==0 and not counts['setup_created'] and not counts['setup_poll_calls']
        setup_rows.append(dict(name='first install and empty repeated launch',created=parts,queue=actual,repeat_writes=0))
        for root in ('/Setup Leaf Type',):
            assert mkdir(root)==0
            conflict=root+('/phoeNirvana'if routed else'/nest')
            create(conflict,b'UNCHANGED TYPE CONFLICT')
            rc,counts=setup(root,readonly=True)
            assert rc==-6104 and not counts['setup_created']
            verify(conflict,b'UNCHANGED TYPE CONFLICT')
            setup_rows.append(dict(name=root,conflict_preserved=True,writes=0))
        assert mkdir('/Setup Low')==0
        rc,counts=setup('/Setup Low',low=1,readonly=True)
        assert rc==4 and not counts['setup_created']
        assert not listing('/Setup Low')
        rc,counts=setup('/Setup Low')
        assert rc==0 and counts['setup_created']==parts
        setup_rows.append(dict(name='low power then safe retry',refusal_writes=0,retry_created=parts))
        rc,counts=setup('/Missing Documents',readonly=True)
        assert rc==-6102 and not counts['setup_created']
        setup_rows.append(dict(name='missing Documents root',refused=True,writes=0))
        assert mkdir('/Setup Read Failure')==0
        lower_failures=[]
        for lower in (1,4,5,9,25,0x7fffffff):
            mapped=native(0x104e1584,lower)
            assert mapped!=0 and mapped!=-3024
            seen=[0]
            def fail_attributes(machine,address,size,unused):
                seen[0]+=1
                if seen[0]==2:
                    machine.reg_write(arm.UC_ARM_REG_R0,lower)
                    machine.reg_write(arm.UC_ARM_REG_PC,machine.reg_read(arm.UC_ARM_REG_LR))
            hook=u.hook_add(unicorn.UC_HOOK_CODE,fail_attributes,begin=0x104d4478,end=0x104d4478)
            try:
                rc,counts=setup('/Setup Read Failure',readonly=True)
                assert seen[0]==2 and rc==-6102 and not counts['setup_created']
            finally:u.hook_del(hook)
            lower_failures.append(dict(lower=lower,mapped=mapped,mkdir=0))
        setup_rows.append(dict(name='actual lower attributes read errors',refused=True,controls=lower_failures))
        state['setup_fixture_limits']=dict(lease='single task fixture',power='explicit normal/low fixture',
            sync='count-only callback; production pnfs_cm24_sync not executed',
            actual_original_calls=['REL attributes104cca6c','REL lower104d4478','error map104e1584','exclusive mkdir104cbfdc'])
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('reference', 'raw', 'j4', 'adapter-elf', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--setup-elf',type=Path,help='Optional compiled project setup probe at0x30200000; no firmware embedded')
    args = parser.parse_args()
    global SETUP_ELF
    SETUP_ELF=args.setup_elf.resolve(strict=True) if args.setup_elf else None
    inputs = [(args.reference, REFERENCE_SHA), (args.raw, RAW_SHA),
              (args.j4, J4_SHA), (args.adapter_elf, ELF_SHA)]
    for path, expected in inputs:
        assert pin(path)['sha256'] == expected, str(path)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = args.reference.read_text()
    begin = source.index('def run(seed):\n')
    end = source.index('  # Execute complete original REL writes on create,', begin)
    function = source[begin:end]
    old = "old=(R/'cm23-work/inputs/j4-decoded-raw.bin').read_bytes()"
    assert function.count(old) == 1
    function = function.replace(old, 'old=J4.read_bytes()')
    function += "  exercise(u,call,state)\n  ok(0x104caac8,0);ok('plb_sync')\n  state['media_after']=db.state();db.close()\n  return state\n"
    (output / 'derived_fixture.private.py').write_text(function)
    elf = ELFFile(io.BytesIO(args.adapter_elf.read_bytes()))
    class LogicalBlock(VirtualDisk):
        def __init__(self, path, create=False):
            super().__init__(path, create=create, sectors=8192)
    namespace = dict(vars(unicorn))
    namespace.update(vars(arm))
    namespace.update(dict(contextlib=contextlib, collections=collections, hashlib=hashlib, json=json,
        struct=struct, time=time, traceback=traceback, sys=sys, Path=Path,
        LogicalBlock=LogicalBlock, RUN=output, O=output, J4=args.j4,
        cli=SimpleNamespace(logical_volume=output/'fresh.sqlite', create=True,
                            count_instructions=False, fail_first_read=False),
        raw=args.raw.read_bytes(), e=elf,
        sym={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()},
        REGS=[getattr(arm, 'UC_ARM_REG_R'+str(i)) for i in range(4)],
        SAVED=[getattr(arm, 'UC_ARM_REG_R'+str(i)) for i in range(4, 12)],
        CTX=0x30000000, ADAPTER=0x30002000, DEV=0x30005000, OBJ=0x30005100,
        RET=0x30005400, REQ=0x30005500, SP=0x303fff00, STOP=0x21000000,
        START=time.monotonic(), exercise=exercise))
    exec(compile(function, str(output/'derived_fixture.private.py'), 'exec'), namespace)
    report = dict(schema='phoe-nest-cm24-native-names/1', inputs=[pin(p) for p,_ in inputs],
                  tool=pin(__file__), single_task_logical_fixture=True,
                  new_synthetic_volume=True, physical_NAND=False, GUI_qualified=False,
                  electrical_durability_qualified=False)
    if SETUP_ELF:report['setup_probe']=pin(SETUP_ELF)
    try:
        state = namespace['run']('existing-resource-volume')
        state.pop('trace', None)
        assert [pin(p) for p,_ in inputs] == report['inputs']
        report.update(passed=True, native=state, inputs_unchanged=True)
    except BaseException as error:
        report.update(passed=False, error=repr(error), traceback=traceback.format_exc(),
                      native=namespace.get('LAST_STATE', {}))
        raise
    finally:
        (output/'RESULT.json').write_text(json.dumps(report, indent=2, ensure_ascii=False)+'\n')
    print(json.dumps(dict(result=str(output/'RESULT.json'), passed=True,
                         cases=len(state['name_cases']))))


if __name__ == '__main__':
    main()
