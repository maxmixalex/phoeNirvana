#!/usr/bin/env python3
"""Observe original CM3.1 name/tree semantics on a new synthetic logical volume.

No existing media, physical controller or NAND is opened. Original firmware is
an explicit private input, never emitted; this project-only probe records names,
results and hashes. This is component evidence, not a GUI or durability claim.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from si2_stock31_service import OuterBackend, ServiceMachine, pin
import verify_si2_stock31_container as native

MKDIR = 0x10396518
RENAME = 0x103963dc
EXISTS = -3025
END = -3024


def signed(value):
    return value - 2**32 if value >= 2**31 else value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('raw', 'stock-service-elf', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    raw = args.raw.resolve(strict=True)
    service = args.stock_service_elf.resolve(strict=True)
    assert pin(raw)['sha256'] == native.RAW_SHA
    history = output / 'history'
    source = history / 'cm21-work/review/nand-physical-model-r1'
    source.mkdir(parents=True)
    (source / 'cm31-snapshot107-main.bin').symlink_to(raw)
    backend = OuterBackend(output / 'fresh.sqlite', create=True)
    machine = ServiceMachine(history, service, backend, output, format_new=True)
    report = dict(schema='phoe-nest-native-names/1', raw=pin(raw),
                  stock_service_elf=pin(service), tool=pin(__file__),
                  original_ARM=True, model_only=True, physical_NAND=False,
                  existing_media=False, GUI_qualified=False,
                  durable_barrier_qualified=False, source_deletion=False, cases=[])
    rows = report['cases']

    def path(text, address=native.TEMP_PATH):
        data = text.encode('utf-8') + b'\0'
        assert len(data) <= 256
        machine.u.mem_write(address, data)
        return address

    def mkdir(name):
        return signed(machine.call(MKDIR, path(name)))

    def rename(old, new):
        return signed(machine.call(RENAME, path(old), path(new, native.FILE_PATH)))

    def create(name, data):
        fd = machine.call('open', 0, path(name), 0x502, 0x100)
        assert fd < 0x80000000, (name, signed(fd))
        for at in range(0, len(data), 1024):
            chunk = data[at:at + 1024]
            machine.u.mem_write(native.BUFFER, chunk)
            machine.call('write', fd, native.BUFFER, len(chunk), expected=len(chunk))
        machine.call('flush', fd, expected=0)
        machine.call('close', fd, expected=0)

    def listing(directory):
        machine.u.mem_write(native.INFO, bytes(320))
        result = signed(machine.call('find_first', native.INFO, path(directory + '\\*')))
        opened = result == 0
        found = []
        while result == 0:
            data = bytes(machine.u.mem_read(native.INFO, 320))
            leaf = data[13:269].split(b'\0')[0]
            found.append(dict(name=leaf.decode('utf-8', errors='strict'),
                              utf8=leaf.hex(), attributes=data[0x10d],
                              bytes=struct.unpack_from('<I', data, 0x120)[0]))
            assert len(found) <= 64
            result = signed(machine.call('find_next', native.INFO))
        assert result == END
        if opened:
            machine.call('find_close', native.INFO, expected=0)
        return [row for row in found if row['name'] not in ('.', '..')]

    def unchanged(name, data):
        assert machine.read_file(name, len(data)) == hashlib.sha256(data).hexdigest()

    inputs_before = [pin(raw), pin(service)]
    try:
        machine.mount()
        assert mkdir('A:\\documents') == 0
        assert mkdir('A:\\documents\\nest') == 0
        names = ['user notes.tns', '中文笔记.tns', '中文 Notes 1.tns', 'école.tns']
        for index, name in enumerate(names):
            data = bytes((i * 31 + index) & 255 for i in range(2301))
            old = 'A:\\documents\\.pnnest-probe-' + str(index) + '.tmp'
            target = 'A:\\documents\\' + name
            create(old, data)
            assert rename(old, target) == 0
            unchanged(target, data)
            matches = [row for row in listing('A:\\documents') if row['name'] == name]
            assert len(matches) == 1 and matches[0]['bytes'] == len(data)
            duplicate = signed(machine.call('open', 0, path(target), 0x502, 0x100))
            assert duplicate == EXISTS
            alternate = 'A:\\documents\\' + ''.join(c.upper() if ord(c)<128 else c for c in name)
            collision = 'A:\\documents\\.pnnest-collision-' + str(index) + '.tmp'
            create(collision, b'UNPUBLISHED SOURCE')
            conflict = rename(collision, alternate)
            assert conflict == EXISTS
            unchanged(target, data)
            unchanged(collision, b'UNPUBLISHED SOURCE')
            rows.append(dict(name=name, utf8_roundtrip=True, complete_hash=True,
                             exclusive_conflict=duplicate, case_publish_conflict=conflict))
        tree = 'A:\\documents\\nest\\章节 甲'
        assert mkdir(tree) == 0
        assert mkdir(tree + '\\第二节') == 0
        create(tree + '\\第二节\\嵌套 笔记.tns', b'NESTED SOURCE KEEP')
        assert mkdir(tree) != 0
        before = listing(tree)
        assert before[0]['name'] == '第二节' and before[0]['attributes'] & 16
        destination = 'A:\\documents\\章节 甲'
        directory_publish = rename(tree, destination)
        if directory_publish == 0:
            unchanged(destination + '\\第二节\\嵌套 笔记.tns', b'NESTED SOURCE KEEP')
            published = listing(destination)
            assert published == before
            assert mkdir(tree) == 0
            create(tree + '\\later.tns', b'LATER KEEP')
            directory_conflict = rename(tree, destination)
            assert directory_conflict == EXISTS
            unchanged(tree + '\\later.tns', b'LATER KEEP')
            unchanged(destination + '\\第二节\\嵌套 笔记.tns', b'NESTED SOURCE KEEP')
        else:
            directory_conflict = None
            unchanged(tree + '\\第二节\\嵌套 笔记.tns', b'NESTED SOURCE KEEP')
        rows.append(dict(name='nested Chinese/space directory',
                         native_mkdir_and_list=True, rename_result=directory_publish,
                         existing_directory_conflict=directory_conflict))
        # An existing directory must not become a file publication target.
        keepdir = 'A:\\documents\\Existing Folder'
        assert mkdir(keepdir) == 0
        create(keepdir + '\\keep.tns', b'DIRECTORY KEEP')
        create('A:\\documents\\.pnnest-type.tmp', b'FILE KEEP')
        type_conflict = rename('A:\\documents\\.pnnest-type.tmp', keepdir)
        assert type_conflict != 0
        unchanged(keepdir + '\\keep.tns', b'DIRECTORY KEEP')
        unchanged('A:\\documents\\.pnnest-type.tmp', b'FILE KEEP')
        rows.append(dict(name='directory versus file', native_conflict=type_conflict,
                         directory_and_source_unchanged=True))
        report['native'] = machine.finish()
        report['backend'] = backend.finish()
        assert [pin(raw), pin(service)] == inputs_before
        report['inputs_unchanged'] = True
        report['passed'] = True
    except BaseException as error:
        report['passed'] = False
        report['error'] = repr(error)
        raise
    finally:
        (output / 'RESULT.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps(dict(result=str(output / 'RESULT.json'), passed=True, cases=len(rows))))


if __name__ == '__main__':
    main()
