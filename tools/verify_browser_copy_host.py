#!/usr/bin/env python3
"""Run the portable browser clipboard core against real Linux tmpfs files.

The filesystem, descriptors, Unicode paths, exclusive creates and atomic
no-replace renames are real. Power, volume-sync completion and selected I/O
failures are explicit component callbacks. This is not native CM24 UI,
electrical durability, or concurrent native namespace qualification.
"""
import argparse
import ctypes as C
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OK, ABSENT, INVALID, CONFLICT, CHANGED, SPACE, POWER, IO = 0, 1, -5801, -5802, -5803, -5804, -5805, -5806
COPY, CUT, FILE, DIRECTORY = 1, 2, 1, 2
LIMIT = -5808
U = C.c_uint32
I = C.c_int32


class Stat(C.Structure):
    _fields_ = [(n, U) for n in ('kind', 'dev', 'ino', 'mode', 'bytes', 'mtime', 'ctime')]


class Selection(C.Structure):
    _fields_ = [('mode', U), ('generation', U), ('identity', Stat), ('source', C.c_char * 256)]


class Work(C.Structure):
    _fields_ = [(n, U) for n in ('serial', 'active', 'published', 'files', 'directories', 'bytes', 'copied')]
    _fields_ += [('result', I)] + [(n, C.c_char * 256) for n in ('target', 'stage', 'path', 'other', 'leaf')]
    _fields_ += [('next_index', U * 16), ('path_length', U * 16), ('buffer', C.c_ubyte * 1024)]


SIG = [
    ('stat', C.CFUNCTYPE(I, C.c_char_p, C.POINTER(Stat))),
    ('next', C.CFUNCTYPE(I, C.c_char_p, U, C.c_void_p, C.POINTER(Stat))),
    ('open', C.CFUNCTYPE(I, C.c_char_p, U)),
    ('read', C.CFUNCTYPE(I, I, C.c_void_p, U)),
    ('write', C.CFUNCTYPE(I, I, C.c_void_p, U)),
    ('close', C.CFUNCTYPE(I, I)),
    ('mkdir', C.CFUNCTYPE(I, C.c_char_p)),
    ('rename', C.CFUNCTYPE(I, C.c_char_p, C.c_char_p)),
    ('sync', C.CFUNCTYPE(I)), ('poll', C.CFUNCTYPE(I)),
    ('space', C.CFUNCTYPE(I, U, U, U)),
    ('cleanup_ready', C.CFUNCTYPE(I)), ('remove', C.CFUNCTYPE(I, C.c_char_p, U)),
]


class API(C.Structure):
    _fields_ = SIG


LIBC = C.CDLL(None, use_errno=True)
LIBC.renameat2.argtypes = [I, C.c_char_p, I, C.c_char_p, U]
LIBC.renameat2.restype = I


def pin(path):
    p = Path(path).resolve()
    b = p.read_bytes()
    return dict(path=str(p), bytes=len(b), sha256=hashlib.sha256(b).hexdigest())


class Files:
    def __init__(self, root, case):
        self.root, self.case = root, case
        self.counts, self.fds, self.errors, self.events = {}, {}, [], []
        self.duplicate_started = False
        self.uncertain, self.cleanup_authorized = False, False
        self.removed = []
        self.callbacks = [kind(self.callback(name)) for name, kind in SIG]
        self.api = API(*self.callbacks)

    def path(self, name):
        text = name.decode('utf-8')
        assert text.startswith('/') and '..' not in text.split('/')
        return self.root / text.lstrip('/')

    @staticmethod
    def fill(path, out):
        s = path.lstat()
        out[0] = Stat(DIRECTORY if stat.S_ISDIR(s.st_mode) else FILE if stat.S_ISREG(s.st_mode) else 0,
                      s.st_dev & 0xffffffff, s.st_ino & 0xffffffff, s.st_mode,
                      s.st_size, s.st_mtime_ns & 0xffffffff, s.st_ctime_ns & 0xffffffff)

    def callback(self, name):
        def call(*args):
            self.counts[name] = self.counts.get(name, 0) + 1
            self.events.append(name)
            try:
                return self.invoke(name, *args)
            except OSError as exc:
                if exc.errno == errno.ENOENT and name in ('stat', 'next'):
                    return ABSENT
                if exc.errno == errno.EEXIST and name in ('mkdir', 'rename'):
                    return CONFLICT
                return IO
            except BaseException as exc:
                self.errors.append(repr(exc))
                return IO
        return call

    def invoke(self, name, *a):
        count = self.counts[name]
        if self.case == 'stat_error' and name == 'stat' and count == 2:
            return IO
        if name == 'stat':
            self.fill(self.path(a[0]), a[1]); return OK
        if name == 'next':
            if self.case == 'enumeration_error' or (self.case == 'late_enumeration_error' and self.duplicate_started):
                return IO
            rows = sorted(self.path(a[0]).iterdir(), key=lambda p: p.name)
            if a[1] >= len(rows):
                return ABSENT
            p = rows[a[1]]
            b = p.name.encode() + b'\0'
            assert len(b) <= 256
            C.memmove(a[2], b, len(b)); self.fill(p, a[3]); return OK
        if name == 'open':
            if (self.case == 'source_open_error' and count == 1) or (self.case == 'target_open_error' and count == 2):
                return IO
            p, create = self.path(a[0]), a[1]
            fd = os.open(p, (os.O_WRONLY | os.O_CREAT | os.O_EXCL if create else os.O_RDONLY) | os.O_NOFOLLOW, 0o600)
            self.fds[fd] = (p, create); return fd
        if name == 'read':
            fd, out, wanted = a
            assert wanted <= 1024
            data = os.read(fd, wanted)
            if self.case == 'short_read' and count == 1:
                data = data[:-1]
            if self.case == 'bad_readback' and '.phoe-copy-' in self.fds[fd][0].name and data:
                data = bytes([data[0] ^ 1]) + data[1:]
            C.memmove(out, data, len(data)); return len(data)
        if name == 'write':
            fd, source, wanted = a
            assert wanted <= 1024
            if self.case in ('late_write_error', 'unknown_stage_tree') and count == 3:
                return IO
            data = C.string_at(source, wanted)
            if self.case in ('short_write','unknown_stage','cleanup_remove_error','cleanup_lost_lease') and count == 1:
                data = data[:-1]
            return os.write(fd, data)
        if name == 'close':
            if self.case == 'uncertain_close' and count == 1:
                self.uncertain = True
                return IO  # Deliberately retains the fd; caller must stop.
            os.close(a[0]); del self.fds[a[0]]; return OK
        if name == 'mkdir':
            p = self.path(a[0]); p.mkdir()
            if '.phoe-copy-' in p.name:
                self.duplicate_started = True
            return OK
        if name == 'rename':
            src, dst = map(self.path, a)
            if self.case == 'publish_collision':
                dst.write_bytes(b'CONCURRENT TARGET')
            if LIBC.renameat2(-100, os.fsencode(src), -100, os.fsencode(dst), 1):
                e = C.get_errno()
                return CONFLICT if e == errno.EEXIST else IO
            return OK
        if name == 'sync':
            if (self.case == 'pre_publish_sync_error' and count == 1) or (self.case == 'post_publish_sync_error' and count == 2):
                self.uncertain = True
                return IO
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            return OK
        if name == 'poll':
            return POWER if self.case == 'low_power' or (self.case == 'mid_copy_power' and self.counts.get('write')) else OK
        if name == 'cleanup_ready':
            assert not self.cleanup_authorized
            if self.uncertain or self.fds or self.case == 'cleanup_lost_lease':
                return IO
            if self.case == 'mid_copy_power':
                return POWER
            self.cleanup_authorized = True
            return OK
        if name == 'remove':
            assert self.cleanup_authorized and not self.uncertain and not self.fds
            p = self.path(a[0]); relative = p.relative_to(self.root / 'dst')
            assert relative.parts[0].startswith('.phoe-copy-')
            assert relative.parts[0] != '.phoe-copy-00000001' or self.case not in ('unknown_stage','unknown_stage_tree')
            if self.case == 'cleanup_remove_error':
                return IO
            if a[1] == DIRECTORY: p.rmdir()
            else:
                assert a[1] == FILE and p.is_file() and not p.is_symlink()
                p.unlink()
            self.removed.append(str(relative)); return OK
        if name == 'space':
            if self.case == 'low_space':
                return SPACE
            v = os.statvfs(self.root)
            return OK if a[0] + (3 * a[1] + 4 * a[2]) * v.f_frsize + 32768 <= v.f_bavail * v.f_frsize else SPACE
        raise AssertionError(name)

    def close(self):
        for fd in self.fds:
            os.close(fd)


PAYLOAD = bytes((i * 17 + 3) & 255 for i in range(4099))


def contents(root):
    return {str(p.relative_to(root)): None if p.is_dir() else p.read_bytes()
            for p in root.rglob('*') if not p.is_symlink()}


def run_case(lib, directory, case, mode=COPY):
    root = directory / (case + '-' + str(mode)); root.mkdir()
    (root / 'dst').mkdir(); (root / 'KEEP.tns').write_bytes(b'UNCHANGED')
    tree = case in ('tree', 'ancestor', 'enumeration_error', 'late_enumeration_error', 'late_write_error', 'depth_limit','unknown_stage_tree')
    source = root / '中文 notes.tns'
    if tree:
        source = root / '中文 tree'; source.mkdir(); (source / 'empty folder').mkdir()
        (source / 'space inner').mkdir(); (source / 'space inner' / 'é文件.tns').write_bytes(PAYLOAD)
        (source / 'another.tns').write_bytes(PAYLOAD[:19])
        if case == 'depth_limit':
            p = source
            for i in range(17):
                p /= str(i); p.mkdir()
    else:
        source.write_bytes(b'' if case == 'empty' else PAYLOAD)
    target = root / 'dst' / source.name
    if case == 'collision':
        target.write_bytes(b'PREEXISTING TARGET')
    unknown = root / 'dst' / '.phoe-copy-00000001'
    if case in ('unknown_stage','unknown_stage_tree'):
        unknown.mkdir(); (unknown / 'precious.tns').write_bytes(b'OLD UNOWNED STAGE')
    f = Files(root, case); selection, work = Selection(), Work()
    before = contents(root)
    rc = lib.pnbc_select(C.byref(selection), C.byref(f.api), ('/' + source.name).encode(), mode)
    assert rc == OK, (case, 'select', rc, f.errors)
    f.counts.clear(); f.events.clear()
    if case == 'changed_selection':
        source.unlink(); source.write_bytes(b'REPLACED SOURCE')
        before = contents(root)
    parent = ('/' + source.name + '/space inner').encode() if case == 'ancestor' else b'/dst'
    rc = lib.pnbc_paste(C.byref(selection), C.byref(work), C.byref(f.api), parent)
    expected = OK
    if case in ('collision', 'publish_collision'): expected = CONFLICT
    elif case == 'ancestor': expected = INVALID
    elif case == 'changed_selection': expected = CHANGED
    elif case == 'low_space': expected = SPACE
    elif case in ('low_power','mid_copy_power'): expected = POWER
    elif case == 'depth_limit': expected = LIMIT
    elif case not in ('file', 'empty', 'tree'): expected = IO
    assert rc == expected and not work.active and not f.errors, (case, mode, rc, expected, f.errors)
    if rc == OK:
        assert work.published and target.exists()
        if mode == CUT:
            assert not source.exists() and not selection.mode
            assert not f.counts.get('open') and not f.counts.get('write')
        else:
            assert source.exists() and selection.mode == COPY
        if tree:
            expected_tree = {p[len(source.name) + 1:]: v for p, v in before.items() if p.startswith(source.name + '/')}
            assert contents(target) == expected_tree
        else:
            assert target.read_bytes() == before[source.name]
    elif work.published:
        assert case == 'post_publish_sync_error' and target.read_bytes() == before[source.name]
        assert source.exists() == (mode == COPY)
    else:
        assert not target.exists() or case in ('collision', 'publish_collision')
        if case == 'collision': assert target.read_bytes() == b'PREEXISTING TARGET'
        if case == 'publish_collision': assert target.read_bytes() == b'CONCURRENT TARGET'
    after = contents(root)
    if mode == COPY or not work.published:
        for p, v in before.items():
            if p == 'dst' or p.startswith('dst/'): continue
            assert after.get(p, 'MISSING') == v, (case, 'source changed', p)
    assert (root / 'KEEP.tns').read_bytes() == b'UNCHANGED'
    if case in ('unknown_stage','unknown_stage_tree'):
        assert contents(unknown) == {'precious.tns':b'OLD UNOWNED STAGE'}
    stage = bytes(work.stage).decode()
    if mode == COPY and rc and stage:
        owned = root / stage.lstrip('/')
        if case in ('short_read','short_write','bad_readback','late_write_error','publish_collision','unknown_stage','unknown_stage_tree'):
            assert not owned.exists() and f.removed, (case,'owned stage was not reclaimed')
        if case in ('uncertain_close','pre_publish_sync_error','mid_copy_power','cleanup_lost_lease','cleanup_remove_error'):
            assert owned.exists() and not f.removed, (case,'unsafe cleanup attempted')
    assert len(f.fds) == int(case == 'uncertain_close'), (case, 'descriptor leak', f.fds)
    row = dict(case=case,mode='cut' if mode==CUT else 'copy',result=rc,passed=True,
               published=bool(work.published),callbacks=f.counts,uncertain_handles=len(f.fds),
               removed_owned_stage_entries=f.removed)
    f.close(); return row


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-root', type=Path, default=ROOT)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args(); source = args.source_root.resolve()
    files = [source/'src/browser/pn_browser_copy.c', source/'src/browser/pn_browser_copy.h', source/'src/nest/pn_nest_sha256.h']
    pins = [pin(f) for f in files]
    with tempfile.TemporaryDirectory(prefix='phoe-browser-', dir='/dev/shm') as tmp:
        directory = Path(tmp)
        # /dev/shm commonly disallows executable mappings, so only data lives
        # there; the shared object uses the normal isolated scratch directory.
        with tempfile.TemporaryDirectory(prefix='phoe-browser-code-') as code:
            code = Path(code); check = code/'abi.c'; shared = code/'core.so'
            check.write_text('#include "pn_browser_copy.h"\nunsigned pnbc_test_abi(unsigned n){return n==0?sizeof(struct pnbc_stat):n==1?sizeof(struct pnbc_selection):n==2?sizeof(struct pnbc_work):sizeof(struct pnbc_api);}\n')
            subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-Wno-misleading-indentation','-shared','-fPIC',
                '-I'+str(source/'src/browser'),str(files[0]),str(check),'-o',str(shared)],check=True)
            lib = C.CDLL(str(shared)); lib.pnbc_test_abi.argtypes=[U]; lib.pnbc_test_abi.restype=U
            assert [lib.pnbc_test_abi(i) for i in range(4)] == [C.sizeof(x) for x in (Stat,Selection,Work,API)]
            lib.pnbc_select.argtypes=[C.POINTER(Selection),C.POINTER(API),C.c_char_p,U];lib.pnbc_select.restype=I
            lib.pnbc_paste.argtypes=[C.POINTER(Selection),C.POINTER(Work),C.POINTER(API),C.c_char_p];lib.pnbc_paste.restype=I
            lib.pnbc_path.argtypes=[C.c_char_p,I];lib.pnbc_path.restype=I
            for path in (b'/a/*',b'/a/?',b'/a/..',b'/a/',b'/a\\b',b'/bad\xff',b'/.phoe-copy-1'):
                assert not lib.pnbc_path(path,1),path
            assert lib.pnbc_path('/中文/space é.tns'.encode(),1)
            cases=('file','empty','tree','collision','ancestor','changed_selection','low_space','low_power',
                'stat_error','source_open_error','target_open_error','short_read','short_write','bad_readback',
                'enumeration_error','late_enumeration_error','late_write_error','publish_collision',
                'pre_publish_sync_error','post_publish_sync_error','uncertain_close','depth_limit',
                'unknown_stage','unknown_stage_tree','mid_copy_power','cleanup_lost_lease','cleanup_remove_error')
            rows=[run_case(lib,directory,case) for case in cases]
            rows += [run_case(lib,directory,case,CUT) for case in ('file','tree','collision','ancestor','low_space','post_publish_sync_error')]
    assert [pin(f) for f in files] == pins, 'Core source changed during validation'
    out=dict(schema='browser-copy-host-files/1',passed=True,scope=__doc__,sources=pins,tool=pin(__file__),cases=rows,
             native_UI=False,physical_execution=False,volume_barrier_is_component_callback=True)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(out,indent=2,ensure_ascii=False)+'\n')
    print(json.dumps(dict(passed=True,cases=len(rows),output=str(args.output))))


if __name__=='__main__':
    main()
