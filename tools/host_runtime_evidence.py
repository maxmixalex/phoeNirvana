"""Explicit original-role IO and separately pinned host parser dependencies."""
import contextlib
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys

from host_evidence_resolver import require, exact, identity

ELF_MANIFEST_SHA = '0c70d414ff27ed38ed64f5dff1ab6f40386681ce2d14278d30da7c115a41e8fa'
ELF_VALIDATED_SHA = '13a69ac519869e17fa0352d2eaadbdc2434fc4464907d18f07b18b7459aaceb0'

def host_pin(spec):
    """Host dependencies have new explicit identities, never historical aliases."""
    spec = identity(spec)
    path = Path(spec['path'])
    require(path.is_absolute() and path.resolve(strict=True) == path, 'host dependency canonical path')
    # Reject every symlink component, not merely a final symlink.
    for parent in [*path.parents, path]:
        require(not parent.is_symlink(), 'host dependency symlink')
    shape = lambda x: tuple(getattr(x,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size == spec['bytes'], 'host dependency file')
        h = hashlib.sha256()
        while True:
            b = os.read(fd, 1 << 20)
            if not b: break
            h.update(b)
        after = os.fstat(fd)
        require(shape(before) == shape(after) and h.hexdigest() == spec['sha256'], 'host dependency bytes/stat changed')
    finally:
        os.close(fd)
    now = path.stat(follow_symlinks=False)
    require(shape(now) == shape(before), 'host dependency name changed')
    return dict(pin=spec, stat=dict(device=before.st_dev, inode=before.st_ino,
        mode=before.st_mode, links=before.st_nlink, size=before.st_size,
        mtime_ns=before.st_mtime_ns, ctime_ns=before.st_ctime_ns))

class HostDependencies:
    """A caller-reviewed new host environment; it grants no guest admission."""
    def __init__(self, manifest, validated, lz4=None, lz4_evidence=None):
        self.rows = []
        self.manifest = identity(manifest)
        self.validated = identity(validated)
        require(self.manifest['sha256'] == ELF_MANIFEST_SHA and self.manifest['bytes'] == 22598,
                'unsupported private ELF dependency manifest')
        require(self.validated['sha256'] == ELF_VALIDATED_SHA and self.validated['bytes'] == 3987,
                'unsupported private ELF dependency validation')
        self.record(self.manifest); self.record(self.validated)
        value = json.loads(Path(self.manifest['path']).read_bytes())
        require(value['schema'] == 'si34-private-pyelftools/1', 'private ELF manifest schema')
        self.root = Path(value['site_packages'])
        self.files = {}
        for row in value['files']:
            pin = identity({k: row[k] for k in ('path','bytes','sha256')})
            require(Path(pin['path']).is_relative_to(self.root), 'ELF dependency escapes private root')
            require(pin['path'] not in self.files, 'duplicate ELF dependency file')
            self.files[pin['path']] = pin
            self.record(pin)
        require(len(self.files) == 60, 'private ELF file count')
        self.lz4_pin = identity(lz4) if lz4 else None
        self.lz4_evidence = None
        if self.lz4_pin:
            require(self.lz4_pin['bytes']==169664 and self.lz4_pin['sha256']==
                    '5de41e45e4994d0ab396c9a43c7337bdf44b58443b16a1e494ad747f9850b10e',
                    'unsupported new host LZ4 library')
            require(lz4_evidence is not None, 'explicit host LZ4 source proof required')
            self.lz4_evidence=identity(lz4_evidence)
            require(self.lz4_evidence['bytes']==4589 and self.lz4_evidence['sha256']==
                    'c55335eff17be210a6e9bcae4a7a185ff945cfa228d6d10e5554bf145ee07540',
                    'host LZ4 source proof differs')
            self.record(self.lz4_evidence)
            proof=json.loads(Path(self.lz4_evidence['path']).read_bytes())
            require(proof['schema']=='phoe-private-host-lz4/1' and
                    exact(identity(proof['library']),self.lz4_pin),'mixed host LZ4 library/proof')
            for row in [*proof['files'],*proof['packages']]:self.record(identity(row))
            for row in proof['commands']:
                self.record(identity(row['stdout']));self.record(identity(row['stderr']))
            self.record(self.lz4_pin)
        self.library = None
        self.imported = {}

    def record(self, pin):
        row = host_pin(pin)
        if row not in self.rows: self.rows.append(row)
        return row

    @contextlib.contextmanager
    def parsers(self):
        previous = list(sys.path)
        old_bytecode = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(self.root))
        try:
            for name, module in tuple(sys.modules.items()):
                if name == 'elftools' or name.startswith('elftools.'):
                    path = getattr(module, '__file__', None)
                    require(path in self.files, 'preloaded ELF parser outside pinned dependency tree')
            yield self
        finally:
            try:
                for name, module in tuple(sys.modules.items()):
                    if name == 'elftools' or name.startswith('elftools.'):
                        path = getattr(module, '__file__', None)
                        require(path in self.files, 'imported ELF parser outside pinned dependency tree')
                        self.imported[name] = self.files[path]
            finally:
                sys.path[:] = previous
                sys.dont_write_bytecode = old_bytecode

    def lz4_functions(self):
        require(self.lz4_pin is not None, 'explicit host LZ4 dependency required for full font replay')
        require(host_pin(self.lz4_pin) in self.rows, 'LZ4 changed before loading')
        if self.library is None:
            self.library = ctypes.CDLL(self.lz4_pin['path'])
        compress, expand = self.library.LZ4_compress_HC, self.library.LZ4_decompress_safe
        compress.argtypes = [ctypes.c_void_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int,ctypes.c_int]
        expand.argtypes = [ctypes.c_void_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int]
        compress.restype = expand.restype = ctypes.c_int
        def encode(data):
            output = ctypes.create_string_buffer(len(data)+len(data)//255+16)
            count = compress(data,output,len(data),len(output),12)
            require(count > 0, 'LZ4 HC compression')
            return output.raw[:count]
        def decode(data,expected):
            output = ctypes.create_string_buffer(expected)
            require(expand(data,output,len(data),expected) == expected, 'native liblz4 round trip')
            return output.raw
        return encode, decode

    def finish(self):
        for row in self.rows:
            require(exact(host_pin(row['pin']),row),'host parser dependency changed')
        return dict(files=self.rows, imported_modules=self.imported,
                    LZ4_encoder_identity_is_new_host=True,
                    encoding_acceptance_requires_exact_original_font_streams=True)

class RuntimeEvidence:
    """All arguments here are original logical roles, not relocated Paths."""
    def __init__(self, resolver, dependencies):
        self.resolver = resolver
        self.dependencies = dependencies

    def original(self, path):
        return self.resolver.original_for_path(str(path))

    def verify(self, spec, limit=32 << 20):
        return self.resolver.verify(spec, limit=limit)

    def pin(self, path):
        spec = self.original(path)
        self.verify(spec)
        return spec

    def read_bytes(self, path):
        return self.resolver.read_bytes(self.original(path), limit=32 << 20)

    def read_text(self, path):
        return self.read_bytes(path).decode('utf-8')

    def read_json(self, path):
        return self.resolver.read_json(self.original(path), limit=2 << 20)

    def open_read(self, path, mode='rb'):
        require(mode == 'rb', 'only bounded readonly binary input streams are permitted')
        return io.BytesIO(self.read_bytes(path))

    def lz4_functions(self):
        return self.dependencies.lz4_functions()
