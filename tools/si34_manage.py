#!/usr/bin/env python3
"""Offline format3 management and exact retained-sample export to a new host path.

Containers are opened read-only. The actual C strict engine runs only on private
copies. Uninstall forwards to the explicit review/2 transaction CLI; optional
sample import never replaces existing names. No device or inner-filesystem writes.
Linux dirfd/O_NOFOLLOW and renameat2(RENAME_NOREPLACE) are required.
"""
import argparse
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid as uuid_module

ROOT = Path(__file__).resolve().parents[1]
CHUNK = 1 << 20
OVERHEAD = 22528
NATIVE_SOURCES = ('tools/pnst_file.c', 'src/stock_container/pnsc_transaction.c',
                  'src/stock_container/pnsc_transaction.h')
CAPTURE_CONTRACT = 'Read-only fd plus cooperative shared lock; fstat, full hash and anchored name-chain rechecks. Not an atomic filesystem snapshot or protection against a hostile same-UID writer.'
LIMITS = dict(device_operation_performed=False, boot_chain_modified=False,
    inner_filesystem_resize_verified=False, inner_user_file_migration_verified=False,
    resource_sidecars_imported_into_inner_filesystem=False, system_or_UI_qualification=False,
    inner_filesystem_integrity_verified=False, historical_logical_data_checksums_verified=False)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2)+'\n').encode()


def expected_uuid(value):
    require(isinstance(value,str) and re.fullmatch('[0-9a-fA-F]{32}',value) and int(value,16),
            'expected UUID must be 32 hexadecimal digits and nonzero')
    return value.lower()


def absolute(path):
    path = os.fspath(path)
    require(path and '\x00' not in path and '..' not in Path(path).parts, 'unsafe path')
    return Path(os.path.abspath(path))


def relative(value):
    p = PurePosixPath(value)
    require(value and not p.is_absolute() and str(p)==value and
            '..' not in p.parts and '\\' not in value, 'unsafe relative name')
    return value


def identity(st):
    return st.st_dev, st.st_ino


def signature(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def digest_fd(fd, offset=0):
    h=hashlib.sha256(); at=offset
    while True:
        block=os.pread(fd,CHUNK,at)
        if not block:
            break
        h.update(block);at+=len(block)
    return dict(bytes=at-offset,sha256=h.hexdigest())


class Directory:
    """Anchor every component to an opened directory; never follow symlinks."""
    def __init__(self,path):
        self.path=absolute(path);self.fds=[];self.chain=[]
        try:
            fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            self.fds.append(fd);self.chain.append(identity(os.fstat(fd)))
            for name in self.path.parts[1:]:
                fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                self.fds.append(fd);self.chain.append(identity(os.fstat(fd)))
            self.fd=fd
        except BaseException:
            self.close();raise
    def close(self):
        for fd in reversed(self.fds):os.close(fd)
        self.fds=[]
    def validate(self):
        with Directory(self.path) as now:
            require(now.chain==self.chain,'directory identity or ancestor changed')
    def __enter__(self):return self
    def __exit__(self,*unused):self.close()


class Source:
    def __init__(self,path):
        self.path=absolute(path);self.parent=Directory(self.path.parent);self.fd=-1
        try:
            self.fd=os.open(self.path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                            dir_fd=self.parent.fd)
            st=os.fstat(self.fd);require(stat.S_ISREG(st.st_mode),'regular file required')
            require(st.st_size<=0x7fffffff,'file exceeds supported container/manifest bound')
            fcntl.flock(self.fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
            self.initial=signature(st)
        except BaseException:
            self.close();raise
    def close(self):
        if self.fd>=0:os.close(self.fd);self.fd=-1
        self.parent.close()
    def stable(self):
        self.parent.validate()
        require(signature(os.fstat(self.fd))==self.initial,'input changed during operation')
        named=os.stat(self.path.name,dir_fd=self.parent.fd,follow_symlinks=False)
        require(signature(named)==self.initial,'input name or identity changed')
    def pin(self):
        self.stable();v=digest_fd(self.fd);self.stable()
        require(v['bytes']==self.initial[3],'input size changed')
        return dict(path=str(self.path),**v)
    def verify(self,pin):
        require(self.pin()==pin,'input bytes changed during operation')
    def __enter__(self):return self
    def __exit__(self,*unused):self.close()


def write_all(fd,data):
    view=memoryview(data)
    while view:
        n=os.write(fd,view);require(n>0,'short host write');view=view[n:]


def copy_fd(source,folder,name):
    fd=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=folder)
    try:
        at=0;h=hashlib.sha256()
        while True:
            block=os.pread(source,CHUNK,at)
            if not block:break
            write_all(fd,block);h.update(block);at+=len(block)
        os.fsync(fd)
        require(digest_fd(fd)==dict(bytes=at,sha256=h.hexdigest()),'copied bytes differ')
        return fd,dict(bytes=at,sha256=h.hexdigest())
    except BaseException:
        os.close(fd);raise


def rename_new(src_dir,src,dst_dir,dst):
    libc=ctypes.CDLL(None,use_errno=True)
    fn=getattr(libc,'renameat2',None)
    require(fn is not None,'atomic directory publication requires Linux renameat2')
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    fn.restype=ctypes.c_int
    if fn(src_dir,os.fsencode(src),dst_dir,os.fsencode(dst),1):
        err=ctypes.get_errno();raise OSError(err,os.strerror(err),dst)


class PublishedError(RuntimeError):
    """Publication happened; never erase/replace the new artifact on failure."""
    def __init__(self,path,cause):
        self.path=str(path);self.cause=str(cause)
        super().__init__('published artifact retained; parent-directory durability unconfirmed: '+self.path)


class Stage:
    def __init__(self,destination):
        self.destination=absolute(destination);self.parent=Directory(self.destination.parent)
        self.name='.pnst-stage-'+uuid_module.uuid4().hex;self.fd=-1;self.published=False;self.output_exists=False;self.expected={}
        try:
            try:os.stat(self.destination.name,dir_fd=self.parent.fd,follow_symlinks=False)
            except FileNotFoundError:pass
            else:raise FileExistsError('destination must be new: '+str(self.destination))
            os.mkdir(self.name,0o700,dir_fd=self.parent.fd)
            self.fd=os.open(self.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.parent.fd)
        except BaseException:
            with contextlib.suppress(Exception):self.close()
            raise
    def write_json(self,name,value):
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.fd)
        try:write_all(fd,canonical(value));os.fsync(fd)
        finally:os.close(fd)
        self.register(name,dict(bytes=len(canonical(value)),sha256=hashlib.sha256(canonical(value)).hexdigest()))
    def register(self,name,wanted):
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.fd)
        try:
            st=os.fstat(fd);require(stat.S_ISREG(st.st_mode),'non-regular staged file')
            require(digest_fd(fd)==wanted,'staged bytes differ')
            self.expected[name]=dict(identity=identity(st),signature=signature(st),digest=wanted)
        finally:os.close(fd)
    def validate_files(self):
        require(set(os.listdir(self.fd))==set(self.expected),'staged file set changed')
        for name,expected in self.expected.items():
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.fd)
            try:
                st=os.fstat(fd);require(stat.S_ISREG(st.st_mode) and identity(st)==expected['identity'],'staged identity changed')
                require(signature(st)==expected['signature'] and digest_fd(fd)==expected['digest'] and
                        signature(os.fstat(fd))==expected['signature'],'staged content changed')
            finally:os.close(fd)
    def validate_name(self):
        named=os.stat(self.name,dir_fd=self.parent.fd,follow_symlinks=False)
        require(stat.S_ISDIR(named.st_mode) and identity(named)==identity(os.fstat(self.fd)),
                'staging directory name/identity changed; preserving both paths')
    def publish(self,hook,validate_source):
        self.validate_files();os.fsync(self.fd);self.parent.validate();self.validate_name()
        rename_new(self.parent.fd,self.name,self.parent.fd,self.destination.name)
        self.published=True;self.output_exists=True
        try:
            hook('after_publish');os.fsync(self.parent.fd);self.parent.validate()
            published=os.stat(self.destination.name,dir_fd=self.parent.fd,follow_symlinks=False)
            require(stat.S_ISDIR(published.st_mode) and identity(published)==identity(os.fstat(self.fd)),'published directory identity changed')
            validate_source()
        except Exception as ex:raise PublishedError(self.destination,ex) from ex
    def close(self):
        try:
            if self.fd>=0 and not self.published:
                # Never unlink entries until the owned name still identifies
                # our opened flat staging directory. A swapped name is kept.
                self.validate_name()
                for name in os.listdir(self.fd):os.unlink(name,dir_fd=self.fd)
                os.rmdir(self.name,dir_fd=self.parent.fd)
        finally:
            try:
                if self.fd>=0:os.close(self.fd);self.fd=-1
            finally:self.parent.close()
    def __enter__(self):return self
    def __exit__(self,kind,value,traceback):
        try:self.close()
        except Exception as cleanup:
            if kind is None:
                if self.output_exists:raise PublishedError(self.destination,cleanup) from cleanup
                raise
            # An existing validation/publication error remains the root cause.



def source_pin(path):
    with Source(path)as s:return s.pin()


@contextlib.contextmanager
def native_tool():
    """Small host build of the production strict C engine, never a Python decoder."""
    compiler=Path(shutil.which('cc') or shutil.which('gcc') or '').resolve(strict=True)
    require(compiler.is_file(),'native C compiler required')
    sources={name:source_pin(ROOT/name)for name in NATIVE_SOURCES}
    with tempfile.TemporaryDirectory(prefix='pnst-native-')as temp:
        executable=Path(temp)/'pnst-file'
        command=[str(compiler),'-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic',
                 '-I',str(ROOT/'src/stock_container'),str(ROOT/NATIVE_SOURCES[1]),
                 str(ROOT/NATIVE_SOURCES[0]),'-o',str(executable)]
        subprocess.run(command,check=True,capture_output=True,text=True,timeout=30)
        proof=dict(source_files=sources,manager_source=source_pin(Path(__file__)),python_version=sys.version,compiler=source_pin(compiler),executable=source_pin(executable))
        require(sources=={n:source_pin(ROOT/n)for n in NATIVE_SOURCES},'native source changed during build')
        yield executable,proof


def recover_private(executable,folder,name,uuid):
    # This internal procfd alias is anchored to our private stage. User-supplied
    # paths never reach the C tool; only the final component is opened by it.
    path=f'/proc/self/fd/{folder}/{name}'
    command=[str(executable),'recover',path]
    if uuid:command.append(uuid)
    result=subprocess.run(command,pass_fds=(folder,),capture_output=True,text=True,timeout=120)
    require(result.returncode==0,'native strict recovery rejected copy: '+result.stderr.strip())
    v=json.loads(result.stdout)
    require(v['format']==3 and v['result']==0 and v['file_bytes']==OVERHEAD+2048*v['sectors'],
            'native result contract differs')
    if uuid:require(v['uuid']==uuid,'container identity conflict')
    return v


def recovered_details(folder,name,native):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=folder)
    try:
        whole=digest_fd(fd);logical=digest_fd(fd,OVERHEAD)
        require(whole['bytes']==native['file_bytes'] and logical['bytes']==native['sectors']*2048,
                'recovered file size differs')
        return dict(container=whole,logical_data=logical,native_strict=native,
                    strict_recovery_performed_on_private_copy=True,host_fsync_only=True)
    finally:os.close(fd)


def inspect_copy(source,folder,executable,uuid):
    fd,before=copy_fd(source,folder,'check.pnsc');os.close(fd);success=False
    try:
        state=recover_private(executable,folder,'check.pnsc',uuid)
        result=recovered_details(folder,'check.pnsc',state)
        result['captured_container']=before
        result['replay_changes_captured_bytes']=before!=result['container']
        success=True;return result
    finally:
        if success:os.unlink('check.pnsc',dir_fd=folder)
        else:
            with contextlib.suppress(OSError):os.unlink('check.pnsc',dir_fd=folder)


def inspect(path,uuid=None,*,_hook=lambda event:None):
    uuid=expected_uuid(uuid) if uuid else None
    with Source(path)as src,native_tool()as(executable,proof),tempfile.TemporaryDirectory(prefix='pnst-inspect-')as temp,Directory(temp)as folder:
        original=src.pin();result=inspect_copy(src.fd,folder.fd,executable,uuid)
        _hook('validated');src.verify(original)
        require(result['captured_container']=={k:original[k]for k in ('bytes','sha256')},'capture differs')
        return dict(schema='si34-container-inspection/1',source=original,verification=result,
                    native_build=proof,original_opened_readonly=True,capture_contract=CAPTURE_CONTRACT,**LIMITS)


def backup(source,destination,uuid,*,_hook=lambda event:None):
    uuid=expected_uuid(uuid)
    with Source(source)as src,native_tool()as(executable,proof),Stage(destination)as stage:
        original=src.pin();fd,captured=copy_fd(src.fd,stage.fd,'container.pnsc')
        try:
            _hook('copied');require(captured=={k:original[k]for k in ('bytes','sha256')},'capture differs')
            verification=inspect_copy(fd,stage.fd,executable,uuid)
        finally:os.close(fd)
        _hook('validated');src.verify(original);stage.register('container.pnsc',captured)
        manifest=dict(schema='si34-container-package/1',operation='byte-exact-backup',
            source=original,container=captured,identity=dict(uuid=uuid,sectors=verification['native_strict']['sectors']),
            verification=verification,native_build=proof,original_opened_readonly=True,capture_contract=CAPTURE_CONTRACT,
            original_journal_bytes_preserved=True,publication='complete file set; command receipt records parent fsync',**LIMITS)
        stage.write_json('MANIFEST.json',manifest);_hook('before_publish');src.verify(original)
        stage.publish(_hook,lambda:src.verify(original))
        return dict(package=str(stage.destination),manifest=manifest,parent_directory_fsynced=True)


@contextlib.contextmanager
def package(path,uuid):
    path=absolute(path)
    with Directory(path)as folder,Source(path/'MANIFEST.json')as manifest_source,Source(path/'container.pnsc')as container:
        require(set(os.listdir(folder.fd))=={'MANIFEST.json','container.pnsc'},'unexpected package file set')
        mp=manifest_source.pin();require(mp['bytes']<=1<<20,'manifest too large')
        m=json.loads(os.pread(manifest_source.fd,mp['bytes'],0));manifest_source.verify(mp)
        require(m.get('schema')=='si34-container-package/1' and
                m.get('operation') in ('byte-exact-backup','recovered-copy'),'unsupported package')
        require(m['identity']['uuid']==uuid,'package identity conflict')
        require(all(m.get(k) is False for k in LIMITS),'package cannot grant system qualification')
        cp=container.pin();require({k:cp[k]for k in ('bytes','sha256')}==m['container'],'package container differs')
        require(m['container']['bytes']==OVERHEAD+2048*m['identity']['sectors'],'package size/identity conflict')
        require(m['verification']['native_strict']['uuid']==uuid and
                m['verification']['native_strict']['sectors']==m['identity']['sectors'],'recorded native identity conflict')
        if m['operation']=='byte-exact-backup':
            require(m['verification']['captured_container']==m['container'] and m['original_journal_bytes_preserved'] is True,'backup capture contract differs')
        else:require(m['verification']['container']==m['container'],'restored package capture differs')
        def validate():
            container.verify(cp);manifest_source.verify(mp);folder.validate()
            require(set(os.listdir(folder.fd))=={'MANIFEST.json','container.pnsc'},'package members changed')
        yield m,container,dict(manifest=mp,container=cp),validate


def match_verification(actual,manifest):
    for name in ('container','logical_data','native_strict'):
        require(actual[name]==manifest['verification'][name], 'recorded verification differs: '+name)


def check_backup(path,uuid):
    uuid=expected_uuid(uuid)
    with package(path,uuid)as(manifest,source,provenance,validate),native_tool()as(executable,proof),tempfile.TemporaryDirectory(prefix='pnst-backup-check-')as temp,Directory(temp)as folder:
        actual=inspect_copy(source.fd,folder.fd,executable,uuid)
        match_verification(actual,manifest);validate()
        return dict(schema='si34-backup-inspection/1',package=provenance,verification=actual,
                    native_build=proof,original_opened_readonly=True,capture_contract=CAPTURE_CONTRACT,**LIMITS)


def restore(backup_package,destination,uuid,*,_hook=lambda event:None):
    uuid=expected_uuid(uuid);root=absolute(backup_package);dest=absolute(destination)
    require(not dest.is_relative_to(root),'restore destination must be outside source package')
    with package(root,uuid)as(old,src,provenance,validate_package),native_tool()as(executable,proof),Stage(dest)as stage:
        fd,captured=copy_fd(src.fd,stage.fd,'container.pnsc');os.close(fd);_hook('copied')
        require(captured==old['container'],'backup copy differs')
        native=recover_private(executable,stage.fd,'container.pnsc',uuid)
        verification=recovered_details(stage.fd,'container.pnsc',native)
        require(native['sectors']==old['identity']['sectors'],'package geometry conflict')
        match_verification(verification,old)
        _hook('validated');src.verify(provenance['container']);stage.register('container.pnsc',verification['container'])
        manifest=dict(schema='si34-container-package/1',operation='recovered-copy',source_package=provenance,
            container=verification['container'],identity=old['identity'],verification=verification,
            native_build=proof,original_opened_readonly=True,capture_contract=CAPTURE_CONTRACT,
            original_journal_bytes_preserved=verification['container']==captured,
            replay_changed_captured_bytes=verification['container']!=captured,
            publication='complete file set; command receipt records parent fsync',**LIMITS)
        stage.write_json('MANIFEST.json',manifest);_hook('before_publish');validate_package()
        stage.publish(_hook,validate_package)
        return dict(package=str(stage.destination),manifest=manifest,parent_directory_fsynced=True)


def inventory(root):
    root=absolute(root);rows=[];directories=[]
    def walk(path):
        with Directory(path)as directory:
            names=sorted(os.listdir(directory.fd));directories.append(path.relative_to(root).as_posix())
            for name in names:
                st=os.stat(name,dir_fd=directory.fd,follow_symlinks=False);p=path/name
                if stat.S_ISDIR(st.st_mode):walk(p)
                else:
                    require(stat.S_ISREG(st.st_mode),'inventory symlink or special file refused')
                    with Source(p)as source:
                        row=source.pin();row['name']=p.relative_to(root).as_posix()
                        row['host_identity']=dict(zip(('device','inode','mode','size','mtime_ns','ctime_ns'),source.initial))
                        row['protected_container_magic']=os.pread(source.fd,8,0) in (b'PNSTX03\0',b'PNSCDSK2');source.verify({k:row[k]for k in ('path','bytes','sha256')})
                        rows.append(row)
            directory.validate();require(names==sorted(os.listdir(directory.fd)),'inventory directory changed')
    walk(root)
    return dict(root=str(root),directories=directories,files=rows)


def publish_plan(destination,value,validate,hook):
    with Stage(destination)as stage:
        stage.write_json('PLAN.json',value);os.fsync(stage.fd)
        hook('before_publish');validate();stage.validate_files();stage.parent.validate();stage.validate_name()
        os.link('PLAN.json',stage.destination.name,src_dir_fd=stage.fd,dst_dir_fd=stage.parent.fd,follow_symlinks=False)
        stage.output_exists=True
        try:
            hook('after_publish');os.fsync(stage.parent.fd);stage.parent.validate()
            named=os.stat(stage.destination.name,dir_fd=stage.parent.fd,follow_symlinks=False)
            require(stat.S_ISREG(named.st_mode) and identity(named)==stage.expected['PLAN.json']['identity'],'published plan identity changed')
            validate()
        except Exception as ex:raise PublishedError(stage.destination,ex) from ex
        return dict(plan=str(stage.destination),parent_directory_fsynced=True,actions_executed=[])


def uninstall_plan(root,container,backup_package,destination,uuid,*,programs=(),preserve=(),_hook=lambda event:None):
    uuid=expected_uuid(uuid);root=absolute(root);name=relative(container)
    dest=absolute(destination);require(not dest.is_relative_to(root),'plan must be outside inventory root')
    require(not dest.is_relative_to(absolute(backup_package)),'plan must be outside source backup')
    programs={relative(x)for x in programs};preserve={relative(x)for x in preserve}|{name}
    snapshot=inventory(root);rows={r['name']:r for r in snapshot['files']}
    require(name in rows and programs<=rows.keys(),'container/program not in inventory')
    def kept(n):return n==name or rows[n]['protected_container_magic'] or any(p=='.' or n==p or n.startswith(p+'/')for p in preserve)
    require(all(not kept(n)for n in programs),'program removal conflicts with retained container/user data')
    for p in preserve:require(p in rows or p in snapshot['directories'],'retained path not in inventory')
    with Source(root/name)as installed,package(backup_package,uuid)as(m,source,provenance,validate_package),native_tool()as(executable,proof),tempfile.TemporaryDirectory(prefix='pnst-plan-check-')as temp,Directory(temp)as directory:
        require(m['container']=={k:rows[name][k]for k in ('bytes','sha256')},'backup does not match current container bytes')
        verification=inspect_copy(source.fd,directory.fd,executable,uuid)
        require(verification['native_strict']['sectors']==m['identity']['sectors'],'backup geometry conflict')
        match_verification(verification,m)
        def validate():
            installed.verify({k:rows[name][k]for k in ('path','bytes','sha256')})
            require(dict(zip(('device','inode','mode','size','mtime_ns','ctime_ns'),installed.initial))==rows[name]['host_identity'],'installed container identity changed')
            require(inventory(root)==snapshot,'installation inventory changed')
            validate_package()
        validate();_hook('validated')
        plan=dict(schema='si34-data-preserving-uninstall-plan/1',inventory=snapshot,container=name,
            verified_container_backup=provenance,verification=verification,native_build=proof,
            removal_candidates=[dict(name=n,source=rows[n],role='explicitly-declared-program',action='review-only')for n in sorted(programs)],
            retained_files=[r for n,r in sorted(rows.items())if n not in programs],retained_directories=snapshot['directories'],
            explicit_preserve_paths=sorted(preserve),unknown_files_retained_by_default=True,
            deletion_implemented=False,actions_executed=[],inner_filesystem_contents_inspected=False,**LIMITS)
        return publish_plan(dest,plan,validate,_hook)


def uninstall_cli(arguments):
    """Forward unchanged argv to the single strict, reversible uninstall CLI.

    Replacing this process keeps its exit status and publication diagnostics.
    The target parser owns all operation arguments; legacy plan/1 files are
    never translated into review/2 or treated as authorization here.
    """
    os.execv(sys.executable, [sys.executable, str(ROOT/'tools/si34_uninstall.py'),
                             *arguments])


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'uninstall':
        try:
            return uninstall_cli(sys.argv[2:])
        except OSError as error:
            print(json.dumps(dict(error=str(error), operation_completed=False),
                             sort_keys=True), file=sys.stderr)
            return 1
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    q=sub.add_parser('inspect');q.add_argument('source');q.add_argument('--expected-uuid')
    q=sub.add_parser('check-backup');q.add_argument('source');q.add_argument('--expected-uuid',required=True)
    for cmd in ('backup','restore'):
        q=sub.add_parser(cmd);q.add_argument('source');q.add_argument('destination');q.add_argument('--expected-uuid',required=True)
    q=sub.add_parser('export-samples');q.add_argument('profile');q.add_argument('destination');q.add_argument('--locale',action='append',default=[])
    q=sub.add_parser('import-samples');q.add_argument('package');q.add_argument('destination');q.add_argument('--locale',default='en')
    q=sub.add_parser('check-samples');q.add_argument('package')
    identity=q.add_mutually_exclusive_group(required=True)
    identity.add_argument('--receipt');identity.add_argument('--expected-manifest-sha256')
    q=sub.add_parser('plan-uninstall');q.add_argument('root');q.add_argument('container');q.add_argument('backup');q.add_argument('plan');q.add_argument('--expected-uuid',required=True);q.add_argument('--program',action='append',default=[]);q.add_argument('--preserve',action='append',default=[])
    sub.add_parser('uninstall', help='strict review/prepare/apply/resume/rollback/status; use uninstall --help')
    a=p.parse_args()
    try:
        if a.command=='inspect':result=inspect(a.source,a.expected_uuid)
        elif a.command=='check-backup':result=check_backup(a.source,a.expected_uuid)
        elif a.command=='backup':result=backup(a.source,a.destination,a.expected_uuid)
        elif a.command=='restore':result=restore(a.source,a.destination,a.expected_uuid)
        elif a.command=='export-samples':
            from lean.sample_package import export_samples
            result=export_samples(a.profile,a.destination,locales=a.locale)
        elif a.command=='import-samples':
            from lean.sample_import import import_samples
            result=import_samples(a.package,a.destination,locale=a.locale)
        elif a.command=='check-samples':
            from lean.check_sample_package import check_samples
            result=check_samples(a.package,receipt=a.receipt,expected_manifest_sha256=a.expected_manifest_sha256)
        else:result=uninstall_plan(a.root,a.container,a.backup,a.plan,a.expected_uuid,programs=a.program,preserve=a.preserve)
        print(json.dumps(result,indent=2,sort_keys=True));return 0
    except PublishedError as ex:
        print(json.dumps(dict(error=str(ex),cause=ex.cause,published_path=ex.path,parent_directory_fsynced=False,
                             artifact_retained=True,action='inspect existing artifact; do not overwrite'),sort_keys=True),file=sys.stderr);return 3
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError,json.JSONDecodeError)as ex:
        print(json.dumps(dict(error=str(ex),success=False),sort_keys=True),file=sys.stderr);return 1

if __name__=='__main__':
    # The lazy sample exporter reuses these publication/error classes.
    sys.modules.setdefault('si34_manage',sys.modules[__name__])
    raise SystemExit(main())
