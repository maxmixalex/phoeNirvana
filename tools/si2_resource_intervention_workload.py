"""Create-only resource intervention; runs inside the frozen original ARM fixture."""
from pathlib import Path
import contextlib
import gzip
import hashlib
import json
import struct
import zipfile

SEED_SHA='0c0f70748af6d8f92c73033093231601301f46a1fed5588e71c070315de5787c'
PNRS_SHA='d8d75feb8accbed263af3450f423205c267b300aef67387e4b18fb26755f64b8'
TARGETS={
 'A:\\phoe-os.tcc2':{'bytes':14544630,'sha256':'7a7fea033432820d204d0daeec73fdbf64dfaed9e1d56bf55d47381e0d0d39a0','source':'PNRS payload after1024'},
 'A:\\phoe-embed.zip':{'bytes':1728059,'sha256':'1a2749d4e6fa9467ea5f5ee6927a8dc31575bea766e2e7ddd955a31b6b04c00f','source':'PNRS ZIP member embedresources.zip'},
}
CHUNK=8192

class TraceSink:
    """Bounded host trace buffer, with original trace_start/end counter ABI."""
    def __init__(self,path):
        self.file=gzip.open(path,'xt');self.count=0
    def append(self,event):
        if self.count>=1000000:raise RuntimeError('transport trace event bound exhausted')
        self.file.write(json.dumps(event)+'\n');self.count+=1
    def __len__(self):return self.count
    def close(self):self.file.close()

@contextlib.contextmanager
def target_stream(pnrs,path):
    if path=='A:\\phoe-os.tcc2':
        with Path(pnrs).open('rb') as f:
            f.seek(1024);yield f
    elif path=='A:\\phoe-embed.zip':
        with zipfile.ZipFile(pnrs) as package:
            with package.open('embedresources.zip') as f:yield f
    else:raise ValueError('non-resource path')

def validate_existing(before,*,require_all=False):
    """Decide all destinations before first write; exact existing files skipped."""
    # Be conservative about case-insensitive native lookup. A differently
    # cased spelling must never turn an existing target into an allowed create.
    key=lambda path:path.replace('/','\\').casefold()
    by_path={key(x['path']):x for x in before}
    if len(by_path)!=len(before):raise RuntimeError('duplicate native paths')
    missing=[]
    for path,want in TARGETS.items():
        got=by_path.get(key(path))
        if got is None:
            if require_all:raise RuntimeError('missing resource '+path)
            missing.append(path)
        elif got['attr']&0x10 or got['bytes']!=want['bytes'] or got.get('sha256')!=want['sha256']:
            raise RuntimeError('existing resource is not exact expected content; overwrite forbidden: '+path)
    return missing

def execute_workload(env):
    from unicorn import UC_HOOK_CODE
    from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2
    u,call,state,db,cli=[env[k] for k in ('u','call','state','db','cli')]
    create=cli.intervention_mode=='create'
    outdir=Path(cli.intervention_output)
    name,out,info=0x30007a00,0x3000a000,0x30007600
    input_buffer=0x30008000
    result={'mode':cli.intervention_mode,'allowed_target_paths':list(TARGETS),'created':[],
            'skipped_existing_exact':[],'model_only':True,'executed_component_version':'OS6.4',
            'media_origin':'post-reinstall OS3.1 immutable backup','format_allowed':False,
            'file_deletion_or_rename_requested':False,'all_other_files_immutable':False}
    state['resource_intervention']=result
    active_writes={}
    allowed_create=None
    def guard(uc,pc,size,unused):
        try:
            if pc==0x104cb0f4:
                flags=uc.reg_read(UC_ARM_REG_R2)
                ptr=uc.reg_read(UC_ARM_REG_R1)
                path=bytes(uc.mem_read(ptr,512)).split(b'\0')[0].decode('utf-8')
                if flags!=0 and not(create and flags==0x102 and path==allowed_create):
                    raise RuntimeError('native write/create open outside declared new target')
            elif pc==0x104cb45c:
                fd=uc.reg_read(UC_ARM_REG_R0);count=uc.reg_read(UC_ARM_REG_R2)
                if fd not in active_writes or not 0<count<=CHUNK:
                    raise RuntimeError('native write outside target fd/chunk bound')
            else:raise RuntimeError('format entry forbidden')
        except BaseException as exc:
            state['error']=repr(exc);result['guard_failure']=dict(pc=hex(pc),error=repr(exc));uc.emu_stop()
    for pc in [0x104cb0f4,0x104cb45c,0x104cad58,0x104bb550,0x104c6a14,0x104bdcf0]:
        u.hook_add(UC_HOOK_CODE,guard,begin=pc,end=pc)
    def c(addr,*args,expected=None):
        rec=call(addr,*args)
        if not rec['completed'] or not rec['ABI_preserved'] or rec['error']:
            raise RuntimeError('native call failed: '+str(rec))
        value=rec['return']
        if expected is not None and value!=(expected&0xffffffff):
            raise RuntimeError('native return mismatch: '+str(rec))
        return value
    def path(value):
        data=value.encode('utf-8')+b'\0'
        if len(data)>512:raise RuntimeError('native path bound')
        u.mem_write(name,data);return name
    def audit(hash_files=True):
        entries=[];queue=['A:\\']
        while queue:
            directory=queue.pop(0);u.mem_write(info,bytes(0x140))
            status=c(0x104cc4e0,info,path(directory+'*'))
            if status==0:
                while True:
                    raw=bytes(u.mem_read(info,0x140));base=raw[13:269].split(b'\0')[0].decode('utf-8')
                    if not base or any(x in base for x in '\\/\x00'):raise RuntimeError('invalid dirent')
                    if base not in ('.','..'):
                        entry=dict(path=directory+base,attr=raw[0x10d],bytes=struct.unpack_from('<I',raw,0x120)[0])
                        entries.append(entry)
                        if entry['attr']&0x10:queue.append(entry['path']+'\\')
                        if len(entries)>10000:raise RuntimeError('namespace bound')
                    status=c(0x104cc74c,info)
                    if status:break
                c(0x104cc8f8,info,expected=0)
            if status!=0xfffff430:raise RuntimeError('unexpected directory terminator '+hex(status))
        if not hash_files:return sorted(entries,key=lambda x:x['path'])
        for entry in entries:
            if entry['attr']&0x10:continue
            fd=c(0x104cb0f4,0,path(entry['path']),0,0x100)
            if fd>=0x80000000:raise RuntimeError('read open failed '+entry['path'])
            h=hashlib.sha256();count=0
            if entry['bytes']>128*1024*1024:raise RuntimeError('audit file bound')
            while count<entry['bytes']:
                n=min(CHUNK,entry['bytes']-count);c(0x104cb240,fd,out,n,expected=n)
                h.update(bytes(u.mem_read(out,n)));count+=n
            c(0x104cb240,fd,out,1,expected=0);c(0x104cbc28,fd,expected=0)
            entry['sha256']=h.hexdigest()
        return sorted(entries,key=lambda x:x['path'])
    def save(name,value):
        with (outdir/name).open('x') as f:json.dump(value,f,indent=2);f.write('\n')
    if create:
        # The seed is fixed byte-for-byte and this COW is new. Reuse the prior
        # independently audited native hashes; still enumerate this instance.
        before=json.loads(Path(cli.baseline_manifest).read_text())
        observed=audit(hash_files=False)
        expected=[{k:v for k,v in x.items() if k!='sha256'}for x in before]
        if observed!=expected:raise RuntimeError('native pre-inventory differs from exact-seed oracle')
        save('inventory-before-native.json',observed)
        result['before_hash_source']='frozen original6.4 native full manifest on exact0c0f seed; metadata re-enumerated now'
    else:
        before=audit()
        result['before_hash_source']='all files read in this fresh ARM process'
    save('manifest-before.json',before)
    if create:
        missing=validate_existing(before)
        result['skipped_existing_exact']=[p for p in TARGETS if p not in missing]
        # No mutations are allowed before both path identities are decided.
        cli.mutation_authorized=True
        for target in missing:
            allowed_create=target
            fd=c(0x104cb0f4,0,path(target),0x102,0x100)
            if fd>=0x80000000:raise RuntimeError('create failed '+target)
            active_writes[fd]=target;allowed_create=None
            # It was absent in a private namespace with one serialized owner.
            h=hashlib.sha256();written=0
            with target_stream(cli.pnrs,target) as f:
                while written<TARGETS[target]['bytes']:
                    data=f.read(min(CHUNK,TARGETS[target]['bytes']-written))
                    if not data:raise RuntimeError('short pinned resource stream')
                    u.mem_write(input_buffer,data);c(0x104cb45c,fd,input_buffer,len(data),expected=len(data))
                    h.update(data);written+=len(data)
                    if written%(1024*1024)==0:print(json.dumps({'resource':target,'written':written}),flush=True)
                if f.read(1):raise RuntimeError('resource stream has trailing bytes')
            if h.hexdigest()!=TARGETS[target]['sha256']:raise RuntimeError('source changed during resource write')
            c(0x104cbb24,fd,expected=0);c(0x104cbc28,fd,expected=0);del active_writes[fd]
            result['created'].append(dict(path=target,bytes=written,sha256=h.hexdigest()))
        # Discard all native file/VBF caches before measuring final namespace.
        c(0x104caac8,0,expected=0);c(0x104ad890,env['vh'],expected=0);c('pnva_sync',0x30002000,expected=0)
        vh=c(0x104ad434,env['fml']['return'])
        if not 0<vh<0x80000000:raise RuntimeError('VBF remount failed')
        env['put'](env['diskobj']+0xc,vh);c(0x104caa24,0,0,expected=0)
        after=audit();save('manifest-after.json',after);validate_existing(after,require_all=True)
        old=[x for x in before if x['path']not in TARGETS]
        new=[x for x in after if x['path']not in TARGETS]
        if old!=new:raise RuntimeError('non-resource logical namespace changed')
        result['all_other_files_immutable']=True
        result['REL_VBF_unmount_remount']=True
    else:
        validate_existing(before,require_all=True)
        original=json.loads((Path(cli.intervention_work)/'create/manifest-before.json').read_text())
        if [x for x in original if x['path']not in TARGETS]!=[x for x in before if x['path']not in TARGETS]:
            raise RuntimeError('fresh-instance non-resource namespace mismatch')
        result['all_other_files_immutable']=True;result['fresh_ARM_resource_reopen_verified']=True;vh=env['vh']
    c(0x104caac8,0,expected=0);c(0x104ad890,vh,expected=0);c('pnva_sync',0x30002000,expected=0)
    cli.mutation_authorized=False
    result['nonresource_files']=sum(not(x['attr']&0x10)for x in before if x['path']not in TARGETS)
    result['nonresource_file_bytes']=sum(x['bytes']for x in before if x['path']not in TARGETS and not(x['attr']&0x10))
    result['pass']=True
