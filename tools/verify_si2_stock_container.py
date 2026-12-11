#!/usr/bin/env python3
"""Execute the bounded ARM container wrapper against synthetic host files.

No native filesystem is simulated by this test: trusted REL ABI callbacks are
test doubles. Separately supplied original-ARM REL evidence is audited and
attributed, never relabelled as this test or as an executed OS3.1 backend.
"""
from pathlib import Path
import argparse
import hashlib
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import zlib

ROOT = Path(__file__).resolve().parents[1]
SECTOR, DATA_OFFSET, SECTORS = 2048, 2048, 512
UUID = bytes.fromhex('a746bed652d447519be845184afc2740')
GENERATION = 7


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def header(uuid=UUID, generation=GENERATION, sectors=SECTORS):
    h = bytearray(64)
    h[:8] = b'PNSCDSK2'
    struct.pack_into('<6I', h, 8, 2, 64, DATA_OFFSET, SECTOR, sectors, generation)
    h[32:48] = uuid
    struct.pack_into('<I', h, 56, zlib.crc32(h))
    return bytes(h)


def initial_sector(lba):
    return hashlib.sha256(b'pnsc-synthetic-sector'+struct.pack('<I', lba)).digest()*64


def audit_reference(directory, output):
    """Recompute completed old evidence invariants; never execute its scripts."""
    directory = directory.resolve(strict=True)
    names = ['README.zh-CN.md', 'create-1m-r2.json', 'reopen-1m.json',
             'reopen-source-pins.json', 'verify_crc_shim.json',
             'stock_rel_container.c', 'stock_rel_container.h',
             'real-cow/baseline-manifest.json', 'real-cow/container-pattern.json']
    dest = output/'reference'
    dest.mkdir()
    pins = []
    for name in names:
        src, dst = directory/name, dest/name
        data = src.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        if sha(src) != digest:
            raise RuntimeError('reference changed while being frozen: '+name)
        pins.append(dict(origin=str(src), copy=name, bytes=len(data), sha256=digest))
    result = dict(source_scope='OS6.4 ARM REL/FFX on post-reinstall OS3.1 NAND COW',
                  original_OS3_1_executed=False, rerun_by_this_test=False,
                  sources=pins)
    # Detailed, schema-aware inspection of prior results is kept separate from
    # own tests. Preserve full records rather than accepting their pass flag.
    create = json.loads((dest/'create-1m-r2.json').read_text())
    reopen = json.loads((dest/'reopen-1m.json').read_text())
    baseline = json.loads((dest/'real-cow/baseline-manifest.json').read_text())
    assert len({x['path'] for x in baseline}) == len(baseline)
    for record in (create,reopen):
        assert record['model_only'] and record['no_MMIO_mapped'] and record['error'] is None
        assert record['raw_sha256'] == '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
        assert record['workload']['manifest_before'] == baseline == record['workload']['manifest_after']
        assert record['workload']['REL_VBF_unmount_remount']
        assert record['format_denials_retained_for_existing_namespace']
        assert record['REL_format_skipped_existing_namespace'] and record['VBF_format_skipped_existing_namespace']
        assert not record['invalid']
        assert all(c['completed'] and c['ABI_preserved'] and c['error'] is None for c in record['calls'])
    pattern = json.loads((dest/'real-cow/container-pattern.json').read_text())
    patches = [(p,bytes.fromhex(data)) for p,data in pattern['patches']]
    expected = hashlib.sha256()
    for offset in range(0,pattern['bytes'],8192):
        chunk = bytearray(min(8192,pattern['bytes']-offset))
        for p,data in patches:
            lo,hi = max(offset,p),min(offset+len(chunk),p+len(data))
            if hi>lo:chunk[lo-offset:hi-offset] = data[lo-p:hi-p]
        expected.update(chunk)
    for record in (create,reopen):
        assert record['workload']['container_sha256'] == expected.hexdigest()
        assert record['workload']['expected_sha256'] == expected.hexdigest()
        assert record['workload']['container_bytes'] == pattern['bytes']
        assert record['workload']['random_write_count'] == len(patches)
    assert reopen['workload']['fresh_process_entry']
    result.update(recomputed_reference_invariants=True,manifest_entries=len(baseline),
        files=sum(not (x['attr']&0x10) for x in baseline),
        directories=sum(bool(x['attr']&0x10) for x in baseline),
        original_file_bytes=sum(x['bytes'] for x in baseline if not(x['attr']&0x10)),
        independently_recomputed_container_sha256=expected.hexdigest(),
        reported_native_calls_checked=len(create['calls'])+len(reopen['calls']),
        create_program_operations=create['transport'].get('0x2',0),
        create_erase_operations=create['transport'].get('0x3',0),
        reopen_mutations=reopen['transport'].get('0x2',0)+reopen['transport'].get('0x3',0))
    result['reference_note'] = 'Pinned inputs only; original3.1 proof is absent.'
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--historical-root', required=True, type=Path)
    ap.add_argument('--output', required=True, type=Path)
    ap.add_argument('--reference-directory', type=Path)
    a = ap.parse_args()
    history = a.historical_root.resolve(strict=True)
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    for name in ['stock_container.c', 'stock_container.h']:
        shutil.copyfile(ROOT/'src/stock_container'/name, out/name)
    shutil.copyfile(ROOT/'src/virtual_disk/pnvb_block.h', out/'pnvb_block.h')
    command = [sys.executable, str(history/'recovery/j3-j4-development/tools/run-native.py'),
               '--work', str(history/'recovery/j4-native-rebuild/work'), '--writable', str(out),
               '--', 'arm-none-eabi-gcc', '-std=c11', '-mcpu=arm926ej-s', '-marm', '-Os',
               '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-unwind-tables',
               '-fno-asynchronous-unwind-tables', '-Wall', '-Wextra', '-Werror', '-nostdlib',
               '-Wl,-Ttext=0x10000000,--entry=pnsc_init', str(out/'stock_container.c'),
               '-o', str(out/'stock_container.elf')]
    build = subprocess.run(command, capture_output=True, text=True, timeout=60)
    (out/'build.log').write_text(build.stdout+build.stderr)
    if build.returncode:
        raise RuntimeError(build.stderr)
    sys.path[:0] = [str(history/'recovery/review-python-deps')]
    import unicorn as un
    import unicorn.arm_const as ar
    from elftools.elf.elffile import ELFFile
    elf_bytes = (out/'stock_container.elf').read_bytes()
    elf = ELFFile(io.BytesIO(elf_bytes))
    symbols = {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    u = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    u.ctl_set_tcg_buffer_size(4*1024*1024)
    for address, size in [(0x10000000,0x10000),(0x10100000,0x10000),(0x11000000,0x2000)]:
        u.mem_map(address,size)
    for segment in elf.iter_segments():
        if segment['p_type']=='PT_LOAD' and segment['p_filesz']:
            u.mem_write(segment['p_vaddr'],segment.data())
    context, api, owner = 0x10100000,0x10103000,0x10103100
    identity, path, binding, stale = 0x10103200,0x10103300,0x10103400,0x10103500
    low, high, buffer = 0x10104000,0x10108000,0x10104000
    stack, stop = 0x1010ff00,0x11001000
    regs=[ar.UC_ARM_REG_R0,ar.UC_ARM_REG_R1,ar.UC_ARM_REG_R2,ar.UC_ARM_REG_R3]
    saved=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(4,12)]
    callback_names=['open','read','write','seek','close','barrier','lease',
                    'rel_unmount','vbf_unmount','lower_sync','vbf_mount','rel_mount']
    callbacks={name:0x11000000+16*i for i,name in enumerate(callback_names)}
    inverse={v:k for k,v in callbacks.items()}
    calls, cases, handles = [], [], {}
    provider={'epoch':41,'active':True,'next_fd':1,'failure':None,'seen':0,
              'after_barrier':None,'rel_order':[],'rel_failure':None}
    stock=out/'synthetic-stock'
    stock.mkdir()
    container=stock/'container.pnsc'
    for name,data in [('document.tns',b'original document\0'*17),
                      ('settings.dat',b'original settings\xff'*13),('sample.tns',b'original sample'*19)]:
        (stock/name).write_bytes(data)
    originals={p.name:sha(p) for p in stock.iterdir()}
    with container.open('xb') as f:
        f.write(header()+bytes(DATA_OFFSET-64))
        for lba in range(SECTORS): f.write(initial_sector(lba))
        f.flush(); os.fsync(f.fileno())
    expected={}

    def cstring(address):
        return bytes(u.mem_read(address,160)).split(b'\0')[0].decode('ascii')

    def write_header(data=header()):
        with container.open('r+b') as f: f.seek(0); f.write(data)

    def close_handles():
        for f in list(handles.values()): f.close()
        handles.clear()

    def hook(uc,pc,size,unused):
        name=inverse[pc]
        r=[uc.reg_read(x) for x in regs]
        record=dict(callback=name,args=r)
        calls.append(record)
        fail=provider['failure']
        inject=False
        if fail and fail[0]==name:
            provider['seen']+=1
            inject=provider['seen']==fail[1]
        result=0
        if name=='lease':
            assert r[0]==owner
            result=0 if provider['active'] and r[1]==provider['epoch'] else -1
        elif name=='open':
            assert r[0]==0 and cstring(r[1]) in ('A:\\container.pnsc','A:\\moved.pnsc')
            assert r[2:]==[2,0x100] # No CREATE/TRUNCATE allowed.
            if inject: result=-1
            else:
                result=provider['next_fd'];provider['next_fd']+=1
                handles[result]=container.open('r+b')
        elif name=='seek':
            if inject: result=-1
            else: result=handles[r[0]].seek(r[1],r[2])
        elif name=='read':
            n=r[2]-1 if inject else r[2]
            data=handles[r[0]].read(n)
            uc.mem_write(r[1],data);result=len(data)
            if provider.get('revoke_after_read'):
                provider['active']=False
        elif name=='write':
            n=r[2]-1 if inject else r[2]
            result=handles[r[0]].write(bytes(uc.mem_read(r[1],n)))
        elif name=='close':
            handles.pop(r[0]).close()
            result=-1 if inject else 0
        elif name=='barrier':
            assert not handles
            if inject: result=-1
            else:
                with container.open('r+b') as f: f.flush();os.fsync(f.fileno())
                action=provider['after_barrier']
                if action: action()
        else:
            # Native owner marks transition before even the first callback;
            # ordinary lease consumers must not enter this partially mounted stack.
            record['owner_phase']=struct.unpack('<I',uc.mem_read(0x10103600+40,4))[0]
            assert record['owner_phase'] == callback_names[7:].index(name)+1
            provider['rel_order'].append(name)
            if provider['rel_failure']==name:
                result=0 if name=='vbf_mount' else -1
            elif name=='vbf_mount': result=0x10103700
        record['return']=result
        uc.reg_write(regs[0],result&0xffffffff)
        uc.reg_write(ar.UC_ARM_REG_PC,uc.reg_read(ar.UC_ARM_REG_LR))

    for address in callbacks.values():
        u.hook_add(un.UC_HOOK_CODE,hook,begin=address,end=address)

    def call(name,*values):
        u.reg_write(ar.UC_ARM_REG_CPSR,0x10)
        u.reg_write(ar.UC_ARM_REG_SP,stack);u.reg_write(ar.UC_ARM_REG_LR,stop)
        for reg,value in zip(saved,range(0xabb00000,0xabb00008)):u.reg_write(reg,value)
        for i,value in enumerate(values):
            if i<4:u.reg_write(regs[i],value&0xffffffff)
            else:u.mem_write(stack+4*(i-4),struct.pack('<I',value&0xffffffff))
        u.emu_start(symbols[name],stop,count=1000000,timeout=3000000)
        assert u.reg_read(ar.UC_ARM_REG_PC)==stop
        assert u.reg_read(ar.UC_ARM_REG_SP)==stack
        assert u.reg_read(ar.UC_ARM_REG_CPSR)&31==16
        assert [u.reg_read(r) for r in saved]==list(range(0xabb00000,0xabb00008))
        v=u.reg_read(regs[0]);return v if v<0x80000000 else v-0x100000000

    def check(label,name,args,expected_result,expect_file_calls=None):
        before=len(calls); result=call(name,*args)
        actual=[x for x in calls[before:] if x['callback']!='lease']
        passed=result==expected_result and (expect_file_calls is None or len(actual)==expect_file_calls)
        rec=dict(case=label,function=name,result=result,expected=expected_result,
                 file_calls=len(actual),ABI_preserved=True,passed=passed)
        cases.append(rec);assert passed,rec
        return result

    context_bytes=call('pnsc_context_bytes')
    assert context_bytes<0x3000 and call('pnsc_binding_bytes')==8

    def initialize(epoch=41, path_bytes=b'A:\\container.pnsc\0', reset=True):
        if reset:
            close_handles();provider.update(epoch=epoch,active=True,failure=None,seen=0,
                after_barrier=None,revoke_after_read=False)
            u.mem_write(context,bytes(context_bytes))
            write_header()
        u.mem_write(api,struct.pack('<7I',*[callbacks[x] for x in callback_names[:7]]))
        u.mem_write(identity,UUID+struct.pack('<II',GENERATION,SECTORS))
        u.mem_write(path,path_bytes)
        assert call('pnsc_init',context,api,owner,path,identity,epoch,low,high)==0
        assert call('pnsc_bind',binding,context,epoch)==0

    initialize()
    with container.open('rb') as f:original_header=f.read(DATA_OFFSET)
    rng=random.Random(0x51c2)
    for i in range(32):
        count=rng.randrange(1,5);lba=rng.randrange(0,SECTORS-count+1)
        data=hashlib.sha256(struct.pack('<II',i,lba)).digest()*(count*SECTOR//32)
        u.mem_write(buffer,data)
        check(f'random write {i}','pnsc_transfer',(binding,2,lba,buffer,count),0,2)
        for j in range(count):expected[lba+j]=data[j*SECTOR:(j+1)*SECTOR]
    check('durable close barrier reopen','pnsc_transfer',(binding,3,0,0,0),0,6)
    with container.open('rb') as f:assert f.read(DATA_OFFSET)==original_header
    digest=hashlib.sha256()
    for lba in range(0,SECTORS,4):
        assert call('pnsc_transfer',binding,1,lba,buffer,4)==0
        data=bytes(u.mem_read(buffer,8192))
        oracle=b''.join(expected.get(i,initial_sector(i)) for i in range(lba,lba+4))
        assert data==oracle
        digest.update(data)
    check('successful shutdown','pnsc_shutdown',(context,41),0,2)
    check('closed binding cannot read','pnsc_transfer',(binding,1,0,buffer,1),-5,0)
    # A new path is resolved under a new lease; no physical extents are retained.
    renamed=stock/'moved.pnsc';container.rename(renamed);container=renamed
    # The owner epoch must be changed explicitly before the new lease is usable.
    close_handles()
    provider.update(epoch=42,active=True)
    u.mem_write(context,bytes(context_bytes))
    initialize(epoch=42,path_bytes=b'A:\\moved.pnsc\0',reset=False)
    u.mem_write(stale,struct.pack('<II',context,41))
    check('old binding epoch stays stale','pnsc_transfer',(stale,4,0,0,0),-5,0)
    check('current epoch remains healthy','pnsc_transfer',(binding,4,0,0,0),0,0)
    check('live reinit rejected without losing fd','pnsc_init',
          (context,api,owner,path,identity,42,low,high),-3,0)
    for label,args in [
        ('zero count',(binding,1,0,buffer,0)),('too many sectors',(binding,2,0,buffer,5)),
        ('cross end',(binding,1,SECTORS-1,buffer,2)),('LBA overflow',(binding,2,0xffffffff,buffer,1)),
        ('below buffer',(binding,1,0,low-1,1)),('buffer crosses end',(binding,1,0,high-1,1)),
        ('unknown operation',(binding,99,0,buffer,1)),('malformed sync',(binding,3,1,0,0)),
        ('write header impossible via negative LBA',(binding,2,0xffffffff,buffer,1))]:
        check(label,'pnsc_transfer',args,-1,0)
    provider['epoch']=43
    check('revoked owner blocks live context','pnsc_transfer',(binding,4,0,0,0),-5,0)
    check('revoked context remains poisoned','pnsc_transfer',(binding,1,0,buffer,1),-3,0)

    # Test semantically wrong headers with a valid CRC so checks are independent.
    changes=[('magic',0,ord('X')),('version',8,3),('header bytes',12,128),
             ('payload offset',16,4096),('sector size',20,512),('capacity',24,SECTORS-1),
             ('generation rollback',28,GENERATION-1),('generation future',28,GENERATION+1),
             ('same-size different UUID',32,0),('unknown flags',48,1),('reserved',52,1),
             ('reserved tail',60,1)]
    close_handles()
    for label,offset,value in changes:
        provider.update(epoch=41,active=True,failure=None,seen=0,after_barrier=None,revoke_after_read=False)
        u.mem_write(context,bytes(context_bytes))
        h=bytearray(header())
        if offset==0:h[0]=value
        else:struct.pack_into('<I',h,offset,value)
        struct.pack_into('<I',h,56,0);struct.pack_into('<I',h,56,zlib.crc32(h))
        write_header(h)
        check('reject '+label,'pnsc_init',(context,api,owner,path,identity,41,low,high),-4,5)
        assert not handles
    u.mem_write(context,bytes(context_bytes));h=bytearray(header());h[56]^=1;write_header(h)
    check('header CRC rejection','pnsc_init',(context,api,owner,path,identity,41,low,high),-4,5)
    # Exact file length is checked before header I/O.
    with container.open('ab') as f:f.write(b'!')
    u.mem_write(context,bytes(context_bytes))
    check('trailing bytes rejected','pnsc_init',(context,api,owner,path,identity,41,low,high),-4,3)
    with container.open('r+b') as f:f.truncate(DATA_OFFSET+SECTORS*SECTOR)

    for fail_name,op in [('read',1),('write',2),('seek',1)]:
        initialize();provider.update(failure=(fail_name,1),seen=0)
        u.mem_write(buffer,b'Q'*SECTOR)
        check('short or failed '+fail_name,'pnsc_transfer',(binding,op,0,buffer,1),-2)
        if op==1:assert bytes(u.mem_read(buffer,SECTOR))==b'Q'*SECTOR
        check(fail_name+' poisons later requests','pnsc_transfer',(binding,4,0,0,0),-3,0)
    for fail_name in ['close','barrier']:
        initialize();provider.update(failure=(fail_name,1),seen=0)
        check(fail_name+' failure on flush','pnsc_transfer',(binding,3,0,0,0),-2)
        check(fail_name+' failure cannot resume','pnsc_transfer',(binding,4,0,0,0),-3,0)
    initialize();provider['revoke_after_read']=True;u.mem_write(buffer,b'R'*SECTOR)
    check('lease revoked during read','pnsc_transfer',(binding,1,0,buffer,1),-5)
    assert bytes(u.mem_read(buffer,SECTOR))==b'R'*SECTOR
    initialize()
    provider['after_barrier']=lambda:write_header(header(uuid=bytes.fromhex('fe'*16)))
    check('identity rechecked after barrier','pnsc_transfer',(binding,3,0,0,0),-4)
    check('replacement volume poisons binding','pnsc_transfer',(binding,4,0,0,0),-3,0)
    close_handles();write_header()

    # Validate the real C unmount/barrier/remount sequencing with ABI doubles.
    rel_owner,slot=0x10103600,0x10103780
    for failed in [None,'rel_unmount','vbf_unmount','lower_sync','vbf_mount','rel_mount']:
        provider['rel_order']=[];provider['rel_failure']=failed
        u.mem_write(slot,struct.pack('<I',0x10103700))
        fields=[callbacks['rel_unmount'],callbacks['rel_mount'],callbacks['vbf_unmount'],
                callbacks['vbf_mount'],callbacks['lower_sync'],0x10103800,slot,0x10103900,77,1,0]
        u.mem_write(rel_owner,struct.pack('<11I',*fields))
        expected_result=0 if failed is None else -2
        check('native barrier '+str(failed),'pnsc_rel_barrier',(rel_owner,),expected_result)
        order=['rel_unmount','vbf_unmount','lower_sync','vbf_mount','rel_mount']
        assert provider['rel_order']==(order if failed is None else order[:order.index(failed)+1])
        assert call('pnsc_rel_lease',rel_owner,77)==(0 if failed is None else -5)
        if failed:check('barrier failure cannot retry '+failed,'pnsc_rel_barrier',(rel_owner,),-1,0)
    # Corrupted/reentrant owner descriptors fail closed before any callback.
    for index,label,value in [(9,'inactive',0),(8,'zero epoch',0),(10,'transition',2),
                              (4,'missing lower sync',0),(6,'missing VBF slot',0)]:
        fields[index]=value
        u.mem_write(rel_owner,struct.pack('<11I',*fields))
        check('invalid owner '+label,'pnsc_rel_barrier',(rel_owner,),-1,0)
        check('invalid owner revoked '+label,'pnsc_rel_lease',(rel_owner,77),-5,0)
        fields[index]=[callbacks['rel_unmount'],callbacks['rel_mount'],callbacks['vbf_unmount'],
                       callbacks['vbf_mount'],callbacks['lower_sync'],0x10103800,slot,0x10103900,77,1,0][index]
    fields[-1]=1;u.mem_write(rel_owner,struct.pack('<11I',*fields))
    check('transition lease unavailable','pnsc_rel_lease',(rel_owner,77),-5,0)

    assert {name:sha(stock/name) for name in originals}==originals
    report=dict(schema='phoe-si2-stock-container-validation/2',pass_=True,model_only=True,
                hardware_ready=False,full_guest_boot=False,original_OS3_1_executed=False,
                original_REL_executed_by_this_run=False,callbacks='synthetic host filesystem test doubles',
                native_ARM_wrapper_executed=True,context_bytes=context_bytes,bounce_bytes=8192,
                heap_allocation_bytes=0,payload_bytes=SECTORS*SECTOR,
                random_stream_writes=32,stream_readback_bytes=SECTORS*SECTOR,
                readback_sha256=digest.hexdigest(),unrelated_synthetic_files_unchanged=True,
                envelope_prefix_not_in_guest_LBA_space=True,cases=cases,callback_trace=calls,
                elf_sha256=hashlib.sha256(elf_bytes).hexdigest(),build_command=command,
                sources={name:sha(out/name) for name in ['stock_container.c','stock_container.h','pnvb_block.h']},
                limits=['Native wrapper executed; original REL not executed in this run',
                        'Provisioning generation is manifest identity, not write transaction generation',
                        'Owner must provide actual exclusive lifetime and physical durability',
                        'Failed writes can persist a prefix; fail-stop does not roll them back',
                        'CRC is integrity checking, not authentication; trusted UUID manifest required'])
    if a.reference_directory:report['reference_review']=audit_reference(a.reference_directory,out)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(pass_=True,cases=len(cases),context_bytes=context_bytes,
                         elf_sha256=report['elf_sha256'])))


if __name__=='__main__':
    main()
