#!/usr/bin/env python3
"""Provision/test format3 through original REL ARM on independent logical media.

The host supplies only lower sectors during native file operations. Preparation
uses top-level original file calls in a separate ARM instance; service tests use
the bounded native resident entry. No physical media or original input writes.
"""
from pathlib import Path
import argparse
import gzip
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import time
import traceback

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'host')]
from phoedisk import VirtualDisk
from verify_si3_resident import ResidentMachine,BUFFER
from build_si3_resident import pin

UUID='a0ec006b9a6d4fdc9ef123ff192b4b23'
SECTORS=15555
OPEN,READ,WRITE,SEEK,CLOSE,UNMOUNT=0x10395630,0x1039577c,0x10395998,0x10395c58,0x10396164,0x10395004
PATH_BUFFER=0x1153b200

def copy_new(source,dest):
    with Path(source).open('rb') as src,Path(dest).open('xb') as dst:
        shutil.copyfileobj(src,dst,65536)

def native_manifest(machine):
    rows=[];private_buffer=machine.symbols['pnr_container']+224
    for path in ['A:\\outside-1.bin','A:\\outside-2.bin']:
        machine.u.mem_write(PATH_BUFFER,path.encode()+b'\0')
        fd=machine.call(OPEN,0,PATH_BUFFER,2,0x100,expected=None)
        assert fd<0x80000000
        size=machine.call(SEEK,fd,0,2,expected=None)
        assert 0<size<1024*1024
        machine.call(SEEK,fd,0,0)
        h=hashlib.sha256()
        for off in range(0,size,8192):
            n=min(8192,size-off);machine.call(READ,fd,private_buffer,n,expected=n)
            h.update(bytes(machine.u.mem_read(private_buffer,n)))
        machine.call(CLOSE,fd)
        rows.append(dict(path=path,bytes=size,sha256=h.hexdigest()))
    return rows

def save_machine(out,name,machine):
    path=out/(name+'.json.gz')
    with gzip.open(path,'wt') as f:json.dump(machine.report(),f,separators=(',',':'))
    return pin(path)

def transaction(machine):
    layout=machine.build['format3_layout']
    base=machine.symbols['pnr_format3']+layout['transaction_offset']
    txid=struct.unpack('<Q',machine.u.mem_read(base+layout['last_txid_offset'],8))[0]
    generation=struct.unpack('<I',machine.u.mem_read(base+layout['generation_offset'],4))[0]
    return dict(last_txid=txid,generation=generation)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('outer','oracle','provision-build','build','output'):
        ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--outer-sha',required=True);ap.add_argument('--oracle-sha',required=True)
    a=ap.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    source=pin(a.outer);oracle_pin=pin(a.oracle)
    assert source['sha256']==a.outer_sha and oracle_pin['sha256']==a.oracle_sha
    build=json.loads(a.build.read_text());provision_build=json.loads(a.provision_build.read_text())
    assert build['container_format']==3 and provision_build.get('container_format',2)==2
    report=dict(schema='si3-format3-original-rel/1',passed=False,hardware=False,
                physical_media=False,source_outer=source,source_oracle=oracle_pin,
                format3_build=pin(a.build),provision_build=pin(a.provision_build),
                verifier_sources=[pin(Path(__file__)),pin(ROOT/'tools/verify_si3_resident.py')],phases={})
    started=time.monotonic();db=oracle=machine=None
    try:
        raw=out/'logical-source.bin';oracle=VirtualDisk(a.oracle,readonly=True,sectors=SECTORS)
        with raw.open('xb') as f:
            for lba in range(0,SECTORS,4):f.write(oracle.read(lba,min(4,SECTORS-lba)))
        container=out/'container-format3.bin'
        completed=subprocess.run([sys.executable,str(ROOT/'tools/si3_container.py'),'create',str(container),str(SECTORS),UUID,str(raw)],capture_output=True,text=True)
        (out/'container-create.log').write_text(completed.stdout+completed.stderr)
        assert completed.returncode==0,completed.stderr
        report['container_source']=pin(container);report['container_create']=json.loads(completed.stdout)
        protocol=struct.unpack('<I',container.open('rb').read(56)[48:52])[0]
        report['format3_protocol_flag']=protocol
        outer=out/'pristine-format3-outer.sqlite';copy_new(a.outer,outer)
        db=VirtualDisk(outer,sectors=32768);machine=ResidentMachine(provision_build,db,profile_access=False,
            call_instruction_limit=200000000,call_timeout_us=40000000)
        machine.request(5);before=native_manifest(machine)
        # This known format2 context belongs only to the provisioning capsule.
        # Replace its file bytes via original ARM writes, then discard capsule.
        fd=struct.unpack('<I',machine.u.mem_read(machine.symbols['pnr_container']+60,4))[0]
        assert fd<0x80000000;machine.call(SEEK,fd,0,0)
        private_buffer=machine.symbols['pnr_container']+224
        with container.open('rb') as f:
            total=0
            while data:=f.read(8192):
                machine.u.mem_write(private_buffer,data);machine.call(WRITE,fd,private_buffer,len(data),expected=len(data))
                total+=len(data)
                if total%(2*1024*1024)==0:print(json.dumps(dict(phase='original_REL_import',bytes=total)),flush=True)
        machine.call(SEEK,fd,0,2,expected=container.stat().st_size)
        machine.call(CLOSE,fd)
        after=native_manifest(machine);assert after==before
        machine.call(UNMOUNT,0);machine.call('pnr_lower_sync',0)
        report['phases']['provision']=dict(machine=save_machine(out,'provision-native',machine),outside=after)
        db.close();db=None;machine=None
        # A fresh native service opens/replays format3, then checks every sector.
        db=VirtualDisk(outer,sectors=32768);machine=ResidentMachine(build,db);machine.request(5)
        initial=transaction(machine);assert initial['last_txid']==report['container_create']['last_txid']
        h=hashlib.sha256()
        for lba in range(0,SECTORS,4):
            count=min(4,SECTORS-lba);data=machine.request(1,lba,count)
            assert data==oracle.read(lba,count),lba;h.update(data)
            if lba%1024==0:print(json.dumps(dict(phase='fresh_original_REL_read',lba=lba)),flush=True)
        assert h.hexdigest()==pin(raw)['sha256'];machine.request(3);machine.request(4)
        observed={k:set(v) for k,v in machine.pages.items()}
        report['phases']['fresh_full_read']=dict(machine=save_machine(out,'fresh-full-read',machine),transaction=initial,logical_sha256=h.hexdigest())
        db.close();db=None;machine=None
        report['pristine_format3_outer']=pin(outer)
        # Destructive block-pattern checks belong to their own child, never the
        # pristine image offered to the full OS or its inner filesystem.
        writer=out/'writer-test-outer.sqlite';copy_new(outer,writer)
        db=VirtualDisk(writer,sectors=32768);machine=ResidentMachine(build,db);machine.request(5)
        before_tx=transaction(machine);payload=bytes((j*37+71)&255 for j in range(8192))
        machine.request(2,15000,4,payload);after_tx=transaction(machine)
        assert after_tx['last_txid']==before_tx['last_txid']+1
        assert machine.request(1,15000,4)==payload
        machine.request(3);machine.request(4)
        for kind,pages in observed.items():machine.pages[kind].update(pages)
        capsule=machine.capsule(out/'capsule')
        report['phases']['writer']=dict(machine=save_machine(out,'writer-native',machine),before=before_tx,after=after_tx)
        db.close();db=None;machine=None
        db=VirtualDisk(writer,sectors=32768);machine=ResidentMachine(build,db,capsule=out/'capsule/capsule.json')
        machine.request(5);assert transaction(machine)==after_tx
        assert machine.request(1,15000,4)==payload;machine.request(4)
        report['phases']['fresh_writer_reopen']=dict(machine=save_machine(out,'fresh-writer-reopen',machine),transaction=transaction(machine))
        db.close();db=None;machine=None
        oracle.close();oracle=None
        assert pin(a.outer)==source and pin(a.oracle)==oracle_pin
        report.update(passed=True,source_inputs_unchanged=True,capsule=pin(out/'capsule/capsule.json'),seconds=time.monotonic()-started,
                      original_file_ops='original3.1 ARM',normal_service_host_file_emulation=False,
                      normal_service_host_heap_or_lock_emulation=False,normal_service_cpu_instances=1,
                      full_os_coexecution=False,descriptor_post_ack_damage_fix_pending=protocol==1)
    except BaseException as error:
        report.update(error=repr(error),traceback=traceback.format_exc(),seconds=time.monotonic()-started)
        if machine:report['failed_machine']=save_machine(out,'failed-native',machine)
    finally:
        if db:db.close()
        if oracle:oracle.close()
        report['source_inputs_unchanged']=pin(a.outer)==source and pin(a.oracle)==oracle_pin
        (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report.get(k) for k in ('passed','error','seconds','pristine_format3_outer','capsule')}),flush=True)
    return 0 if report['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
