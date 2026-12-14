#!/usr/bin/env python3
"""Build separate reversible archive/restore PRGs using ordinary public files.

The current user container's SHA is measured at execution, before any rename,
and fixed in a flushed, closed and reread unique record. No initial-volume hash
is substituted for a current user file. This builder never installs or executes.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import uuid
import zlib

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'host'))
from phoeplatform.storage import pin, require


def array(data): return '{'+','.join(str(value) for value in data)+'}'


def paths(identity,nonce):
    token=hashlib.sha256(bytes.fromhex(identity['uuid'])+struct.pack('<II',identity['sectors'],identity['bytes'])+nonce).hexdigest()[:24]
    directory='/documents/phoe-archive-'+token
    return dict(directory=directory,archive=directory+'/container.pnsc.tns',record=directory+'/record.bin',
                probe_a=directory+'/probe-a',probe_b=directory+'/probe-b',probe_c=directory+'/probe-c')


def expected_header(identity,nonce):
    names=paths(identity,nonce)
    return ('#include <stdint.h>\nstruct pna_expected {uint32_t bytes,sectors;uint8_t uuid[16];};\n'+
        'static const struct pna_expected pna_expected={'+str(identity['bytes'])+'u,'+
        str(identity['sectors'])+'u,'+array(bytes.fromhex(identity['uuid']))+'};\n'+
        'static const uint8_t pna_nonce[16]='+array(nonce)+';\n'+
        ''.join('#define PNA_'+key.upper()+' '+json.dumps(value)+'\n' for key,value in names.items())+
        'static const uint8_t pna_probe_a[]={80,78,65,65,0,1,2,3};\n'+
        'static const uint8_t pna_probe_b[]={80,78,65,66,4,5,6,7};\n')


def parse_record(data):
    require(len(data)==96,'archive record must have exact96-byte length')
    magic,version,file_bytes,sectors=struct.unpack_from('<4I',data)
    checksum,inverse,reserved=struct.unpack_from('<3I',data,84)
    require(magic==0x31414e50 and version==1 and struct.unpack_from('<I',data,64)[0]==1 and
            file_bytes==22528+2048*sectors and int.from_bytes(data[16:32],'little')!=0 and
            checksum==zlib.crc32(data[:84]) and inverse==(checksum^0xffffffff) and reserved==0,
            'invalid or torn archive record')
    return dict(bytes=file_bytes,sectors=sectors,uuid=data[16:32].hex(),sha256=data[32:64].hex(),
                protocol=1,nonce=data[68:84].hex())


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected-uuid',required=True)
    parser.add_argument('--sectors',type=int,choices=(8192,16384,24576,32768,15555),required=True)
    parser.add_argument('--nonce',help='32hex operation identity; omit for a new unique archive transaction')
    parser.add_argument('--compiler',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    uuid_bytes=bytes.fromhex(args.expected_uuid)
    require(len(uuid_bytes)==16 and any(uuid_bytes),'nonzero16-byte expected container UUID required')
    nonce=bytes.fromhex(args.nonce) if args.nonce else uuid.uuid4().bytes
    require(len(nonce)==16 and any(nonce),'nonzero16-byte operation nonce required')
    identity=dict(uuid=uuid_bytes.hex(),sectors=args.sectors,bytes=22528+2048*args.sectors,protocol=1)
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    header=out/'archive_expected.h';header.write_text(expected_header(identity,nonce))
    legacy=ROOT/'legacy/CM24/source';compiler=args.compiler.resolve(strict=True)
    sources=[legacy/'boot/src/start.S',ROOT/'src/installer/ordinary_syscalls.S',ROOT/'src/installer/archive_syscalls.S',
             ROOT/'src/installer/ordinary_archive.c',ROOT/'src/installer/pn_container_archive.c',
             ROOT/'src/stock_container/pnsc_transaction.c',ROOT/'src/boot_hash/pn_sha256_armv5.c',
        legacy/'boot/compressed/vendor/openssl/sha256-armv4.S',
             legacy/'boot/compressed/memory.c']
    dependencies=sources+[Path(__file__),ROOT/'src/installer/pn_container_archive.h',
        ROOT/'src/stock_container/pnsc_transaction.h',legacy/'boot/loader.ld',legacy/'boot/tools/check_pic.py',
        legacy/'boot/compressed/vendor/7zip/Sha256.h',legacy/'boot/compressed/vendor/7zip/7zTypes.h',
        legacy/'boot/compressed/vendor/7zip/Precomp.h',
        legacy/'boot/compressed/vendor/openssl/arm_arch.h',
        legacy/'boot/compressed/vendor/openssl/SOURCE-PROVENANCE.json']
    source_pins=[pin(path) for path in dependencies]
    flags=['-Os','-mcpu=arm926ej-s','-marm','-std=c11','-ffreestanding','-fno-builtin',
        '-fno-stack-protector','-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-fpie','-ffunction-sections','-fdata-sections','-DZ7_SFX','-Wall','-Wextra','-Werror',
        '-I'+str(out),'-I'+str(ROOT/'src/installer'),'-I'+str(ROOT/'src/stock_container'),
        '-I'+str(legacy/'boot/compressed/freestanding'),'-I'+str(legacy/'boot/compressed'),
        '-I'+str(legacy/'boot/compressed/vendor/7zip')]
    commands=[]
    def run(command):
        command=list(map(str,command));commands.append(command)
        result=subprocess.run(command,capture_output=True,text=True,cwd=out)
        with (out/'build.log').open('a') as file:file.write(json.dumps(command)+'\n'+result.stdout+result.stderr)
        require(result.returncode==0,'build failed; see '+str(out/'build.log'))
        return result.stdout
    artifacts={}
    for mode in ('archive','restore'):
        folder=out/mode;folder.mkdir();objects=[]
        for index,source in enumerate(sources):
            obj=folder/(str(index)+'.o')
            extra=['-D__ARM_ARCH__=5','-D__ARM_MAX_ARCH__=5'] if source.name=='sha256-armv4.S' else []
            run([compiler,*flags,*extra,'-DPNA_RESTORE='+str(int(mode=='restore')),'-c',source,'-o',obj]);objects.append(obj)
        elf=folder/(mode+'.elf');binary=folder/(mode+'.bin');tns=out/('si34-'+mode+'.tns')
        run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,--emit-relocs,-T,'+
             str(legacy/'boot/loader.ld'),*objects,'-lgcc','-o',elf])
        audit=folder/'pic-audit.txt';audit.write_text(run([sys.executable,legacy/'boot/tools/check_pic.py',elf]))
        run([compiler.with_name('arm-none-eabi-objcopy'),'-O','binary',elf,binary]);tns.write_bytes(b'PRG\0'+binary.read_bytes())
        artifacts[mode]=dict(artifact=pin(tns),elf=pin(elf),pic_audit=pin(audit))
    require([pin(path) for path in dependencies]==source_pins,'archive source changed during build')
    record=dict(schema='si34-ordinary-container-archive-build/1',identity=identity,nonce=nonce.hex(),
        paths=paths(identity,nonce),sources=source_pins,compiler=pin(compiler),header=pin(header),
        software_sha256='OpenSSL 3.0.13 ARMv4 integer routine with checked streaming ABI; complete file checks retained',
        commands=commands,artifacts=artifacts,hash_source='complete current file measured at runtime before namespace changes',
        previous_backup_preserved='/phoe-os.previous.pnsc.tns',payloads_and_programs_untouched=True,
        actual_guest_execution=False,physical_hardware=False,namespace_power_loss_durability_qualified=False,
        foreign_writer_exclusion_qualified=False,public_SDK_only=True,record_fflush_close_reread_required=True,
        no_overwrite=True,no_unlink=True,no_automatic_replacement=True,
        restore='exact recorded content only; canonical path must be absent; never replace a new install')
    (out/'BUILD.json').write_text(json.dumps(record,indent=2)+'\n')
    print(json.dumps(dict(build=pin(out/'BUILD.json'),paths=record['paths'],artifacts=artifacts),indent=2))


if __name__=='__main__':main()
