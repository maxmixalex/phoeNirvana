#!/usr/bin/env python3
"""Build a small ordinary-PRG candidate whose stock handoff always refuses.

The complete compressed payload is counted and decoded in bounded memory but
is not written. This emits no installer and grants no physical-launch status.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

from si34_launcher_manifest import (ROOT, check, read_json, pinned,
    normalized_identity, verify_runtime, verify_source_admission, file_pin)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--audit',type=Path,required=True)
    ap.add_argument('--compiler',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args();audit=read_json(a.audit)
    check(audit['schema']=='si34-launcher-offline-manifest/1' and
          audit['physical_launch_allowed'] is False and audit['launcher_package_ready'] is False,
          'requires an explicitly unqualified offline audit')
    platform=verify_source_admission(audit)
    runtime_path=pinned(audit['runtime'],1024*1024);runtime=read_json(runtime_path)
    check(runtime['stock_raw']==platform['input_files']['cm24_raw'] and
          runtime['captured_raw']==platform['input_files']['cm24_captured_raw'],
          'runtime source tuple differs from admitted source bytes')
    image_path=pinned(audit['initial_image'],24*1024*1024)
    capsule_path=pinned(runtime['bound_capsule'],1024*1024);capsule=read_json(capsule_path)
    check(capsule['source_sha256']==platform['input_files']['stock31_raw']['sha256'],
          'resident source identity differs from admitted original3.1 bytes')
    blob_path=pinned(runtime['bound_capsule_image'],2*1024*1024)
    integrity=verify_runtime(runtime,capsule,image_path.read_bytes(),blob_path.read_bytes())
    expected=normalized_identity(image_path,True)
    check(expected['sha256']==audit['proposed_zero_binding_image']['sha256'] and
          expected['compression_count_only']['fits'],'zero-binding source or input capacity differs')
    check(file_pin(image_path)==audit['initial_image'],'image changed during stream verification')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    legacy=ROOT/'legacy/CM24/source'
    spec=importlib.util.spec_from_file_location('si34_old_launcher_builder',legacy/'boot/tools/build_compressed_launcher.py')
    old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
    layout=old.read_layout()
    source_paths=old.source_paths()+[ROOT/p for p in (
        'src/launcher/resident_loader.c','src/launcher/pn_launcher_preflight.c',
        'src/launcher/pn_launcher_preflight.h','src/launcher/read_only_syscalls.S',
        'src/stock_container/pnsc_transaction.c','src/stock_container/pnsc_transaction.h',
        'tools/si34_launcher_manifest.py','tools/build_si34_launcher_preflight.py')]
    sources={str(p):file_pin(p)for p in sorted(set(source_paths))}
    compiler=a.compiler.resolve(strict=True)
    objcopy=compiler.with_name('arm-none-eabi-objcopy')
    check(objcopy.is_file(),'matching compiler objcopy wrapper is absent')
    commands=[]

    def run(command):
        command=list(map(str,command));commands.append(command)
        r=subprocess.run(command,cwd=out,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        with (out/'build.log').open('a')as f:f.write(json.dumps(command)+'\n'+r.stdout+'\n')
        (out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
        check(r.returncode==0,'build command failed; see '+str(out/'build.log'))
        return r.stdout

    def array(name,data):
        return 'static const unsigned char '+name+'['+str(len(data))+']={'+','.join(hex(x)for x in data)+'};\n'

    header=bytes.fromhex(expected['compression_count_only']['paired_header_hex'])
    identity=bytes.fromhex(integrity['storage_uuid'])+struct.pack('<4I',15555,31879168,1,0)
    (out/'expected_image.h').write_text(
        '/* Paired hypothetical PNCZ header; payload not emitted. The legacy\n'
        ' * resource argument now carries UUID/capacity/protocol, never a SHA. */\n'
        '#ifndef PN_EXPECTED_IMAGE_H\n#define PN_EXPECTED_IMAGE_H\n'
        '#include <stdint.h>\n#define PN_GUEST_CAS 1u\n#define PN_EXPECTED_MODEL 2u\n'
        '#define PN_RESOURCE_BYTES 31879168u\n'+array('pn_expected_header',header)+
        array('pn_resource_sha',identity)+'#endif\n')
    build_id=hashlib.sha256(json.dumps(dict(sources=sources,header=header.hex(),identity=identity.hex()),sort_keys=True).encode()).digest()
    tag=struct.unpack('<2I',build_id[:8])
    (out/'pn_stage_build.h').write_text(
        '#ifndef PN_STAGE_BUILD_H\n#define PN_STAGE_BUILD_H\n'
        '#define PN_STAGE_RECORD_ADDRESS 0x90030f00\n'
        f'#define PN_STAGE_BUILD_TAG0 0x{tag[0]:08x}\n#define PN_STAGE_BUILD_TAG1 0x{tag[1]:08x}\n#endif\n')
    includes=[legacy/'boot/include',legacy/'boot/compressed',legacy/'boot/compressed/freestanding',
        legacy/'boot/compressed/vendor/7zip',legacy/'runtime',ROOT/'src/launcher',ROOT/'src/stock_container',out]
    flags=['-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin','-fno-stack-protector',
        '-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fno-lto',
        '-ffunction-sections','-fdata-sections','-fstack-usage','-DZ7_SFX','-DPN_STAGE_ENABLED',
        '-DPN_LAUNCH_NATIVE','-Wall','-Wextra','-Werror',*['-I'+str(p)for p in includes]]

    def compile_one(source,kind,pie=False):
        directory=out/'objects'/kind;directory.mkdir(parents=True,exist_ok=True)
        obj=directory/(source.name+'.o')
        run([compiler,*flags,'-fpie'if pie else'-fno-pie',*(['-std=c11']if source.suffix=='.c'else[]),
             '-c',source,'-o',obj]);return obj

    decoder=[legacy/'boot/compressed'/p for p in ('pn_compressed.c','crc32.c','memory.c',
        'vendor/7zip/LzmaDec.c','vendor/7zip/Sha256.c')]+[legacy/'boot/src/stage_record.c']
    decoder_objects=[compile_one(p,'decoder')for p in decoder]
    sram_objects=[compile_one(legacy/'boot/src'/p,'sram')for p in
                  ('compressed_sram.S','compressed_sram.c','runtime_binding.c')]
    linker=out/'compressed-sram.generated.ld'
    run([compiler,'-E','-P','-x','c','-I'+str(legacy/'boot/include'),legacy/'boot/compressed_launch.ld','-o',linker])
    sram_elf=out/'compressed-sram.elf';sram_bin=out/'compressed-sram.bin'
    run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,-T,'+str(linker)+',-Map,'+str(out/'compressed-sram.map'),
         *sram_objects,*decoder_objects,'-lgcc','-o',sram_elf])
    run([objcopy,'-O','binary',sram_elf,sram_bin])
    sram=old.inspect_sram(sram_elf,sram_bin.read_bytes(),layout)
    (out/'sram_blob.S').write_text('.section .rodata.pn_sram_blob,"a",%progbits\n.balign 8\n'
        '.global pn_sram_blob\n.hidden pn_sram_blob\npn_sram_blob:\n.incbin "compressed-sram.bin"\n'
        '.global pn_sram_blob_end\n.hidden pn_sram_blob_end\npn_sram_blob_end:\n'
        '.section .note.GNU-stack,"",%progbits\n')
    launch=[legacy/'boot/src'/p for p in ('start.S','compressed_enter.S','validate.c','quiesce.c',
        'stage_record.c','sram_prepare.c','runtime_binding.c','platform_identity.c')]
    launch += [ROOT/'src/launcher'/p for p in ('resident_loader.c','pn_launcher_preflight.c','read_only_syscalls.S')]
    launch += [ROOT/'src/stock_container/pnsc_transaction.c',legacy/'boot/compressed/crc32.c',
        legacy/'boot/compressed/memory.c',legacy/'boot/compressed/vendor/7zip/Sha256.c',out/'sram_blob.S']
    objects=[compile_one(p,'launcher',True)for p in launch]
    elf=out/'launcher.elf';binary=out/'launcher.bin'
    run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,--emit-relocs,-T,'+
        str(legacy/'boot/loader.ld')+',-Map,'+str(out/'launcher.map'),*objects,'-lgcc','-o',elf])
    (out/'pic-audit.txt').write_text(run([sys.executable,legacy/'boot/tools/check_pic.py',elf]))
    run([objcopy,'-O','binary',elf,binary])
    tns=out/'launcher-preflight-blocked.tns';tns.write_bytes(b'PRG\0'+binary.read_bytes())
    check(all(file_pin(p)==record for p,record in sources.items()),'source changed during build')
    report=dict(schema='si34-ordinary-launcher-preflight-build/1',audit=file_pin(a.audit),
        runtime=file_pin(runtime_path),sources=sources,compiler=file_pin(compiler),
        compiler_version=run([compiler,'--version']).splitlines()[0],sram=sram,
        expected_payload=expected,identity_hex=identity.hex(),stage_build_tag_words=list(tag),
        payload_file_created=False,resource_preparation_linked=False,installer_created=False,
        stock_handoff_qualified=False,successful_transition_possible=False,
        refusal='PNSC read/identity/length/close may succeed; native live-stock ownership remains unqualified and refuses',
        normal_PRG_execution_tested=False,physical_launch_allowed=False,
        artifacts=[file_pin(p)for p in (elf,binary,tns,sram_elf,sram_bin,out/'expected_image.h',out/'pn_stage_build.h',out/'pic-audit.txt')])
    (out/'BUILD.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(build=str(out/'BUILD.json'),TNS=file_pin(tns),SRAM=sram,
        successful_transition_possible=False,physical_launch_allowed=False)))


if __name__=='__main__':
    main()
