#!/usr/bin/env python3
"""Build an independent CX ordinary Launcher, never granting execution status."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
from verify_cx64_original_baseline import pin,require
from stock31_live_abi import derive,header,code_header
from cx64_compressed_payload import inspect,unpack
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'host'))
from phoeplatform.storage import verify_binding


def build(runtime_path,payload_path,cycle_path,parent,cm,cx,compiler,output,source_mapping=None,live_display=False):
    out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False);compiler=Path(compiler).resolve()
    runtime=json.loads(Path(runtime_path).read_text());cycle=json.loads(Path(cycle_path).read_text())
    require(runtime['schema']=='cx64-original-service-modern-runtime/1' and runtime['target']=='cx','explicit CX runtime required')
    require(cycle['schema']=='cx64-ordinary-native-VFS-cycle/1' and cycle['passed'],'actual CX lifecycle required')
    for key in ('model_image','capsule','bound_pages'):require(pin(runtime[key]['path'])==runtime[key],'runtime changed')
    require(runtime['handoff_page']==dict(start=0x11800000,end=0x11801000,final_trampoline=0x11800000,boot_context=0x11800100,
        LCD_context=0x11800520,resident_backing_excluded=True,initially_zero=True),'explicit handoff hole required')
    payload=Path(payload_path).read_bytes();info=inspect(payload)
    require(info['raw_sha256']==runtime['model_image']['sha256'] and len(unpack(payload))==runtime['model_image']['bytes'],'payload/runtime differ')
    relocation=None
    if source_mapping is not None:
        from si34_source_evidence_mapping import SourceEvidenceMapping
        relocation=SourceEvidenceMapping(pin(source_mapping))
    storage=verify_binding(runtime['storage_binding']['path'],source_relocation=relocation);require(storage['manifest']==runtime['storage_binding'] and storage['storage']==runtime['storage_identity'],'storage changed')
    sectors=storage['storage']['sectors'];require(sectors==8192,'CX initial Standard16 only')
    d=derive(cm,cx,parent);selected=out/'cx-live-selected.h';selected.write_text(header(d))
    (out/'expected_stock_code.h').write_text(code_header(d,Path(cx).read_bytes()))
    legacy=ROOT/'legacy/CM24/source';boot=legacy/'boot'
    spec=importlib.util.spec_from_file_location('cx64_retained_launcher',boot/'tools/build_compressed_launcher.py')
    old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
    # Keep the CM source byte-for-byte intact. Exactly one literal in the
    # generated CX translation unit adopts the explicit 16MiB input window.
    loader=(boot/'src/compressed_loader.c').read_text();before='bytes >= 0x700000 || bytes < 146'
    require(loader.count(before)==1,'retained input-bound anchor differs')
    loader=loader.replace(before,'bytes >= PNCP_INPUT_END-PNCP_INPUT_BASE || bytes < 146')
    prelude='#include "pn_cx64_decode.h"\n#include "pn_live_vfs.h"\n#include "pn_launcher_preflight.h"\n#define pn_prepare_direct_i_resources pnl_validate_container\n#define pn_resource_error pn_launcher_error\n#define pn_compressed_enter pnl_live_enter\n#define pn_control_irqs pnl_control_irqs_exact\n'
    if live_display:
        prelude += '#define PN_PREPARE_RESOURCES(p,s,b,i) pnl_validate_container_progress(p,s,b,i,&animation.state)\n'
    generated=out/'cx64_loader.c';generated.write_text(prelude+loader)
    sources=[ROOT/n for n in ('src/cx64_boot/decoder.c','src/cx64_boot/pn_cx64_decode.h','src/cx64_boot/pn_watchdog_reset.h',
        'src/launcher_v2/pn_live_vfs.c','src/launcher_v2/pn_live_vfs.h','src/launcher_v2/pn_live_platform.h',
        'src/launcher_v2/live_enter.c','src/launcher_v2/container_validate.c','src/launcher/pn_launcher_preflight.c',
        'src/launcher/pn_launcher_preflight.h','src/launcher/read_only_syscalls.S',
        'src/stock_container/pnsc_transaction.c','src/stock_container/pnsc_transaction.h',
        'tools/build_cx64_launcher.py','tools/stock31_live_abi.py','tools/cx64_compressed_payload.py')]+old.source_paths()
    display=ROOT/'src/boot_display'
    if live_display:
        sources.extend(display/name for name in (
            'pn_boot_animation.c','pn_boot_animation.h','pn_boot_logo.h','pn_boot_stages.def',
            'pn_decoder_animation.c','pn_decoder_animation.h','pn_boot_display_handoff.h',
            'pn_launcher_animation.c','pn_launcher_animation.h'))
        sources.extend(ROOT/'src/launcher_v2'/name for name in (
            'boot_animation.inc','boot_animation_memory.inc'))
    pins=[pin(p)for p in sorted(set(sources))]
    identity=bytes.fromhex(storage['storage']['uuid'])+struct.pack('<4I',sectors,22528+2048*sectors,1,0)
    def array(name,data):return 'static const unsigned char '+name+'[]={'+','.join(hex(x)for x in data)+'};\n'
    (out/'expected_image.h').write_text('#include <stdint.h>\n#define PN_GUEST_CAS 1u\n#define PN_EXPECTED_MODEL 1u\n#define PN_RESOURCE_BYTES '+str(22528+2048*sectors)+'u\n'+array('pn_expected_header',payload[:128])+array('pn_resource_sha',identity))
    tag=struct.unpack('<2I',hashlib.sha256(json.dumps(dict(sources=pins,payload=pin(payload_path),identity=identity.hex()),sort_keys=True).encode()).digest()[:8])
    (out/'pn_stage_build.h').write_text('#define PN_STAGE_RECORD_ADDRESS 0x90030f00\n#define PN_STAGE_BUILD_TAG0 0x%08x\n#define PN_STAGE_BUILD_TAG1 0x%08x\n'%tag)
    includes=[ROOT/'src/cx64_boot',boot/'include',boot/'compressed',boot/'compressed/freestanding',boot/'compressed/vendor/7zip',
        legacy/'runtime',ROOT/'src/launcher',ROOT/'src/launcher_v2',ROOT/'src/stock_container',out]
    flags=['-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-jump-tables',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fno-lto','-ffunction-sections','-fdata-sections','-fstack-usage',
        '-DZ7_SFX','-DPN_STAGE_ENABLED','-DPN_LAUNCH_NATIVE','-DPNL_CONTAINER_SECTORS=8192u','-Wall','-Wextra','-Werror',*['-I'+str(x)for x in includes]]
    if live_display:
        flags.extend(('-DPN_CX64_LCD','-DPN_LAUNCH_ANIMATION','-I'+str(display)))
    commands=[]
    def run(command):
        command=list(map(str,command));commands.append(command);r=subprocess.run(command,cwd=out,text=True,capture_output=True,timeout=60)
        with(out/'build.log').open('a')as f:f.write(json.dumps(command)+'\n'+r.stdout+r.stderr)
        require(r.returncode==0,'CX Launcher build failed; see build.log');return r.stdout
    def compile_one(source,kind,pie=False):
        directory=out/'objects'/kind;directory.mkdir(parents=True,exist_ok=True);obj=directory/(source.name+'.o')
        extra=['-std=c11','-include',str(ROOT/'src/cx64_boot/pn_cx64_decode.h'),'-include',str(selected)]if source.suffix=='.c'else[]
        if live_display and kind in ('sram','decoder'):
            extra.append('-DPN_DECODE_ANIMATION')
        run([compiler,*flags,*extra,'-fpie'if pie else'-fno-pie','-c',source,'-o',obj]);return obj
    decoder=[ROOT/'src/cx64_boot/decoder.c']+[boot/'compressed'/p for p in ('crc32.c','memory.c','vendor/7zip/LzmaDec.c','vendor/7zip/Sha256.c')]+[boot/'src/stage_record.c']
    decoder_objects=[compile_one(p,'decoder')for p in decoder]
    sram_objects=[compile_one(boot/'src'/p,'sram')for p in ('compressed_sram.S','compressed_sram.c','runtime_binding.c')]
    if live_display:
        sram_objects.extend(compile_one(display/name,'sram') for name in (
            'pn_decoder_animation.c','pn_boot_animation.c'))
    linker=out/'compressed-sram.generated.ld';run([compiler,'-E','-P','-x','c','-I'+str(boot/'include'),boot/'compressed_launch.ld','-o',linker])
    elf=out/'compressed-sram.elf';binary=out/'compressed-sram.bin'
    run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,-T,'+str(linker),*sram_objects,*decoder_objects,'-lgcc','-o',elf])
    run([compiler.with_name('arm-none-eabi-objcopy'),'-O','binary',elf,binary]);sram=old.inspect_sram(elf,binary.read_bytes(),old.read_layout())
    (out/'sram_blob.S').write_text('.section .rodata.pn_sram_blob,"a",%progbits\n.balign 8\n.global pn_sram_blob\n.hidden pn_sram_blob\npn_sram_blob:\n.incbin "compressed-sram.bin"\n.global pn_sram_blob_end\n.hidden pn_sram_blob_end\npn_sram_blob_end:\n.section .note.GNU-stack,"",%progbits\n')
    launch=[boot/'src'/p for p in ('start.S','compressed_enter.S','validate.c','quiesce.c','stage_record.c','sram_prepare.c','runtime_binding.c','platform_identity.c')]
    launch += [generated,ROOT/'src/launcher/pn_launcher_preflight.c',ROOT/'src/launcher/read_only_syscalls.S']
    launch += [ROOT/'src/launcher_v2'/p for p in ('pn_live_vfs.c','live_enter.c','container_validate.c')]
    launch += [ROOT/'src/stock_container/pnsc_transaction.c']+[boot/'compressed'/p for p in ('crc32.c','memory.c','vendor/7zip/Sha256.c')]+[out/'sram_blob.S']
    if live_display:
        launch.extend(display/name for name in ('pn_launcher_animation.c','pn_boot_animation.c'))
    objects=[compile_one(p,'launcher',True)for p in launch]
    elf=out/'launcher.elf';binary=out/'launcher.bin';tns=out/'cx-readonly.tns'
    run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,--emit-relocs,-T,'+str(boot/'loader.ld'),*objects,'-lgcc','-o',elf])
    (out/'pic-audit.txt').write_text(run([sys.executable,boot/'tools/check_pic.py',elf]))
    run([compiler.with_name('arm-none-eabi-objcopy'),'-O','binary',elf,binary]);tns.write_bytes(b'PRG\0'+binary.read_bytes())
    require(tns.stat().st_size<65536,'bounded ordinary Launcher size')
    for row in pins:require(pin(row['path'])==row,'source changed during build')
    captured=out/'source';captured.mkdir()
    for row in pins:
        p=Path(row['path']);dst=captured/p.relative_to(ROOT);dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(p.read_bytes())
    result=dict(schema='cx64-ordinary-runtime-Launcher-build/1',runtime=pin(runtime_path),payload=pin(payload_path),payload_layout=info,
        storage_binding=storage['manifest'],storage_identity=storage['storage'],actual_CX_VFS_cycle=pin(cycle_path),live_abi=d,
        sources=pins,compiler=pin(compiler),commands=commands,artifact=pin(tns),elf=pin(elf),SRAM=sram,
        live_display=live_display,
        generated_CX_loader=pin(generated),input_bound_replacement=dict(before=before,after='bytes >= PNCP_INPUT_END-PNCP_INPUT_BASE || bytes < 146'),
        original_CM_sources_unchanged=True,stage_build_tag_words=list(tag),reset_failure_policy='fail-stop with masked interrupts; CX hardware reset unqualified',
        ordinary_Launcher_executed=False,OS64_runtime_qualified=False,physical_execution=False)
    if relocation is not None:
        relocation.finish();result['source_mapping']=pin(source_mapping)
    (out/'BUILD.json').write_text(json.dumps(result,indent=2)+'\n');return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('runtime','payload','cycle','parent','cm','cx','compiler','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--source-mapping',type=Path,help='exact source-only historical proof mapping; never maps artifacts')
    p.add_argument('--live-display',action='store_true',help='carry the powered original LCD through CX decode')
    a=p.parse_args();r=build(a.runtime,a.payload,a.cycle,a.parent,a.cm,a.cx,a.compiler,a.output,a.source_mapping,a.live_display);print(json.dumps(r['artifact']))
