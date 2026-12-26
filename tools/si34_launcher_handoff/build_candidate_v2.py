#!/usr/bin/env python3
"""Build a separate experimental ordinary-PRG live-VFS handoff candidate.

The exact offline physical tuple, existing paired PNCZ and actual ordinary r2
proof are rechecked. No installer, ready flag or hardware release is emitted.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import (ROOT, check, read_json, pinned,
    normalized_identity, verify_runtime, verify_source_admission, file_pin, verify_payload)
from collect_static_closure import RANGES
from read_stock_vfs import RAW_SHA,BASE
from phoeplatform.storage import LEGACY_TUPLE,STANDARD_TUPLE,CM_POWER_TUPLES,CM_NEST_TUPLES,CM_BROWSER_TUPLE,runtime_binding


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--audit',type=Path,required=True)
    ap.add_argument('--compiler',type=Path,required=True)
    ap.add_argument('--payload',type=Path,required=True)
    ap.add_argument('--ordinary-proof',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--capacity-family',type=Path,
                    help='verified four-capacity family using this exact common runtime/payload')
    ap.add_argument('--capacity-binding',type=Path,
                    help='one exact member container identity; requires --capacity-family')
    ap.add_argument('--nest',action='store_true',help='matched fixed Nest runtime, native root capture and private preguest authority')
    ap.add_argument('--source-mapping',type=Path,
                    help='explicit historical capacity/seed source map; does not replace audit admission')
    a=ap.parse_args();audit=read_json(a.audit)
    check(bool(a.capacity_family)==bool(a.capacity_binding),'capacity family and member must be paired')
    check(not a.source_mapping or a.capacity_family,'source mapping requires capacity family/member')
    source_mapping=None
    if a.source_mapping:
        from si34_source_evidence_mapping import SourceEvidenceMapping
        source_mapping=SourceEvidenceMapping(file_pin(a.source_mapping))
    check(audit['schema']=='si34-launcher-offline-manifest/2' and
          audit['physical_launch_allowed'] is False and audit['launcher_package_ready'] is False,
          'requires an explicitly unqualified offline audit')
    platform=verify_source_admission(audit)
    check(platform['qualified_tuple_id'] in (LEGACY_TUPLE,STANDARD_TUPLE,*CM_POWER_TUPLES,*CM_NEST_TUPLES) and
        platform['storage_backend']=='original-physical' and platform['model_execution_authorized'] is False,
        'requires exact offline physical1792 tuple; no inferred execution grant')
    proof=read_json(a.ordinary_proof)
    check(proof['schema']=='si34-ordinary-PRG-original-stock-preflight-result/1' and
        proof['ordinary_PRG_dispatch_observed'] is True and proof['PNSC_preflight_completed'] is True and
        proof['normal_return_to_original_Documents'] is True and proof['ordinary_USB_GET_after_return_exact'] is True,
        'actual ordinary r2 proof is required, not upload-only evidence')
    for role in ('dialog_frame','returned_frame'):pinned(proof[role],1024*1024)
    runtime_path=pinned(audit['runtime'],1024*1024);runtime=read_json(runtime_path)
    display_modules=[m for m in runtime.get('native_modules',[]) if m.get('id')=='native-boot-display-cm24-v1']
    check(len(display_modules)<=1,'duplicate native boot-display owner')
    decoder_display=bool(display_modules)
    boot_font=None
    if decoder_display:
        display=read_json(pinned(display_modules[0]['manifest'],1<<20))
        check(display.get('ABI')==2 and
              display.get('animation_clock_handoff')=='last-frame-tick16-and-phase16',
              'decoder and native display must share the animation-clock handoff ABI')
        if display.get('boot_text'):
            from si34_boot_font import load_font
            font_pin=display['boot_text']['manifest'];pinned(font_pin,1<<20)
            boot_font=load_font(font_pin['path'])
    nest_modules=[m for m in runtime.get('native_modules',[]) if m.get('id')=='native-nest-cm24-v1']
    browser_modules=[m for m in runtime.get('native_modules',[]) if m.get('id')=='native-bounded-browser-cm24-v1']
    browser=bool(browser_modules)
    check(len(browser_modules)<=1 and browser==(platform['qualified_tuple_id']==CM_BROWSER_TUPLE)==
          (runtime['resident_reservation_kib']==1868),
          'browser module, registered tuple and exact1868 layout must be paired')
    nest_kib=1868 if browser else 1852
    nest_end=0x1170f000 if browser else 0x1170b000
    check(len(nest_modules)<=1 and bool(nest_modules)==bool(a.nest)==(runtime['resident_reservation_kib']==nest_kib),
          'Nest flag, exact module and fixed layout must be paired')
    if browser:
        check(a.nest and runtime['reserved_end']==nest_end and len(runtime['native_modules'])==12 and
              runtime['native_modules'][10]==nest_modules[0] and runtime['native_modules'][11]==browser_modules[0],
              'browser must follow the unchanged Nest module and capsule banks')
    power_modules=[m for m in runtime.get('native_modules',[]) if m.get('id')=='native-cm-power-adapter-v1']
    check(len(power_modules)<=1 and bool(power_modules)==(platform['qualified_tuple_id'] in (*CM_POWER_TUPLES,*CM_NEST_TUPLES)),
          'power handoff requires its explicitly selected runtime/platform tuple')
    power_handoff=None;nest_handoff=None
    check(runtime['stock_raw']==platform['input_files']['cm24_raw'] and
          runtime['captured_raw']==platform['input_files']['cm24_captured_raw'],
          'runtime source tuple differs from admitted source bytes')
    image_path=pinned(audit['initial_image'],24*1024*1024)
    capsule_path=pinned(runtime['bound_capsule'],1024*1024);capsule=read_json(capsule_path)
    check(capsule['source_sha256']==platform['input_files']['stock31_raw']['sha256'],
          'resident source identity differs from admitted original3.1 bytes')
    blob_path=pinned(runtime['bound_capsule_image'],2*1024*1024)
    storage=runtime_binding(platform,runtime)
    integrity=verify_runtime(runtime,capsule,image_path.read_bytes(),blob_path.read_bytes(),storage=storage)
    if browser:
        from build_si34_browser import verify_module as verify_browser
        check(verify_browser(browser_modules[0],image_path.read_bytes(),0x1170b000,0x1170f000)==nest_end,
              'browser component and exact image extension differ')
    sectors=storage['storage']['sectors'] if storage else 15555
    capacity_family=None;selected_storage=storage
    if a.capacity_family:
        from si34_capacity_family import verify as verify_family,header as capacity_header
        from phoeplatform.storage import verify_binding
        capacity_family=(verify_family(a.capacity_family,source_relocation=source_mapping)
                         if source_mapping is not None else verify_family(a.capacity_family))
        selected_storage=(verify_binding(a.capacity_binding,source_relocation=source_mapping)
                          if source_mapping is not None else verify_binding(a.capacity_binding))
        check(capacity_family['runtime']==audit['runtime'] and
              any(x==dict(binding=selected_storage['manifest'],storage=selected_storage['storage'])
                  for x in capacity_family['capacities']),
              'capacity member does not belong to this common runtime')
        sectors=selected_storage['storage']['sectors']
    container_bytes=22528+2048*sectors
    expected=normalized_identity(image_path,True)
    check(expected['sha256']==audit['proposed_zero_binding_image']['sha256'] and
          expected['compression_count_only']['fits'],'zero-binding source or input capacity differs')
    check(file_pin(image_path)==audit['initial_image'],'image changed during stream verification')
    payload=verify_payload(a.payload,expected)
    stock_path=pinned(platform['input_files']['stock31_raw'],16*1024*1024)
    check(file_pin(stock_path)['sha256']==RAW_SHA,'unsupported original3.1 source')
    stock=stock_path.read_bytes()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    legacy=ROOT/'legacy/CM24/source'
    spec=importlib.util.spec_from_file_location('si34_old_launcher_builder',legacy/'boot/tools/build_compressed_launcher.py')
    old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
    layout=old.read_layout(nest=a.nest)
    source_paths=old.source_paths()+[ROOT/p for p in (
        'src/launcher/pn_launcher_preflight.c',
        'src/launcher_v2/resident_loader.c','src/launcher_v2/pn_live_vfs.c',
        'src/launcher_v2/pn_live_vfs.h','src/launcher_v2/pn_live_platform.h',
        'src/launcher_v2/live_enter.c','src/launcher_v2/container_validate.c',
        'src/launcher_v2/boot_animation.inc',
        'src/launcher_v2/boot_animation_memory.inc',
        'src/boot_display/pn_boot_animation.c','src/boot_display/pn_boot_animation.h','src/boot_display/pn_boot_logo.h',
        'src/boot_display/pn_boot_stages.def','tools/si34_boot_font.py',
        'src/boot_display/pn_launcher_animation.c','src/boot_display/pn_launcher_animation.h',
        'src/launcher/pn_launcher_preflight.h','src/launcher/read_only_syscalls.S',
        'src/stock_container/pnsc_transaction.c','src/stock_container/pnsc_transaction.h',
        'tools/si34_launcher_manifest.py','tools/si34_launcher_handoff/build_candidate_v2.py',
        'tools/si34_launcher_handoff/collect_static_closure.py','tools/si34_launcher_handoff/read_stock_vfs.py')]
    hash_vendor=legacy/'boot/compressed/vendor/openssl'
    source_paths += [ROOT/'src/boot_hash/pn_sha256_armv5.c']+list(hash_vendor.iterdir())
    sources={str(p):file_pin(p)for p in sorted(set(source_paths))}
    if boot_font:
        private_font_header=out/'pn_boot_font.private.h'
        private_font_header.write_bytes(Path(boot_font['header']['path']).read_bytes())
        check(file_pin(private_font_header)['sha256']==boot_font['header']['sha256'],
              'private font capture changed')
        sources[str(private_font_header)]=file_pin(private_font_header)
    if decoder_display:
        for name in ('pn_decoder_animation.c','pn_decoder_animation.h','pn_boot_display_handoff.h'):
            p=ROOT/'src/boot_display'/name;sources[str(p)]=file_pin(p)
    if capacity_family:
        for p in [ROOT/'src/boot_storage'/n for n in
                  ('pn_capacity_bind.h','pn_capacity_bind.c','pn_capacity_sram.c','pn_instance.h')]+[ROOT/'tools/si34_capacity_family.py',ROOT/'tools/si34_capacity_spans.py',ROOT/'tools/si34_nest_layout.py']:
            sources[str(p)]=file_pin(p)
    if storage:
        sources[str(ROOT/'host/phoeplatform/storage.py')]=file_pin(ROOT/'host/phoeplatform/storage.py')
    if browser:
        sources[str(ROOT/'tools/build_si34_browser.py')]=file_pin(ROOT/'tools/build_si34_browser.py')
    if power_modules:
        from build_si34_cm_power_adapter import load_module as load_power
        power,_,power_symbols=load_power(power_modules[0]['manifest']['path'])
        check(power_modules[0]['manifest']==file_pin(power_modules[0]['manifest']['path']) and
              power['reserved_end']==0x116fe000 and runtime['reserved_end']==(nest_end if a.nest else 0x116fe000),
              'power module ownership differs from the exact runtime')
        capture=power_symbols[power['capture_symbol']]
        header=out/'pn_power_handoff.generated.h'
        header.write_text('#ifndef PN_POWER_HANDOFF_GENERATED_H\n#define PN_POWER_HANDOFF_GENERATED_H\n'
            f'#define PN_CM_POWER_CAPTURE_ADDRESS 0x{capture:08x}u\n'
            f'#define PN_CM_POWER_IDENTITY_SRAM 0x{power["identity_SRAM"]:08x}u\n'
            f'#define PN_CM_POWER_IDENTITY_BYTES {power["identity_bytes"]}u\n#endif\n')
        sources[str(ROOT/'tools/build_si34_cm_power_adapter.py')]=file_pin(ROOT/'tools/build_si34_cm_power_adapter.py')
        power_handoff=dict(module=power_modules[0]['manifest'],capture_address=capture,
            identity_source=power['identity_SRAM'],identity_bytes=power['identity_bytes'],
            generated_header=file_pin(header),stage='after complete decode and capacity/runtime binding; before display handoff',
            failure_aborts_before_modern_entry=True,temporary_identity_pointer_retained=False,
            ordinary_execution_qualified=False)
    if a.nest:
        from build_si34_nest import load_module as load_nest
        nest,_,_=load_nest(nest_modules[0]['manifest']['path'])
        check(nest_modules[0]['manifest']==file_pin(nest_modules[0]['manifest']['path']) and
              nest['reserved_end']==0x11706000 and runtime['reserved_end']==nest_end and layout['PN_BOOT_CONTEXT_BYTES']==0x700,
              'Nest module/context/runtime extent differs')
        authority=runtime['nest_authority']
        check(authority.get('authority_version')==2 and
              nest.get('ndless_boot',{}).get('authority_version')==2,
              'paired v2 fixed-resource authority/boot module required')
        check(authority['bytes']==528 and authority['epoch']==83 and
              authority['zero_initial_sha256']==hashlib.sha256(bytes(528)).hexdigest(),
              'Nest authority must be exact zero-initialized private state')
        check(not(authority['physical']&3) and not(authority['private_va']&3) and
              0x1153c000<=authority['physical_lo']<=authority['physical']<=
              authority['physical_hi']-528<=0x116c0000-528 and
              0x11000000<=authority['private_va']<=0x11100000-528,
              'Nest authority leaves matched capsule/private bounds')
        data=image_path.read_bytes();at=authority['physical']-0x10000000
        check(data[at:at+528]==bytes(528),'Nest authority initial bytes differ')
        from build_si34_boot_recovery import load_module as load_boot
        boot_rows=[x for x in runtime['native_modules']if x['id']=='native-boot-recovery-cm24-v1']
        check(len(boot_rows)==1 and boot_rows[0]['manifest']==file_pin(boot_rows[0]['manifest']['path']),
              'one exact retained-handoff Boot module required')
        boot,_,_=load_boot(boot_rows[0]['manifest']['path']);retained=boot.get('retained_handoff')
        if browser:
            check(boot.get('browser_module')==browser_modules[0]['manifest'],
                  'browser directory observer must share the exact Boot module')
        check(retained and boot['nest_module']==nest_modules[0]['manifest'] and nest.get('retained_handoff') and
              all(retained[k]==nest['retained_handoff'][k]for k in ('address','bytes','epoch')) and
              retained['epoch']==authority['epoch'],'Nest/Boot retained handoff lifetime binding differs')
        at=retained['address']-0x10000000
        check(data[at:at+retained['bytes']]==bytes(retained['bytes']) and
              retained['zero_initial_sha256']==hashlib.sha256(bytes(retained['bytes'])).hexdigest(),
              'retained Nest handoff target is not initial zero data')
        header=out/'pn_nest_build.h'
        fields={'VERSION':2,'PHYSICAL':authority['physical'],'BYTES':528,'PRIVATE_VA':authority['private_va'],
                'PHYSICAL_LO':authority['physical_lo'],'PHYSICAL_HI':authority['physical_hi'],'EPOCH':authority['epoch']}
        header.write_text('#ifndef PN_NEST_BUILD_H\n#define PN_NEST_BUILD_H\n'+
            ''.join(f'#define PN_NEST_AUTHORITY_{key} 0x{value:x}u\n' for key,value in fields.items())+
            f'#define PN_NEST_RETAINED_ADDRESS 0x{retained["address"]:x}u\n'+
            f'#define PN_NEST_RETAINED_BYTES {retained["bytes"]}u\n#endif\n')
        for name in ('pn_nest_handoff.c','pn_nest_handoff.h','pn_nest_setup31.c','pn_nest_setup31.h',
                     'pn_nest_capacity.c','pn_nest_capacity.h','pn_nest.h','pn_nest_retained.c','pn_nest_retained.h'):
            path=ROOT/'src/nest'/name;sources[str(path)]=file_pin(path)
        for name in ('pn_nest_setup_capacity31.c','pn_nest_setup_capacity31.h'):
            path=ROOT/'src/launcher_v2'/name;sources[str(path)]=file_pin(path)
        sources[str(ROOT/'tools/build_si34_nest.py')]=file_pin(ROOT/'tools/build_si34_nest.py')
        sources[str(ROOT/'tools/build_si34_boot_recovery.py')]=file_pin(ROOT/'tools/build_si34_boot_recovery.py')
        nest_handoff=dict(module=nest_modules[0]['manifest'],authority=authority,generated_header=file_pin(header),
            retained_handoff=retained,retained_boot_module=boot_rows[0]['manifest'],
            context_bytes=0x700,native_root_producer='original CM3.1 argv/Documents getter/canonical converter/mount resolver',
            producer_API_addresses=[0x10005d40,0x10368888,0x1036a0e8,0x1036d4bc],
            stage='after verified decode; before first guest instruction',source_delete_allowed=False,
            host_setup_capacity_preflight=True,host_setup_volume_bound_bytes=59008*2048,
            ordinary_execution_qualified=False)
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

    ranges=dict(RANGES)
    ranges.update(VFS_mount=(0x1036c4ac,0x1036cbc4),
        native_IRQ_control=(0x102dd578,0x102dd59c),
        native_task_stack_check=(0x102dd758,0x102dd7e0),
        native_protect_unprotect=(0x102dd990,0x102dda58),
        native_current_literal=(0x102dd550,0x102dd554),
        REL_drive_detach=(0x103b2714,0x103b2768),
        REL_drive_list_remove=(0x103b2d18,0x103b2e0c))
    code_bytes=bytearray();records=[];range_pins=[]
    for name,(lo,hi) in sorted(ranges.items()):
        block=stock[lo-BASE:hi-BASE];offset=len(code_bytes);code_bytes.extend(block)
        records.append('{0x%x,%du,%du}'%(lo,len(block),offset))
        range_pins.append(dict(name=name,address=lo,bytes=len(block),sha256=hashlib.sha256(block).hexdigest()))
    (out/'expected_stock_code.h').write_text(
        '#ifndef PNL_EXPECTED_STOCK_CODE_H\n#define PNL_EXPECTED_STOCK_CODE_H\n'
        'struct pnl_stock_range { uint32_t address,bytes,offset; };\n'+
        array('pnl_stock_bytes',code_bytes)+
        'static const struct pnl_stock_range pnl_stock_ranges[]={'+','.join(records)+'};\n'+
        '#define PNL_STOCK_RANGE_COUNT %du\n#endif\n'%len(records))
    header=bytes.fromhex(expected['compression_count_only']['paired_header_hex'])
    uuid=selected_storage['storage']['uuid'] if capacity_family else integrity['storage_uuid']
    identity=bytes.fromhex(uuid)+struct.pack('<4I',sectors,container_bytes,1,0)
    (out/'expected_image.h').write_text(
        '/* Verified existing paired PNCZ header; payload not rewritten. The legacy\n'
        ' * resource argument now carries UUID/capacity/protocol, never a SHA. */\n'
        '#ifndef PN_EXPECTED_IMAGE_H\n#define PN_EXPECTED_IMAGE_H\n'
        '#include <stdint.h>\n#define PN_GUEST_CAS 1u\n#define PN_EXPECTED_MODEL 2u\n'
        f'#define PN_RESOURCE_BYTES {container_bytes}u\n'+array('pn_expected_header',header)+
        array('pn_resource_sha',identity)+'#endif\n')
    if capacity_family:
        (out/'expected_capacity.h').write_text(capacity_header(capacity_family['layout']))
    build_id=hashlib.sha256(json.dumps(dict(sources=sources,header=header.hex(),identity=identity.hex()),sort_keys=True).encode()).digest()
    tag=struct.unpack('<2I',build_id[:8])
    (out/'pn_stage_build.h').write_text(
        '#ifndef PN_STAGE_BUILD_H\n#define PN_STAGE_BUILD_H\n'
        '#define PN_STAGE_RECORD_ADDRESS 0x90030f00\n'
        f'#define PN_STAGE_BUILD_TAG0 0x{tag[0]:08x}\n#define PN_STAGE_BUILD_TAG1 0x{tag[1]:08x}\n#endif\n')
    includes=[legacy/'boot/include',legacy/'boot/compressed',legacy/'boot/compressed/freestanding',
        legacy/'boot/compressed/vendor/7zip',legacy/'runtime',ROOT/'src/launcher',ROOT/'src/launcher_v2',ROOT/'src/stock_container',ROOT/'src/boot_display',out]
    if capacity_family:includes.append(ROOT/'src/boot_storage')
    if a.nest:includes.append(ROOT/'src/nest')
    flags=['-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin','-fno-stack-protector',
        '-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fno-lto',
        '-ffunction-sections','-fdata-sections','-fstack-usage','-DZ7_SFX','-DPN_STAGE_ENABLED',
        '-DPN_LAUNCH_NATIVE','-DPN_LAUNCH_ANIMATION','-Wall','-Wextra','-Werror',*['-I'+str(p)for p in includes]]
    if a.nest:flags+=['-DPN_LAUNCH_NEST']
    if boot_font:flags+=['-DPN_BOOT_FONT_HEADER="pn_boot_font.private.h"']
    if browser:flags+=['-DPN_LAUNCH_BROWSER']
    if storage:
        flags += ['-DPNL_CONTAINER_SECTORS='+str(sectors)+'u']
    if capacity_family:flags+=['-DPN_CAPACITY_BIND=1']

    def compile_one(source,kind,pie=False):
        directory=out/'objects'/kind;directory.mkdir(parents=True,exist_ok=True)
        obj=directory/(source.name+'.o')
        extra=['-DPN_DECODE_ANIMATION'] if decoder_display and kind in ('decoder','sram') else []
        if power_handoff and kind=='sram':extra.append('-DPN_POWER_HANDOFF')
        # Keep LZMA's established compact loop. Hash rounds use the
        # bounded ARMv5 integer
        # routine; its preprocessor excludes every optional hardware path.
        if source.name=='sha256-armv4.S':
            extra += ['-D__ARM_ARCH__=5','-D__ARM_MAX_ARCH__=5']
        if source.name=='memory.c':extra.append('-DPN_COMPRESSED_FAST_MEMORY')
        if source.name=='crc32.c':extra.append('-DPN_COMPRESSED_FAST_CRC')
        run([compiler,*flags,*extra,'-fpie'if pie else'-fno-pie',*(['-std=c11']if source.suffix=='.c'else[]),
             '-c',source,'-o',obj]);return obj

    decoder=[legacy/'boot/compressed'/p for p in ('pn_compressed.c','crc32.c','memory.c',
        'vendor/7zip/LzmaDec.c')]+[legacy/'boot/src/stage_record.c',
        ROOT/'src/boot_hash/pn_sha256_armv5.c',hash_vendor/'sha256-armv4.S']
    if a.nest:decoder += [ROOT/'src/nest/pn_nest_handoff.c',ROOT/'src/nest/pn_nest_retained.c']
    decoder_objects=[compile_one(p,'decoder')for p in decoder]
    sram_objects=[compile_one(legacy/'boot/src'/p,'sram')for p in
                  ('compressed_sram.S','compressed_sram.c','runtime_binding.c')]
    if decoder_display:
        sram_objects += [compile_one(ROOT/'src/boot_display'/p,'sram') for p in
                         ('pn_decoder_animation.c','pn_boot_animation.c')]
    if capacity_family:
        sram_objects += [compile_one(ROOT/'src/boot_storage'/p,'sram')for p in
                         ('pn_capacity_bind.c','pn_capacity_sram.c')]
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
    launch += [ROOT/'src/launcher'/p for p in ('pn_launcher_preflight.c','read_only_syscalls.S')
    ]
    launch += [ROOT/'src/launcher_v2'/p for p in ('resident_loader.c','pn_live_vfs.c','live_enter.c','container_validate.c')]
    launch += [ROOT/'src/boot_display'/p for p in ('pn_boot_animation.c','pn_launcher_animation.c')]
    launch += [ROOT/'src/stock_container/pnsc_transaction.c',legacy/'boot/compressed/crc32.c',
        legacy/'boot/compressed/memory.c',ROOT/'src/boot_hash/pn_sha256_armv5.c',
        hash_vendor/'sha256-armv4.S',out/'sram_blob.S']
    if a.nest:
        launch += [ROOT/'src/nest'/name for name in ('pn_nest_handoff.c','pn_nest_setup31.c','pn_nest_capacity.c')]
        launch.append(ROOT/'src/launcher_v2/pn_nest_setup_capacity31.c')
    objects=[compile_one(p,'launcher',True)for p in launch]
    elf=out/'launcher.elf';binary=out/'launcher.bin'
    run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,--emit-relocs,-T,'+
        str(legacy/'boot/loader.ld')+',-Map,'+str(out/'launcher.map'),*objects,'-lgcc','-o',elf])
    (out/'pic-audit.txt').write_text(run([sys.executable,legacy/'boot/tools/check_pic.py',elf]))
    run([objcopy,'-O','binary',elf,binary])
    tns=out/'launcher-live-vfs-experimental.tns';tns.write_bytes(b'PRG\0'+binary.read_bytes())
    check(all(file_pin(p)==record for p,record in sources.items()),'source changed during build')
    report=dict(schema='si34-ordinary-launcher-live-VFS-build/2',audit=file_pin(a.audit),
        runtime=file_pin(runtime_path),ordinary_proof=file_pin(a.ordinary_proof),
        paired_payload=file_pin(a.payload),payload_verification=payload,
        original_function_identity=range_pins,complete_static_closure=False,sources=sources,compiler=file_pin(compiler),
        compiler_version=run([compiler,'--version']).splitlines()[0],sram=sram,
        expected_payload=expected,identity_hex=identity.hex(),stage_build_tag_words=list(tag),
        software_sha256=dict(streaming='boot-only compatible adapter; original 7-Zip files unchanged',
            block_function='OpenSSL 3.0.13 sha256_block_data_order, ARMv4 integer only',
            architecture='ARM926EJ-S; __ARM_ARCH__=5 and __ARM_MAX_ARCH__=5',
            hardware_acceleration=False,packed_and_raw_checks_retained=True),
        software_crc32=dict(algorithm='IEEE CRC32, little-endian slicing by four',
            extra_readonly_bytes=3072,span_checks_retained=True,progress_chunk_bytes=65536),
        byte_loop_optimization=dict(scope='Launcher and decoder hash/copy',compiler_override='-Os',
            LZMA_optimization='-Os',SRAM_linker_bounds_unchanged=True,
            memory='bounded aligned copy/fill only in Launcher and decoder; resident modules retain their original compact helpers'),
        payload_file_created=False,resource_preparation_linked=False,installer_created=False,
        stock_handoff_qualified=False,successful_transition_possible=True,
        admission='Byte-pinned native task, MMU, locks, refs, handles; normal VFS unmount; verified early-failure remount',
        no_success_flag_or_private_lease=True,normal_PRG_execution_tested=False,
        boot_animation=dict(scope='ordinary preflight plus decoder/native display ownership' if decoder_display else 'ordinary Launcher only, before live-enter/quiesce',
            framebuffer='current powered original CLCD buffer; checked on every rendered frame',
            optional_backup_bytes=153600,backup_freed_before_live_enter=True,
            frame_interval_32khz_ticks=1638,indeterminate_frames=44,
            ownership_released_before_live_enter=True,decoder_framebuffer_access=decoder_display,
            original_frame_restored_before_live_enter=True,
            decoder_progress='actual 64KiB hash/CRC and output decode boundaries' if decoder_display else 'existing stage record only; panel remains off',
            native_display_module=display_modules[0]['manifest'] if decoder_display else None,
            stage_text=display.get('boot_text') if boot_font else None,
            visible_animation_observed=False),
        model_execution_authorized_by_manifest=False,physical_launch_allowed=False,
        known_limit='experimental integrated run pending; full IRQ/HISR and indirect closure, protocol1 corruption and physical release unqualified',
        artifacts=[file_pin(p)for p in (elf,binary,tns,sram_elf,sram_bin,out/'expected_image.h',out/'expected_stock_code.h',out/'pn_stage_build.h',out/'pic-audit.txt')])
    if capacity_family:
        current_family=(verify_family(a.capacity_family,source_relocation=source_mapping)
                        if source_mapping is not None else verify_family(a.capacity_family))
        current_storage=(verify_binding(a.capacity_binding,source_relocation=source_mapping)
                         if source_mapping is not None else verify_binding(a.capacity_binding))
        check(current_family==capacity_family and current_storage==selected_storage,'capacity inputs changed during build')
        report.update(capacity_family=file_pin(a.capacity_family),capacity_binding=selected_storage['manifest'],
                      storage_identity=selected_storage['storage'],common_payload_unchanged=True,
                      capacity_bind_stage='after complete verified decode; before new-OS execution',
                      capacity_header=file_pin(out/'expected_capacity.h'))
    if source_mapping is not None:
        observation=out/'SOURCE-MAPPING-OBSERVATION.json'
        with observation.open('x') as f:json.dump(source_mapping.finish(),f,indent=2)
        report['source_mapping_observation']=file_pin(observation)
    if power_handoff:
        check(file_pin(power_handoff['module']['path'])==power_handoff['module'] and
              file_pin(power_handoff['generated_header']['path'])==power_handoff['generated_header'],
              'power handoff binding changed during compilation')
        report['power_handoff']=power_handoff
    if nest_handoff:
        check(file_pin(nest_handoff['generated_header']['path'])==nest_handoff['generated_header'],'Nest generated authority binding changed')
        report['nest_handoff']=nest_handoff
    if browser:
        report['browser_module']=browser_modules[0]['manifest']
    (out/'BUILD.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(build=str(out/'BUILD.json'),TNS=file_pin(tns),SRAM=sram,
        successful_transition_possible=True,physical_launch_allowed=False)))


if __name__=='__main__':
    main()
