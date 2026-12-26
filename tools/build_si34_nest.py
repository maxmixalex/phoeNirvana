#!/usr/bin/env python3
"""Build/bind the optional CM24 Nest native module; never run a guest."""
import argparse
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from si34_cm24_return import pin, check, sha, RAW_SHA
from build_si34_save_publish import load_module as load_save
from si34_cm24_save_guard import branch

ROOT=Path(__file__).resolve().parents[1]
BASE,START,END=0x10000000,0x116fe000,0x11706000
RESERVED_END=0x1170b000
ID='native-nest-cm24-v1'
HOME_SITE,HOME_CALLEE=0x10300920,0x1002e0a0
HOME_GUARDS=((0x10300780,0x10300940),(0x1002e0a0,0x1002e13c))
LOG_SITE,LOG_CALLEE=0x100b1438,0x100ad8a8
LOG_GUARDS=((0x100b1410,0x100b153c),(0x100ad878,0x100ad8ec))
STREAM_LOG_SITE,STREAM_LOG_CALLEE=0x100df178,0x100cf68c
STREAM_LOG_GUARDS=((0x100def90,0x100df204),(0x100de5d8,0x100de6d0),
                  (0x100ded5c,0x100ded88),(0x10b1cd24,0x10b1cd40),
                  (0x10b1cfa8,0x10b1cfc4))
MENU_SITE,MENU_CALLEE=0x105fc6d0,0x105fc460
MENU_GUARDS=((0x105fc460,0x105fc6f4),)
APP_SITE,APP_CALLEE=0x103370ec,0x10337b7c
NDLESS_RESOURCE_ADDRESS,NDLESS_RESOURCE_BYTES=0x11500298,206320
NDLESS_RESOURCE_SHA='31fe073d9af63dd25006d0e638b5160c6099d2895bff1fc03b8c10b175733919'
NDLESS_ENTRY,NDLESS_CONTINUATION=0x1153553c,0x11533068
APP_GUARDS=((0x10337028,0x103370f4),(0x10337b7c,0x103381cc),
            (0x1150007c,0x11500298),(0x11501ca0,0x11502514),
            (0x11533068,0x115330c0),(0x1153553c,0x11535848))
# Only portable project code uses Thumb-1. Exact native callbacks, entry and
# original-service veneers stay ARM, inside the unchanged 32 KiB reservation.
LEGACY_THUMB_SOURCES={'src/nest/'+n for n in (
 'pn_nest_path.c','pn_nest_handoff.c','pn_nest_retained.c','pn_nest_tree.c','pn_nest_capacity.c',
 'pn_nest_cm24.c')}
THUMB_SOURCES=LEGACY_THUMB_SOURCES|{'src/nest/pn_nest_native_cm24.c','src/nest/pn_nest_ui_cm24.c',
    'src/nest/pn_nest_sha256.c','src/native_app/pn_native_app_cm24.c',
    'src/native_app/pn_ndless_sync.c',
    'legacy/CM24/source/boot/compressed/memory.c','src/power/cm24_native_battery.c'}
IMPORTS=('cm24_native_file_api','pnfs_cm24_sync',
         'pnns_cm24_acquire','pnns_cm24_release','pnlog_cm24_pause','pnlog_cm24_resume')
NDLESS_IMPORTS=('cm24_file_io','cm24_file_owner_init','cm24_file_observe','pnsv_recover','pnsv_publish')
SOURCES=['src/nest/'+n for n in ('pn_nest_path.c','pn_nest.h','pn_nest_sha256.h','pn_nest_sha256.c','pn_nest_utf8.h',
 'pn_nest_handoff.c','pn_nest_handoff.h','pn_nest_retained.c','pn_nest_retained.h','pn_nest_cm24.c','pn_nest_cm24.h',
 'pn_nest_tree.c','pn_nest_tree.h',
 'pn_nest_capacity.c','pn_nest_capacity.h',
 'pn_nest_native_cm24.c','pn_nest_ui_cm24.c','pn_nest_native_cm24.h','pn_nest_native_cm24.ld',
 'pn_nest_rel31.h','pn_nest_stock31_protocol.h')]+[
 'src/save_service/pn_guest_ui64.h','src/save_service/pn_guest_lifecycle64.h',
 'src/save_service/pn_guest_64.h','src/save_service/cm24_file_io.h','src/save_service/pn_save_replace.h',
 'src/save_service/cm24_namespace.h','src/lifecycle/cm24_fs_sync.h','src/lifecycle/cm24_log_pause.h',
 'src/si3_runtime/gateway.h','legacy/CM24/source/boot/compressed/memory.c']
SOURCES+=['src/native_app/'+n for n in ('pn_native_app_cm24.c','pn_ndless_resource.h',
                                      'pn_ndless_sync.c','pn_ndless_sync.h','pn_ndless_boot.h')]


def resource_marker(elf,name):
    rows=elf.get_section_by_name('.symtab').get_symbol_by_name(name)or[]
    check(len(rows)==1 and rows[0]['st_size']==20 and type(rows[0]['st_shndx'])is int,
          'fixed Ndless resource capability absent: '+name)
    s=rows[0];section=elf.get_section(s['st_shndx']);off=s['st_value']-section['sh_addr']
    data=struct.pack('<5I',0x52444e50,1,2,9,1324)
    check(section['sh_type']=='SHT_PROGBITS' and section['sh_flags']&2 and not(section['sh_flags']&1) and
          0<=off<=section['sh_size']-20 and section.data()[off:off+20]==data,
          'fixed Ndless resource capability differs: '+name)
    return dict(address=s['st_value'],bytes=20,sha256=sha(data))

def resident_ndless_binding(path):
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    check(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','Ndless needs ARM resident')
    return resource_marker(elf,'pnr_ndless_resource_protocol')

def gateway_binding(path,capacity=False,ndless=False):
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    check(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','Nest needs ARM gateway')
    table={s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    marker=table.get('pnsg_nest_protocol')
    check(marker is not None and marker['st_size']==16,'Nest gateway feature marker absent')
    section=elf.get_section(marker['st_shndx']);off=marker['st_value']-section['sh_addr']
    marker_data=struct.pack('<4I',0x474e4e50,3 if capacity else 2,1324,1324)
    check(section.data()[off:off+16]==marker_data,
          'Nest gateway wire protocol mismatch')
    check(0x11538000<=marker['st_value']<=0x1153b000-16 and not(section['sh_flags']&1),
          'Nest protocol marker is not readonly in gateway extent')
    s=table.get('pnsg_nest_exchange')
    check(s is not None and 0x11538000<=s['st_value']<s['st_value']+s['st_size']<=0x1153b000,'Nest gateway entry bounds')
    section=elf.get_section(s['st_shndx']);off=s['st_value']-section['sh_addr']
    code=section.data()[off:off+s['st_size']]
    binding=dict(address=s['st_value'],bytes=len(code),sha256=sha(code))
    if ndless:
        binding['ndless_resource_protocol']=resource_marker(elf,'pnsg_ndless_resource_protocol')
        check(0x11538000<=binding['ndless_resource_protocol']['address']<=0x1153b000-20,
              'Ndless capability outside gateway readonly extent')
    if capacity:
        imports={}
        for name,size in (('pnsi_sectors',4),('pnsg_config',24)):
            v=table.get(name)
            check(v is not None and v['st_size']==size and
                  0x11538000<=v['st_value']<v['st_value']+size<=0x1153b000,
                  'Nest capacity configuration symbol differs: '+name)
            imports[name]=v['st_value']
        binding.update(capacity_imports=imports,protocol_address=marker['st_value'],
                       protocol_sha256=sha(marker_data),protocol_version=3)
    return binding

def resident_routes_binding(path,required):
    check(required==2,'unsupported Nest fixed-route policy')
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    check(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','Nest needs ARM resident')
    rows=elf.get_section_by_name('.symtab').get_symbol_by_name('pnr_nest_destination_queue')or[]
    check(len(rows)==1 and rows[0]['st_size']==4 and type(rows[0]['st_shndx'])is int,
          'Nest resident fixed-route marker absent')
    marker=rows[0];section=elf.get_section(marker['st_shndx']);off=marker['st_value']-section['sh_addr']
    check(section['sh_type']=='SHT_PROGBITS' and section['sh_flags']&2 and not(section['sh_flags']&1) and
          0<=off<=section['sh_size']-4 and section.data()[off:off+4]==struct.pack('<I',required),
          'Nest resident fixed-route policy mismatch')
    return marker['st_value']


def elf_data(path):
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    check(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','Nest ARM32 LE ELF')
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    data=bytearray(END-START);used=bytearray(END-START);loads=[]
    for segment in elf.iter_segments():
        if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
        a,n,f=(segment[k] for k in ('p_vaddr','p_memsz','p_filesz'))
        check(START<=a<a+n<=END and 0<=f<=n and segment['p_flags'] in (5,6),'Nest load extent/permissions')
        off=a-START;check(not any(used[off:off+n]),'Nest load overlap')
        used[off:off+n]=b'\1'*n;data[off:off+f]=segment.data()
        loads.append(dict(address=a,bytes=n,file_bytes=f,flags=segment['p_flags']))
    check(elf['e_entry']==symbols['pnnest_native_entry']==START and START<symbols['__pnnest_end']<=END,'Nest entry/limit')
    lifecycle=['pnnest_cm24_after_mount','pnnest_cm24_before_return','pnnest_cm24_directory_event','pnnest_tree_walk']
    if 'pnnest_cm24_startup_transfer'in symbols:lifecycle.append('pnnest_cm24_startup_transfer')
    if 'pnnest_cm24_home_ready'in symbols:lifecycle.append('pnnest_cm24_home_ready')
    if 'pnnest_cm24_log_levels'in symbols:lifecycle.append('pnnest_cm24_log_levels')
    if 'pnnest_cm24_stream_log'in symbols:lifecycle.append('pnnest_cm24_stream_log')
    if 'pnapp_cm24_open_command'in symbols:lifecycle.append('pnapp_cm24_open_command')
    if 'pnnd_boot_phase'in symbols:lifecycle+=['pnapp_cm24_boot_ready','pnapp_cm24_ndless_enabled']
    if 'pnnest_cm24_context_menu'in symbols:lifecycle+=['pnnest_cm24_context_menu','pnnest_cm24_move_activate','pnnest_cm24_stage_selection']
    for name in lifecycle:
        a=symbols[name];check(any(x['flags']==5 and x['address']<=a<x['address']+x['bytes'] for x in loads),'Nest lifecycle import outside RX')
    return bytes(data),symbols,loads

def home_notice_patch(symbols):
    if 'pnnest_cm24_home_ready' not in symbols:return None
    check(not(symbols['pnnest_cm24_home_ready']&3),'Nest native Home wrapper must be ARM')
    return dict(address=HOME_SITE,before=branch(HOME_SITE,HOME_CALLEE,True).hex(),
                after=branch(HOME_SITE,symbols['pnnest_cm24_home_ready'],True).hex(),
                reason='original-first-UI-initializer-then-one-shot-Nest-notice')

def log_policy_patch(symbols):
    if 'pnnest_cm24_log_levels' not in symbols:return None
    check(not(symbols['pnnest_cm24_log_levels']&3),'Nest native logger wrapper must be ARM')
    return dict(address=LOG_SITE,before=branch(LOG_SITE,LOG_CALLEE,True).hex(),
                after=branch(LOG_SITE,symbols['pnnest_cm24_log_levels'],True).hex(),
                reason='original-all-component-level-initializer-then-component6-INFO-policy')

def stream_log_patch(symbols):
    if 'pnnest_cm24_stream_log' not in symbols:return None
    check(not(symbols['pnnest_cm24_stream_log']&3),'stream logger wrapper must be ARM')
    return dict(address=STREAM_LOG_SITE,before=branch(STREAM_LOG_SITE,STREAM_LOG_CALLEE,True).hex(),
                after=branch(STREAM_LOG_SITE,symbols['pnnest_cm24_stream_log'],True).hex(),
                reason='only-original-level1-plus-DISCONNECT-minus4-plus-original-CLOSING2-becomes-INFO',
                error_name=0x10b1cfa8,listener_register=4,listener_state_offset=8,
                closing_state=2,running_state=3,manual_stack_bytes=12,
                tail_call_restores_original_stack=True,ordinary_performance_qualified=False)

def browser_move_patch(symbols):
    if 'pnnest_cm24_context_menu' not in symbols:return None
    for name in ('pnnest_cm24_context_menu','pnnest_cm24_move_activate','pnnest_cm24_stage_selection'):
        check(not(symbols[name]&3),'Nest native browser entry must be ARM')
    return dict(address=MENU_SITE,before=branch(MENU_SITE,MENU_CALLEE,True).hex(),
                after=branch(MENU_SITE,symbols['pnnest_cm24_context_menu'],True).hex(),
                reason='original-browser-menu-then-same-volume-Move-to-Nest')

def native_app_patch(symbols):
    if 'pnapp_cm24_open_command' not in symbols:return None
    check(not(symbols['pnapp_cm24_open_command']&3),'native application command entry must be ARM')
    return dict(address=APP_SITE,before=branch(APP_SITE,APP_CALLEE,True).hex(),
                after=branch(APP_SITE,symbols['pnapp_cm24_open_command'],True).hex(),
                reason='recognized-native-program-before-document-close-via-existing-guarded-loader',
                original_command=APP_CALLEE,command=0x1b59,
                guarded_initializer=0x1153553c,existing_loader=0x115023f0,
                physical_execution_qualified=False,python_coexistence_qualified=False)

def ndless_boot_binding(symbols):
    if 'pnnd_boot_phase' not in symbols:return None
    for name in ('pnapp_cm24_boot_ready','pnapp_cm24_ndless_enabled'):
        check(name in symbols and not(symbols[name]&3),'Ndless lifecycle entry must be ARM')
    return dict(authority_version=2,read_operation=9,
        upstream_tag='r2023',upstream_commit='c659d1691295dd5db79ab171fff680638ca6a4bf',
        resource=dict(address=NDLESS_RESOURCE_ADDRESS,bytes=NDLESS_RESOURCE_BYTES,sha256=NDLESS_RESOURCE_SHA),
        lazy_gate=dict(address=NDLESS_ENTRY,before=branch(NDLESS_ENTRY,NDLESS_CONTINUATION,False).hex(),
            after=branch(NDLESS_ENTRY,symbols['pnapp_cm24_ndless_enabled'],False).hex()),
        initializer_continuation=NDLESS_CONTINUATION,boot_entry=symbols['pnapp_cm24_boot_ready'],
        phase=symbols['pnnd_boot_phase'],host_resource_required=True,guest_config_and_startup_preserved=True,
        activation_failure='terminal-no-retry-no-rollback-claim',ordinary_boot_qualified=False)

def check_ndless_resource(image,m):
    if not m.get('ndless_boot'):return
    r=m['ndless_boot']['resource'];off=r['address']-BASE
    check(len(image)>=off+r['bytes'] and sha(image[off:off+r['bytes']])==r['sha256'],
          'embedded official r2023 resource differs')

def retained_layout(path):
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    rows=elf.get_section_by_name('.symtab').get_symbol_by_name('pnnest_retained_layout')or[]
    check(len(rows)==1 and rows[0]['st_size']==12,'Nest retained layout object ABI')
    s=rows[0];section=elf.get_section(s['st_shndx']);off=s['st_value']-section['sh_addr']
    check(not(section['sh_flags']&1) and section.data()[off:off+12]==
          struct.pack('<3I',0x116d3dc0,576,83),'Nest retained layout is not the exact readonly ABI')
    return dict(address=0x116d3dc0,bytes=576,epoch=83,layout_symbol=s['st_value'])

def boot_progress_binding(path):
    from build_si34_boot_display import load_module as load_display
    m,_,symbols=load_display(path)
    elf=ELFFile(io.BytesIO(Path(m['elf']['path']).read_bytes()))
    rows=elf.get_section_by_name('.symtab').get_symbol_by_name('pnna_tick')or[]
    check(len(rows)==1,'one actual display progress function required')
    s=rows[0];address=s['st_value'];size=s['st_size']
    check(s['st_info']['type']=='STT_FUNC' and type(s['st_shndx'])is int and
          address%4==0 and size>0 and symbols['pnna_tick']==address and
          m['module_start']<=address<address+size<=symbols['__pnna_end'],
          'display progress must be actual bounded ARM function code')
    section=elf.get_section(s['st_shndx'])
    check(section['sh_flags']&4 and section['sh_addr']<=address and
          address+size<=section['sh_addr']+section['sh_size'],
          'display progress is not executable')
    return dict(manifest=pin(path),elf=m['elf'],entry=address,bytes=size,state='ARM',
                contract='existing-owner-tick-at-native-Nest-return-boundaries-v1')

def verify_boot_progress_import(path,binding):
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    rows=elf.get_section_by_name('.symtab').get_symbol_by_name('pnna_tick')or[]
    check(len(rows)==1 and rows[0]['st_info']['type']=='STT_FUNC' and
          rows[0]['st_value']==binding['entry'] and rows[0]['st_size']==binding['bytes'],
          'Nest display import lost its actual ARM function ABI')

def check_boot_progress_image(image,m):
    if not m.get('boot_progress'):return
    from build_si34_boot_display import load_module as load_display
    dm,blob,_=load_display(m['boot_progress']['manifest']['path'])
    off=dm['module_start']-BASE
    check(image[off:off+len(blob)]==blob,'Nest display progress module bytes differ')


def load_module(path):
    m=json.loads(Path(path).read_text())
    capacity=m.get('native_capacity_preflight',False)
    check(type(capacity) is bool,'Nest capacity declaration differs')
    check(type(m.get('native_battery_adapter')) is bool and m['battery_reader_qualified'] is False and
          m['unknown_battery_refuses_queue'] is True,'Nest battery qualification/scope differs')
    session=m.get('session_durability_consumer',False)
    recopy=m.get('pending_recopy_files_implemented',False)
    check(type(recopy)is bool and type(session)is bool and (not recopy or session) and
          m.get('required_resident_nest_commit_protocol',2 if session else 0)==
          (3 if recopy else 2 if session else 0),
          'Nest session durability binding differs')
    check(m['schema']=='si34-native-nest-build/1' and m['physical_execution_allowed'] is False and
          m['source_delete_allowed'] is session and m['lower_barrier'] is False and
          m['native_crash_recovery_implemented'] is False and m['boot_context_bytes']==0x700 and
          m['native_tree_support'] is True and m['tree_entries']==128 and m['tree_depth']==8,
          'Nest scope/ABI differs')
    for spec in (m['elf'],m['pages'],m['gateway_elf'],m['save_module'],*m['sources']):check(pin(spec['path'])==spec,'Nest input changed')
    sm,_,ss=load_save(m['save_module']['path'])
    data,symbols,loads=elf_data(m['elf']['path']);ndless=ndless_boot_binding(symbols)
    check(m.get('ndless_boot')==ndless,'Ndless boot capability/entry declaration differs')
    binding=gateway_binding(m['gateway_elf']['path'],capacity,bool(ndless))
    routes=m.get('fixed_queue_routes',0)
    check(type(routes)is int and routes in(0,2) and
          bool(routes)==('pnnest_cm24_legacy_queue_path'in symbols),
          'Nest fixed-route implementation/declaration differs')
    check(m.get('home_notice_patch')==home_notice_patch(symbols),
          'Nest first-UI notice hook declaration differs')
    check(m.get('log_policy_patch')==log_policy_patch(symbols),
          'Nest initial log policy hook declaration differs')
    check(m.get('stream_log_patch')==stream_log_patch(symbols),
          'closing-listener log hook declaration differs')
    check(m.get('browser_move_patch')==browser_move_patch(symbols),
          'Nest browser move hook declaration differs')
    check(m.get('native_app_patch')==native_app_patch(symbols),
          'native application dispatch declaration differs')
    if m.get('instruction_sets'):
        declared={str(Path(x['path']).relative_to(Path(m['elf']['path']).parent/'source'))
                  for x in m['sources'] if x['path'].endswith('.c')}
        selected_thumb=(THUMB_SOURCES if m.get('shared_sha256') else
                        LEGACY_THUMB_SOURCES|{'src/nest/pn_nest_native_cm24.c'}) if session else LEGACY_THUMB_SOURCES
        check(m['instruction_sets']=={n:'thumb1' if n in selected_thumb else 'arm' for n in declared},
              'Nest bounded instruction set declaration differs')
        for obj in m['objects']:check(pin(obj['path'])==obj,'Nest compile object changed')
        check(symbols['pnnest_tree_walk']&1 and not(symbols['pnnest_native_entry']&3),
              'Nest ARM/Thumb entry interworking differs')
    check(('pnnest_cm24_startup_transfer'in symbols)==bool(m.get('startup_uses_logger_pause')),
          'Nest startup logger-pause code/manifest declaration differs')
    check(('pnnest_retained_layout'in symbols)==bool(m.get('retained_handoff')),
          'Nest retained code/manifest declaration differs')
    if m.get('retained_handoff'):
        check(m['retained_handoff']==retained_layout(m['elf']['path']),'Nest retained handoff binding differs')
    check(('pnnest_cm24_power_poll' in symbols)==m['native_battery_adapter'] and
          ('pncm_power_last' in symbols)==m['native_battery_adapter'],'Nest battery adapter code/state mismatch')
    if m['native_battery_adapter']:
        battery=symbols['pnnest_cm24_power_poll']
        check(any(x['flags']==5 and x['address']<=battery<x['address']+x['bytes'] for x in loads),
              'Nest battery reader is not owned module RX code')
    imports={name:ss[name] for name in IMPORTS+(NDLESS_IMPORTS if ndless else ())};imports['pnsg_nest_exchange']=binding['address']
    if capacity:
        imports.update(binding['capacity_imports'])
        check('pnnest_capacity_check' in symbols,'Nest native capacity implementation absent')
    progress=m.get('boot_progress')
    check(bool(progress)==('pnna_tick'in symbols),'Nest progress import/declaration differs')
    if progress:
        check(progress==boot_progress_binding(progress['manifest']['path']),
              'Nest display progress pairing changed')
        imports['pnna_tick']=progress['entry']
        verify_boot_progress_import(m['elf']['path'],progress)
    check(m['imports']==imports and all(symbols[n]==a for n,a in imports.items()),'Nest exact imported services changed')
    check(m['gateway_binding']==binding and m['symbols']==symbols and m['loads']==loads and
          Path(m['pages']['path']).read_bytes()==data,'Nest ELF/page/gateway mismatch')
    check((m['module_start'],m['module_bytes'],m['reserved_end'])==(START,END-START,END),'Nest explicit 32KiB extent')
    check(m['used_bytes']==symbols['__pnnest_end']-START and
          m['bss_bytes']==symbols['__pnnest_bss_end']-symbols['__pnnest_bss_start'],'Nest memory accounting')
    return m,data,symbols

def check_gateway_image(image,m):
    g=m['gateway_binding']
    check(sha(image[g['address']-BASE:g['address']-BASE+g['bytes']])==g['sha256'],'Nest gateway bytes differ')
    if m.get('native_capacity_preflight'):
        a=g['protocol_address']-BASE
        check(g['protocol_version']==3 and sha(image[a:a+16])==g['protocol_sha256'],
              'Nest capacity gateway marker differs')
    if m.get('ndless_boot'):
        p=g['ndless_resource_protocol'];a=p['address']-BASE
        check(sha(image[a:a+p['bytes']])==p['sha256'],'Ndless gateway capability bytes differ')


def apply_module(image,original,path,used_end,reserved_end):
    check(sha(original)==RAW_SHA,'Nest exact original CM24 image')
    check(used_end==START and reserved_end==RESERVED_END and len(image)==RESERVED_END-BASE,'Nest requires exact power1852 layout with separate capsule tail bank')
    check(image[START-BASE:END-BASE]==bytes([0xa7])*(END-START),'Nest overlaps existing data')
    m,data,symbols=load_module(path);check_gateway_image(image,m);check_boot_progress_image(image,m)
    check_ndless_resource(image,m)
    if m.get('stream_log_patch'):
        for lo,hi in STREAM_LOG_GUARDS:
            check(image[lo-BASE:hi-BASE]==original[lo-BASE:hi-BASE],
                  'original listener lifecycle or error mapping differs')
        p=m['stream_log_patch'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['before']),'closing-listener log callsite occupied')
    if m.get('native_app_patch'):
        for lo,hi in APP_GUARDS:
            check(image[lo-BASE:hi-BASE]==original[lo-BASE:hi-BASE],
                  'native application dispatcher or existing loader code differs')
        p=m['native_app_patch'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['before']),'native application command callsite occupied')
    if m.get('log_policy_patch'):
        for lo,hi in LOG_GUARDS:
            check(image[lo-BASE:hi-BASE]==original[lo-BASE:hi-BASE],
                  'Nest original logger initialization code differs')
        p=m['log_policy_patch'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['before']),'Nest initial log policy callsite occupied')
        image[a:a+4]=bytes.fromhex(p['after'])
    if m.get('home_notice_patch'):
        for lo,hi in HOME_GUARDS:
            check(image[lo-BASE:hi-BASE]==original[lo-BASE:hi-BASE],
                  'Nest first-UI initializer or loop code differs')
        p=m['home_notice_patch'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['before']),'Nest first-UI callsite occupied')
        image[a:a+4]=bytes.fromhex(p['after'])
    if m.get('browser_move_patch'):
        for lo,hi in MENU_GUARDS:
            check(image[lo-BASE:hi-BASE]==original[lo-BASE:hi-BASE],
                  'Nest original browser menu code differs')
        p=m['browser_move_patch'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['before']),'Nest browser menu callsite occupied')
        image[a:a+4]=bytes.fromhex(p['after'])
    if m.get('native_app_patch'):
        p=m['native_app_patch'];a=p['address']-BASE
        image[a:a+4]=bytes.fromhex(p['after'])
    if m.get('ndless_boot'):
        p=m['ndless_boot']['lazy_gate'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['before']),'Ndless lazy gate preimage differs')
        image[a:a+4]=bytes.fromhex(p['after'])
    if m.get('stream_log_patch'):
        p=m['stream_log_patch'];a=p['address']-BASE
        image[a:a+4]=bytes.fromhex(p['after'])
    image[START-BASE:END-BASE]=data
    row=dict(id=ID,physical_start=START,bytes=END-START,entry=START,
        manifest=pin(path),pages=m['pages'],symbols=symbols,boot_context_bytes=0x700,
        used_bytes=m['used_bytes'],bss_bytes=m['bss_bytes'],stack_usage=m['stack_usage'],
        preceding_canary=dict(start=used_end,end=START,value=0xa7),
        mapping='native-common-TTBR-identity',private_mapping=False,
        source_delete_allowed=m['source_delete_allowed'],lower_barrier=False,whole_system_qualified=False)
    if m.get('session_durability_consumer'):
        row.update(session_durability_consumer=True,
                   required_resident_nest_commit_protocol=m['required_resident_nest_commit_protocol'])
    if m.get('fixed_queue_routes'):row['fixed_queue_routes']=m['fixed_queue_routes']
    if m.get('home_notice_patch'):row['home_notice_patch']=m['home_notice_patch']
    if m.get('log_policy_patch'):row['log_policy_patch']=m['log_policy_patch']
    if m.get('stream_log_patch'):row['stream_log_patch']=m['stream_log_patch']
    if m.get('browser_move_patch'):row['browser_move_patch']=m['browser_move_patch']
    if m.get('native_app_patch'):row['native_app_patch']=m['native_app_patch']
    if m.get('ndless_boot'):row['ndless_boot']=m['ndless_boot']
    if m.get('boot_progress'):row['boot_progress']=m['boot_progress']
    return row


def verify_module(row,image,used_end,reserved_end):
    check(row['id']==ID and row['physical_start']==START and row['bytes']==END-START and
          row['entry']==START and used_end==START and reserved_end==RESERVED_END and len(image)==RESERVED_END-BASE,
          'Nest runtime extent differs')
    m,data,s=load_module(row['manifest']['path'])
    check(pin(row['manifest']['path'])==row['manifest'] and row['pages']==m['pages'] and row['symbols']==s and
          row['used_bytes']==m['used_bytes'] and row['bss_bytes']==m['bss_bytes'] and row['stack_usage']==m['stack_usage'] and
          row['boot_context_bytes']==0x700 and row['source_delete_allowed'] is m['source_delete_allowed'] and row['lower_barrier'] is False and
          row['whole_system_qualified'] is False and row['mapping']=='native-common-TTBR-identity' and
          row['private_mapping'] is False and row['preceding_canary']==dict(start=START,end=START,value=0xa7),
          'Nest runtime identity/scope differs')
    check(row.get('session_durability_consumer',False)==m.get('session_durability_consumer',False) and
          row.get('required_resident_nest_commit_protocol',0)==m.get('required_resident_nest_commit_protocol',0),
          'Nest runtime resident commit requirement differs')
    check(row.get('fixed_queue_routes',0)==m.get('fixed_queue_routes',0),
          'Nest runtime fixed-route requirement differs')
    check(row.get('ndless_boot')==m.get('ndless_boot'),'Ndless runtime pairing differs')
    check_ndless_resource(image,m)
    if m.get('ndless_boot'):
        p=m['ndless_boot']['lazy_gate'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['after']),'Ndless lazy gate bytes differ')
    check_gateway_image(image,m);check_boot_progress_image(image,m)
    check(row.get('boot_progress')==m.get('boot_progress'),'Nest runtime progress pairing differs')
    check(row.get('log_policy_patch')==m.get('log_policy_patch'),'Nest runtime log policy binding differs')
    if m.get('log_policy_patch'):
        p=m['log_policy_patch'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['after']),'Nest initial log policy callsite differs')
    check(row.get('stream_log_patch')==m.get('stream_log_patch'),'closing-listener log binding differs')
    if m.get('stream_log_patch'):
        p=m['stream_log_patch'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['after']),'closing-listener log callsite differs')
    check(row.get('home_notice_patch')==m.get('home_notice_patch'),'Nest runtime notice binding differs')
    if m.get('home_notice_patch'):
        p=m['home_notice_patch'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['after']),'Nest first-UI callsite differs')
    check(row.get('browser_move_patch')==m.get('browser_move_patch'),'Nest runtime browser binding differs')
    if m.get('browser_move_patch'):
        p=m['browser_move_patch'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['after']),'Nest browser menu callsite differs')
    check(row.get('native_app_patch')==m.get('native_app_patch'),'native application dispatch binding differs')
    if m.get('native_app_patch'):
        p=m['native_app_patch'];a=p['address']-BASE
        check(image[a:a+4]==bytes.fromhex(p['after']),'native application command callsite differs')
    check(image[START-BASE:END-BASE]==data,'Nest runtime bytes differ')
    return END


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('save-module','gateway-elf','compiler','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--native-battery',action='store_true',help='link candidate exact native battery command adapter; grants no execution qualification')
    p.add_argument('--boot-display-module',type=Path,help='exact existing display owner; optional guarded foreground progress only')
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);saved=out/'source';saved.mkdir()
    _,_,ss=load_save(a.save_module);g=gateway_binding(a.gateway_elf,True,True)
    imports={n:ss[n] for n in IMPORTS+NDLESS_IMPORTS};imports['pnsg_nest_exchange']=g['address']
    imports.update(g['capacity_imports'])
    progress=boot_progress_binding(a.boot_display_module)if a.boot_display_module else None
    if progress:imports['pnna_tick']=progress['entry']
    sources=[]
    build_sources=SOURCES+(['src/power/cm24_native_battery.c','src/power/cm24_native_battery.h'] if a.native_battery else [])
    for name in build_sources:
        dest=saved/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,dest);sources.append(pin(dest))
    shutil.copyfile(__file__,saved/Path(__file__).name);sources.append(pin(saved/Path(__file__).name))
    compiler=Path(shutil.which(str(a.compiler)) or a.compiler).resolve(strict=True);elf=out/'nest.elf'
    common=[str(compiler),'-std=c11','-Os','-mcpu=arm926ej-s','-mthumb-interwork','-ffreestanding','-fno-builtin',
         '-fno-stack-protector','-fno-pic','-fno-pie','-fno-lto','-ffunction-sections','-fdata-sections',
         '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fstack-usage','-Wall','-Wextra','-Werror',
         '-I'+str(saved/'legacy/CM24/source/boot/compressed'),'-I'+str(saved/'src/save_service')]
    if a.native_battery:common+=['-DPN_NEST_POWER_ADAPTER']
    if progress:common+=['-DPN_NEST_BOOT_PROGRESS']
    common+=['-DPN_NEST_SHA256_SHARED','-DPN_NEST_SHARED_BUFFER']
    commands=[];objects=[];instruction_sets={};stdout=[];stderr=[]
    for n in build_sources:
        if not n.endswith('.c'):continue
        obj=out/(Path(n).stem+'.o');thumb=n in THUMB_SOURCES
        cmd=common+['-mthumb' if thumb else '-marm','-c',str(saved/n),'-o',str(obj)]
        result=subprocess.run(cmd,cwd=out,capture_output=True,text=True)
        stdout.append(result.stdout);stderr.append(result.stderr)
        (out/'build.stdout').write_text(''.join(stdout));(out/'build.stderr').write_text(''.join(stderr))
        check(result.returncode==0,'Nest compilation failed; see '+str(out/'build.stderr'))
        commands.append(cmd);objects.append(pin(obj));instruction_sets[n]='thumb1' if thumb else 'arm'
    if progress:
        # Preserve STT_FUNC and ARM state; an untyped linker-script address
        # must never choose the interworking veneer for this external call.
        assembly=saved/'boot-progress-import.S'
        assembly.write_text('.syntax unified\n.global pnna_tick\n.type pnna_tick, %%function\n'
            '.set pnna_tick, 0x%08x\n.size pnna_tick, %d\n'%(progress['entry'],progress['bytes']))
        sources.append(pin(assembly));obj=out/'boot-progress-import.o'
        command=[str(compiler),'-mcpu=arm926ej-s','-marm','-c',str(assembly),'-o',str(obj)]
        subprocess.run(command,cwd=out,check=True,capture_output=True)
        commands.append(command);objects.append(pin(obj))
    cmd=common+['-marm','-nostdlib','-Wl,--build-id=none','-Wl,--gc-sections','-Wl,--undefined=pnnest_cm24_directory_event',
         '-Wl,--undefined=pnnest_cm24_startup_result',
         '-Wl,--undefined=pnnest_cm24_startup_transfer',
         '-Wl,--undefined=pnnest_cm24_home_ready',
         '-Wl,--undefined=pnnest_cm24_log_levels',
         '-Wl,--undefined=pnnest_cm24_stream_log',
         '-Wl,--undefined=pnapp_cm24_open_command',
         '-Wl,--undefined=pnapp_cm24_ndless_enabled',
         '-Wl,--undefined=pnnest_cm24_set_home_notice',
         '-Wl,--undefined=pnnest_cm24_context_menu',
         '-Wl,--undefined=pnnest_retained_layout',
         '-Wl,-T,'+str(saved/'src/nest/pn_nest_native_cm24.ld')]
    cmd+=['-Wl,--defsym='+n+'='+hex(v) for n,v in imports.items()if n!='pnna_tick']
    cmd += [x['path'] for x in objects]+['-lgcc','-o',str(elf)]
    result=subprocess.run(cmd,cwd=out,capture_output=True,text=True)
    stdout.append(result.stdout);stderr.append(result.stderr)
    (out/'build.stdout').write_text(''.join(stdout));(out/'build.stderr').write_text(''.join(stderr))
    check(result.returncode==0,'Nest compilation failed; see '+str(out/'build.stderr'))
    data,s,loads=elf_data(elf);pages=out/'nest.pages.bin';pages.write_bytes(data)
    if progress:verify_boot_progress_import(elf,progress)
    stack=[]
    for path in out.rglob('*.su'):
        for line in path.read_text().splitlines():
            fields=line.split('\t');check(len(fields)>=3 and fields[1].isdigit(),'Nest stack report malformed')
            stack.append(dict(function=fields[0].rsplit(':',1)[-1],bytes=int(fields[1]),kind=fields[2]))
    check(stack and all(x['kind']=='static' for x in stack),'Nest variable/unmeasured stack')
    stack=[x for x in stack if x['function'] in s]
    check(stack,'Nest retained compiler frames absent')
    m=dict(schema='si34-native-nest-build/1',elf=pin(elf),pages=pin(pages),gateway_elf=pin(a.gateway_elf),save_module=pin(a.save_module),
        sources=sources,imports=imports,gateway_binding=g,symbols=s,loads=loads,command=cmd,
        compile_commands=commands,objects=objects,instruction_sets=instruction_sets,
        module_start=START,module_bytes=END-START,reserved_end=END,used_bytes=s['__pnnest_end']-START,
        bss_bytes=s['__pnnest_bss_end']-s['__pnnest_bss_start'],stack_usage=stack,
        stack_note='Per-function compiler frames for retained ELF symbols only. The naked stream-log tail wrapper additionally uses 12 bytes explicitly recorded in stream_log_patch; native/imported call chains still require matched ARM execution/stack-canary measurement.',
        boot_context_bytes=0x700,source_delete_allowed=True,lower_barrier=False,
        session_durability_consumer=True,required_resident_nest_commit_protocol=3,
        pending_recopy_files_implemented=True,
        explicit_pending_file_recovery=True,explicit_pending_tree_recovery=True,
        recovery_requires_new_confirmation=True,
        quiet_success_ui=True,
        fixed_queue_routes=2,
        shared_sha256=True,home_notice_callback_range=[0x116d2000,0x116d3000],
        source_delete_policy='current uninterrupted native lease plus exact destination journal receipt only',
        native_crash_recovery_implemented=False,physical_execution_allowed=False,
        native_tree_support=True,tree_entries=128,tree_depth=8,
        native_capacity_preflight=True,
        startup_uses_logger_pause=True,
        home_notice_patch=home_notice_patch(s),
        log_policy_patch=log_policy_patch(s),
        stream_log_patch=stream_log_patch(s),
        browser_move_patch=browser_move_patch(s),
        native_app_patch=native_app_patch(s),
        ndless_boot=ndless_boot_binding(s),
        retained_handoff=retained_layout(elf),
        native_battery_adapter=a.native_battery,
        battery_reader_qualified=False,unknown_battery_refuses_queue=True)
    if progress:m['boot_progress']=progress
    manifest=out/'nest.json';manifest.write_text(json.dumps(m,indent=2)+'\n');load_module(manifest)
    print(json.dumps(dict(manifest=str(manifest),used_bytes=m['used_bytes'],bss_bytes=m['bss_bytes'],reserved_bytes=END-START)))

if __name__=='__main__':main()
