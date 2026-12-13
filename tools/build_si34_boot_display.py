#!/usr/bin/env python3
"""Build the bounded native display owner; never execute or alter a guest."""
import argparse
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from si34_cm24_return import pin, check, sha, RAW_SHA
from si34_cm24_save_guard import branch

ROOT=Path(__file__).resolve().parents[1]
BASE,START,END=0x10000000,0x116d5000,0x116d6800
FRAME,FRAME_END,FRAME_BYTES=END,0x116fc000,153600
ID='native-boot-display-cm24-v1'
DISPLAY_ABI=2
SOURCES=('src/boot_display/pn_boot_display_handoff.h','src/boot_display/pn_native_animation.c',
         'src/boot_display/pn_native_animation.S','src/boot_display/pn_native_animation.ld',
         'src/boot_display/pn_boot_animation.c','src/boot_display/pn_boot_animation.h','src/boot_display/pn_boot_logo.h',
         'src/boot_display/pn_boot_stages.def')
HOOKS=((0x10010348,'pnna_lcd_dispatch','native LCD dispatcher wrapper'),
       (0x11534b48,'pnna_display_copy_hook','retain only verified native zero initialization copies; release before content copy'),
       (0x114f9fec,'pnna_log_io_hook','actual LOGFS backing I/O progress'))
GUARDS=((0x11534000,0x11536600),(0x10006db8,0x10006de4),(0x10000ab0,0x10000b4c),
        (0x1001b1b0,0x1001b1c0),(0x114f9fec,0x114fa0e0),
        (0x10006a90,0x10006adc),(0x10006b9c,0x10006be4),(0x10006d08,0x10006d0c),
        (0x100402c8,0x100402cc))
SCOPE=dict(experimental=True,physical_execution_allowed=False,ordinary_UI_qualified=False,
           framebuffer_allocation_added=False,resident_reservation_increased=False,
           temporary_frame_released_before_native_UI_copy=True)


def elf_data(path):
    e=ELFFile(io.BytesIO(Path(path).read_bytes()))
    check(e.elfclass==32 and e.little_endian and e['e_machine']=='EM_ARM','ARM32 LE required')
    symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols() if s.name}
    check(symbols['pnna_take']==START and e['e_entry']==START and symbols['__pnna_end']<=END-512,
          'native display code leaves no guard')
    data=bytearray([0xa7])*(END-START);loads=[]
    for s in e.iter_segments():
        if s['p_type']!='PT_LOAD' or not s['p_memsz']:continue
        a,n=int(s['p_vaddr']),int(s['p_memsz'])
        check(a==s['p_paddr'] and START<=a<a+n<=END-512,'native display LOAD extent')
        check(all(not(a<b+z and b<a+n)for b,z in loads),'overlapping LOAD')
        data[a-START:a-START+n]=s.data()+bytes(n-s['p_filesz']);loads.append((a,n))
    check(loads and data[-512:]==bytes([0xa7])*512,'missing LOAD/guard')
    return bytes(data),symbols


def patches(raw,symbols):
    # The full input hash binds every original hook word. Read those words
    # only from the caller's private firmware; never embed them in this export.
    check(sha(raw)==RAW_SHA,'exact CM24 required for display hook preimages')
    rows=[]
    for a,name,reason in HOOKS:
        word=struct.unpack_from('<I',raw,a-BASE)[0]
        rows.append(dict(address=a,before=struct.pack('<I',word).hex(),
                         after=branch(a,symbols[name]).hex(),reason=reason))
    return rows


def guard_image(image,raw,rows,patched,ndless_gate=None):
    # The service-vector entry lies outside the implementation closure. Check
    # every exact hook independently in both apply and verification paths.
    for r in rows:
        check(image[r['address']-BASE:r['address']-BASE+4]==bytes.fromhex(r['after' if patched else 'before']),
              'native display hook bytes differ')
    overlays=list(rows)
    if ndless_gate is not None:
        # The paired Nest module owns this one instruction in the larger
        # display/initializer closure. Its ELF-derived target is checked by
        # load_module below; no other closure byte is exempted.
        from build_si34_nest import NDLESS_ENTRY, NDLESS_CONTINUATION
        check(patched and ndless_gate['address']==NDLESS_ENTRY and
              ndless_gate['before']==branch(NDLESS_ENTRY,NDLESS_CONTINUATION,False).hex() and
              len(bytes.fromhex(ndless_gate['after']))==4 and
              raw[NDLESS_ENTRY-BASE:NDLESS_ENTRY-BASE+4]==bytes.fromhex(ndless_gate['before']) and
              image[NDLESS_ENTRY-BASE:NDLESS_ENTRY-BASE+4]==bytes.fromhex(ndless_gate['after']) and
              all(r['address']!=NDLESS_ENTRY for r in rows),
              'paired Ndless display-closure instruction differs')
        overlays.append(ndless_gate)
    for lo,hi in GUARDS:
        expected=bytearray(raw[lo-BASE:hi-BASE])
        if patched:
            for r in overlays:
                if lo<=r['address']<hi:expected[r['address']-lo:r['address']-lo+4]=bytes.fromhex(r['after'])
        check(image[lo-BASE:hi-BASE]==expected,'native display original closure differs')


def load_module(path):
    m=json.loads(Path(path).read_text())
    check(m['schema']=='si34-native-boot-display-build/1' and all(m.get(k)is v for k,v in SCOPE.items()),'display scope')
    for p in (m['original'],m['elf'],m['pages'],*m['sources']):check(pin(p['path'])==p,'display input changed')
    if m.get('boot_text'):
        from si34_boot_font import load_font
        text=m['boot_text'];check(pin(text['manifest']['path'])==text['manifest'],'private boot font manifest changed')
        font=load_font(text['manifest']['path'])
        check(pin(text['header']['path'])==text['header'] and
              Path(text['header']['path']).read_bytes()==Path(font['header']['path']).read_bytes() and
              text['line_metrics']==font['line_metrics'] and text['stage_count']==len(font['line_metrics']) and
              text['native_font_cache_bytes']==0 and text['stage_clock']=='actual-synchronous-boundaries',
              'boot stage font/catalog contract differs')
    raw=Path(m['original']['path']).read_bytes();check(sha(raw)==RAW_SHA,'exact CM24 required')
    blob,symbols=elf_data(m['elf']['path'])
    error_export='pnna_error' in symbols
    check(m.get('startup_error_display',False)==error_export,'undeclared startup error display export')
    if error_export:
        check(START<=symbols['pnna_error']<symbols['__pnna_end'] and symbols['pnna_error']%4==0 and
              m.get('error_display_contract')=='owned-frame-only-no-write-after-Home-v1',
              'startup error display ARM export/ownership contract differs')
    check(blob==Path(m['pages']['path']).read_bytes() and symbols==m['symbols'],'display ELF/page binding')
    check(m['patches']==patches(raw,symbols),'display hooks differ')
    check(m['original_guards']==[dict(start=a,end=b,sha256=sha(raw[a-BASE:b-BASE]))for a,b in GUARDS],'display closure differs')
    check((m['module_start'],m['module_bytes'],m['temporary_frame'],m['temporary_frame_bytes'],m['reserved_end'])==
          (START,END-START,FRAME,FRAME_BYTES,FRAME_END),'display layout differs')
    return m,blob,symbols


def apply_module(image,original,path,used_end,reserved_end):
    m,blob,symbols=load_module(path)
    check(sha(original)==RAW_SHA and len(image)==reserved_end-BASE and
          used_end<=START<END<FRAME_END<=reserved_end,'display placement')
    check(image[used_end-BASE:FRAME_END-BASE]==bytes([0xa7])*(FRAME_END-used_end),'display owner overlaps prior allocation')
    guard_image(image,original,m['patches'],False)
    for row in m['patches']:image[row['address']-BASE:row['address']-BASE+4]=bytes.fromhex(row['after'])
    image[START-BASE:END-BASE]=blob
    return dict(id=ID,physical_start=START,bytes=END-START,manifest=pin(path),pages=m['pages'],
                symbols=symbols,patches=m['patches'],temporary_frame=FRAME,temporary_frame_bytes=FRAME_BYTES,
                temporary_frame_initial_byte=167,temporary_frame_policy=m['temporary_frame_policy'],
                mapping='native-common-TTBR-identity',private_mapping=False,**SCOPE)


def verify_module(row,image,used_end,reserved_end,*,nest_module=None):
    m,blob,symbols=load_module(row['manifest']['path'])
    check(row['manifest']==pin(row['manifest']['path']) and row['id']==ID and row['physical_start']==START and
          row['bytes']==END-START and row['pages']==m['pages'] and row['symbols']==symbols and row['patches']==m['patches'],
          'display runtime metadata')
    check(row['temporary_frame']==FRAME and row['temporary_frame_bytes']==FRAME_BYTES and
          row['temporary_frame_initial_byte']==167 and row['temporary_frame_policy']==m['temporary_frame_policy'] and
          row['mapping']=='native-common-TTBR-identity' and row['private_mapping']is False and
          all(row.get(k)is v for k,v in SCOPE.items()),'display runtime ownership contract')
    check(len(image)==reserved_end-BASE and used_end<=START<END<FRAME_END<=reserved_end and
          image[used_end-BASE:START-BASE]==bytes([0xa7])*(START-used_end),'display preceding allocation')
    check(image[START-BASE:END-BASE]==blob and image[FRAME-BASE:FRAME_END-BASE]==bytes([0xa7])*FRAME_BYTES,
          'display initial code or transient frame')
    gate=None
    if nest_module is not None:
        from build_si34_nest import load_module as load_nest
        nm,_,_=load_nest(nest_module)
        if nm.get('ndless_boot'):
            check(nm.get('boot_progress',{}).get('manifest')==row['manifest'],
                  'Ndless closure overlay must bind this exact display module')
            gate=nm['ndless_boot']['lazy_gate']
    guard_image(image,Path(m['original']['path']).read_bytes(),m['patches'],True,gate)
    return END


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('raw','compiler','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--boot-font',type=Path,help='private FONT.json extracted from the authorized CM Boot2')
    a=p.parse_args();raw=a.raw.read_bytes();check(sha(raw)==RAW_SHA,'exact CM24 required')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    cc=a.compiler.resolve(strict=True);elf=out/'boot-display.elf'
    source=out/'source';captured=(*SOURCES,'tools/build_si34_boot_display.py','tools/si34_boot_font.py')
    source_inputs=[pin(ROOT/n)for n in captured]
    for name in captured:
        target=source/name;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(ROOT/name,target)
    check(all(pin(source/n)['sha256']==p['sha256'] and pin(source/n)['bytes']==p['bytes']
              for n,p in zip(captured,source_inputs)),'display source capture changed')
    boot_text=None;font_flags=[]
    if a.boot_font:
        from si34_boot_font import load_font
        font=load_font(a.boot_font);private=out/'private';private.mkdir()
        header=private/'pn_boot_font.private.h';shutil.copyfile(font['header']['path'],header)
        font_flags=['-I'+str(private),'-DPN_BOOT_FONT_HEADER="pn_boot_font.private.h"']
        boot_text=dict(manifest=pin(a.boot_font),header=pin(header),line_metrics=font['line_metrics'],
            stage_count=len(font['line_metrics']),stage_clock='actual-synchronous-boundaries',
            native_font_cache_bytes=0,private_glyphs_distributed_in_source=False,
            native_behavior='retains decoder pixels until the first native UI; no timed stage changes')
    command=[str(cc),'-Os','-mcpu=arm926ej-s','-marm','-DPNBA_COMPACT=1','-std=c11','-ffreestanding','-fno-builtin',
             '-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fno-lto',
             '-fstack-usage','-ffunction-sections','-fdata-sections','-Wl,--gc-sections','-Wall','-Wextra','-Werror','-nostdlib','-Wl,--build-id=none',
             '-Wl,-z,max-page-size=4096',
             '-Wl,-Map,'+str(out/'boot-display.map'),
             '-I'+str(source/'src/boot_display'),*font_flags,'-Wl,-T,'+str(source/SOURCES[3]),
             str(source/SOURCES[1]),str(source/SOURCES[2]),str(source/SOURCES[4]),'-o',str(elf)]
    r=subprocess.run(command,capture_output=True);(out/'COMPILE.txt').write_bytes(r.stdout+r.stderr);r.check_returncode()
    blob,symbols=elf_data(elf);pages=out/'boot-display.pages.bin';pages.write_bytes(blob)
    m=dict(schema='si34-native-boot-display-build/1',original=pin(a.raw),compiler=pin(cc),command=command,
           sources=[pin(source/n)for n in captured],source_inputs=source_inputs,elf=pin(elf),pages=pin(pages),
           symbols=symbols,patches=patches(raw,symbols),
           original_guards=[dict(start=x,end=y,sha256=sha(raw[x-BASE:y-BASE]))for x,y in GUARDS],
           module_start=START,module_bytes=END-START,used_bytes=symbols['__pnna_end']-START,
           temporary_frame=FRAME,temporary_frame_bytes=FRAME_BYTES,reserved_end=FRAME_END,
           startup_error_display=True,error_display_contract='owned-frame-only-no-write-after-Home-v1',
           temporary_frame_policy='Verified decoder alone acquires A7 extent; native LCD queries retain it; actual native on entry stops its scan before native allocation; success copies into native allocated framebuffer; failure releases while off; explicit off stops and releases; same-frame native VCOMP ORR 0x3000 is accepted with exact timing; original full-frame copies always execute; only verified native zero backbuffer copies are redrawn; content or unknown copies end animation.',
           decoder_frame=0x11810000,entry=START,ABI=DISPLAY_ABI,
           animation_clock_handoff='last-frame-tick16-and-phase16',boot_text=boot_text,**SCOPE)
    (out/'BUILD.json').write_text(json.dumps(m,indent=2)+'\n');load_module(out/'BUILD.json')
    print(json.dumps(dict(build=pin(out/'BUILD.json'),pages=pin(pages),used_bytes=m['used_bytes'],patches=m['patches'])))


if __name__=='__main__':main()
