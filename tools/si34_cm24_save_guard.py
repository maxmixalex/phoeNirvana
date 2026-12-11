#!/usr/bin/env python3
"""Hash-bound staged save candidate; existing-target overwrite is unsupported."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from si34_cm24_cleanup import RAW_BYTES, RAW_SHA
from verify_si2_runtime_state import pin, same_pin

ROOT=Path(__file__).resolve().parents[1]
BASE,START,END=0x10000000,0x1153b000,0x1153c000
MODE='staged-no-replace-v1'
REDIRECTS={
    0x1005bbe0:'pn34_save_guard', 0x1005bc08:'pn34_save_frame_init',
    0x1005bc98:'pn34_save_xml_object', 0x1005bcd8:'pn34_save_xml_buffer',
    0x1005beb8:'pn34_save_xml_written', 0x1005bd10:'pn34_save_page_object',
    0x1005bd20:'pn34_save_buffers_ready', 0x1005bd28:'pn34_save_deflate_ready',
    0x1005bd30:'pn34_save_crypto_ready', 0x1005bd50:'pn34_save_member_ready',
    0x1005bde0:'pn34_save_content_status', 0x1005be00:'pn34_save_content_finished',
}
FWRITE_SITES=(0x1005b918,0x1005b9d0,0x1005bbc4,0x1005bd80,
    0x10366bc4,0x10366e20,0x10366ebc,0x10366ed4,0x10366fb0,0x1036771c,
    0x10367840,0x10367860,0x10367984,0x1036799c,0x103679c0,0x10367a50)


def require(ok,message):
    if not ok:raise ValueError(message)


def sha(data):return hashlib.sha256(data).hexdigest()


def branch(site,target,link=False):
    delta=target-site-8
    require(delta%4==0 and -(1<<25)<=delta<1<<25,'ARM branch range/alignment')
    return struct.pack('<I',(0xeb000000 if link else 0xea000000)|((delta>>2)&0xffffff))


def load_elf(path):
    with path.open('rb') as f:
        elf=ELFFile(f)
        require(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','not ARM32 LE ELF')
        symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        segments=[s for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
        require(len(segments)==1,'guard requires one stateless RX load')
        s=segments[0];va,memsz,filesz=(s[k] for k in ('p_vaddr','p_memsz','p_filesz'))
        require(va==START and 0<filesz==memsz<=END-START and s['p_flags']==5,'guard RX bounds/flags')
        require(elf['e_entry']==symbols['pn34_save_guard'],'guard entry differs')
        page=bytearray(END-START);page[:filesz]=s.data()
        for name in (*REDIRECTS.values(),'pn34_checked_content','pn34_checked_fwrite','pn34_checked_archive_close'):
            require(START<=symbols[name]<START+filesz and symbols[name]%4==0,'guard symbol outside RX: '+name)
        mode=symbols['pn34_save_guard_mode']-START
        require(page[mode:mode+4]==struct.pack('<I',2),'not compiled save guard')
        return page,symbols,[dict(virtual=va,memory_bytes=memsz,file_bytes=filesz,flags=s['p_flags'])]


def build(compiler,out):
    require(not out.exists(),'output exists');out.mkdir(parents=True)
    saved=out/'source';saved.mkdir()
    originals=[ROOT/'src/compat'/n for n in ('cm24_save_guard.c','cm24_save_guard.S','cm24_save_guard.ld')]
    originals.append(Path(__file__))
    copies=[]
    for p in originals:
        q=saved/p.name;shutil.copyfile(p,q);copies.append(q)
    compiler=str(Path(shutil.which(str(compiler)) or compiler).resolve(strict=True))
    elf=out/'save-guard.elf'
    command=[compiler,'-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin',
        '-fno-stack-protector','-fno-pic','-fno-pie','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-fstack-usage','-Wall','-Wextra','-Werror','-nostdlib','-Wl,--build-id=none',
        '-Wl,-T,'+str(copies[2]),str(copies[0]),str(copies[1]),'-o',str(elf)]
    result=subprocess.run(command,text=True,capture_output=True)
    (out/'build.stdout.log').write_text(result.stdout);(out/'build.stderr.log').write_text(result.stderr)
    result.check_returncode();page,symbols,loads=load_elf(elf)
    blob=out/'save-guard.page.bin';blob.write_bytes(page)
    m=dict(schema='si34-CM24-save-compat-build/1',mode=MODE,model_only=True,
        compiler=pin(compiler),compiler_version=subprocess.check_output([compiler,'--version'],text=True).splitlines()[0],
        command=command,elf=pin(elf),page=pin(blob),symbols=symbols,loads=loads,
        source=[pin(p) for p in copies],source_provenance=[pin(p) for p in originals],
        native_reserved_range=[START,END],required_gateway_end_at_most=START,
        existing_target_replacement_supported=False,default_enabled=False,
        maximum_pending_temporary_files_per_target=1,temporary_suffix='.pn34tmp.tns',
        temporary_retained_only_after_serialization_and_close_success=True,
        physical_power_loss_atomicity_claimed=False,completed_full_save_functionality=False)
    (out/'save-compat.json').write_text(json.dumps(m,indent=2)+'\n')
    return m


def apply_guard_patch(image,original,manifest_path,gateway_end):
    require(isinstance(image,bytearray),'mutable builder image required')
    require(len(original)==RAW_BYTES and sha(original)==RAW_SHA,'exact original CM24 raw required')
    require(gateway_end<=START and len(image)>=END-BASE,'native reservation bounds differ')
    path=Path(manifest_path).resolve(strict=True);m=json.loads(path.read_text())
    require(m['schema']=='si34-CM24-save-compat-build/1' and m['mode']==MODE,'unsupported save guard')
    for p in (m['elf'],m['page'],*m['source']):require(same_pin(pin(p['path']),p),'guard input changed')
    page,symbols,loads=load_elf(Path(m['elf']['path']))
    require(symbols==m['symbols'] and loads==m['loads'] and sha(page)==m['page']['sha256'],'guard manifest differs')
    require(image[START-BASE:END-BASE]==bytes(END-START),'guard page is occupied')
    require(sha(image[0x364504:0x364584])=='1d432de2ad0930bd12542969e9f562969921c0ec1720c769f42e1291b69ca1b5',
            'guard requires independently validated owned-pointer cleanup fix')
    # Full writer/helper bodies and the actual original stdio/rename primitive
    # remain identity guards, not only the few displaced instruction words.
    guards=((0x1005b8a8,0x1005bee0),(0x10361940,0x10361c98),(0x10366000,0x10367c00),
            (0x10423f5c,0x104246a8),(0x10424760,0x10424e94),(0x1049420c,0x10494458),
            (0x10492c18,0x10492f54),(0x10493564,0x104935ac))
    for lo,hi in guards:
        require(image[lo-BASE:hi-BASE]==original[lo-BASE:hi-BASE],'native save/API prerequisite differs')
    patches=[]
    def add(site,after,reason):
        before=original[site-BASE:site-BASE+len(after)]
        require(image[site-BASE:site-BASE+len(after)]==before,'native patch prerequisite differs')
        patches.append(dict(address=site,before=before.hex(),after=after.hex(),reason=reason))
    for site,name in REDIRECTS.items():add(site,branch(site,symbols[name]),name)
    add(0x1005bc80,struct.pack('<I',0xe1a00000),'defer original path bookkeeping until successful publication')
    require(struct.unpack_from('<I',original,0x1005bed8-BASE)[0]==0x1005b8a8,'native callback literal differs')
    add(0x1005bed8,struct.pack('<I',symbols['pn34_checked_content']),'check serializer callback errors in this writer frame')
    require(original[0x1005bddc-BASE:0x1005bde0-BASE]==branch(0x1005bddc,0x1005b8a8,True),'native final content call differs')
    add(0x1005bddc,branch(0x1005bddc,symbols['pn34_checked_content'],True),'check final content-write result')
    add(0x1005be54,branch(0x1005be54,symbols['pn34_checked_archive_close'],True),'check archive flush, error flag and close')
    for site in FWRITE_SITES:
        require(original[site-BASE:site-BASE+4]==branch(site,0x10424bf4,True),'native archive fwrite call differs')
        add(site,branch(site,symbols['pn34_checked_fwrite'],True),'record short archive write in original FILE error flag')
    before=sha(image)
    for p in patches:
        offset=p['address']-BASE;image[offset:offset+len(bytes.fromhex(p['after']))]=bytes.fromhex(p['after'])
    image[START-BASE:END-BASE]=page
    return dict(schema='si34-CM24-save-compat-applied/1',mode=MODE,model_only=True,
        manifest=pin(path),original_raw=dict(bytes=len(original),sha256=sha(original)),
        native_reserved_range=[START,END],actual_gateway_end=gateway_end,elf=m['elf'],page=m['page'],
        symbols=symbols,patches=patches,
        prerequisite_regions=[dict(address=lo,bytes=hi-lo,sha256=sha(original[lo-BASE:hi-BASE])) for lo,hi in guards],
        builder_image_before_sha256=before,builder_image_after_sha256=sha(image),
        existing_target_replacement_supported=False,maximum_pending_temporary_files_per_target=1,
        full_save_functionality_passed=False,helper=pin(__file__))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--compiler',type=Path,default=Path('arm-none-eabi-gcc'))
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();m=build(a.compiler,a.output.resolve())
    print(json.dumps(dict(output=str(a.output),elf=m['elf'],loads=m['loads'],overwrite_supported=False)))


if __name__=='__main__':main()
