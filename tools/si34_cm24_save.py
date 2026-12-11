#!/usr/bin/env python3
"""Build/apply an explicit model-only CM24 save-compatibility module.

The initial rename-probe mode only qualifies the original filesystem primitive.
It never saves a user document and must not be called a save-integrity fix.
"""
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

ROOT = Path(__file__).resolve().parents[1]
BASE, START, END, SITE = 0x10000000, 0x1153b000, 0x1153c000, 0x1005bbe0


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition: raise ValueError(message)


def branch(source, target):
    delta = target-source-8
    require(delta % 4 == 0 and -(1 << 25) <= delta < 1 << 25, 'ARM branch range/alignment')
    return struct.pack('<I', 0xea000000 | ((delta >> 2) & 0xffffff))


def elf_image(path):
    with path.open('rb') as f:
        elf = ELFFile(f)
        require(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM', 'not ARM32 LE ELF')
        symbols = {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        page = bytearray(END-START); occupied = bytearray(END-START)
        loads = []
        for segment in elf.iter_segments():
            if segment['p_type'] != 'PT_LOAD': continue
            va, memsz, filesz = (segment[x] for x in ('p_vaddr','p_memsz','p_filesz'))
            require(filesz <= memsz and START <= va < va+memsz <= END, 'ELF outside reserved compatibility page')
            require(segment['p_flags'] in (5,6), 'compatibility ELF needs separate RX/RW loads')
            start = va-START
            require(not any(occupied[start:start+memsz]), 'overlapping ELF loads')
            occupied[start:start+memsz] = b'\1'*memsz
            page[start:start+filesz] = segment.data()
            loads.append(dict(virtual=va, memory_bytes=memsz, file_bytes=filesz, flags=segment['p_flags']))
        require(loads and symbols['__pn34_save_end'] <= END, 'empty/oversize compatibility ELF')
        entry=symbols['pn34_save_probe']
        require(elf['e_entry']==entry and entry%4==0 and
            any(s['flags']==5 and s['virtual']<=entry<s['virtual']+s['memory_bytes'] for s in loads),
            'probe entry outside executable load')
        mode=symbols['pn34_save_probe_mode']-START
        require(page[mode:mode+4]==struct.pack('<I',1), 'wrong compiled probe mode')
        return page, symbols, loads


def build(compiler, output):
    require(not output.exists(), 'output exists')
    output.mkdir(parents=True)
    compiler = str(Path(shutil.which(str(compiler)) or compiler).resolve(strict=True))
    saved=output/'source';saved.mkdir()
    source=saved/'cm24_save_probe.c';linker=saved/'cm24_save.ld';helper=saved/Path(__file__).name
    provenance=[pin(ROOT/'src/compat/cm24_save_probe.c'),pin(ROOT/'src/compat/cm24_save.ld'),pin(__file__)]
    for original,target in zip((ROOT/'src/compat/cm24_save_probe.c',ROOT/'src/compat/cm24_save.ld',Path(__file__)),
                               (source,linker,helper)):
        shutil.copyfile(original,target)
    elf = output/'save-rename-probe.elf'
    command = [compiler, '-Os', '-mcpu=arm926ej-s', '-marm', '-ffreestanding',
        '-fno-builtin', '-fno-stack-protector', '-fno-pic', '-fno-pie', '-nostdlib',
        '-Wl,--build-id=none', '-Wl,-T,'+str(linker), str(source), '-o', str(elf)]
    result = subprocess.run(command, text=True, capture_output=True)
    (output/'build.stdout.log').write_text(result.stdout)
    (output/'build.stderr.log').write_text(result.stderr)
    result.check_returncode()
    page,symbols,loads = elf_image(elf)
    blob = output/'save-rename-probe.page.bin';blob.write_bytes(page)
    report = dict(schema='si34-CM24-save-compat-build/1', mode='rename-probe',
        model_only=True, completed_save_fix=False, compiler=pin(compiler),
        compiler_version=subprocess.check_output([compiler,'--version'],text=True).splitlines()[0],
        command=command, elf=pin(elf), page=pin(blob), symbols=symbols, loads=loads,
        source=[pin(source),pin(linker),pin(helper)], source_provenance=provenance,
        required_gateway_end_at_most=START,
        native_reserved_range=[START,END], native_physical_launch_authorized=False)
    (output/'save-compat.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


def apply_save_patch(image, original_raw, manifest_path, gateway_end):
    """Root builder API: exact original image + independently bounded gateway."""
    mode=json.loads(Path(manifest_path).read_text()).get('mode')
    if mode=='staged-no-replace-v1':
        from si34_cm24_save_guard import apply_guard_patch
        return apply_guard_patch(image,original_raw,manifest_path,gateway_end)
    require(isinstance(image,bytearray), 'mutable builder image required')
    require(len(original_raw)==RAW_BYTES and sha(original_raw)==RAW_SHA, 'exact original CM24 raw required')
    require(gateway_end <= START and len(image) >= END-BASE, 'native module bounds differ')
    path=Path(manifest_path).resolve(strict=True);m=json.loads(path.read_text())
    require(m['schema']=='si34-CM24-save-compat-build/1' and m['mode']=='rename-probe', 'unsupported compat mode')
    for entry in (m['elf'],m['page'],*m['source']):
        require(same_pin(pin(entry['path']),entry), 'compatibility input changed')
    page,symbols,loads=elf_image(Path(m['elf']['path']))
    require(symbols==m['symbols'] and loads==m['loads'] and sha(page)==m['page']['sha256'], 'ELF manifest differs')
    before=original_raw[SITE-BASE:SITE-BASE+4]
    require(before==struct.pack('<I',0xe92d4ff0), 'native writer prologue differs')
    require(image[SITE-BASE:SITE-BASE+4]==before, 'builder already changed native writer')
    require(image[START-BASE:END-BASE]==bytes(END-START), 'compatibility reservation is not empty')
    entry=symbols['pn34_save_probe'];after=branch(SITE,entry)
    before_sha=sha(image)
    image[START-BASE:END-BASE]=page
    image[SITE-BASE:SITE-BASE+4]=after
    return dict(schema='si34-CM24-save-compat-applied/1', mode=m['mode'], model_only=True,
        manifest=pin(path), original_raw=dict(bytes=len(original_raw),sha256=sha(original_raw)),
        native_reserved_range=[START,END], actual_gateway_end=gateway_end,
        elf=m['elf'], page=m['page'], symbols=symbols,
        patch=dict(address=SITE,before=before.hex(),after=after.hex(),target=entry),
        builder_image_before_sha256=before_sha,builder_image_after_sha256=sha(image),
        completed_save_fix=False, original_document_serializer_called=False,
        helper=pin(__file__))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--compiler',type=Path,default=Path('arm-none-eabi-gcc'))
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=build(a.compiler,a.output.resolve())
    print(json.dumps(dict(output=str(a.output),elf=r['elf'],loads=r['loads'])))


if __name__=='__main__':main()
