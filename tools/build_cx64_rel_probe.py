#!/usr/bin/env python3
"""Build a normal PRG using independently decoded original CX REL services."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

from stock31_abi import extract
from verify_cx64_original_baseline import pin, require

ROOT = Path(__file__).resolve().parents[1]


def build(raw, compiler, output):
    descriptor = extract(raw, 'cx')
    compiler = Path(compiler).resolve(strict=True)
    out = Path(output).resolve(); out.mkdir(parents=True, exist_ok=False)
    legacy = ROOT/'legacy/CM24/source/boot'
    linker, pic = legacy/'loader.ld', legacy/'tools/check_pic.py'
    header = out/'selected.h'
    header.write_text('\n'.join([
        '#define PN_STOCK31_SIGNATURE '+hex(descriptor['signature'])+'u',
        '#define PN_STOCK31_PRODUCT 0x100u', '#define PN_STOCK31_RAM (64u<<20)',
        *['#define PN_STOCK31_'+name.upper()+' '+hex(row['address'])+'u'
          for name,row in descriptor['functions'].items()], '']))
    sources = [ROOT/'src/cx64_probe/start.S', ROOT/'src/cx64_probe/rel_read_only.c',
        ROOT/'src/stock_container/stock31_selected.c', ROOT/'src/stock_container/pnst_rel31_io.c',
        legacy/'compressed/memory.c']
    dependencies = sources+[linker,pic,Path(__file__),ROOT/'tools/stock31_abi.py',
        ROOT/'src/stock_container/stock31_selected.h',ROOT/'src/stock_container/pnst_rel31_io.h',
        ROOT/'src/stock_container/rel31_file_service.h',ROOT/'src/stock_container/stock_container.h',
        ROOT/'src/stock_container/pnsc_transaction.h',ROOT/'src/virtual_disk/pnvb_block.h']
    source_pins = [pin(p) for p in dependencies]
    flags = ['-Os','-mcpu=arm926ej-s','-marm','-std=c11','-ffreestanding','-fno-builtin',
        '-fno-stack-protector','-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-fpie','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-fstack-usage',
        '-I'+str(ROOT/'src/stock_container'),'-I'+str(ROOT/'src/virtual_disk'),'-include',str(header)]
    commands = []
    def run(command):
        command = list(map(str,command)); commands.append(command)
        result = subprocess.run(command,capture_output=True,text=True,timeout=60)
        with (out/'build.log').open('a') as log:
            log.write(json.dumps(command)+'\n'+result.stdout+result.stderr)
        require(result.returncode==0,'REL probe compile or PIC audit failed; see build.log')
        return result.stdout
    objects = []
    for index,source in enumerate(sources):
        obj = out/(str(index)+'.o');run([compiler,*flags,'-c',source,'-o',obj]);objects.append(obj)
    elf,binary,prg = out/'readonly.elf',out/'readonly.bin',out/'cx-readonly.tns'
    run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm',
         '-Wl,--gc-sections,--emit-relocs,-T,'+str(linker),*objects,'-lgcc','-o',elf])
    (out/'pic-audit.txt').write_text(run([sys.executable,pic,elf]))
    run([compiler.with_name('arm-none-eabi-objcopy'),'-O','binary',elf,binary])
    prg.write_bytes(b'PRG\0'+binary.read_bytes())
    require(32<=prg.stat().st_size<=65536,'ordinary probe self-file bound')
    disassembly = run([compiler.with_name('arm-none-eabi-objdump'),'-d',elf])
    (out/'readonly.disassembly.txt').write_text(disassembly)
    svcs = sorted(int(x,16) for x in re.findall(r'\bsvc\s+0x([0-9a-f]+)\b',disassembly))
    require(svcs==[0,1,3,5,6,14,30,74],'unexpected public services in REL probe')
    for item in source_pins:require(pin(item['path'])==item,'source changed during build')
    receipt = dict(schema='cx64-native-REL-ordinary-probe-build/1',descriptor=descriptor,
        compiler=pin(compiler),sources=source_pins,commands=commands,artifact=pin(prg),elf=pin(elf),
        header=pin(header),pic_audit=pin(out/'pic-audit.txt'),
        disassembly=pin(out/'readonly.disassembly.txt'),embedded_public_SVC_numbers=svcs, used_public_SVC_numbers=[5,6,14,30],
        native_REL_operations=['open-readonly','read','seek','close'],
        direct_file_writes=False,guest_executed=False,OS64_qualified=False)
    (out/'BUILD.json').write_text(json.dumps(receipt,indent=2)+'\n')
    return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','compiler','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=build(a.raw,a.compiler,a.output);print(json.dumps(r['artifact']))


if __name__=='__main__':main()
