#!/usr/bin/env python3
"""Compile a selected physical adapter and an ordinary read-only metadata PRG."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from stock31_physical_abi import recover, generate
from verify_cx64_original_baseline import pin, require

ROOT=Path(__file__).resolve().parents[1]


def build(cm,cx,compiler,output):
    descriptor=recover(cm,cx)['cx'];out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    compiler=Path(compiler).resolve();legacy=ROOT/'legacy/CM24/source/boot';header=out/'cx-physical-selected.h';header.write_text(generate(descriptor))
    sources=[ROOT/'src/cx64_probe/start.S',ROOT/'src/cx64_probe/physical_metadata.c',legacy/'compressed/memory.c']
    dependencies=sources+[legacy/'loader.ld',legacy/'tools/check_pic.py',Path(__file__),ROOT/'tools/stock31_physical_abi.py',
        ROOT/'src/resident/resident_stock31_platform.h',ROOT/'src/resident/resident_physical31.c',ROOT/'src/resident/resident_physical31.h',
        ROOT/'src/resident/resident31.h',ROOT/'src/resident/resident_format3.h',ROOT/'src/stock_container/stock_container.h',
        ROOT/'src/stock_container/pnsc_transaction.h',ROOT/'src/stock_container/pnst_rel31_io.h',
        ROOT/'src/stock_container/pnst_rel31_cycle.h',ROOT/'src/virtual_disk/pnvb_block.h']
    pins=[pin(p)for p in dependencies];commands=[]
    def run(command):
        command=list(map(str,command));commands.append(command)
        result=subprocess.run(command,text=True,capture_output=True,timeout=60)
        with (out/'build.log').open('a')as log:log.write(json.dumps(command)+'\n'+result.stdout+result.stderr)
        require(result.returncode==0,'CX physical probe compilation failed; see build.log')
        return result.stdout
    flags=['-Os','-mcpu=arm926ej-s','-marm','-std=c11','-ffreestanding','-fno-builtin','-fno-stack-protector',
        '-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fpie','-ffunction-sections','-fdata-sections',
        '-Wall','-Wextra','-Werror','-fstack-usage','-I'+str(ROOT/'src/resident'),'-I'+str(ROOT/'src/stock_container'),
        '-I'+str(ROOT/'src/virtual_disk'),'-include',str(header)]
    objects=[]
    for i,source in enumerate(sources):
        obj=out/(str(i)+'.o');run([compiler,*flags,'-c',source,'-o',obj]);objects.append(obj)
    elf=out/'metadata.elf';prg=out/'cx-readonly.tns';binary=out/'metadata.bin'
    run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,--emit-relocs,-T,'+str(legacy/'loader.ld'),*objects,'-lgcc','-o',elf])
    (out/'pic-audit.txt').write_text(run([sys.executable,legacy/'tools/check_pic.py',elf]))
    run([compiler.with_name('arm-none-eabi-objcopy'),'-O','binary',elf,binary]);prg.write_bytes(b'PRG\0'+binary.read_bytes())
    require(4<len(prg.read_bytes())<=65536,'metadata PRG size')
    component=out/'resident_physical31-cx.o'
    # This separately compiled object is not linked into the ordinary probe.
    run([compiler,*flags,'-DPN_RESIDENT_FORMAT3=1','-DPNR_PHYSICAL31=1','-c',ROOT/'src/resident/resident_physical31.c','-o',component])
    for row in pins:require(pin(row['path'])==row,'source changed during build')
    r=dict(schema='cx64-physical-metadata-probe-build/1',descriptor=descriptor,sources=pins,compiler=pin(compiler),
        header=pin(header),elf=pin(elf),artifact=pin(prg),pic_audit=pin(out/'pic-audit.txt'),
        selected_physical_component_object=pin(component),commands=commands,
        ordinary_probe_calls=['existing VBF capacity','existing disk info','local geometry computation'],
        creates_or_destroys_native_handles=False,filesystem_writes=False,
        selected_physical_component_executed=False,OS64_runtime_qualified=False,physical_execution=False)
    (out/'BUILD.json').write_text(json.dumps(r,indent=2)+'\n');return r


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cm','cx','compiler','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=build(a.cm,a.cx,a.compiler,a.output);print(json.dumps(r['artifact']))


if __name__=='__main__':main()
