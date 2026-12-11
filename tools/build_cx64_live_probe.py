#!/usr/bin/env python3
"""Build an ordinary read-only probe of the actual CX Launcher live guard."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from stock31_live_abi import derive,header,code_header
from verify_cx64_original_baseline import pin,require
ROOT=Path(__file__).resolve().parents[1]


def build(cm,cx,parent,compiler,output,cycle=False):
    d=derive(cm,cx,parent);out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    compiler=Path(compiler).resolve();legacy=ROOT/'legacy/CM24/source/boot'
    selected=out/'cx-live-selected.h';selected.write_text(header(d))
    code=out/'expected_stock_code.h';code.write_text(code_header(d,Path(cx).read_bytes()))
    sources=[ROOT/'src/cx64_probe/start.S',ROOT/('src/cx64_probe/live_cycle.c'if cycle else'src/cx64_probe/live_task.c'),
        ROOT/'src/launcher_v2/pn_live_vfs.c',legacy/'compressed/memory.c']
    dependencies=sources+[Path(__file__),ROOT/'tools/stock31_live_abi.py',ROOT/'tools/stock31_physical_abi.py',
        ROOT/'tools/stock31_abi.py',ROOT/'tools/si34_launcher_handoff/collect_static_closure.py',
        ROOT/'tools/si34_launcher_handoff/read_stock_vfs.py',ROOT/'src/launcher_v2/pn_live_platform.h',
        ROOT/'src/launcher_v2/pn_live_vfs.h',legacy/'loader.ld',legacy/'tools/check_pic.py',
        *[legacy/'include'/n for n in ('pn_compressed_launch.h','pn_stage_record.h','pn_watchdog_reset.h')]]
    pins=[pin(p)for p in dependencies];commands=[]
    flags=['-Os','-mcpu=arm926ej-s','-marm','-std=c11','-ffreestanding','-fno-builtin','-fno-stack-protector',
        '-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fpie','-ffunction-sections',
        '-fdata-sections','-Wall','-Wextra','-Werror','-fstack-usage',
        '-I'+str(ROOT/'src/launcher_v2'),'-I'+str(legacy/'include'),'-I'+str(out),'-include',str(selected)]
    def run(argv):
        argv=list(map(str,argv));commands.append(argv);r=subprocess.run(argv,text=True,capture_output=True,timeout=60)
        with (out/'build.log').open('a')as f:f.write(json.dumps(argv)+'\n'+r.stdout+r.stderr)
        require(r.returncode==0,'live guard compilation failed; see build.log');return r.stdout
    objects=[]
    for i,src in enumerate(sources):
        obj=out/(str(i)+'.o');run([compiler,*flags,'-c',src,'-o',obj]);objects.append(obj)
    elf=out/'live.elf';binary=out/'live.bin';prg=out/'cx-readonly.tns'
    run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,--emit-relocs,-T,'+str(legacy/'loader.ld'),*objects,'-lgcc','-o',elf])
    (out/'pic-audit.txt').write_text(run([sys.executable,legacy/'tools/check_pic.py',elf]))
    run([compiler.with_name('arm-none-eabi-objcopy'),'-O','binary',elf,binary]);prg.write_bytes(b'PRG\0'+binary.read_bytes())
    nm=run([compiler.with_name('arm-none-eabi-nm'),elf]);(out/'symbols.txt').write_text(nm)
    mutation_symbols=('pnl_live_begin','pnl_live_restore','pnl_live_mount','pnl_live_unmount','pnl_live_preemption','pnl_live_uncertain')
    require(all(n in nm for n in mutation_symbols) if cycle else not any(n in nm for n in mutation_symbols),'wrong linked native lifecycle scope')
    require('pn_watchdog_reset_original' not in nm,'unqualified reset linked')
    if cycle:
        import struct
        raw=binary.read_bytes()
        require(not any(struct.pack('<I',v)in raw for v in (0x900a0008,0x90060c00,0x90060000,0x90060008,0x1acce551)),'reset MMIO literals linked')
    require(4<prg.stat().st_size<=65536,'ordinary PRG bound')
    for row in pins:require(pin(row['path'])==row,'source changed during build')
    captured=out/'sources';captured.mkdir()
    for row in pins:
        src=Path(row['path']);dst=captured/src.relative_to(ROOT);dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(src.read_bytes())
    r=dict(schema=('cx64-live-cycle-probe-build/1'if cycle else'cx64-live-task-probe-build/1'),descriptor=d,sources=pins,compiler=pin(compiler),commands=commands,
        header=pin(selected),code_header=pin(code),artifact=pin(prg),elf=pin(elf),pic_audit=pin(out/'pic-audit.txt'),
        calls_native_preemption=cycle,calls_unmount_or_mount=cycle,calls_reset=False,filesystem_write_calls=False,
        original_volume_commit_expected=cycle,uncertain_CX_state_stops_without_reset=True,
        actual_ordinary_task_execution=False,Launcher_handoff_qualified=False,OS64_runtime_qualified=False)
    (out/'BUILD.json').write_text(json.dumps(r,indent=2)+'\n');return r


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cm','cx','parent','compiler','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--cycle',action='store_true',help='call the actual native detach/remount lifecycle after the same guard')
    a=p.parse_args();print(json.dumps(build(a.cm,a.cx,a.parent,a.compiler,a.output,a.cycle)['artifact']))
if __name__=='__main__':main()
