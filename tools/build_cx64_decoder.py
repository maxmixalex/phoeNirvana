#!/usr/bin/env python3
"""Compile explicit CX64 decoder for ARM and verify same C on exact host maps."""
import argparse,json,subprocess,sys
from pathlib import Path
from verify_cx64_original_baseline import pin,require
ROOT=Path(__file__).resolve().parents[1]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in('compiler','payload','raw','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    legacy=ROOT/'legacy/CM24/source/boot/compressed';sources=[ROOT/'src/cx64_boot/decoder.c',legacy/'crc32.c',legacy/'vendor/7zip/LzmaDec.c',legacy/'vendor/7zip/Sha256.c',legacy/'memory.c']
    deps=sources+[ROOT/'tests/model/cx64_decoder_fixture.c',ROOT/'src/cx64_boot/pn_cx64_decode.h',legacy/'pn_compressed.c',legacy/'pn_compressed.h',legacy/'component.ld',Path(__file__)]
    pins=[pin(s)for s in deps];commands=[]
    includes=['-I'+str(ROOT/'src/cx64_boot'),'-I'+str(legacy),'-I'+str(legacy/'vendor/7zip')]
    def run(c):
        c=list(map(str,c));commands.append(c);r=subprocess.run(c,capture_output=True,text=True,timeout=60)
        with(out/'build.log').open('a')as f:f.write(json.dumps(c)+'\n'+r.stdout+r.stderr)
        require(r.returncode==0,'CX decoder build or fixture failed; see build.log');return r.stdout
    objects=[]
    for i,s in enumerate(sources):
        obj=out/(str(i)+'.arm.o');objects.append(obj)
        run([a.compiler,'-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fno-pie','-ffunction-sections','-fdata-sections','-fstack-usage','-DZ7_SFX',*includes,'-I'+str(legacy/'freestanding'),'-c',s,'-o',obj])
    elf=out/'decoder.arm.elf'
    run([a.compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,-T,'+str(legacy/'component.ld'),*objects,'-lgcc','-o',elf])
    fixture=out/'native-c-decoder-check';run(['cc','-O2','-std=c11','-DZ7_SFX','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',*includes,*sources[:-1],ROOT/'tests/model/cx64_decoder_fixture.c','-o',fixture])
    test=json.loads(run([fixture,a.payload,a.raw]));require(test['passed']==6 and test['exact_raw_bytes_equal'],'decoder fixture incomplete')
    for r in pins:require(pin(r['path'])==r,'source changed during build')
    captured=out/'source';captured.mkdir()
    for r in pins:
        s=Path(r['path']);d=captured/s.relative_to(ROOT);d.parent.mkdir(parents=True,exist_ok=True);d.write_bytes(s.read_bytes())
    result=dict(schema='cx64-expanded-decoder-build-and-host-check/1',sources=pins,commands=commands,ARM_objects=[pin(o)for o in objects],ARM_elf=pin(elf),fixture=pin(fixture),
        payload=pin(a.payload),raw=pin(a.raw),tests=test,original_CM_sources_unchanged=True,ARM_decoder_executed=False,ordinary_Launcher_executed=False,OS64_runtime_qualified=False)
    (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(test))
if __name__=='__main__':main()
