#!/usr/bin/env python3
"""Bind the ordinary public-SDK promoter to an independently built CX Launcher.

Uses the unchanged promoter C/assembly and compile recipe; no CM acceptance or
private address is inherited. Actual CX execution must qualify the resulting PRG.
"""
import argparse,hashlib,json,struct,subprocess,sys
from pathlib import Path
from si34_launcher_manifest import ROOT,check,file_pin,pinned,read_json
from phoeplatform.storage import verify_binding
from build_si34_container_promote import expected_header

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('binding','launcher-build','compiler','output'):ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--source-mapping',type=Path,help='exact source-only historical proof mapping; never maps artifacts')
    a=ap.parse_args();a.expect_absent=True
    build=read_json(a.launcher_build)
    check(a.binding.resolve()==Path(build['storage_binding']['path']).resolve(),'CX binding path differs')
    relocation=None
    if a.source_mapping is not None:
        from si34_source_evidence_mapping import SourceEvidenceMapping
        relocation=SourceEvidenceMapping(file_pin(a.source_mapping))
    check(build.get('source_mapping')==(file_pin(a.source_mapping)if a.source_mapping else None),'CX Launcher source mapping differs')
    binding=verify_binding(build['storage_binding']['path'],source_relocation=relocation);storage=binding['storage']
    check(build['schema']=='cx64-ordinary-runtime-Launcher-build/1' and build['physical_execution'] is False,
          'independent experimental CX Launcher required')
    runtime=read_json(pinned(build['runtime'],2*1024*1024))
    check(runtime['schema']=='cx64-original-service-modern-runtime/1' and runtime['target']=='cx' and
          build['storage_binding']==runtime['storage_binding']==binding['manifest'] and
          build['storage_identity']==runtime['storage_identity']==storage,'CX Launcher/runtime/container mismatch')
    check(storage['sectors']==8192,'initial CX fresh Standard16 only')
    new=dict(bytes=storage['file_bytes'],sectors=storage['sectors'],uuid=storage['uuid'],sha256=binding['inputs']['container']['sha256'])
    inputs=dict(binding=binding['manifest'],launcher_build=file_pin(a.launcher_build),runtime=build['runtime'],container=binding['inputs']['container'])
    old=None;old_scope=None;native_mode=False
    intent=json.dumps(dict(schema='si34-container-promotion-intent/1',new=new,old=old,
        binding_sha256=binding['manifest']['sha256'],launcher_sha256=inputs['launcher_build']['sha256'],
        stage='/documents/phoe-os.pnsc.tns',target='/phoe-os.pnsc',backup='/phoe-os.previous.pnsc.tns'),
        sort_keys=True,separators=(',',':')).encode()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    (out/'promotion_expected.h').write_text(expected_header(new,old,intent))
    (out/'INTENT.json').write_bytes(intent)
    legacy=ROOT/'legacy/CM24/source';compiler=a.compiler.resolve(strict=True)
    sources=[legacy/'boot/src/start.S',ROOT/'src/installer/ordinary_syscalls.S',
        ROOT/'src/installer/ordinary_promote.c',ROOT/'src/installer/pn_container_promote.c',
        ROOT/'src/stock_container/pnsc_transaction.c',legacy/'boot/compressed/vendor/7zip/Sha256.c',
        legacy/'boot/compressed/memory.c']
    dependencies=sources+[Path(__file__),ROOT/'tools/build_si34_container_promote.py',ROOT/'src/installer/pn_container_promote.h',
        ROOT/'src/stock_container/pnsc_transaction.h',legacy/'boot/loader.ld',
        legacy/'boot/tools/check_pic.py',legacy/'boot/compressed/vendor/7zip/Sha256.h',
        legacy/'boot/compressed/vendor/7zip/7zTypes.h',legacy/'boot/compressed/vendor/7zip/Precomp.h']
    pins={str(p):file_pin(p) for p in dependencies}
    flags=['-Os','-mcpu=arm926ej-s','-marm','-std=c11','-ffreestanding','-fno-builtin',
        '-fno-stack-protector','-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-fpie','-ffunction-sections','-fdata-sections','-DZ7_SFX','-Wall','-Wextra','-Werror',
        '-I'+str(out),'-I'+str(ROOT/'src/installer'),'-I'+str(ROOT/'src/stock_container'),
        '-I'+str(legacy/'boot/compressed/freestanding'),'-I'+str(legacy/'boot/compressed')]
    commands=[]
    def run(cmd):
        cmd=list(map(str,cmd));commands.append(cmd)
        result=subprocess.run(cmd,capture_output=True,text=True,cwd=out)
        with (out/'build.log').open('a')as f:f.write(json.dumps(cmd)+'\n'+result.stdout+result.stderr)
        check(result.returncode==0,'build failed; see build.log')
        return result.stdout
    objects=[]
    for i,source in enumerate(sources):
        obj=out/(str(i)+'.o');run([compiler,*flags,'-c',source,'-o',obj]);objects.append(obj)
    elf=out/'promote.elf';binary=out/'promote.bin';tns=out/'cx-promote.tns'
    run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,--emit-relocs,-T,'+
        str(legacy/'boot/loader.ld'),*objects,'-lgcc','-o',elf])
    (out/'pic-audit.txt').write_text(run([sys.executable,legacy/'boot/tools/check_pic.py',elf]))
    run([compiler.with_name('arm-none-eabi-objcopy'),'-O','binary',elf,binary])
    tns.write_bytes(b'PRG\0'+binary.read_bytes())
    check(all(file_pin(p)==record for p,record in pins.items()),'source changed during build')
    check(all(all(file_pin(record['path'])[key]==record[key] for key in ('bytes','sha256')) for record in inputs.values()),'input bytes changed during build')
    report=dict(schema='cx64-ordinary-container-promoter-build/1',inputs=inputs,sources=pins,
        source_transport_remote='/phoe-os.pnsc.tns',source_native_path='/documents/phoe-os.pnsc.tns',
        target_native_path='/phoe-os.pnsc',backup_native_path='/phoe-os.previous.pnsc.tns',
        backup_in_managed_path_set=not a.expect_absent,
        backup_policy='preserve_without_access' if a.expect_absent else 'verify_exact_predecessor',
        compiler=file_pin(compiler),commands=commands,new_container=new,expected_old_container=old,
        expected_old_pin_scope=old_scope,
        actual_stock_parent_old_bytes_verified=native_mode,old_pin_requires_native_full_read=True,
        immutable_intent=file_pin(out/'INTENT.json'),expected_header=file_pin(out/'promotion_expected.h'),
        artifact=file_pin(tns),elf=file_pin(elf),pic_audit=file_pin(out/'pic-audit.txt'),
        public_Ndless_file_API_only=True,launcher_dispatched=False,guest_executed=False,
        hardware_admitted=False,model_installation_accepted=False,in_place_upgrade=False,user_file_migration=False,
        atomic_power_loss_durability_verified=False,foreign_writer_exclusion_qualified=False,
        recovery='Preserve intent, stage and exact backup. Retry only recognized fully hashed namespace states. Never auto-delete.')
    if relocation is not None:
        relocation.finish();report['source_mapping']=file_pin(a.source_mapping)
    (out/'BUILD.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(dict(build=file_pin(out/'BUILD.json'),artifact=report['artifact'])))
if __name__=='__main__':main()
