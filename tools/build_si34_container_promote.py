#!/usr/bin/env python3
"""Build a separate ordinary-file PRG; never upload, execute or replace files."""
import argparse,hashlib,json,struct,subprocess,sys
from pathlib import Path
from si34_launcher_manifest import ROOT,check,file_pin,pinned,read_json
from phoeplatform.storage import verify_binding

def array(data):return '{'+','.join(str(x) for x in data)+'}'

def expected_header(new,old,intent):
    token=hashlib.sha256(intent).hexdigest()[:20]
    # Fresh installs keep their small recovery record in the ordinary browser.
    # Existing-container migration retains its historical path and contract;
    # this does not move or grant authority over any earlier record.
    directory=('/documents/' if old is None else '/')+'phoe-install-'+token
    def spec(name,d):
        return 'static const struct pni_expected '+name+'={'+str(d['bytes'])+'u,'+str(d['sectors'])+'u,'+array(bytes.fromhex(d['uuid']))+','+array(bytes.fromhex(d['sha256']))+'};\n'
    absent=dict(bytes=0,sectors=0,uuid='00'*16,sha256='00'*32)
    return ('#include <stdint.h>\nstruct pni_expected { uint32_t bytes,sectors;uint8_t uuid[16],sha256[32]; };\n'+
        '#define PNI_PRESERVE_OLD '+str(int(old is not None))+'u\n'+
        ''.join('#define '+key+' '+json.dumps(directory+suffix)+'\n' for key,suffix in (
            ('PNI_INTENT_DIR',''),('PNI_INTENT_PATH','/intent'),('PNI_PROBE_A','/probe-a'),
            ('PNI_PROBE_B','/probe-b'),('PNI_PROBE_C','/probe-c')))+
        spec('pni_new',new)+spec('pni_old',old or absent)+
        'static const uint8_t pni_intent[]='+array(intent)+';\n'+
        'static const uint8_t pni_probe_a[]={80,78,73,65,0,1,2,3};\n'+
        'static const uint8_t pni_probe_b[]={80,78,73,66,4,5,6,7};\n')

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('binding','launcher-build','compiler','output'):ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--expect-absent',action='store_true')
    ap.add_argument('--previous-measurement',type=Path)
    ap.add_argument('--previous-native-result',type=Path)
    ap.add_argument('--previous-native-parent',type=Path)
    ap.add_argument('--previous-launcher',type=Path)
    a=ap.parse_args()
    native_mode=bool(a.previous_native_result or a.previous_native_parent)
    check(not native_mode or bool(a.previous_native_result and a.previous_native_parent)and not a.previous_measurement,
          'native inventory requires its accepted parent and excludes another old measurement')
    check(a.expect_absent != bool((a.previous_measurement or native_mode)and a.previous_launcher),
          'select absent mode or one exact prior measurement method and Launcher')
    check(not a.expect_absent or not(a.previous_measurement or a.previous_launcher or native_mode),'ambiguous prior state')
    binding=verify_binding(a.binding);storage=binding['storage'];build=read_json(a.launcher_build)
    check(build['schema']=='si34-ordinary-launcher-live-VFS-build/2' and
          build['physical_launch_allowed'] is False and build['stock_handoff_qualified'] is False,
          'requires experimental exact Launcher build')
    identity=bytes.fromhex(storage['uuid'])+struct.pack('<4I',storage['sectors'],storage['file_bytes'],1,0)
    runtime=read_json(pinned(build['runtime'],1024*1024))
    if 'capacity_family' in build:
        from si34_capacity_family import verify as verify_family
        family=verify_family(pinned(build['capacity_family'],2*1024*1024))
        check(family['runtime']==build['runtime'] and build['capacity_binding']==binding['manifest'] and
              build['storage_identity']==storage and build['identity_hex']==identity.hex() and
              any(x==dict(binding=binding['manifest'],storage=storage)for x in family['capacities']),
              'common runtime/Launcher/container binding differs')
        check(a.expect_absent,'fixed-capacity fresh installation cannot replace a user container; export/import migration is required')
    else:
        check(build['identity_hex']==identity.hex() and runtime['storage_binding']==binding['manifest'] and
              runtime['storage_identity']==storage,'Launcher/runtime/container binding differs')
    new=dict(bytes=storage['file_bytes'],sectors=storage['sectors'],uuid=storage['uuid'],
             sha256=binding['inputs']['container']['sha256'])
    inputs=dict(binding=file_pin(a.binding),launcher_build=file_pin(a.launcher_build),runtime=build['runtime'],
                container=binding['inputs']['container'])
    old=None;old_scope=None
    if not a.expect_absent:
        previous=read_json(a.previous_launcher)
        if native_mode:
            from si34_native_container_pin import from_native
            row,refs,old_scope=from_native(a.previous_native_result,a.previous_native_parent);inputs.update(refs)
        else:
            measured=read_json(a.previous_measurement)
            check(measured['schema']=='si34-integrated-reset-native-file-comparison/1', 'unsupported measurement schema')
            row=measured['container_before'];inputs['previous_measurement']=file_pin(a.previous_measurement)
        previous_id=bytes.fromhex(previous['identity_hex'])
        check(len(previous_id)==32 and struct.unpack('<4I',previous_id[16:])==(15555,31879168,1,0) and
              row['path']=='A:\\phoe-os.pnsc' and row['bytes']==31879168 and row['attr']==32 and
              len(bytes.fromhex(row['sha256']))==32,'old file identity differs')
        old=dict(bytes=row['bytes'],sectors=15555,uuid=previous_id[:16].hex(),sha256=row['sha256'])
        check(old['uuid']!=new['uuid'] and old['sha256']!=new['sha256'],'old and new must be distinct')
        inputs['previous_launcher']=file_pin(a.previous_launcher)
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
        ROOT/'src/stock_container/pnsc_transaction.c',ROOT/'src/boot_hash/pn_sha256_armv5.c',
        legacy/'boot/compressed/vendor/openssl/sha256-armv4.S',
        legacy/'boot/compressed/memory.c']
    dependencies=sources+[Path(__file__),ROOT/'src/installer/pn_container_promote.h',
        ROOT/'src/stock_container/pnsc_transaction.h',legacy/'boot/loader.ld',
        legacy/'boot/tools/check_pic.py',legacy/'boot/compressed/vendor/7zip/Sha256.h',
        legacy/'boot/compressed/vendor/7zip/7zTypes.h',legacy/'boot/compressed/vendor/7zip/Precomp.h',
        legacy/'boot/compressed/vendor/openssl/arm_arch.h',
        legacy/'boot/compressed/vendor/openssl/SOURCE-PROVENANCE.json']
    if native_mode:dependencies += [ROOT/'tools/si34_native_container_pin.py',ROOT/'tools/si34_reset_inventory_compare.py',
        ROOT/'tools/report_si34_return_inventory.py',ROOT/'tools/validate_si34_usb_cable_model.py',ROOT/'tools/si34_usb_cable_profile.py']
    pins={str(p):file_pin(p) for p in dependencies}
    flags=['-Os','-mcpu=arm926ej-s','-marm','-std=c11','-ffreestanding','-fno-builtin',
        '-fno-stack-protector','-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-fpie','-ffunction-sections','-fdata-sections','-DZ7_SFX','-Wall','-Wextra','-Werror',
        '-I'+str(out),'-I'+str(ROOT/'src/installer'),'-I'+str(ROOT/'src/stock_container'),
        '-I'+str(legacy/'boot/compressed/freestanding'),'-I'+str(legacy/'boot/compressed'),
        '-I'+str(legacy/'boot/compressed/vendor/7zip')]
    commands=[]
    def run(cmd):
        cmd=list(map(str,cmd));commands.append(cmd)
        result=subprocess.run(cmd,capture_output=True,text=True,cwd=out)
        with (out/'build.log').open('a')as f:f.write(json.dumps(cmd)+'\n'+result.stdout+result.stderr)
        check(result.returncode==0,'build failed; see build.log')
        return result.stdout
    objects=[]
    for i,source in enumerate(sources):
        extra=['-D__ARM_ARCH__=5','-D__ARM_MAX_ARCH__=5'] if source.name=='sha256-armv4.S' else []
        obj=out/(str(i)+'.o');run([compiler,*flags,*extra,'-c',source,'-o',obj]);objects.append(obj)
    elf=out/'promote.elf';binary=out/'promote.bin';tns=out/'si34-promote.tns'
    run([compiler,'-nostdlib','-mcpu=arm926ej-s','-marm','-Wl,--gc-sections,--emit-relocs,-T,'+
        str(legacy/'boot/loader.ld'),*objects,'-lgcc','-o',elf])
    (out/'pic-audit.txt').write_text(run([sys.executable,legacy/'boot/tools/check_pic.py',elf]))
    run([compiler.with_name('arm-none-eabi-objcopy'),'-O','binary',elf,binary])
    tns.write_bytes(b'PRG\0'+binary.read_bytes())
    check(all(file_pin(p)==record for p,record in pins.items()),'source changed during build')
    check(all(file_pin(record['path'])==record for record in inputs.values()),'input changed during build')
    report=dict(schema='si34-ordinary-container-promoter-build/1',inputs=inputs,sources=pins,
        source_transport_remote='/phoe-os.pnsc.tns',source_native_path='/documents/phoe-os.pnsc.tns',
        target_native_path='/phoe-os.pnsc',backup_native_path='/phoe-os.previous.pnsc.tns',
        backup_in_managed_path_set=not a.expect_absent,
        backup_policy='preserve_without_access' if a.expect_absent else 'verify_exact_predecessor',
        compiler=file_pin(compiler),commands=commands,
        software_sha256='OpenSSL 3.0.13 ARMv4 integer routine with checked streaming ABI; complete file checks retained',
        new_container=new,expected_old_container=old,
        expected_old_pin_scope=old_scope,
        actual_stock_parent_old_bytes_verified=native_mode,old_pin_requires_native_full_read=True,
        immutable_intent=file_pin(out/'INTENT.json'),expected_header=file_pin(out/'promotion_expected.h'),
        artifact=file_pin(tns),elf=file_pin(elf),pic_audit=file_pin(out/'pic-audit.txt'),
        public_Ndless_file_API_only=True,launcher_dispatched=False,guest_executed=False,
        hardware_admitted=False,model_installation_accepted=False,in_place_upgrade=False,user_file_migration=False,
        atomic_power_loss_durability_verified=False,foreign_writer_exclusion_qualified=False,
        recovery='Preserve intent, stage and exact backup. Retry only recognized fully hashed namespace states. Never auto-delete.')
    (out/'BUILD.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(dict(build=file_pin(out/'BUILD.json'),artifact=report['artifact'])))
if __name__=='__main__':main()
