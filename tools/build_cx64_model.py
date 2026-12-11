#!/usr/bin/env python3
"""Derive a CX-only cold/public-SDK model from exact archived original source.

Builds native host code only. Does not create NANDs, restore snapshots, or run CPU.
"""
import argparse
import difflib
import json
import shutil
import subprocess
import sys
import platform
from pathlib import Path

from verify_cx64_original_baseline import SOURCE_MANIFEST_SHA, SOURCE_PREFIX, checked, pin, require
from si34_cp15_audit_profile import apply as apply_mva

ROOT=Path(__file__).resolve().parents[1]
PROFILE=ROOT/'models/profiles/cx64-original'
CORE='core-usb-pmu-pl022-v2/'
FRONT='headless-usb-pmu-pl022-v2/'


def replace(text, old, new, count=1):
    require(text.count(old)==count, 'exact model source anchor differs: '+old[:90])
    return text.replace(old,new)


def derive(source, out):
    source=Path(source).resolve(); out=Path(out).resolve()
    require(not out.exists(), 'output exists')
    require(sys.byteorder=='little' and platform.machine()=='x86_64',
            'PN0206 build currently binds the verified little-endian x86_64 snapshot ABI')
    manifest=checked(source/'CHECKPOINT-MANIFEST.json', {'sha256':SOURCE_MANIFEST_SHA})
    entries=json.loads(Path(manifest['path']).read_text())['files']
    originals=[]
    for item in entries:
        name=item['path']
        if not name.startswith(SOURCE_PREFIX): continue
        rel=name[len(SOURCE_PREFIX):]
        if Path(rel).name in ('phoe-harness','firebird-send'): continue
        require(rel.startswith((CORE,FRONT)) and '..' not in Path(rel).parts, 'unexpected source member')
        originals.append((rel,checked(source/name,item)))
    require(len(originals)>65, 'incomplete original model source')
    for rel,item in originals:
        target=out/rel;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(item['path'],target)
    lock=ROOT/'evidence/model-source-import.json'
    locked={x['path']:x for x in json.loads(lock.read_text())['files']}
    donors=[]
    # These four imported files contain no CM identity or OS absolute addresses.
    # flash changes are audited COW/known-state hardening on the shared legacy controller.
    for name in ('flash.cpp','flash.h','emu.h','nand_audit.inc'):
        p=ROOT/'models/firebird'/CORE/name
        donors.append(checked(p,locked[str(p.relative_to(ROOT))]))
        require('pn_cm_identity' not in p.read_text(), 'CM identity in common donor')
        shutil.copyfile(p,out/CORE/name)
    profiles=[pin(PROFILE/x) for x in ('cx_profile.h','frontend_gate.inc')]
    for x in profiles:shutil.copyfile(x['path'],out/Path(x['path']).name)
    changes=[]

    def edit(rel, transform):
        path=out/rel; before=path.read_text();after=transform(before)
        require(after!=before,'empty patch '+rel)
        path.write_text(after)
        changes.append(''.join(difflib.unified_diff(before.splitlines(True),after.splitlines(True),
            fromfile=rel+' (input)',tofile=rel+' (CX derived)')))

    def emu(s):
        s='#include "../cx_profile.h"\n'+s
        marker='        path_boot1 = std::string(snapshot.header.path_boot1);'
        gate='''        pn_cx64_tag cx_tag;
        if(snapshot.header.sig != SNAPSHOT_SIG ||
           snapshot.header.version != PN_CX64_SNAPSHOT_VERSION ||
           !snapshot_read(&snapshot,&cx_tag,sizeof cx_tag) ||
           !pn_cx64_check_tag(snapshot.header.version,&cx_tag) ||
           !memchr(snapshot.header.path_boot1,0,sizeof snapshot.header.path_boot1) ||
           !memchr(snapshot.header.path_flash,0,sizeof snapshot.header.path_flash)) {
            gzclose(gzf); return false;
        }
        snapshot.nand_state_version=1;
        snapshot.header.version=PN_USBMODE_SNAPSHOT_VER;
        // Only new CX pairs can reach this explicit host path binding.
        for(unsigned role=0;role<2;++role) {
            char *dest=role?snapshot.header.path_flash:snapshot.header.path_boot1;
            const char *p=getenv(role?"PN_AUDIT_SNAPSHOT_FLASH":"PN_AUDIT_SNAPSHOT_BOOT1");
            if(p) { if(strlen(p)>=512) { gzclose(gzf);return false; } strcpy(dest,p); }
        }
'''
        s=replace(s,marker,gate+marker)
        s=replace(s,'                || !flash_read_settings(&sdram_size, &product, &features, &asic_user_flags)',
            '                || !flash_read_settings(&sdram_size, &product, &features, &asic_user_flags)\n'+
            '                || !pn_cx64_tuple(product,features,sdram_size,asic_user_flags)')
        s=replace(s,'    snapshot.header.version = PN_USBMODE_SNAPSHOT_VER;',
                    '    snapshot.header.version = PN_CX64_SNAPSHOT_VERSION;')
        old='    if(!snapshot_write(&snapshot, &snapshot.header, sizeof(snapshot.header))\n            || !flash_suspend(&snapshot)'
        new='''    const pn_cx64_tag cx_tag=pn_cx64_identity();
    if(!pn_cx64_tuple(product,features,mem_areas[1].size,asic_user_flags) ||
       !snapshot_write(&snapshot,&snapshot.header,sizeof snapshot.header) ||
       !snapshot_write(&snapshot,&cx_tag,sizeof cx_tag)) { gzclose(gzf);return false; }
    snapshot.nand_state_version=1;
    snapshot.header.version=PN_USBMODE_SNAPSHOT_VER;
    if(!flash_suspend(&snapshot)'''
        s=replace(s,old,new)
        return replace(s,'FILE *fp = fopen_utf8(file, "wb");','FILE *fp = fopen_utf8(file, "wbx");')
    edit(CORE+'emu.cpp',emu)

    def flash(s):
        s='#include "../cx_profile.h"\n'+s
        s=replace(s,'nand_state nand;',
            'static_assert(sizeof(nand_state)==4232 && sizeof(arm_state)==204,"CX snapshot structure ABI differs");\nnand_state nand;')
        s=replace(s,'    const uint32_t extension[4] = {0x31434e50u, 1u, nand_cx_address_remaining, 0u};',
                  '    uint32_t extension[4];\n    if(!pn_cx64_controller_pack(extension,nand_controller_known,nand_cx_address_remaining)) return false;')
        old='''           extension[0] != 0x31434e50u || extension[1] != 1 ||
           extension[2] > 3 || extension[3] != 0) return false;
        nand_cx_address_remaining = extension[2];'''
        s=replace(s,old,'           !pn_cx64_controller_unpack(extension,&nand_cx_address_remaining)) return false;')
        return s+'''\nextern "C" void pn_cx64_controller_json(FILE *out) {
    fprintf(out,",\\"cx_nand_controller\\":{\\"known\\":%s,\\"remaining_address_bytes\\":%u,"
        "\\"state\\":%d,\\"row\\":%u,\\"column\\":%u,\\"address_state\\":%u,"
        "\\"buffer_position\\":%d,\\"raw_page_bytes\\":%u,\\"page_count\\":%u}",
        nand_controller_known?"true":"false",nand_cx_address_remaining,nand.state,
        nand.nand_row,nand.nand_col,nand.nand_addr_state,nand.nand_buffer_pos,
        nand.metrics.page_size,nand.metrics.num_pages);
}
'''
    edit(CORE+'flash.cpp',flash)
    edit(CORE+'coproc.cpp',lambda s:replace(s,
        '    uint32_t value = reg(insn >> 12 & 15);',
        '    uint32_t value = reg(insn >> 12 & 15);\n    pn_audit_cp15(insn,value);'))
    edit(CORE+'misc.c',lambda s:replace(s,
        'void nandctl_cx_write_word(uint32_t addr, uint32_t value)\n{',
        'void nandctl_cx_write_word(uint32_t addr, uint32_t value)\n{\n    pn_audit_controller(addr,value);'))
    mva=apply_mva(out)
    edit(CORE+'nand_audit.inc',lambda s:replace(s,'legacy-cm-nand-audit/2-mva-runs','cx64-nand-audit/1-mva-runs'))

    def frontend(s):
        s='#include "../cx_profile.h"\n'+s
        s=replace(s,'static FILE *trace_file;',
            'extern "C" void pn_cx64_controller_json(FILE *);\nstatic FILE *trace_file;')
        s=replace(s,'extern "C" void pn_machine_reset() { if (observing) ++machine_resets; }',
            'extern "C" void pn_machine_reset() { if(observing) {\n'+
            '    ++machine_resets;\n'+
            '    if(trace_file) { fputs("{\\"kind\\":\\"unsupported-cx-machine-reset\\",\\"effect_executed\\":false}\\n",trace_file);fflush(trace_file); }\n'+
            '    fputs("CX machine reset semantics are not qualified; stopped before reset effects\\n",stderr);exit(96);\n'+
            '} }')
        s=replace(s,'int main(int argc, char **argv) {',
            '#include "../frontend_gate.inc"\nint main(int argc, char **argv) {\n'+
            '    if(!pn_cx64_arguments(argc,argv)) { fputs("CX public CLI rejected before input open\\n",stderr);return 2; }\n'+
            '    const char *cx_mode=nullptr;')
        s=replace(s,'        else if (arg == "--model") model = next();',
            '        else if (arg == "--cx-mode") cx_mode=next();\n        else if (arg == "--model") model = next();')
        marker='    observed_model = model;'
        gate='''    if(strcmp(model,"cx") || !cx_mode ||
       (strcmp(cx_mode,"cold") && strcmp(cx_mode,"ordinary")) ||
       step_limit==0 || step_limit>12000000000ull || wall_seconds==0 || wall_seconds>330 ||
       guest_time_limit_ns==0 || guest_time_limit_ns>90000000000ull ||
       !stop_on_fault || !stop_on_bad || trace_limit>20000 || io_trace_limit>20000 ||
       nnse_on_legacy || timed_key_events.size()+timed_touch_events.size()>64 || frame_events.size()>16) {
        fputs("CX mode/identity/budget gate rejected\\n",stderr);return 2;
    }
    const bool cx_cold=!strcmp(cx_mode,"cold");
    if(cx_cold ? (snapshot_in || !boot1 || !flash || !have_entry || entry!=0 ||
                 guest_time_limit_ns>60000000000ull || !usb_actions.empty() ||
                 !timed_key_events.empty() || !timed_touch_events.empty()) :
                (!snapshot_in || boot1 || flash || have_entry)) {
        fputs("CX fresh Boot1/ordinary pair roles rejected\\n",stderr);return 2;
    }
    if(!usb_actions.empty() && (usb_actions.size()!=2 ||
        usb_actions[0].kind!=USB_PUT || usb_actions[1].kind!=USB_GET ||
        usb_actions[0].remote!="/cx-readonly.tns" || usb_actions[1].remote!="/cx-readonly.tns" ||
        !timed_key_events.empty() || !timed_touch_events.empty() || !frame_events.empty())) {
        fputs("CX public SDK transfer shape rejected\\n",stderr);return 2;
    }
    if(!getenv("PN_NAND_AUDIT") || !getenv("PN_NAND_DELTA")) {
        fputs("CX requires fresh audit and delta outputs\\n",stderr);return 2;
    }
    for(const auto &event:timed_key_events) if(event.at>=guest_time_limit_ns) return 2;
    for(const auto &event:timed_touch_events) if(event.at>=guest_time_limit_ns) return 2;
    for(const auto &event:frame_events) if(event.at>=guest_time_limit_ns) return 2;
    if(!usb_actions.empty() && (!timed_usb_after || usb_after>=guest_time_limit_ns)) return 2;
    std::vector<std::string> outputs={snapshot_out,trace_path,summary_path,frame_path,
        getenv("PN_NAND_AUDIT"),getenv("PN_NAND_DELTA")};
    for(const auto &action:usb_actions) if(action.kind==USB_GET) outputs.push_back(action.local);
    for(size_t i=0;i<outputs.size();++i) {
        if(!pn_cx64_fresh_output(outputs[i])) {
            fputs("CX outputs must be fresh absolute paths\\n",stderr);return 2;
        }
        for(size_t j=0;j<i;++j) if(outputs[i]==outputs[j]) return 2;
    }
'''
        s=replace(s,marker,gate+marker)
        s=replace(s,'    if (!nand_initialize(flash_bytes == 132 * 1024 * 1024, flash)) return 2;',
            '    if(flash_bytes!=132*1024*1024 || !nand_initialize(true,flash)) return 2;\n'+
            '    uint32_t cx_ram,cx_product,cx_features,cx_user;\n'+
            '    if(!flash_read_settings(&cx_ram,&cx_product,&cx_features,&cx_user) ||\n'+
            '       !pn_cx64_tuple(cx_product,cx_features,cx_ram,cx_user)) { fputs("CX NAND manufacturing tuple differs\\n",stderr);return 2; }')
        s=replace(s,'        PN_USBMODE_SNAPSHOT_VER,','        PN_CX64_SNAPSHOT_VERSION,')
        s=replace(s,'trace_file = fopen(trace_path, "w");','trace_file = fopen(trace_path, "wx");')
        s=replace(s,'FILE *out = summary_path ? fopen(summary_path, "w") : stdout;',
                    'FILE *out = summary_path ? fopen(summary_path, "wx") : stdout;')
        s=replace(s,'FILE *f = fopen(frame_path, "wb");','FILE *f = fopen(frame_path, "wbx");')
        old='    pn_print_usbmode_profile(out);'
        require(s.count(old)==2,'summary profile anchors differ')
        before,after=s.rsplit(old,1)
        s=before+'    fprintf(out,",\\"cx_profile\\":{\\"name\\":\\"cx31-noncas-features05-r1\\",\\"format\\":%u,\\"cold_boot\\":%s,\\"legacy_snapshot_executed\\":false,\\"hardware_qualified\\":false}",PN_CX64_SNAPSHOT_VERSION,cx_cold?"true":"false");\n    pn_cx64_controller_json(out);\n'+old+after
        s=replace(s,'"  --model cx|cx-cas|cm|cm-cas|cx2|cx2-cas (required)\\n"',
            '"  --model cx --cx-mode cold|ordinary (CX-only public SDK profile)\\n"')
        return s
    edit(FRONT+'main.cpp',frontend)
    (out/'SOURCE-DIFF.patch').write_text('\n'.join(changes))
    for _,item in originals:checked(item['path'],item)
    for item in donors+profiles:checked(item['path'],item)
    return dict(schema='cx64-derived-model-source/1',original_manifest=manifest,
        original_sources=[x[1] for x in originals],common_source_lock=pin(lock),common_donors=donors,
        profile_sources=profiles+[pin(__file__),pin(ROOT/'tools/si34_cp15_audit_profile.py'),
            pin(ROOT/'models/profiles/si34-cp15-audit/mva_runs.inc')],mva_profile=mva,
        source_diff=pin(out/'SOURCE-DIFF.patch'),
        derived_sources=[pin(p) for p in sorted(out.rglob('*')) if p.is_file()],
        snapshot_version='0x504e0206',old_PN0005_admitted=False,CM_identity_admitted=False,
        guest_executed=False,NAND_created=False,model_run_qualified=False,hardware_qualified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-recovery',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--source-only',action='store_true')
    a=p.parse_args();report=derive(a.source_recovery,a.output)
    out=a.output.resolve()
    if not a.source_only:
        command=['make','-j1','TRANSLATION_ENABLED=FALSE','SUPPORT_LINUX=TRUE','LFLAGS=-pie']
        with (out/'build.log').open('w') as f:
            result=subprocess.run(command,cwd=out/FRONT,stdout=f,stderr=subprocess.STDOUT)
        require(result.returncode==0,'native model build failed; see build.log')
        report.update(command=command,binary=pin(out/FRONT/'phoe-harness'))
    for item in report['derived_sources']:checked(item['path'],item)
    (out/'BUILD.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(build=pin(out/'BUILD.json'),binary=report.get('binary'))))


if __name__=='__main__':main()
