#!/usr/bin/env python3
"""Build an independent PN0406 CX watchdog-only qualification model.

No existing snapshot is converted, rewritten or admitted. The unchanged old
model remains fail-stop. Compilation does not qualify whole-machine reset.
"""
import argparse,difflib,json,shutil,subprocess
from pathlib import Path
from verify_cx64_original_baseline import pin,require
ROOT=Path(__file__).resolve().parents[1]
PARENT='be4decfb3a00afe1c1beca5e3f295d28240f83ed95c5acec4daa81132e6a2f8c'
FRONT='headless-usb-pmu-pl022-v2/main.cpp';CORE='core-usb-pmu-pl022-v2/'
PROFILE=ROOT/'models/profiles/cx64-watchdog'


def replace(s,old,new,count=1):
    require(s.count(old)==count,'exact watchdog source anchor differs: '+old[:80]);return s.replace(old,new)


def build(parent,output,compile_model=False):
    m=json.loads(parent.read_text());require(m['schema']=='cx64-runtime-ordinary-transfer-model/1' and m['binary']['sha256']==PARENT,'exact accepted original CX model required')
    require(pin(m['binary']['path'])==m['binary'] and not m['machine_reset_allowed'],'original reset-gated binary changed')
    require(pin(m['parent_build']['path'])==m['parent_build'],'parent source receipt changed')
    root=Path(m['binary']['path']).parents[1];output.mkdir(parents=True,exist_ok=False);sources=[]
    # The parent receipt pins the complete derived tree through source_inputs;
    # its sole changed frontend has its own independently pinned closure.
    for row in m['source_inputs']:
        rel=Path(row['path']).relative_to(Path(m['parent_build']['path']).parent)
        source=root/rel
        expected=m['derived_frontend'] if str(rel)==FRONT else dict(row,path=str(source))
        require(pin(source)==expected,'parent CX source changed: '+str(rel))
        target=output/rel;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,target);sources.append(pin(source))
    differences=[]
    def edit(rel,fn):
        path=output/rel;before=path.read_text();after=fn(before);path.write_text(after)
        differences.extend(difflib.unified_diff(before.splitlines(True),after.splitlines(True),fromfile='accepted/'+rel,tofile='PN0406/'+rel))
    edit('cx_profile.h',lambda s:replace(replace(s,'0x504e0206u','0x504e0406u'),'0x4000000u, 0u, 1u','0x4000000u, 0u, 2u'))
    original_gate='''extern "C" void pn_machine_reset() { if(observing) {
    ++machine_resets;
    if(trace_file) { fputs("{\\"kind\\":\\"unsupported-cx-machine-reset\\",\\"effect_executed\\":false}\\n",trace_file);fflush(trace_file); }
    fputs("CX machine reset semantics are not qualified; stopped before reset effects\\n",stderr);exit(96);
} }'''
    edit(FRONT,lambda s:replace(replace(s,original_gate,'#include "../reset_frontend.inc"'),
        'cx31-noncas-features05-r1','cx31-noncas-watchdog-PN0406-r1'))
    def emu(s):
        s='#include "../reset_audit.h"\n'+s
        s=replace(s,'    pn_phase_reset();\n}', '    pn_phase_reset();\n    pncx_machine_reset_after();\n}')
        s=replace(s,'    FILE *fp = fopen_utf8(file, "wbx");',
            '    if(!pncx_reset_snapshot_ready()) { fputs("Pending CX reset cannot be serialized\\n",stderr);return false; }\n    FILE *fp = fopen_utf8(file, "wbx");')
        return s
    edit(CORE+'emu.cpp',emu)
    def misc(s):
        s='#include "../reset_audit.h"\n'+s
        s=replace(s,'        warn("Resetting due to watchdog timeout");\n        cpu_events |= EVENT_RESET;',
            '        warn("Resetting due to watchdog timeout");\n        pncx_watchdog_reset_source(watchdog.control,watchdog.interrupt,watchdog.load);\n        cpu_events |= EVENT_RESET;')
        return replace(s,'        case 0x08: cpu_events |= EVENT_RESET; return;',
            '        case 0x08: pncx_nonwatchdog_reset_source(addr,value); cpu_events |= EVENT_RESET; return;')
    edit(CORE+'misc.c',misc)
    def flash(s):
        s=replace(s,'static bool nand_controller_known = true;',
            'static bool nand_controller_known = true;\nstatic bool pncx_nand_mutation_in_progress;')
        s=replace(s,'                pn_audit_mutation(',
            '                pncx_nand_mutation_in_progress=true;\n                pn_audit_mutation(',2)
        s=replace(s,'                pn_audit_event("mutation-committed", command);',
            '                pn_audit_event("mutation-committed", command);\n                pncx_nand_mutation_in_progress=false;',2)
        s=replace(s,'    if(!nand_controller_known || snapshot->nand_state_version != 1) return false;',
            '    if(pncx_nand_mutation_in_progress || !nand_controller_known || snapshot->nand_state_version != 1) return false;')
        return s+'\n#include "../reset_nand.inc"\n'
    edit(CORE+'flash.cpp',flash)
    for name in ('reset_audit.h','reset_frontend.inc','reset_nand.inc'):
        shutil.copyfile(PROFILE/name,output/name);sources.append(pin(PROFILE/name))
    # Existing public-domain software SHA256; disable only optional host hardware
    # dispatch in this copied audit-only source. No model crypto device is called.
    vendor=ROOT/'legacy/CM24/source/boot/compressed/vendor/7zip';hashdir=output/'reset_hash';hashdir.mkdir()
    for name in ('Sha256.c','Sha256.h','7zTypes.h','Precomp.h','RotateDefs.h','CpuArch.h','Compiler.h'):
        p=vendor/name;shutil.copyfile(p,hashdir/name);sources.append(pin(p))
    sha=hashdir/'Sha256.c';text=sha.read_text();anchor='void Z7_FASTCALL Sha256_UpdateBlocks(UInt32 state[8], const Byte *data, size_t numBlocks);'
    sha.write_text(replace(text,anchor,'#undef Z7_COMPILER_SHA256_SUPPORTED\n'+anchor))
    edit('headless-usb-pmu-pl022-v2/Makefile',lambda s:replace(s,'CSOURCES   += ','CSOURCES   += ../reset_hash/Sha256.c '))
    diff=output/'WATCHDOG-SOURCE-DIFF.patch';diff.write_text(''.join(differences))
    command=['make','-j1','TRANSLATION_ENABLED=FALSE','SUPPORT_LINUX=TRUE','LFLAGS=-pie'];binary=None
    if compile_model:
        with(output/'build.log').open('w')as log:
            done=subprocess.run(command,cwd=output/'headless-usb-pmu-pl022-v2',stdout=log,stderr=subprocess.STDOUT)
        require(done.returncode==0,'independent watchdog model build failed; see build.log');binary=pin(output/'headless-usb-pmu-pl022-v2/phoe-harness')
    report=dict(schema='cx64-watchdog-functional-model-build/1',parent_build=pin(parent),parent_binary=m['binary'],builder=pin(__file__),
        snapshot_version='0x504e0406',snapshot_tag_last_word=2,old_snapshot_admitted=False,legacy_snapshot_conversion=False,
        source_inputs=sources,derived_sources=[pin(p)for p in sorted(output.rglob('*'))if p.is_file() and p.suffix not in ('.o',)],
        source_diff=pin(diff),command=command,binary=binary,old_model_unchanged=pin(m['binary']['path'])==m['binary'],
        allowed_warm_reset_source='actual second watchdog timeout only',ASIC_900A0008_and_unknown_reset_rejected=True,
        pending_reset_snapshot_rejected=True,NAND_COW_content_and_full_controller_hash_checked=True,NAND_dirty_bitmap_reset=False,
        scope='offline whole-machine reset; physical timing and CPU-only reset unqualified',actual_original_OS_reset_qualified=False,
        actual_modern_Return_qualified=False,guest_executed=False,physical_execution=False)
    path=output/'BUILD.json';path.write_text(json.dumps(report,indent=2)+'\n');return pin(path)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('parent','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--compile',action='store_true');a=p.parse_args();print(json.dumps(build(a.parent.resolve(),a.output.resolve(),a.compile)))
