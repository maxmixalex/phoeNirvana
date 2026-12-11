#!/usr/bin/env python3
"""Build explicit reset experiments from a verified, unmodified core copy."""
import argparse,hashlib,json,shutil,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
PROFILE=ROOT/'models/profiles/si34-reset'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def replace(s,old,new,count=1):
 if s.count(old)!=count:raise ValueError('model anchor count differs: '+old[:80])
 return s.replace(old,new)
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--output',type=Path,required=True)
 ap.add_argument('--cp15-mva-runs',action='store_true',help='explicit lossless host-only CP15 MVA audit encoding')
 a=ap.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
 lock=json.loads((ROOT/'evidence/model-source-import.json').read_text())
 for r in lock['files']:
  p=ROOT/r['path'];assert sha(p)==r['sha256'],p
  q=out/p.relative_to(ROOT/'models/firebird');q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,q)
 for n in ['reset_frontend.inc','reset_flash.inc']:shutil.copyfile(PROFILE/n,out/n)
 m=out/'headless-usb-pmu-pl022-v2/main.cpp';s=m.read_text()
 anchor='extern "C" bool pn_before_instruction(uint32_t pc, uint32_t insn, uint32_t width) {'
 s=replace(s,anchor,'#include <fcntl.h>\n#include "../reset_frontend.inc"\n'+anchor+'\n    if (pnr_before(pc)) return false;')
 s=replace(s,'    observing = true;\n','    observing = true;\n    pnr_initialize();\n')
 s=replace(s,'    observing = false;\n','    pnr_finish();\n    observing = false;\n')
 m.write_text(s)
 f=out/'core-usb-pmu-pl022-v2/flash.cpp';s=f.read_text()
 s='extern "C" void pn_si34_mutation_edge(bool);\n'+s
 s=replace(s,'                pn_audit_mutation("program",','                pn_si34_mutation_edge(false);\n                pn_audit_mutation("program",')
 s=replace(s,'                pn_audit_mutation("erase",','                pn_si34_mutation_edge(false);\n                pn_audit_mutation("erase",')
 s=replace(s,'                nand.state = 0xFF;\n','                nand.state = 0xFF;\n                pn_si34_mutation_edge(true);\n',2)
 s+='\n#include "../reset_flash.inc"\n';f.write_text(s)
 e=out/'core-usb-pmu-pl022-v2/emu.cpp';s=e.read_text()
 s='extern "C" void pn_si34_machine_reset_begin();\nextern "C" void pn_si34_machine_reset_end();\n'+s
 s=replace(s,'static void emu_reset()\n{','static void emu_reset()\n{\n    pn_si34_machine_reset_begin();')
 s=replace(s,'    memory_reset();\n    pn_phase_reset();\n}','    memory_reset();\n    pn_phase_reset();\n    pn_si34_machine_reset_end();\n}')
 e.write_text(s)
 helper=ROOT/'models/profiles/si2-native-disk/sparse_flags.inc'
 shutil.copyfile(helper,out/'core-usb-pmu-pl022-v2/sparse_flags.inc')
 mem=out/'core-usb-pmu-pl022-v2/mem.c';s=mem.read_text()
 s='#ifndef _GNU_SOURCE\n#define _GNU_SOURCE\n#endif\n#include <sys/mman.h>\n'+s
 s=replace(s,'bool memory_resume(const emu_snapshot *snapshot)','#include "sparse_flags.inc"\nbool memory_resume(const emu_snapshot *snapshot)')
 s=replace(s,'&& memset(mem_and_flags + MEM_MAXSIZE, 0, MEM_MAXSIZE)','&& pn_history_zero_flags()');mem.write_text(s)
 (out/'model_profile.h').write_text('#define PHOE_MODEL_PROFILE "si34-explicit-reset-v1"\n#define PHOE_UART_SNAPSHOT_JSON "true"\n')
 audit_profile=None
 if a.cp15_mva_runs:
  from si34_cp15_audit_profile import apply
  audit_profile=apply(out)
 command=['make','-j1','TRANSLATION_ENABLED=FALSE','SUPPORT_LINUX=TRUE','LFLAGS=-pie']
 with (out/'build.log').open('w') as log:subprocess.run(command,cwd=m.parent,stdout=log,stderr=subprocess.STDOUT,check=True)
 binary=m.parent/'phoe-harness'
 report={'schema':'si34-reset-model-build/1','source_lock_sha256':sha(ROOT/'evidence/model-source-import.json'),
  'profile_inputs':[{ 'path':str(p), 'sha256':sha(p)} for p in [PROFILE/'reset_frontend.inc',PROFILE/'reset_flash.inc',Path(__file__)]],
  'changed_model_files':[{ 'path':str(p.relative_to(out)), 'sha256':sha(p)} for p in [m,f,e,mem,out/'model_profile.h']],
  'binary':{'path':str(binary),'sha256':sha(binary),'bytes':binary.stat().st_size},'command':command,
  'locked_source_tree_changed':False,'guest_executed':False,'physical_hardware_qualified':False,
  'limits':['Atomic program/erase unchanged; torn electrical page programming unmodeled','power-cycle-model uses committed media and separate cold Boot1 process','process-cut uses actual SIGKILL; it is not power loss','NAND-commit-triggered CPU/controller reset waits until next instruction']}
 if audit_profile is not None:report['host_CP15_audit_profile']=audit_profile
 (out/'build.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()

