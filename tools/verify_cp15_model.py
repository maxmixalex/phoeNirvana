#!/usr/bin/env python3
"""Actual ARM exception entry/return tests in isolated CM model, no physical I/O."""
from pathlib import Path
import hashlib,json,os,struct,subprocess
import argparse,sys,tempfile,shutil
ROOT=Path(__file__).resolve().parents[1]
ap=argparse.ArgumentParser(description=__doc__)
ap.add_argument('--binary',type=Path,required=True)
ap.add_argument('--historical-root',type=Path,required=True)
ap.add_argument('--flash',type=Path,required=True)
ap.add_argument('--report',type=Path,required=True)
cli=ap.parse_args();E=cli.report.parent;E.mkdir(parents=True,exist_ok=True)
B=Path(tempfile.mkdtemp(prefix='phoe-model-fixtures-',dir='/tmp'))
def file_sha(p):
 with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
binary=str(cli.binary.resolve(strict=True));source=cli.flash.resolve(strict=True)
flash=str(B/'readonly-model-copy.raw');shutil.copyfile(source,flash);Path(flash).chmod(0o444)
flash_before=file_sha(source);assert file_sha(flash)==flash_before
native=[sys.executable,str(cli.historical_root/'recovery/j3-j4-development/tools/run-native.py'),'--work',str(cli.historical_root/'recovery/j4-native-rebuild/work'),'--writable',str(B),'--']

vectors=B/'vectors.bin';vectors.write_bytes(struct.pack('<3I',0xeafffffe,0xe51ff004,0x10000200))
cases=[(mode,kind,cond) for mode in [0xd0,0xd3,0xdf] for kind in ['mrc','mcr'] for cond in ['al','ne-false','ne-true']]
results=[]
for mode,kind,cond in cases:
 name=f'{mode:02x}-{kind}-{cond}'
 s=B/(name+'.S');elf=B/(name+'.elf');raw=B/(name+'.bin')
 conditional='' if cond=='al' else 'ne'
 op=f'mrc{conditional} p15,0,r7,c0,c0,0' if kind=='mrc' else f'mcr{conditional} p15,0,r0,c3,c0,0'
 flags='mov r2,#0\ncmp r2,#0' if cond=='ne-false' else 'mov r2,#0\ncmp r2,#1'
 after='mrc p15,0,r6,c3,c0,0\nstr r6,[r4,#20]' if mode!=0xd0 else ''
 s.write_text(f'''.syntax unified
.arm
.global _start,target,after_target
_start:
ldr r4,=0x10001000
mrc p15,0,r6,c3,c0,0
str r6,[r4]
ldr r0,=0x55555555
mov r1,#{mode}
msr cpsr_c,r1
mov r7,#0x77
{flags}
target:
{op}
after_target:
str r7,[r4,#4]
{after}
mrs r8,cpsr
str r8,[r4,#24]
mov r8,#42
str r8,[r4,#28]
1:b 1b
.ltorg
.org 0x200
str lr,[r4,#8]
mrs r5,spsr
str r5,[r4,#12]
mrs r5,cpsr
str r5,[r4,#16]
mrc p15,0,r6,c3,c0,0
str r6,[r4,#20]
subs pc,lr,#0
''')
 for cmd in [['arm-none-eabi-gcc','-march=armv5te','-marm','-nostdlib','-Wl,-Ttext=0x10000000','-o',str(elf),str(s)],['arm-none-eabi-objcopy','-O','binary',str(elf),str(raw)]]:
  subprocess.run(native+cmd,check=True,capture_output=True)
 nm=subprocess.run(native+['arm-none-eabi-nm','-n',str(elf)],check=True,capture_output=True,text=True).stdout
 symbols={l.split()[2]:int(l.split()[0],16) for l in nm.splitlines() if len(l.split())==3}
 summary=B/(name+'.json');dump=B/(name+'.dump');audit=B/(name+'.audit');trace=B/(name+'.trace')
 env=os.environ.copy();env.update(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(audit),PN_NAND_AUDIT_MAX_SITES='128')
 args=[binary,'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205','--flash',flash,'--payload',str(raw),'--load','0',str(vectors),'--entry','0x10000000','--max-instructions','150','--max-wall-seconds','2','--stop-on-bad','--summary',str(summary),'--dump','0x10001000','32',str(dump),'--trace',str(trace),'--trace-limit','150','--io-trace-limit','0']
 p=subprocess.run(args,env=env,capture_output=True,timeout=5)
 state=json.loads(summary.read_text());w=struct.unpack('<8I',dump.read_bytes())
 active=cond!='ne-false';fault=mode==0xd0 and active
 expected_flags=0x60000000 if cond=='ne-false' else 0x80000000
 expected_cpsr=expected_flags|mode
 nand=next(json.loads(x) for x in audit.read_text().splitlines() if json.loads(x)['kind']=='summary')
 checks={'bounded_finish':state['stop_reason']=='instruction-limit','no_bad_mmio':state['unsupported_accesses']==0,
 'undefined_count':state['exception_counts'][1]==int(fault),'resume_sentinel':w[7]==42,'cpsr_restored':w[6]==expected_cpsr,
 'read_result':w[1]==(0x41069264 if kind=='mrc' and active and not fault else 0x77),
 'domain_unchanged_or_authorized':w[5]==(0x55555555 if kind=='mcr' and active and not fault else w[0]),
 'no_nand':not nand['commands'] and nand['program_attempts']==nand['erase_attempts']==0}
 if fault:
  checks.update(undefined_lr=w[2]==symbols['after_target'],undefined_spsr=w[3]==expected_cpsr,
  undefined_cpsr=w[4]==(expected_flags|0xdb),faulting_pc=any(json.loads(x).get('pc')==symbols['target'] for x in trace.read_text().splitlines()))
 else: checks['no_exception_handler']=w[2]==w[3]==w[4]==0
 results.append({'case':name,'pass':all(checks.values()),'checks':checks,'target_pc':symbols['target'],'expected_undefined_lr':symbols['after_target'],'words':list(w),'exception_counts':state['exception_counts'],'final_cpsr':state['cpsr'],'payload_sha256':hashlib.sha256(raw.read_bytes()).hexdigest(),'stdout':p.stdout.decode(),'stderr':p.stderr.decode()})
assert file_sha(source)==flash_before==file_sha(flash)
Path(flash).unlink()
result={'scope':'Actual ARM instructions, NO_TRANSLATION; handler captures UND LR/SPSR/CPSR and returns','binary':binary,'binary_sha256':hashlib.sha256(Path(binary).read_bytes()).hexdigest(),'input_unchanged':True,'input_sha256':flash_before,'source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'fixture_directory':str(B),'all_pass':all(x['pass'] for x in results),'cases':results}
cli.report.write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({'all_pass':result['all_pass'],'cases':len(results),'failures':[x for x in results if not x['pass']]}))
raise SystemExit(0 if result['all_pass'] else 1)
