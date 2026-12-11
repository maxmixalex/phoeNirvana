#!/usr/bin/env python3
"""Actual ARM register fixtures for isolated PL011 subset. No serial RX input."""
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

cases={
 'ifls-reset':('ldr r1,[r0,#0x34]',18),
 'ifls-byte':('mov r1,#2\nstrb r1,[r0,#0x34]\nldrb r1,[r0,#0x34]',2),
 'ibrd-halfword':('mov r1,#13\nstrh r1,[r0,#0x24]\nldrh r1,[r0,#0x24]',13),
 'fifo-byte':('mov r1,#0x70\nstrb r1,[r0,#0x2c]\nldrb r1,[r0,#0x2c]',112),
 'rx-timeout-arm-empty':('mov r1,#0x50\nstrh r1,[r0,#0x38]\nldrh r1,[r0,#0x38]',80),
 'invalid-tx-level':('mov r1,#5\nstr r1,[r0,#0x34]',None),
 'invalid-rx-level':('mov r1,#0x28\nstr r1,[r0,#0x34]',None),
 'reserved-ifls':('mov r1,#0x40\nstr r1,[r0,#0x34]',None),
 'unsupported-tx-irq':('mov r1,#0x20\nstr r1,[r0,#0x38]',None),
 'unsupported-dma':('mov r1,#1\nstr r1,[r0,#0x48]',None),
 'unsupported-upper-lane':('mov r1,#0\nstrb r1,[r0,#0x35]',None),
 'empty-data-read':('ldr r1,[r0]',None),
}
results=[]
for name,(body,value) in cases.items():
 s=B/(name+'.S');elf=B/(name+'.elf');raw=B/(name+'.bin')
 s.write_text('.syntax unified\n.arm\n.global _start\n_start:\nldr r0,=0x90020000\n'+body+'\nldr r2,=0x10001000\nstr r1,[r2]\nmov r3,#42\nstr r3,[r2,#4]\n1:b 1b\n')
 for cmd in [['arm-none-eabi-gcc','-march=armv5te','-marm','-nostdlib','-Wl,-Ttext=0x10000000','-o',str(elf),str(s)],['arm-none-eabi-objcopy','-O','binary',str(elf),str(raw)]]:
  subprocess.run(native+cmd,check=True,capture_output=True)
 summary=B/(name+'.json');dump=B/(name+'.dump');audit=B/(name+'.audit')
 env=os.environ.copy();env.update(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(audit),PN_NAND_AUDIT_MAX_SITES='128')
 args=[binary,'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205','--flash',flash,'--payload',str(raw),'--entry','0x10000000','--max-instructions','32','--max-wall-seconds','2','--stop-on-bad','--stop-on-fault','--summary',str(summary),'--dump','0x10001000','8',str(dump)]
 p=subprocess.run(args,env=env,capture_output=True,timeout=5)
 state=json.loads(summary.read_text());w=struct.unpack('<2I',dump.read_bytes());bad=value is None
 nand=next(json.loads(x) for x in audit.read_text().splitlines() if json.loads(x)['kind']=='summary')
 ok=state['stop_reason']==('bad-access' if bad else 'instruction-limit') and state['unsupported_accesses']==int(bad) and not nand['commands'] and nand['program_attempts']==nand['erase_attempts']==0
 if not bad:ok=ok and w==(value,42)
 results.append({'case':name,'pass':ok,'stop_reason':state['stop_reason'],'words':list(w),'payload_sha256':hashlib.sha256(raw.read_bytes()).hexdigest(),'stdout':p.stdout.decode(),'stderr':p.stderr.decode()})
assert file_sha(source)==flash_before==file_sha(flash)
Path(flash).unlink()
result={'scope':'Actual ARM MMIO register accesses only; FIFO threshold helper tested separately; no injected RX/timing/DMA claim','binary':binary,'binary_sha256':hashlib.sha256(Path(binary).read_bytes()).hexdigest(),'input_unchanged':True,'input_sha256':flash_before,'source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'fixture_directory':str(B),'all_pass':all(x['pass'] for x in results),'cases':results}
cli.report.write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({'all_pass':result['all_pass'],'cases':len(results)}))
raise SystemExit(0 if result['all_pass'] else 1)
