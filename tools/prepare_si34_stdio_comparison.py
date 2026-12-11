#!/usr/bin/env python3
"""Prepare three explicit original-ARM component jobs; never execute ARM."""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[1]
BASE_SHA = '995ffdcd162b6003cf5a943b94f2e2fdbfc45de43ea3c31a40e5f4a9133c852e'
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
PNRS_SHA = 'd8d75feb8accbed263af3450f423205c267b300aef67387e4b18fb26755f64b8'
DB_SHA = 'd17125af89e4bfb433f65fb277c5e11207a4affc901df9025df8a849acb5b0cd'
ADAPTER_SHA = '87092f8485d8fcf2cae9120c96ebd5ced4726d2351d06346b77cfc047c543ee5'
J4_SHA = 'a5acac25926f27f8ea01aab2ad941a9d5f09d5dbc05e219f4065c8b322cb9139'
STORE_SHA = 'c1192d8b98b377b6a1c09167814a39864c90931fcb06b23bc36dc41e90f7715f'
MONITOR_SHA = 'b24aedc8e1a887dc5537c4fff550ab5ef16285eb8eede01f755d38f7c47912f3'
SCOPE = dict(original_SEM_FILE_leaf_only=True, full_copy=False, GUI=False,
             fault_injection=False, native_allocator_OOM=False, physical_device=False,
             original_volumes_readonly=True, new_LF_logical_volume_only=True)
BOUNDS = dict(worker_seconds=900, total_seconds=930, RSS_bytes=768*1024**2,
              output_bytes=128*1024**2, prepare_free=1400*1024**2,
              start_free=1200*1024**2, running_free=1050*1024**2)
SOURCE_NAMES = ('prepare_si34_stdio_comparison.py','run_si34_stdio_comparison.py',
    'si34_stdio_owned_monitor.py','si34_stdio_sem_ledger.py','si34_sample_stdio_compare.py','si34_native_sem.py','si34_sample_copy_leaf.py',
    'prepare_si34_sample_copy_contract.py','lean/runtime_oracles.py','lean/resource_profiles.py',
    'lean/sample_optional.py')

def need(ok, why):
    if not ok: raise ValueError(why)

def pin(path):
    path = Path(path).absolute()
    need(path.is_file() and all(not p.is_symlink() for p in (path,*path.parents)), 'regular non-symlink input')
    before=path.stat()
    with path.open('rb') as stream: digest=hashlib.file_digest(stream,'sha256').hexdigest()
    fields=('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    after=path.stat(); need(all(getattr(before,k)==getattr(after,k) for k in fields),'input changed while hashing')
    return dict(path=str(path),bytes=before.st_size,sha256=digest,
                stat={k:getattr(before,k) for k in fields})

def smallpin(path):
    p=pin(path);return {k:p[k] for k in ('path','bytes','sha256')}

def write(path,value):
    with Path(path).open('x') as stream:json.dump(value,stream,indent=2);stream.write('\n')

def once(source, before, after):
    need(source.count(before)==1,'unique original source anchor: '+before[:100])
    return source.replace(before,after)

def derive(original, config, profile, *, leaf):
    need(hashlib.sha256(original.encode()).hexdigest()==BASE_SHA,'fixed original strict worker')
    from lean.runtime_oracles import ORACLE_ANCHOR, RESULT_ANCHOR
    code=original
    code=once(code,"sys.path[:0]=['/path/to/private-workspace/native-deps/python-deps']",
        'sys.path[:0]=[str(Path(__file__).resolve().parent)]+ '+repr([config['unicorn'],config['pyelftools']]))
    code=once(code,"Path('/path/to/private-workspace/recovery/inputs/history-entry/history/inputs/CM24.raw')",'Path('+repr(config['raw'])+')')
    code=once(code,"Path('/path/to/private-workspace/recovery/lean-inputs/j4-decoded-raw.bin')",'Path('+repr(config['j4'])+')')
    code=once(code,"sys.path.insert(0,'/path/to/private-workspace/phoe-lean/tools')",'sys.path.insert(0,'+repr(str(ROOT/'tools'))+')')
    code=once(code,"Path('/path/to/private-workspace/recovery/lean-standard-r1/PROFILE.json')",'Path('+repr(profile)+')')
    experimental=profile==config['experimental_profile']
    code=once(code,ORACLE_ANCHOR, '\n'.join([
        'sys.path.insert(0,'+repr(str(ROOT/'tools'))+')',
        'from lean.runtime_oracles import load, check_proof',
        'PROFILE,ORACLES,ORACLE_PROOF=load(cli.resources,Path('+repr(profile)+'),experimental_empty_copy_list='+repr(experimental)+')']))
    code=once(code,RESULT_ANCHOR, " result['runtime_oracle_proof']=ORACLE_PROOF\n check_proof(ORACLE_PROOF)\n result['runtime_oracle_inputs_unchanged']=True\n"+RESULT_ANCHOR)
    code=once(code,"  semaphores={}","  semaphores={}\n  state['native_call_safe']=True")
    code=once(code,'  def call(name,*args):\n   assert time.monotonic()',
        "  def call(name,*args):\n   assert state['native_call_safe']is True and state['error']is None and not state['invalid'],'previous native call incomplete; no further execution'\n   state['native_call_safe']=False\n   assert time.monotonic()")
    code=once(code,"   instr_start=state['instruction_entries']-state['host_intercepts'];t=time.monotonic();err=None;trace_start=len(state['trace']);transport_before=state['transport'].copy();generation_before=db.generation",
        "   abi_entry={'SP':u.reg_read(UC_ARM_REG_SP),'CPSR':u.reg_read(UC_ARM_REG_CPSR),'r4_r11':[u.reg_read(r)for r in SAVED],'r0_r3':[u.reg_read(r)for r in REGS]}\n   instr_start=state['instruction_entries']-state['host_intercepts'];t=time.monotonic();err=None;trace_start=len(state['trace']);transport_before=state['transport'].copy();generation_before=db.generation")
    code=once(code,"   rec.update({'ARM_instructions':", "   rec.update(ABI_entry=abi_entry,ABI_exit={'SP':u.reg_read(UC_ARM_REG_SP),'CPSR':u.reg_read(UC_ARM_REG_CPSR),'r4_r11':[u.reg_read(r)for r in SAVED]})\n   rec.update({'ARM_instructions':")
    code=once(code,'   return rec\n  def ok(',"   state['native_call_safe']=bool(rec['completed']and rec['ABI_preserved']and rec['mode']==16 and rec['error']is None and not state['invalid'])\n   return rec\n  def ok(")
    if leaf:
        code=once(code,'from si2_strict_backend import LogicalBlock',
            'from si2_strict_backend import LogicalBlock\nfrom si34_stdio_sem_ledger import NativeSem,validate as validate_sem\nSEM_OBSERVERS=[]\nfrom si34_sample_stdio_compare import OBSERVE,FORBIDDEN,run_leaf,validate as validate_leaf')
        code=once(code,'  semaphores={}',"  native_sem=None\n  state['leaf_forbidden_hits']={}")
        start=code.index('    if pc in (0x10a4d660,0x10a4d638,0x10a4d5d4,0x10a4d5ac,0x103a79dc,0x103a7b80,0x103a7aac,0x103a7964):')
        end=code.index('    if pc==0x104b7378:',start)
        need(code[start:end].count('ret();return')==1 and 'semaphores' in code[start:end],'exact removed SEM shim block')
        code=code[:start]+code[end:]
        code=once(code,'(0x1149a558,0x1149a070,0x1148696c,0x11486a3c) and active_lock is None and word(a)==0',
            '(0x1149a558,0x1149a070,0x1148696c,0x11486a3c,0x114869b4) and active_lock is None and word(a)==0 and word(a+4)==0')
        code=once(code,'  ok(0x10499c18,0x3000c000) # original VFS init:',
            "  native_sem=NativeSem(u,state,raw,O)\n  SEM_OBSERVERS.append(native_sem)\n  initialized=call(0x10a4d6a8)\n  assert initialized['completed']and initialized['ABI_preserved']and initialized['error']is None\n  ok(0x10499c18,0x3000c000) # original VFS init:")
        code=once(code,'   done=u.reg_read(UC_ARM_REG_PC)==STOP',
            '   done=u.reg_read(UC_ARM_REG_PC)==STOP\n   if native_sem is not None:native_sem.after_call(done)')
        code=once(code,"state['native_call_safe']is True and state['error']is None and not state['invalid'],'previous",
            "state['native_call_safe']is True and state['error']is None and not state['invalid']and (native_sem is None or native_sem.frame is None),'previous")
        code=once(code,"rec['error']is None and not state['invalid'])",
            "rec['error']is None and not state['invalid']and (native_sem is None or native_sem.frame is None))")
        code=once(code,'   try:\n    if pc==0x103a3948:',
            "   try:\n    if pc in FORBIDDEN:\n     state['leaf_forbidden_hits'][hex(pc)]=state['leaf_forbidden_hits'].get(hex(pc),0)+1;raise RuntimeError('forbidden whole-copy/init/format entry')\n    if pc==0x103a3948:")
        code=once(code,'     op,lba,count,buf=[uc.reg_read(r)for r in REGS]',
            "     op,lba,count,buf=[uc.reg_read(r)for r in REGS]\n     assert op not in (2,4),'readonly leaf mutation attempt'")
        code=once(code,'  def invalid(uc,access,a,n,value,data):',
            '  for pc in FORBIDDEN:u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)\n  def invalid(uc,access,a,n,value,data):')
        code=once(code,"  state['model_pool_live_allocations']=",
            "  if state['error']is None and len(state['native_members'])==4 and all(x['passed']for x in state['native_members']):\n   with zipfile.ZipFile(io.BytesIO(ORACLES['samples.zip']))as z:expected_list=z.read('copysamples')\n   run_leaf(u,call,state,raw,expected_list,native_sem)\n   if state['sample_stdio_comparison']['passed']is True:native_sem.final()\n  state['model_pool_live_allocations']=")
        code=once(code,RESULT_ANCHOR," try:\n  with zipfile.ZipFile(io.BytesIO(ORACLES['samples.zip']))as z:expected_list=z.read('copysamples')\n  result['stdio_validation']=validate_leaf(result,raw,expected_list);result['SEM_validation']=validate_sem(result['native_SEM'],O)\n except BaseException as error:result['stdio_validation_error']=repr(error)\n result['pass']=bool(result['pass']and result.get('sample_stdio_comparison',{}).get('passed')is True and not result.get('stdio_validation_error')and not result['leaf_forbidden_hits']and result['native_call_safe']is True and result['active_model_lock']is None)\n"+RESULT_ANCHOR)
        code=once(code," except BaseException:result=LAST_STATE;result['fatal_error']=traceback.format_exc()",
            " except BaseException:result=LAST_STATE;result['fatal_error']=traceback.format_exc()\n finally:\n  for observer in SEM_OBSERVERS:observer.close_ledger()")
        need('semaphores[' not in code and 'semaphores={}' not in code,'no SEM dictionary success shim in leaf')
    guard="\nassert not sys.flags.optimize and cli.fail_first_read is False,'no assertion optimization or hidden fault injection'\n"
    guard+="assert cli.create is "+repr(not leaf)+" and os.environ.get('SI2_RESOURCE_CREATE')=="+repr('0' if leaf else '1')+" and os.environ.get('SI2_RESOURCE_READONLY')=="+repr('1' if leaf else '0')+",'exact component phase'\n"
    code=once(code,"assert hashlib.sha256(cli.resources.read_bytes()).hexdigest()",guard+"assert hashlib.sha256(cli.resources.read_bytes()).hexdigest()")
    compile(code,'derived-component.py','exec')
    return code,''.join(difflib.unified_diff(original.splitlines(True),code.splitlines(True),fromfile='frozen-standard/strict-resource-harness.py',tofile='new-stdio/component.py'))

def config_check(c):
    expected={'raw':RAW_SHA,'j4':J4_SHA,'adapter':ADAPTER_SHA,'pnrs':PNRS_SHA,
              'standard_volume':DB_SHA,'base_harness':BASE_SHA,'monitor_source':MONITOR_SHA,
              'prior_observation':'e03fb73a5cbbfe544ee161682ab89fd155f463536fc4c74aa09622f12d466c92',
              'creation_guard_reference':'f849c8efe35ab669f3c986065b563b6c8864721702a6c47418d7e7e5ede4d6c5'}
    need(set(c)==set(expected)|{'unicorn','pyelftools','standard_profile','experimental_profile'},'exact config keys')
    for key,sha in expected.items(): need(pin(c[key])['sha256']==sha,'fixed input '+key)
    need(pin(ROOT/'host/phoedisk/store.py')['sha256']==STORE_SHA,'unchanged store implementation')
    from lean.runtime_oracles import load
    for key,flag in [('standard_profile',False),('experimental_profile',True)]:load(c['pnrs'],c[key],experimental_empty_copy_list=flag)

def backend():
    return '''import os,sys
sys.path.insert(0,ROOT_HOST)
from phoedisk.store import VirtualDisk,DiskError
class LogicalBlock(VirtualDisk):
 def __init__(self,path,*,create=False,sectors=8192):
  mode=os.environ['SI2_RESOURCE_CREATE']=='1';readonly=os.environ['SI2_RESOURCE_READONLY']=='1'
  if create!=mode or create and readonly:raise DiskError('exact create/readonly phase')
  super().__init__(path,create=create,sectors=sectors,readonly=readonly,expected_uuid=os.environ.get('SI2_RESOURCE_UUID'))
'''.replace('ROOT_HOST',repr(str(ROOT/'host')))

def source_files():
    return [ROOT/'tools'/n for n in SOURCE_NAMES]+[ROOT/'host/phoedisk/store.py',ROOT/'host/phoedisk/__init__.py',ROOT/'legacy/CM24/source/boot/tools/resource_payload.py']

def plan_value(config_path,directory):
    c=json.loads(Path(config_path).read_text());config_check(c);d=Path(directory).absolute()
    original=Path(c['base_harness']).read_text();phases=[]
    for name,profile,leaf,volume in [('standard-read',c['standard_profile'],True,c['standard_volume']),
        ('lf-create',c['experimental_profile'],False,str(d/'lf.sqlite')),
        ('lf-read',c['experimental_profile'],True,str(d/'lf.sqlite'))]:
        code,diff=derive(original,c,profile,leaf=leaf)
        need((d/(name+'.py')).read_text()==code and (d/(name+'.diff')).read_text()==diff,'exact phase derivation')
        command=[str(Path(sys.executable).resolve()),'-I','-B',str(d/(name+'.py')),
            '--historical-root',str(d),'--elf',c['adapter'],'--logical-volume',volume,
            '--resources',c['pnrs'],'--output',str(d/name),'--run-dir',str(d/(name+'-work'))]
        if not leaf:command.append('--create')
        phases.append(dict(name=name,leaf=leaf,profile=smallpin(profile),volume=volume,command=command,
                           source=pin(d/(name+'.py')),diff=pin(d/(name+'.diff'))))
    need((d/'si2_strict_backend.py').read_text()==backend(),'exact backend')
    # Private dependencies are pinned completely, before any worker imports them.
    dependencies=[]
    for key in ('unicorn','pyelftools'):
        root=Path(c[key]).absolute();need(root.is_dir() and not root.is_symlink(),'private dependency directory')
        files=sorted(p for p in root.rglob('*') if p.is_file())
        need(not any('__pycache__' in p.parts or p.suffix=='.pyc' for p in files),'unreviewed dependency bytecode cache')
        need(0<len(files)<200,'bounded dependency closure')
        dependencies.extend(pin(p) for p in files)
    inputs=[pin(c[k]) for k in ('raw','j4','adapter','pnrs','standard_volume','base_harness','monitor_source','prior_observation','creation_guard_reference')]
    from lean.runtime_oracles import load
    for key,flag in [('standard_profile',False),('experimental_profile',True)]:
        unused,unused,proof=load(c['pnrs'],c[key],experimental_empty_copy_list=flag)
        inputs += [pin(x['path']) for x in proof['protected_inputs']]
    inputs=list({r['path']:r for r in inputs}.values())
    return dict(schema='si34-native-stdio-comparison-plan/2',config=pin(config_path),
        interpreter=pin(Path(sys.executable).resolve()),python=sys.version,sqlite=sqlite3.sqlite_version,
        sources=[pin(p) for p in source_files()],dependencies=dependencies,inputs=inputs,
        backend=pin(d/'si2_strict_backend.py'),phases=phases,bounds=BOUNDS,scope=SCOPE,
        standard_uuid='5ab1886cd721458fba6f70f6461aabb9',lf_uuid='read from newly validated create result only',
        environment_base={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8'},
        whole_copy_blockers=['real locale/string-package initialization','private writable Documents/tmp namespace',
                             'original copy-loop failure campaign'],
        native_SEM_prior_execution='8192 complete primitive observations, event-budget stop before FILE leaf; no complete SEM/leaf pass',
        SEM_ledger_limits=__import__('si34_stdio_sem_ledger').LIMITS,execution_authorized=False)

def prepare(config_path,directory):
    d=Path(directory).absolute();need(not d.exists() and not d.is_symlink(),'new output only')
    need(shutil.disk_usage(d.parent).free>=BOUNDS['prepare_free'],'1400 MiB preparation floor')
    c=json.loads(Path(config_path).read_text());config_check(c)
    d.mkdir(mode=0o700)
    for name,profile,leaf in [('standard-read',c['standard_profile'],True),('lf-create',c['experimental_profile'],False),('lf-read',c['experimental_profile'],True)]:
        code,diff=derive(Path(c['base_harness']).read_text(),c,profile,leaf=leaf)
        (d/(name+'.py')).write_text(code);(d/(name+'.diff')).write_text(diff)
    (d/'si2_strict_backend.py').write_text(backend())
    value=plan_value(config_path,d);write(d/'PLAN.json',value)
    return smallpin(d/'PLAN.json')

def validate_plan(path):
    path=Path(path).absolute();before=pin(path);p=json.loads(path.read_text())
    need(p==plan_value(p['config']['path'],path.parent) and pin(path)==before,'complete plan/source/input mismatch')
    return p

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--config',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args();print(json.dumps(prepare(a.config,a.output)))
