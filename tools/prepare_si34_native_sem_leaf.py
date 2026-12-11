"""Exact native-SEM leaf derivation and actual completed logical-parent binding."""
import difflib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import prepare_si34_sample_copy_leaf as old

ROOT=Path(__file__).resolve().parents[1];WORK=ROOT.parent
MONITOR=WORK/'phoe-sample-monitor-racefix/tools/run_si34_sample_logical.py'
MONITOR_SHA='ffdd590056e997865831967aa354ca88666d25527c5288f6801c50f54cea2e34'
REQUEST=WORK/'recovery/sample-logical-monitor-r3/REQUEST.json'
REQUEST_SHA='484ee6d18208f6782b78924ab7672b30c7ff4a69f53eced67736b7f637b2391a'
RESULT=WORK/'recovery/sample-logical-monitor-r3/execution/RESULT.json'
RESULT_SHA='94673a3802e1d2913c67b605e0eafa8777d639643ad0d8330872de4d2b9c21f0'
MONITOR_COMMIT='a0442bac3c162be6185f906ed1a58e35d618ea28'
SOURCE_NAMES=('prepare_si34_sample_copy_leaf.py','prepare_si34_sample_copy_contract.py','si34_sample_copy_leaf.py',
              'si34_native_sem.py','prepare_si34_native_sem_leaf.py','run_si34_native_sem_leaf.py')
pin,checked,read,write,need=old.pin,old.checked,old.read,old.write,old.require

def monitor_module():
    need(pin(MONITOR)['sha256']==MONITOR_SHA,'fixed parent monitor')
    spec=importlib.util.spec_from_file_location('frozen_a044_logical_monitor',MONITOR);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def parent(check_completed=True):
    m=monitor_module();m.safe_host()
    need(pin(REQUEST)['sha256']==REQUEST_SHA and pin(RESULT)['sha256']==RESULT_SHA,'actual completed r3 parent identities')
    need(subprocess.check_output(['git','-C',str(MONITOR.parent.parent),'rev-parse','HEAD'],text=True).strip()==MONITOR_COMMIT and
         not subprocess.check_output(['git','-C',str(MONITOR.parent.parent),'status','--porcelain'],text=True),'frozen a044 source tree')
    request=read(REQUEST);need(sys.executable==request['python']['interpreter']['path'],'exact parent interpreter')
    value=m.validate_completed(REQUEST) if check_completed else read(RESULT)
    need(pin(REQUEST)['sha256']==REQUEST_SHA and pin(RESULT)['sha256']==RESULT_SHA and pin(MONITOR)['sha256']==MONITOR_SHA,'parent receipts/source changed during validation')
    return request,value,m

def replace_once(text,old_text,new_text):
    need(text.count(old_text)==1,'one precise native-SEM derivation anchor: '+old_text[:80])
    return text.replace(old_text,new_text)

def derive(original):
    text,_=old.derive(original)
    text=replace_once(text,'from si34_sample_copy_leaf import OBSERVE,FORBIDDEN,run_leaf,validate_leaf',
        'from si34_sample_copy_leaf import OBSERVE,FORBIDDEN,run_leaf,validate_leaf\nfrom si34_native_sem import NativeSem,validate as validate_sem')
    text=replace_once(text,'  semaphores={}',"  native_sem=None\n  state['native_call_safe']=True")
    text=replace_once(text,"UNKNOWN={0x103a7c6c:'original semaphore-information requires a real initialized guest SEM object; host-only semaphore dictionary does not provide it',",'UNKNOWN={')
    start=text.index('    if pc in (0x10a4d660,0x10a4d638,0x10a4d5d4,0x10a4d5ac,0x103a79dc,0x103a7b80,0x103a7aac,0x103a7964):')
    end=text.index('    if pc==0x104b7378:',start)
    removed=text[start:end]
    need(removed.count('ret();return')==1 and 'semaphores' in removed,'exact eight-entry dictionary block')
    text=text[:start]+text[end:]
    text=replace_once(text,'(0x1149a558,0x1149a070,0x1148696c,0x11486a3c) and active_lock is None and word(a)==0',
        '(0x1149a558,0x1149a070,0x1148696c,0x11486a3c,0x114869b4) and active_lock is None and word(a)==0 and word(a+4)==0')
    text=replace_once(text,'  def call(name,*args):\n   assert time.monotonic()',
        "  def call(name,*args):\n   assert state['native_call_safe']is True and state['error']is None and not state['invalid']and (native_sem is None or native_sem.frame is None),'previous native call failed or is incomplete; no further guest execution'\n   state['native_call_safe']=False\n   assert time.monotonic()")
    text=replace_once(text,'   return rec\n  def ok(',
        "   state['native_call_safe']=bool(rec['completed']and rec['ABI_preserved']and rec['mode']==16 and rec['error']is None and not state['invalid']and (native_sem is None or native_sem.frame is None))\n   return rec\n  def ok(")
    text=replace_once(text,'   done=u.reg_read(UC_ARM_REG_PC)==STOP','   done=u.reg_read(UC_ARM_REG_PC)==STOP\n   if native_sem is not None:native_sem.after_call(done)')
    text=replace_once(text,'  ok(0x10499c18,0x3000c000) # original VFS init:',
        "  native_sem=NativeSem(u,state,raw)\n  initialized=call(0x10a4d6a8)\n  assert initialized['completed']and initialized['ABI_preserved']and initialized['error']is None\n  ok(0x10499c18,0x3000c000) # original VFS init:")
    text=replace_once(text,"  state['model_pool_live_allocations']=", "  if state.get('sample_copy_leaf',{}).get('passed')is True:native_sem.final()\n  state['model_pool_live_allocations']=")
    text=replace_once(text," result['logical_backing_before']=source_before;", " try:result['native_SEM_validation']=validate_sem(result['native_SEM'])\n except BaseException as error:result['native_SEM_validation_error']=repr(error)\n result['logical_backing_before']=source_before;")
    text=replace_once(text,"and not result['leaf_forbidden_hits'])", "and not result['leaf_forbidden_hits']and not result.get('native_SEM_validation_error')and result.get('native_SEM_validation'))")
    need('semaphores['not in text and 'semaphores={}'not in text and 'STOP_UNMODELED_OS_SERVICE'in text,'no semaphore dictionary return shim; other stops retained')
    compile(text,'native-sem-leaf-harness.py','exec')
    return text,''.join(difflib.unified_diff(original.splitlines(True),text.splitlines(True),fromfile='actual-r3/frozen-e268-harness',tofile='native-sem-leaf/harness'))

def materialize(directory):
    """Host-only exact derivation; no volume copy or worker execution."""
    d=Path(directory).absolute();need(not d.exists()and not d.is_symlink(),'new preparation directory')
    r,v,m=parent();m.safe_new(d)
    need(__import__('shutil').disk_usage(d.parent).free>=1400*1024**2,'prepare disk bound')
    source=next(x for x in r['original_derived_files']if Path(x['path']).name=='strict-resource-harness.py')
    backend=next(x for x in r['original_derived_files']if Path(x['path']).name=='si2_strict_backend.py')
    code,diff=derive(checked(source).read_text());d.mkdir()
    (d/'native-sem-leaf-harness.py').write_text(code);(d/'reference-to-native-sem.diff').write_text(diff)
    (d/'si2_strict_backend.py').write_bytes(checked(backend).read_bytes())
    return d
