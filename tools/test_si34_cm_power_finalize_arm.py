#!/usr/bin/env python3
"""Replay original header/final-PMU ARM code over a frozen actual Off fixture.

No native function is replaced. This component stops before the leaf, tests
CRC stability and failure return, and does not claim ROM/ON or whole execution.
"""
import argparse,gc,gzip,json,struct,time,zlib
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import *
from elftools.elf.elffile import ELFFile
from build_si34_cm_power_adapter import load_module,BASE,START,END
from pack_si34_cm_power_evidence import ram_offset
from si34_usb_cable_profile import pin
from observe_si34_cm_adapter_lifecycle import state_bytes,decode_state
from review_si34_cm_power_functional import MISC
G=0x113f724c
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,
 UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,
 UC_ARM_REG_R12,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC]
TABLE=[]
for v in range(256):
 c=v<<24
 for _ in range(8):c=((c<<1)^(0x04c11db7 if c&0x80000000 else 0))&0xffffffff
 TABLE.append(c)
def crc(data):
 c=0xffffffff
 for b in data:c=((c<<8)&0xffffffff)^TABLE[(c>>24)^b]
 return (~c)&0xffffffff

class ExactInputs:
 """Explicit component-only relocation, preserving every historical tuple."""
 def __init__(self,path):
  self.path=Path(path);self.before=pin(self.path);m=json.loads(self.path.read_text())
  assert self.path.is_absolute() and str(self.path.resolve(strict=True))==str(self.path) and not self.path.is_symlink()
  assert set(m)=={'schema','files'} and m['schema']=='si34-power-component-input-map/1'
  self.rows={};self.used=set()
  for row in m['files']:
   assert set(row)=={'declared','local'}
   old,new=row['declared'],row['local']
   assert set(old)==set(new)=={'path','bytes','sha256'}
   assert old['path'] not in self.rows
   assert isinstance(old['path'],str) and Path(old['path']).is_absolute()
   assert type(old['bytes'])is type(new['bytes'])is int and old['bytes']>=0
   assert isinstance(old['sha256'],str) and len(old['sha256'])==64 and set(old['sha256'])<=set('0123456789abcdef')
   assert (old['bytes'],old['sha256'])==(new['bytes'],new['sha256'])
   p=Path(new['path']);assert p.is_absolute() and str(p.resolve(strict=True))==str(p) and not p.is_symlink()
   self.rows[old['path']]=row
 def __call__(self,row):
  assert row['path'] in self.rows,'undeclared component input: '+row['path']
  pair=self.rows[row['path']];assert pair['declared']==row
  p=Path(pair['local']['path'])
  assert str(p.resolve(strict=True))==str(p) and not p.is_symlink()
  assert pin(p)==pair['local'];self.used.add(row['path']);return p
 def finish(self):
  assert self.used==set(self.rows),'unused component mappings'
  for row in self.rows.values():self(row['declared'])
  assert pin(self.path)==self.before
  return dict(mapping=self.before,files=list(self.rows.values()),all_used=True,all_final_pins_equal=True)

def initial_state(module,state):
 size=state_bytes(module)
 assert state['phase']==1 and state['generation']==state['completed']==0
 words=[state['magic'],1,0,0,*state['identity_words'],state['identity_crc'],*([0]*(size//4-21))]
 assert len(words)==size//4
 raw=struct.pack('<'+str(len(words))+'I',*words)
 decode_state(raw,module)
 return raw

def fixture_pin(a,row):
 p=a.resolver(row) if a.resolver is not None else Path(row['path'])
 actual=pin(p);assert (actual['bytes'],actual['sha256'])==(row['bytes'],row['sha256'])
 if a.resolver is None:assert actual==row
 return p

def decode_vic_state(raw):
 assert len(raw)==160
 # interrupt_state: mask[0/1] at16/20, default at76, vectors at80,
 # byte-wide vector controls at144. int_cx_read_word widens controls to uint32.
 enable,fiq=struct.unpack_from('<2I',raw,16)
 route=[fiq,struct.unpack_from('<I',raw,76)[0],*struct.unpack_from('<16I',raw,80),*raw[144:160]]
 assert enable and len(route)==34
 registers={0xdc000010:enable,0xdc00000c:route[0],0xdc000034:route[1]}
 registers.update({0xdc000100+4*i:route[2+i]for i in range(16)})
 registers.update({0xdc000200+4*i:route[18+i]for i in range(16)})
 return registers,dict(enable=enable,routing_words=route,routing_crc=zlib.crc32(struct.pack('<34I',*route)))

def vic_from_snapshot(snapshot,offset,model):
 # This is the exact PN0306 x86_64 functional model that produced the fixture.
 # Derive the preceding serialized lengths from its ELF, not guessed constants.
 assert (pin(model)['bytes'],pin(model)['sha256'])==(3096616,'fc837b93de6950b0881916eb8af7589fac0f08c0acbc45de319462651962d5d2')
 names=(*MISC,'keypad','usb','lcd','des','sha256','serial','intr')
 with model.open('rb')as f:
  elf=ELFFile(f);assert elf.elfclass==64 and elf.little_endian and elf['e_machine']=='EM_X86_64'
  sym=elf.get_section_by_name('.symtab');sizes={n:sym.get_symbol_by_name(n)[0]['st_size']for n in names}
 assert [sizes[n]for n in MISC]==[12,48,102,4096,12,8,24,72,1,20,120] and sizes['intr']==160
 at=offset-0x80000+(65<<20)+sum(sizes[n]for n in names[:-1])
 with gzip.open(snapshot,'rb')as f:f.seek(at);raw=f.read(160)
 registers,decoded=decode_vic_state(raw)
 return registers,dict(model=pin(model),snapshot_offset=at,serialized_hex=raw.hex(),ELF_sizes=sizes,
  **decoded,memory_backed_frozen_fixture=True)

def execute(a,module,case,followup=None):
 m,blob,s=load_module(module,input_resolver=a.resolver);size=state_bytes(m)
 r=json.loads(a.sleep_result.read_text());sp=fixture_pin(a,r['paired_state']['snapshot'])
 assert r['clean'] and r['returncode']==0 and r['forced_stop']is None and r['inputs_unchanged']
 assert not r['snapshot_rewritten'] and not r['RAM_or_register_injection']
 o=ram_offset(sp)
 with gzip.open(sp,'rb') as f:
  f.seek(o);ram=f.read(32<<20);sram=f.read(0x20000)
 assert len(ram)==32<<20 and len(sram)==0x20000
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 u.mem_map(BASE,32<<20);u.mem_write(BASE,ram);del ram
 u.mem_map(0xa4000000,0x20000);u.mem_write(0xa4000000,sram);del sram
 u.mem_write(START,blob)
 for p in m['patches']:u.mem_write(p['address'],bytes.fromhex(p['after']))
 def word(addr,value):u.mem_write(addr,struct.pack('<I',value))
 def read(addr,n):return bytes(u.mem_read(addr,n))
 def get(addr):return int.from_bytes(read(addr,4),'little')
 # Restore all original SRAM from its exact native backup before borrowing.
 assert get(G+0xac)==5
 for i in range(5):
  dst,src,n=struct.unpack('<3I',read(G+0xb0+12*i,12));u.mem_write(dst,read(src,n))
 capture_result=json.loads(a.capture.read_text())
 # The capture report binds the identity; reconstruct only the documented
 # initial state for the actual module ABI, not a runtime execution claim.
 end=capture_result['endpoint'] if 'endpoint' in capture_result else capture_result['final']
 state=end['adapter'];assert state['phase']==1 and state['generation']==state['completed']==0
 if case!='identity_failure':
  u.mem_write(s['pn_cm_power_state'],initial_state(m,state))
 # Preserve the actual captured CPU context row; run the native remaining
 # constructors and complete native header publication afresh on declared stack.
 word(G+0x28,2);word(G+0x38,0)
 for base in (0x90000000,0x90030000,0x900a0000,0x900b0000,0xbc000000,0xc0000000):u.mem_map(base,4096)
 power=r['summary']['power_state']
 for addr,value in [(0x900a0000,0x10000101),(0xbc00001c,1 if case in ('DMA_failure','canary_failure') else 0),
  (0xc0000018,power['lcd_control']),(0x900b0000,power['clocks']),(0x900b0024,power['clocks']),
  (0x900b0018,0x0c000a7d),(0x900b0020,0xc1c),(0x90000154,0)]:word(addr,value)
 trace=a.sleep_result.parent/'trace.jsonl'
 if a.fixture_checkpoint is not None:
  checkpoint=json.loads(a.fixture_checkpoint.read_text())
  assert checkpoint['schema']=='si34-PN0306-clean-segment-checkpoint/2'
  expected=checkpoint['members']['RESULT.json'];actual=pin(a.sleep_result)
  assert (actual['bytes'],actual['sha256'])==(expected['bytes'],expected['sha256'])
  assert checkpoint['members']['final.snp']==r['paired_state']['snapshot']
  trace=fixture_pin(a,checkpoint['members']['trace.jsonl'])
 watches=[json.loads(line) for line in trace.read_text().splitlines()]
 vic_registers={};vic_fixture=None;vic_reads=[];vic_writes=[]
 if size==136:
  assert a.fixture_checkpoint is not None,'r4 requires exact checkpoint-bound trace'
  model=fixture_pin(a,r['inputs']['binary'])
  vic_registers,vic_fixture=vic_from_snapshot(sp,o,model)
  u.mem_map(0xdc000000,4096)
  for addr,value in vic_registers.items():word(addr,value)
 rtc_reads=[x for x in watches if x['kind']=='mmio' and x['address']==0x90090000 and not x['write']]
 assert rtc_reads and len({x['value'] for x in rtc_reads})==1
 with gzip.open(sp,'rb') as f:
  f.seek(o-0x80000+(65<<20)+12+48+102+4096+12);rtc_offset=struct.unpack('<q',f.read(8))[0]
 # Frozen actual RTC read, bound to the same immutable snapshot and trace.
 # No elapsed time behavior or RTC deep wake is inferred by this component.
 u.mem_map(0x90090000,4096);word(0x90090000,rtc_reads[0]['value'])
 site=next(x for x in watches if x['kind']=='pc-watch' and x['pc']==0x10107188)
 for reg,value in zip(REGS,site['registers']):u.reg_write(reg,value)
 old_sp=u.reg_read(UC_ARM_REG_SP);old_stack=read(old_sp-4096,4096)
 tcb=get(0x1149a060);assert BASE<=tcb<BASE+(32<<20)-256
 original_tcb=read(tcb,256);tcb_bounds=[get(tcb+0x24),get(tcb+0x28)]
 preserved=[u.reg_read(reg) for reg in REGS[4:12]]
 u.reg_write(UC_ARM_REG_CPSR,site['cpsr']);u.cpr_write(15,0,2,0,0,0,False,0xa4004000)
 u.cpr_write(15,0,3,0,0,0,False,0xffffffff);u.cpr_write(15,0,1,0,0,0,False,0x5107f)
 writes=[];post=[];active_post=[];published=False;revoked=False;lowest=0xffffffff;wrapper_return={};guard_writes=[];publication_stack=None;timer_stacks=[];entry_abi={};return_abi={};c_return_abi={}
 guard_pcs={}
 if 'finalization' in m:
  guard_pcs={s['pn_cm_power_finalize']+0x1c:0xe58c0000,s['pn_cm_power_finalize']+0x24:0xe58c0004}
  assert all(get(pc)==op for pc,op in guard_pcs.items())
 def write(uc,access,addr,n,value,_):
  nonlocal lowest,revoked
  if 0xdc000000<=addr<0xdc001000:
   vic_writes.append(dict(address=addr,bytes=n,value=value));raise AssertionError('finalizer must not write VIC')
  if addr==0x90030000 and value==0 and published:revoked=True
  pc=uc.reg_read(UC_ARM_REG_PC)
  if pc in guard_pcs:
   assert addr==s['__power_stack_bottom']+(0 if pc==s['pn_cm_power_finalize']+0x1c else 4) and n==4
   guard_writes.append(dict(pc=pc,address=addr,value=value))
  elif 'finalization' in m and s['__power_stack_bottom']<=addr< s['__power_stack_top']:
   assert addr>=s['__power_stack_bottom']+8
   lowest=min(lowest,addr)
  if 0x10c57e10<=addr<0x113c9c2c:
   row=dict(address=addr,bytes=n,pc=uc.reg_read(UC_ARM_REG_PC))
   writes.append(row)
   if published:
    post.append(row)
    if not revoked:active_post.append(row)
 def publication_done(uc,addr,n,_):
  nonlocal published,publication_stack
  published=True;publication_stack=read(old_sp-4096,4096)
 def wrapper_done(uc,addr,n,_):
  wrapper_return.update(CPSR=uc.reg_read(UC_ARM_REG_CPSR),R0=uc.reg_read(UC_ARM_REG_R0),R1=uc.reg_read(UC_ARM_REG_R1),LR=uc.reg_read(UC_ARM_REG_LR))
 invalid=[]
 def invalid_memory(uc,access,addr,n,value,_):
  invalid.append(dict(access=access,address=addr,bytes=n,PC=uc.reg_read(UC_ARM_REG_PC),SP=uc.reg_read(UC_ARM_REG_SP)))
  return False
 # Exact first instruction after native header returned; both old and new
 # paths reach the original PMU wrapper, so this is observation only.
 def timer_call(uc,addr,n,_):timer_stacks.append(uc.reg_read(UC_ARM_REG_SP))
 def return_values(uc):return dict(CPSR=uc.reg_read(UC_ARM_REG_CPSR),R0=uc.reg_read(UC_ARM_REG_R0),R1=uc.reg_read(UC_ARM_REG_R1))
 def abi(uc):return dict(**return_values(uc),SP=uc.reg_read(UC_ARM_REG_SP),LR=uc.reg_read(UC_ARM_REG_LR),callee=[uc.reg_read(reg) for reg in REGS[4:12]])
 def before_final(uc,addr,n,_):entry_abi.update(abi(uc))
 def after_final(uc,addr,n,_):return_abi.update(abi(uc))
 hooks=[u.hook_add(UC_HOOK_MEM_WRITE,write),u.hook_add(UC_HOOK_CODE,publication_done,begin=m.get('finalization',{}).get('publication_return',0x10104ba8),end=m.get('finalization',{}).get('publication_return',0x10104ba8)),
  u.hook_add(UC_HOOK_CODE,wrapper_done,begin=0x10104bdc,end=0x10104bdc)]
 hooks.extend([u.hook_add(UC_HOOK_MEM_INVALID,invalid_memory),u.hook_add(UC_HOOK_CODE,timer_call,begin=0x100170b4,end=0x100170b4),
  u.hook_add(UC_HOOK_CODE,before_final,begin=0x10104bb8,end=0x10104bb8),u.hook_add(UC_HOOK_CODE,after_final,begin=0x10104bbc,end=0x10104bbc)])
 instruction_modes=[]
 if 'pn_cm_power_native_unwind' in s:
  for name in ('pn_cm_adapter_prepare','pn_cm_power_borrow','read_memory','write_memory','publish','read_word','write_word'):
   def mode(uc,addr,n,_,name=name):
    value=dict(symbol=name,PC=addr,CPSR=uc.reg_read(UC_ARM_REG_CPSR),SP=uc.reg_read(UC_ARM_REG_SP),LR=uc.reg_read(UC_ARM_REG_LR))
    assert bool(value['CPSR']&0x20)==bool(s[name]&1)
    if not any(x['symbol']==name for x in instruction_modes):instruction_modes.append(value)
   addr=s[name]&~1;hooks.append(u.hook_add(UC_HOOK_CODE,mode,begin=addr,end=addr))
 if size==136:
  def vic_read(uc,access,addr,n,value,_):
   assert addr in vic_registers and n==4,'unexpected finalizer VIC read'
   vic_reads.append(dict(address=addr,bytes=n,value=get(addr)))
  hooks.append(u.hook_add(UC_HOOK_MEM_READ,vic_read,begin=0xdc000000,end=0xdc000fff))
 fault_injection=[]
 if 'finalization' in m:
  def after_C(uc,addr,n,_):c_return_abi.update(return_values(uc))
  hooks.append(u.hook_add(UC_HOOK_CODE,after_C,begin=s['pn_cm_power_finalize_return'],end=s['pn_cm_power_finalize_return']))
 if case=='canary_failure':
  def corrupt_guard(uc,addr,n,_):
   word(s['__power_stack_bottom'],0);word(0x90030000,0xb1a7e3b1)
   fault_injection.append(dict(PC=addr,guard=s['__power_stack_bottom'],stale_magic_reintroduced=True))
  hooks.append(u.hook_add(UC_HOOK_CODE,corrupt_guard,begin=s['pn_cm_power_finalize_return'],end=s['pn_cm_power_finalize_return']))
 stop=s['pn_cm_power_stack_halt'] if case=='canary_failure' else 0x10107288 if case in ('DMA_failure','identity_failure') else 0xa4001014
 started=time.monotonic()
 try:u.emu_start(0x10107280,stop,timeout=60000000,count=120000000)
 except Exception:
  (a.output/(case+'.failure.json')).write_text(json.dumps(dict(case=case,invalid=invalid,PC=u.reg_read(UC_ARM_REG_PC)),indent=2)+'\n')
  raise
 pc=u.reg_read(UC_ARM_REG_PC);assert pc==stop,(case,hex(pc),hex(stop))
 h=read(G+0x10,256);rows=[]
 header=bytearray(h);header_expected=struct.unpack_from('<I',header,40)[0];header[40:44]=bytes(4)
 header_actual=crc(header);assert header_expected==header_actual
 for i in range(4):
  lo,hi,stride,want=struct.unpack_from('<4I',h,0x2c+16*i)
  actual=crc(read(lo,hi-lo)[::stride]);rows.append(dict(block=i+1,start=lo,end=hi,stride=stride,expected=want,actual=actual,equal=want==actual))
 unchanged=read(old_sp-4096,4096)==old_stack
 if 'finalization' in m:
  assert not active_post,(case,active_post[:10])
  assert all(old_sp-4096<=sp<=old_sp for sp in timer_stacks)
  assert read(tcb,256)==original_tcb
  if stop!=0x10107288:assert read(old_sp-4096,4096)==publication_stack
  else:
   assert revoked and entry_abi['SP']==return_abi['SP'] and entry_abi['callee']==return_abi['callee']
   assert return_abi['LR']==0x10104bbc
   assert c_return_abi=={k:return_abi[k] for k in c_return_abi}
  if stop==0x10107288:
   assert u.reg_read(UC_ARM_REG_SP)==old_sp and [u.reg_read(reg) for reg in REGS[4:12]]==preserved
   assert get(0x90030000)==0
   assert wrapper_return==dict(CPSR=u.reg_read(UC_ARM_REG_CPSR),R0=u.reg_read(UC_ARM_REG_R0),R1=u.reg_read(UC_ARM_REG_R1),LR=u.reg_read(UC_ARM_REG_LR))
  elif case=='canary_failure':
   assert fault_injection and get(0x90030000)==0 and not return_abi
  else:
   assert all(row['equal'] for row in rows),(case,rows)
   assert get(0x900b0004)==0x2000
   if size==136:
    final_state=decode_state(read(s['pn_cm_power_state'],size),m)
    assert final_state['phase']==2 and final_state['generation']==1 and final_state['completed']==0
    assert final_state['saved_vic_enable']==vic_fixture['enable']
    assert final_state['saved_vic_routing_crc']==vic_fixture['routing_crc']
    assert {x['address']for x in vic_reads}==set(vic_registers) and not vic_writes
 else:assert not rows[1]['equal'] and post and not unchanged
 report=dict(case=case,module=pin(module),state_bytes=size,VIC_fixture=vic_fixture,VIC_reads=vic_reads,VIC_writes=vic_writes,
  actual_internal_and_callback_entry_modes=instruction_modes,
  final_adapter_state_hex=read(s['pn_cm_power_state'],size).hex(),
  trace=pin(trace),elapsed_seconds=time.monotonic()-started,PC=pc,
  original_SP=old_sp,native_TCB=tcb,native_TCB_stack_bounds=tcb_bounds,native_TCB_256_bytes_unchanged=read(tcb,256)==original_tcb,
  fault_injection=fault_injection,header_CRC=dict(expected=header_expected,actual=header_actual,equal=header_actual==header_expected),final_SP=u.reg_read(UC_ARM_REG_SP),caller_stack_4096_unchanged=unchanged,
  original_callee_saved_equal=[u.reg_read(reg) for reg in REGS[4:12]]==preserved,
  block_CRCs=rows,CRC_region_writes=writes,after_publication_CRC_region_writes=post,after_publication_before_revocation_CRC_region_writes=active_post,
  caller_stack_unchanged_since_publication=read(old_sp-4096,4096)==publication_stack,
  native_timer_call_stacks=timer_stacks,adapter_entry_abi=entry_abi,adapter_return_abi=return_abi,C_return_values=c_return_abi,header_revoked=revoked,
  lowest_private_stack_write=None if lowest==0xffffffff else lowest,
  private_stack_deepest_bytes=None if lowest==0xffffffff else s['__power_stack_top']-lowest,
  private_stack_headroom_above_guard=None if lowest==0xffffffff else lowest-s['__power_stack_bottom']-8,
  explicit_guard_initialization_writes=guard_writes,
  RTC_fixture=dict(address=0x90090000,observed_value=rtc_reads[0]['value'],snapshot_offset=rtc_offset,
   actual_trace_reads=rtc_reads,fixed_time=r['inputs']['fixed_time'],frozen_MMIO_only=True),
  native_wrapper_failure_return=wrapper_return,final_CPSR=u.reg_read(UC_ARM_REG_CPSR),final_LR=u.reg_read(UC_ARM_REG_LR),
  original_header_and_wrapper_executed=True,
  guest_function_replaced=False,ROM_or_ON_executed=False)
 for hook in hooks:u.hook_del(hook)
 if followup is not None:
  (a.output/(case+'.finalizer-before-followup.json')).write_text(json.dumps(report,indent=2)+'\n')
  report['component_followup']=followup(u,m,s,dict(original_SP=old_sp,VIC_fixture=vic_fixture,
   capture_state=state,registers=vic_registers))
 u = None;gc.collect();return report

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('module','old-module','sleep-result','capture','output'):p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--input-map',type=Path,help='Exact declared-to-local tuples for this component only')
 p.add_argument('--fixture-checkpoint',type=Path,help='Original clean Off checkpoint binding RESULT, snapshot and trace')
 a=p.parse_args();a.resolver=ExactInputs(a.input_map) if a.input_map else None
 assert not a.input_map or a.fixture_checkpoint is not None
 before={n:pin(getattr(a,n))for n in ('module','old_module','sleep_result','capture','fixture_checkpoint')if getattr(a,n) is not None}
 source_before={n:pin(Path(__file__).with_name(n))for n in ('test_si34_cm_power_finalize_arm.py','build_si34_cm_power_adapter.py',
  'observe_si34_cm_adapter_lifecycle.py','review_si34_cm_power_functional.py','pack_si34_cm_power_evidence.py','si34_usb_cable_profile.py')}
 a.output.mkdir(parents=True,exist_ok=False)
 rows=[]
 for module,case in [(a.old_module,'old_stack_control'),(a.module,'private_stack_success'),(a.module,'DMA_failure'),(a.module,'identity_failure'),(a.module,'canary_failure')]:
  row=execute(a,module,case);rows.append(row);(a.output/(case+'.json')).write_text(json.dumps(row,indent=2)+'\n');print(case,flush=True)
 result=dict(schema='si34-cm-power-finalization-ARM-component/1',passed=True,runs=rows,
  inputs={n:pin(getattr(a,n)) for n in ('module','old_module','sleep_result','capture')},tool=pin(__file__),
  fixtures=['actual immutable sleep RAM/SRAM and original saved context row','initial owned state from actual capture report',
   'explicit PMU/ASIC/DMA/LCD/GPIO memory backed words','canary_failure deliberately corrupts guard and reinstates stale magic after C refusal to test assembly-only revoke/halt','native header count reset to two before original remaining constructors'],
  NAND_opened=False,whole_model_executed=False,physical_execution=False)
 if a.resolver is not None:result['input_relocation']=a.resolver.finish()
 assert all(pin(getattr(a,n))==row for n,row in before.items())
 assert all(pin(row['path'])==row for row in source_before.values())
 result.update(input_files_before_and_after=before,source_files_before_and_after=source_before,
  ordinary_wake_qualified=False,live_VIC_recovery_qualified=False)
 (a.output/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')

if __name__=='__main__':main()
