#!/usr/bin/env python3
"""Read actual PN0306 adapter ownership and native sleep/wake endpoints.

No guest execution, snapshot normalization or RAM/register writes. This accepts
only completed clean runner results, and never turns a diagnostic into a parent.
"""
import argparse,gzip,hashlib,json,struct,zlib
from pathlib import Path
from elftools.elf.elffile import ELFFile
from build_si34_cm_power_adapter import load_module,GUARDS,UNWIND_GUARDS
from pack_si34_cm_power_evidence import ram_offset
from review_si34_cm_power_functional import MISC,observe,cpu_matches_metadata
from si34_usb_cable_profile import pin

def state_bytes(module):
 """Dispatch only after load_module has bound the actual ELF and manifest."""
 schema=module['schema'];symbols=module['symbols']
 if schema in ('si34-native-cm-power-adapter-build/1','si34-native-cm-power-adapter-build/2'):
  assert type(module.get('state_bytes',128))is int and module.get('state_bytes',128)==128 and 'interrupt_resume' not in module
  assert 'pn_cm_power_resume_devices' not in symbols
  return 128
 assert schema in ('si34-native-cm-power-adapter-build/3','si34-native-cm-power-adapter-build/4') and type(module.get('state_bytes'))is int and module.get('state_bytes')==136
 from build_si34_cm_power_adapter import interrupt_resume,wake_query
 assert 'pn_cm_power_resume_devices' in symbols and module.get('interrupt_resume')==interrupt_resume(symbols)
 if schema.endswith('/4'):
  assert (module['module_start'],module['module_bytes'],module['reserved_end'])==(0x116fc000,8192,0x116fe000)
  assert symbols['pn_cm_power_borrow']&1 and module.get('wake_query')==wake_query(symbols)
  if 'pn_cm_power_native_unwind' in symbols:
   assert symbols['pn_cm_power_native_unwind']==symbols['pn_cm_power_resume_devices']
   assert symbols['pn_cm_adapter_prepare']&1 and symbols['pn_cm_adapter_resume_irqs']&1
 else:assert 'wake_query' not in module and 'pn_cm_power_wake_context' not in symbols and 'pn_cm_power_wake_policy' not in symbols
 return 136

def bind_state_module(runtime,module_path,module):
 rows=[r for r in runtime.get('native_modules',[]) if r.get('id')=='native-cm-power-adapter-v1']
 assert len(rows)==1 and rows[0]['manifest']==pin(module_path)
 row=rows[0]
 assert row['symbols']==module['symbols'] and row['pages']==module['pages'] and row['patches']==module['patches']
 assert row.get('state_bytes')==module.get('state_bytes') and row.get('interrupt_resume')==module.get('interrupt_resume')
 assert row.get('wake_query')==module.get('wake_query')
 return state_bytes(module)

def decode_state(raw,module):
 """Read the owned state ABI, without executing ARM or inferring GUI progress."""
 size=state_bytes(module);assert len(raw)==size
 w=struct.unpack('<'+str(size//4)+'I',raw)
 wake_queries=module['schema'].endswith('/4')
 allowed_phases=tuple(range(1,8)) if wake_queries else ((1,2,3) if size==136 else (1,2))
 assert w[0]==0x314d4350 and w[1]in allowed_phases and w[3]<=w[2]
 identity=raw[16:80];i=struct.unpack('<16I',identity)
 assert i[:9]==(0x49504e50,0x00400001,2,0x11,0x110,0xfe018011,32<<20,0x10000101,0x102dc6b0)
 assert i[12:14]==(2,4096) and zlib.crc32(identity[:56])==i[14] and i[15]==((~i[14])|1)&0xffffffff
 assert w[20]==zlib.crc32(identity)
 last_error=w[27]-(1<<32) if w[27]>>31 else w[27]
 cancellation=wake_queries and (w[1]in (6,7) or last_error!=0)
 if w[2] or cancellation:
  words=(w[2],*w[20:26],*w[32:34]) if size==136 else (w[2],*w[20:26])
  assert w[26]==zlib.crc32(struct.pack('<'+str(len(words))+'I',*words))
 state=dict(magic=w[0],phase=w[1],generation=w[2],completed=w[3],identity_words=list(i),identity_crc=w[20],
  saved_wake_mask=w[21],saved_gate18=w[22],saved_gate20=w[23],saved_gpio154=w[24],saved_clock=w[25],saved_crc=w[26],
  last_error=last_error,borrowed=dict(zip(('state','backup','entry','bytes'),w[28:32])))
 if cancellation:
  allowed_errors=(-1,-2,-3,-4,-12,-13)+((-14,) if 'pn_cm_power_native_unwind' in module['symbols'] else ())
  assert w[1]in (1,6,7) and last_error in allowed_errors and w[2]==w[3] and w[28]==0
 else:assert last_error==0
 if size==136:
  if not cancellation:
   restoring=(2,3,4) if wake_queries else (2,3)
   assert (w[1]==1 and w[3]==w[2] and w[28]==0) or (w[1]in restoring and w[2]==w[3]+1 and w[28]==(1 if w[1]==2 else 0)) or (wake_queries and w[1]==5 and w[2]==w[3]>0 and w[28]==0)
  if w[2]:assert w[32]!=0
  state.update(state_bytes=136,saved_vic_enable=w[32],saved_vic_routing_crc=w[33])
 return state

def final_phase(state,phase,sleep_armed,lcd):
 assert state['last_error']==0
 if phase=='capture':assert state['generation']==state['completed']==0 and state['phase']==1
 elif phase=='sleep':assert sleep_armed and state['phase']==2 and state['generation']==state['completed']+1
 elif phase=='wake':assert not sleep_armed and state['phase']==1 and state['generation']==state['completed']>0 and lcd&1
 else:raise ValueError('unknown phase')

def inspect(result_path,runtime_path,module_path,output,phase):
 r=json.loads(result_path.read_text());assert r['schema'] in ('si34-wfi-stock-segment/1','si34-wfi-stock-segment/2') and r['clean']
 if r['schema'].endswith('/2'):
  from read_si34_power_endpoint_v2 import gate
  gate(r,json.loads(Path(r['plan']['path']).read_text()))
 assert r['returncode']==0 and r['forced_stop']is None and r['inputs_unchanged'] and r['media_unchanged_during_guest']
 assert r['NAND_audit_complete'] and r['mutation_intents']==r['commits']
 assert not r['snapshot_rewritten'] and not r['RAM_or_register_injection']
 for row in r['paired_state'].values():assert pin(row['path'])==row
 binary=r['inputs']['binary'];assert pin(binary['path'])==binary
 with Path(binary['path']).open('rb')as f:
  syms=ELFFile(f).get_section_by_name('.symtab');sizes={n:syms.get_symbol_by_name(n)[0]['st_size']for n in MISC}
  assert syms.get_symbol_by_name('pn_cm_dma')[0]['st_size']==64 and syms.get_symbol_by_name('pn_cm_sleep')[0]['st_size']==32
 assert list(sizes.values())==[12,48,102,4096,12,8,24,72,1,20,120]
 m,blob,symbols=load_module(module_path);runtime=json.loads(runtime_path.read_text());image=runtime['model_image']
 bind_state_module(runtime,module_path,m)
 assert pin(image['path'])==image;raw=Path(image['path']).read_bytes()
 assert raw[m['module_start']-0x10000000:m['reserved_end']-0x10000000]==blob
 for p in m['patches']:assert raw[p['address']-0x10000000:p['address']-0x10000000+4]==bytes.fromhex(p['after'])
 inputs=dict(result=pin(result_path),runtime=pin(runtime_path),image=image,module=pin(module_path),binary=binary,
  observer=pin(__file__),snapshot_reader=pin(Path(__file__).with_name('review_si34_cm_power_functional.py')),
  layout_reader=pin(Path(__file__).with_name('pack_si34_cm_power_evidence.py')))
 def snapshot(path,lcd):
  end=observe(path,sizes);offset=ram_offset(path)
  with gzip.open(path,'rb')as f:
   def physical(a,n):
    assert 0<n<=65536
    if 0x10000000<=a<a+n<=0x12000000:o=offset+a-0x10000000
    else:
     assert 0xa4000000<=a<a+n<=0xa4020000;o=offset+(32<<20)+a-0xa4000000
    f.seek(o);b=f.read(n);assert len(b)==n;return b
   f.seek(offset-0x80000-212);cpu=struct.unpack('<51I',f.read(204));assert cpu[15]==end['PC'] and cpu[18]==end['control']
   assert cpu[19]==0xa4004000
   def native(a,n):
    if cpu[18]&1:
     for page in range(a&~4095,a+n,4096):
      d=int.from_bytes(physical(cpu[19]+(page>>20)*4,4),'little')
      if d&3==2:pa=(d&0xfff00000)|(page&0xfffff)
      else:
       assert d&3==1;e=int.from_bytes(physical((d&0xfffffc00)+((page>>12)&255)*4,4),'little');assert e&3 in (1,2,3)
       pa=((e&0xffff0000)|(page&0xffff)) if e&3==1 else ((e&0xfffff000)|(page&4095))
      assert pa==page
    return physical(a,n)
   for row in m['loads']:
    if row['flags']==5:
     a,n=row['address'],row['bytes'];assert native(a,n)==blob[a-m['module_start']:a-m['module_start']+n]
   unwind='pn_cm_power_native_unwind' in symbols
   for lo,hi in GUARDS+(UNWIND_GUARDS if unwind else ()):assert native(lo,hi-lo)==raw[lo-0x10000000:hi-0x10000000]
   task=None
   if unwind:
    tcb=int.from_bytes(native(0x1149a060,4),'little')
    assert not(tcb&3) and 0x10000000<=tcb<=0x12000000-0x2c
    lower,upper=struct.unpack('<2I',native(tcb+0x24,8))
    assert 0x10000000<=lower<upper<=0x12000000
    sp=cpu[13];inside=lower<=sp<=upper
    task=dict(pointer=tcb,lower=lower,upper=upper,current_CPU_SP=sp,
     current_CPU_mode=cpu[16]&0x1f,current_CPU_SP_in_TCB_bounds=inside,
     current_CPU_SP_headroom=sp-lower if inside else None,
     actual_native_RAM_pointer_and_bounds_verified=True,
     this_is_not_arbitrary_TCB_corruption_recovery=True)
   state=decode_state(native(symbols['pn_cm_power_state'],state_bytes(m)),m);i=state['identity_words']
   binding_raw=native(0x11536ee0,32);binding=struct.unpack('<8I',binding_raw)
   assert binding[:2]==(0x44424e50,0x00200001) and binding[2:4]==tuple(i[10:12]) and binding[4] and binding[5]==0x00100001
   assert zlib.crc32(binding_raw[:24])==binding[6] and binding[7]==((~binding[6])|1)&0xffffffff
   if end['sleep']['armed']:
    assert state['phase']==2 and state['borrowed']['state']==1 and (state['borrowed']['entry'],state['borrowed']['bytes'])==(0xa4001014,1004)
    assert not cpu[18]&1 and cpu[16]&0xc0==0xc0 and end['DMC_status']==3 and not lcd&1
    assert end['pmu_words'][1]==0x2000 and not(end['DMA_words'][10]&1 or end['DMA_words'][15]&1)
    leaf_offset=symbols['pn_cm_power_leaf']-m['module_start']
    assert physical(0xa4001000,1004)==blob[leaf_offset:leaf_offset+1004]
   else:
    awake_phases=(1,3,4,5,6,7) if m['schema'].endswith('/4') else ((1,3) if state_bytes(m)==136 else (1,))
    assert state['phase']in awake_phases and state['borrowed']['state']==0 and end['DMC_status']==1
  return dict(snapshot=pin(path),endpoint=end,adapter=state,runtime_binding_words=list(binding),
   current_CPU_TTBR=cpu[19],MMU_translation_active=bool(cpu[18]&1),identity_mapped_when_MMU_active=True,
   module_RX_and_original_native_closure_exact=True,LCD_control=lcd,
   **(dict(native_current_TCB=task) if task is not None else {}))
 end=snapshot(Path(r['paired_state']['snapshot']['path']),r['summary']['power_state']['lcd_control'])
 cpu_matches_metadata(end['endpoint'],r['summary'])
 samples=[]
 for p in sorted((result_path.parent/'samples').glob('*.snp')):
  meta=json.loads(p.with_suffix('.json').read_text());item=snapshot(p,meta['lcd_control'])
  cpu_matches_metadata(item['endpoint'],meta);item.update(metadata=pin(p.with_suffix('.json')),instructions=meta['instructions']);samples.append(item)
 final_phase(end['adapter'],phase,end['endpoint']['sleep']['armed'],end['LCD_control'])
 sleeping=[x for x in samples if x['endpoint']['sleep']['armed']]
 frozen=None
 if len(sleeping)>=2:
  for k in ('RAM_SHA256','SRAM_SHA256','CPU_SHA256','PC'):assert len({x['endpoint'][k]for x in sleeping})==1
  assert len({x['instructions']for x in sleeping})==1;frozen=True
 power=[]
 for line in (result_path.parent/'trace.jsonl').open():
  e=json.loads(line)
  if e['kind']=='cm-low-power':power.append(e)
 assert all(pin(v['path'])==v for v in inputs.values())
 report=dict(schema='si34-CM-modern-adapter-lifecycle-readonly/1',passed=True,phase=phase,inputs=inputs,
  endpoint=end,samples=samples,ordinary_plan=json.loads(Path(r['plan']['path']).read_text()),power_events=power,
  sleep_RAM_SRAM_CPU_instruction_count_frozen=frozen,actual_capture_bound_to_Launcher_runtime_tags=True,
  physical_execution=False,guest_executed=False,snapshot_or_media_modified=False)
 if state_bytes(m)==136:
  report.update(state_ABI=dict(module_schema=m['schema'],bytes=136,saved_CRC_words=9),
   ordinary_postwake_input_qualified=False,live_VIC_routing_or_enable_verified=False)
 output.parent.mkdir(parents=True,exist_ok=True)
 with output.open('x')as f:json.dump(report,f,indent=2);f.write('\n')
 return dict(output=pin(output),phase=phase,adapter=end['adapter'],power_events=power)

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('result','runtime','module','output'):p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--phase',choices=('capture','sleep','wake'),required=True);a=p.parse_args()
 print(json.dumps(inspect(a.result,a.runtime,a.module,a.output,a.phase)))
if __name__=='__main__':main()
