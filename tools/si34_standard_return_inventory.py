"""Separate ec552 diagnostic inventory and119a ordinary endpoint contracts.

No model is launched here. The old119a reader is never weakened or patched.
The ec552 lane requires its actual frozen recipe, source/build/profile, exact
original native artifacts, complete readonly audit and a current media binding.
"""
import io,json,os,struct,sys
from pathlib import Path
from si34_standard_return_context import (ROOT,WORK,EC_MODEL,LIVE_MODEL,STOCK_RAW,
 check,pin,checked,read,fixed,load,recheck_context,current_stock)
from si34_standard_outer_audit import audit

RECIPE='recovery/promotion-r5-forensic/INVENTORY-PLAN.json'
RECIPE_SHA='6ebcfcdca83bb39925ae992f51012bad6f3b6356b8491ac2cf6ab781537df4a2'
BASE_NATIVE='recovery/promoter-r6-post-retry-inventory/native/RESULT.json'
BASE_NATIVE_SHA='bed730c922ebcc09727d8860d6cef8db26255d9b56011acbfe7026345c327b5b'
BASE_PLAN='recovery/promoter-r6-post-retry-inventory/PLAN.json'
BASE_PLAN_SHA='342912832655a2e082628c493186a412dbdf23e175a45ec1092f84f9c9d24d4a'
BASE_MONITOR='recovery/promoter-r6-post-retry-inventory/RESULT.json'
BASE_MONITOR_SHA='bbbbd73f90be2220bfddf68302f204bca6f4c9d1473acb4c91ae38eb36705bf1'
GENERIC_SHA='df97f0c48fc33335a4b8cb8c86646544c391884b8ed7f185d7e0839321234fb1'
SOURCES=('si34_standard_return_context.py','si34_standard_outer_audit.py',
 'si34_standard_return_inventory.py','plan_standard_return_inventory.py','plan_standard_relaunch.py')
SOURCES+=('run_standard_return_inventory.py',)
BOUNDS=dict(instructions=8000000000,model_wall_seconds=360,external_wall_seconds=390,
 maximum_RSS_MiB=768,prepare_free_MiB=1400,start_free_MiB=1200,running_free_MiB=1050,
 maximum_new_output_MiB=128,NAND_copy_bytes=0)

def source_pins():return [pin(ROOT/'tools'/n)for n in SOURCES]

def native_output_paths(out):
 names=('model.stderr','probe.ram.bin','outer-capacity.ram.bin','inventory.ram.bin','trace.jsonl',
  'probe-image.bin','nand.jsonl','summary.json','model.stdout','build.log','physical-probe.bin',
  'inventory-native.json','file.ram.bin','stats.ram.bin','physical-probe.elf','RESULT.json',
  'resident-segment-0.bin','private.ram.bin','nand.delta')
 sources=('tools/verify_si3_resident_physical.py','tools/si34_outer_capacity.py',
  'src/resident/physical_inventory.c','src/resident/physical_capacity.h',
  'src/resident/physical_probe.S','src/resident/physical_probe.ld')
 return [out/n for n in names]+[out/'executed-source'/n for n in sources]

def exact_output_pins(out):
 expected=native_output_paths(out)
 actual=[p for p in out.rglob('*')if p.is_file()or p.is_symlink()]
 check(set(actual)==set(expected)and all(not p.is_symlink()for p in out.rglob('*')),
  'exact unique complete native output roles required')
 return [pin(p)for p in expected]

def ec_profile():
 recipe_path=fixed(RECIPE,RECIPE_SHA);recipe=read(recipe_path)
 check(recipe['source_model']==EC_MODEL and recipe['instruction_budget']==8000000000 and
  recipe['maximum_wall_seconds']==360,'exact ec552 native recipe required')
 inputs=recipe['same_r2_probe_input_pins'];sources=recipe['same_r2_source_pins']
 for row in [*inputs.values(),*sources]:checked(row)
 check(inputs['model']['sha256']==EC_MODEL and inputs['stock_raw']['sha256']==STOCK_RAW,
  'diagnostic and raw identities differ')
 model_path=fixed('reset-checks/build-r1/build.json','d0ef72541f6fcc0ce2b708c5732229fbd07cad49bc5ef0f22b6831792c87ce70')
 model=read(model_path);check(model['binary']==inputs['model'],'ec552 build/binary roles differ')
 actual=[]
 for row in model['profile_inputs']:
  p=Path(row['path']);check(pin(p)['sha256']==row['sha256'],'reset profile source changed');actual.append(pin(p))
 for row in model['changed_model_files']:
  p=model_path.parent/row['path'];check(pin(p)['sha256']==row['sha256'],'model source differs');actual.append(pin(p))
 profile=model['host_CP15_audit_profile']
 check(profile['guest_CP15_code_changed']is False and profile['NAND_semantics_changed']is False and
  profile['snapshot_layout_changed']is False and profile['encoding']=='mva-u32-step1024-v1',
  'diagnostic observation semantics differ')
 for key in ('after','helper','tool'):actual.append(pin(checked(profile[key])))
 cfg=read(checked(inputs['device_config']))
 check(cfg['original_image_prefix_exact_match']is True and cfg['raw']['sha256']==STOCK_RAW and
  cfg['reserved_prefix_bytes']==0x400000 and cfg['device_options']==[0x8fff1000,0x400000,0,0xffffffff]and
  cfg['disk_options']==[1000,3000,1000,32],'original device configuration differs')
 command=recipe['command']
 check(Path(command[0]).resolve()==Path(sys.executable).resolve()and command[1]==sources[0]['path']and '--expected-manifest'not in command and
  command[command.index('--stage')+1]=='inventory'and '--observe-outer-capacity'in command and
  '--inventory-large-read-budget'in command,'only exact original readonly inventory recipe')
 return recipe,dict(recipe=pin(recipe_path),model_build=pin(model_path),source_files=actual,
  model=inputs['model'],role='fresh readonly diagnostic CPU; never ordinary119a resume',
  ordinary_endpoint_model=LIVE_MODEL,model_profiles_interchangeable=False)

def command_for(recipe,media,output):
 command=list(recipe['command'])
 command[command.index('--nand')+1]=media['path']
 command[command.index('--output')+1]=str(output)
 return command

def legacy119a(ctx,result_path,endpoint_path):
 """Keep the old profile's original validation intact, under its own name."""
 m,value,loaded=ctx
 check(loaded['report_si34_return_inventory'].MODEL_SHA==LIVE_MODEL,'frozen119a reader changed')
 result=loaded['report_si34_return_inventory'].inventory(result_path,endpoint_path)
 recheck_context(ctx);return result

def native_artifacts(result,out,reference,recipe):
 from elftools.elf.elffile import ELFFile
 expected_sources=recipe['same_r2_source_pins']+[recipe['same_r2_probe_input_pins'][k]for k in ('build','model','stock_raw')]
 actual=result['source_pins']
 check(len(actual)==len(expected_sources)and len({x['path']for x in actual})==len(actual)and
  {x['path']:x for x in actual}=={x['path']:x for x in expected_sources},'complete original native source roles required')
 for row in actual:checked(row)
 for row in recipe['same_r2_source_pins']:
  relative=Path(row['path']).relative_to(WORK/'phoe-installer')
  copied=pin(out/'executed-source'/relative)
  check(all(copied[k]==row[k]for k in ('bytes','sha256')),'executed source copy differs')
 check(result['device_config']==recipe['same_r2_probe_input_pins']['device_config'],'device configuration role differs')
 check(result['inventory_large_read_budget']is True and result['qualified_file_flush_wrapper']is False,
  'native readonly component options differ')
 old=Path(reference['probe_elf']['path']).parent
 expected_compile=[str(out/x[len(str(old))+1:])if x.startswith(str(old)+'/')else x for x in reference['compile_command']]
 check(result['compile_command']==expected_compile,'actual compilation command differs from frozen recipe')
 expected_command=[str(out/x[len(str(old))+1:])if x.startswith(str(old)+'/')else x for x in reference['command']]
 expected_command[expected_command.index('--flash')+1]=result['original_NAND']['path']
 check(result['command']==expected_command,'actual model command differs from original readonly recipe')
 elf_path=checked(result['probe_elf']);check(elf_path==out/'physical-probe.elf','native ELF output role differs')
 elf=ELFFile(io.BytesIO(elf_path.read_bytes()));old_elf=ELFFile(io.BytesIO(checked(reference['probe_elf']).read_bytes()))
 def loads(e):return [(s['p_vaddr'],s['p_paddr'],s['p_flags'],s['p_filesz'],s['p_memsz'],s.data())for s in e.iter_segments()if s['p_type']=='PT_LOAD']
 # The historical assembler adds a random STT_FILE ccXXXXXX.o symbol. Compare
 # every byte/size/address/flag actually loadable, and every recorded symbol
 # to its own ELF. No instruction/data section or load range is ignored.
 check(loads(elf)==loads(old_elf),'native loadable code/data differs from exact frozen original probe')
 symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()}
 check(symbols==result['probe_symbols'],'native recorded symbol table differs')
 check(result['private_RAM_restorations']==reference['private_RAM_restorations'],'original RAM-only restoration set differs')
 image=bytearray(checked(recipe['same_r2_probe_input_pins']['profile_image']).read_bytes())
 raw=checked(recipe['same_r2_probe_input_pins']['stock_raw']).read_bytes()
 for index,row in enumerate(result['private_RAM_restorations']):
  off=row['address']-0x10000000;check(bytes(image[off:off+8]).hex()==row['before'],'profile before bytes differ')
  after=raw[off:off+8]if index<11 else struct.pack('<II',0xe51ff004,symbols['pnr_phys_deny_format'])
  check(after.hex()==row['after'],'profile restoration bytes differ');image[off:off+8]=after
 check((out/'probe-image.bin').read_bytes()==image,'full diagnostic profile bytes differ')
 check((out/'physical-probe.bin').read_bytes()==elf.get_section_by_name('.text').data(),'loaded probe bytes differ')
 component=ELFFile(io.BytesIO(checked(recipe['same_r2_probe_input_pins']['component_elf']).read_bytes()))
 for i,s in enumerate(component.iter_segments()):
  if s['p_type']=='PT_LOAD'and s['p_filesz']:check((out/('resident-segment-'+str(i)+'.bin')).read_bytes()==s.data(),'resident segment bytes differ')
 check(read(out/'summary.json')==result['summary'],'actual summary output differs')
 ram=(out/'probe.ram.bin').read_bytes()
 check(list(struct.unpack_from('<8I',ram,0x300))==result['probe_report_words']and
  list(struct.unpack_from('<12I',ram,0x320))==result['probe_detail_words']and
  list(struct.unpack('<20I',(out/'stats.ram.bin').read_bytes()))==result['resident_stats_words'],
  'native report RAM differs')
 geometry=result['native_geometry'];check(geometry['VBF_bytes']==result['probe_detail_words'][3]and
  geometry['FX_geometry_sectors']==struct.unpack_from('<I',ram,0x544)[0]and geometry['sector_bytes']==2048,
  'native geometry does not match original RAM')

def native_trace(result,out,reference):
 rows=[json.loads(x)for x in (out/'trace.jsonl').read_text().splitlines()]
 old=[json.loads(x)for x in (Path(reference['probe_elf']['path']).parent/'trace.jsonl').read_text().splitlines()]
 check(rows[:4]==old[:4],'exact fresh diagnostic model/profile/identity configuration required')
 allowed={'instruction','mmio','pc-watch','tail-instruction'}
 check(all(x.get('kind')in allowed for x in rows[4:]),'unexpected native trace event')
 s=result['summary'];n=s['instructions']
 check(type(n)is int and 0<n<=BOUNDS['instructions']and s['machine_resets']==s['scheduler_resets']==0 and
  all(s[k]==reference['summary'][k]for k in ('model','product','ram_mib','sram_bytes','canonical_model_profile',
   'cp15_user_privilege_enforced','uart_snapshot_supported','cm_identity_profile','device_model_profile',
   'device_model_scope','device_model_limits','snapshot_write_version')),'summary model/reset identity differs')
 kinds={k:[x for x in rows[4:]if x['kind']==k]for k in allowed}
 check([x['step']for x in kinds['instruction']]==list(range(min(n,64)))and
  [x['step']for x in kinds['tail-instruction']]==list(range(max(0,n-256),n))and
  len(kinds['mmio'])==min(s['mmio_accesses'],128),'bounded head/tail/MMIO observation differs')
 for event in rows[4:]:
  check(type(event['step'])is int and 0<=event['step']<n,'trace event outside completed instruction window')
  if event['kind']in ('instruction','tail-instruction','pc-watch'):
   check(len(event['registers'])==16 and event['registers'][15]==event['pc'],'trace register PC differs')
 watches=s['pc_watches'];command=result['command']
 expected=[int(command[i+1],0)for i,x in enumerate(command[:-1])if x=='--watch-pc']
 check([x['pc']for x in watches]==expected and len(set(expected))==len(expected),'unique exact watch roles required')
 check(all(x['pc']in expected for x in kinds['pc-watch']),'unknown PC watch')
 for watch in watches:
  observed=[x for x in kinds['pc-watch']if x['pc']==watch['pc']]
  check(type(watch['hits'])is int and watch['hits']>=0 and
   watch['records']==len(observed)==min(watch['hits'],8),'actual watch records differ from summary')
 return dict(configuration_exact=True,instructions=n,head_records=len(kinds['instruction']),
  tail_records=len(kinds['tail-instruction']),MMIO_records=len(kinds['mmio']),
  watch_records=len(kinds['pc-watch']),machine_resets=0,scheduler_resets=0,full_instruction_trace_claimed=False)

def ec_inventory(ctx,result_path,media):
 """Explicit ec552 source/artifact/audit lane; no119a hash whitelist extension."""
 recipe,profile=ec_profile();r=read(result_path);out=Path(result_path).resolve().parent
 check(r['original_NAND']==media,'native input path and bytes must match exact source role')
 reference=read(fixed(BASE_NATIVE,BASE_NATIVE_SHA))
 native_artifacts(r,out,reference,recipe)
 trace_proof=native_trace(r,out,reference)
 reader_path=fixed('phoe-lean/tools/si34_reset_inventory_compare.py',GENERIC_SHA)
 reader=load(reader_path,'_si34_original_ec_inventory_reader')
 rows,proof=reader.inventory(Path(result_path),media,recipe['same_r2_probe_input_pins']['model'])
 audit_proof=audit(out/'nand.jsonl',out/'nand.delta')
 old_rows=read(checked(r['inventory']['baseline_manifest']))
 check(r['inventory']['baseline_manifest']==recipe['same_r2_probe_input_pins']['default_expected_manifest']and
  r['inventory']['native_complete']is True and r['inventory']['exact_matches_baseline']==(rows==old_rows)and
  r['component_returned_nonzero']==(rows==old_rows),'historical baseline verdict must remain unchanged')
 capacity=load(WORK/'phoe-lean/tools/si34_outer_capacity.py','_si34_outer_capacity_reader')
 observed=capacity.qualify(capacity.decode((out/'outer-capacity.ram.bin').read_bytes(),r['native_geometry']['FX_geometry_sectors']),r)
 check(observed['readonly_original_ARM_query_verified'],'complete original capacity query required')
 outputs=exact_output_pins(out)
 recheck_context(ctx)
 return rows,dict(native=proof,profile=profile,strict_audit=audit_proof,trace=trace_proof,outer_capacity=observed,
  output_pins=outputs,historical_baseline_equal=rows==old_rows,baseline_verdict_rewritten=False,
  independent_component_not_live_UI=True,exact_complete_file_bytes_observed=True)

def baseline(ctx):
 _,value,_=ctx;completion=read(checked(value['installation_completion']))
 native=checked(completion['inputs']['after_inventory']);check(native==fixed(BASE_NATIVE,BASE_NATIVE_SHA),'exact completed preupload baseline required')
 endpoint=read(checked(completion['inputs']['final_result']))
 plan=read(fixed(BASE_PLAN,BASE_PLAN_SHA));monitor=read(fixed(BASE_MONITOR,BASE_MONITOR_SHA))
 check(plan['parent']==completion['inputs']['final_result']and plan['paired_state']==endpoint['paired_state']and
  monitor['parent']==plan['parent']and monitor['plan']==pin(WORK/BASE_PLAN)and
  monitor['native_complete_read_verified']is True and monitor['inputs_unchanged']is True and
  monitor['returncode']==0 and monitor['forced_stop']is None,'original baseline monitored provenance differs')
 rows,proof=ec_inventory(ctx,native,endpoint['paired_state']['NAND'])
 return rows,dict(proof,baseline_endpoint=completion['inputs']['final_result'],baseline_monitor=pin(WORK/BASE_MONITOR),
  preupload_not_measured_postupload=True)
