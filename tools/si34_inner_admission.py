"""Closed input, source and artifact reconstruction for the exact Home capture."""
import io,json,stat,struct,subprocess,tempfile
from pathlib import Path
from prepare_si34_inner_inventory import (ROOT,HOME_SHA,BUILD_SHA,REVISION_SHA,RAW_SHA,MODEL_SHA,
    ARENA,pin,checked,require,json_file)
SOURCE_NAMES=(
 'src/resident/physical_probe.S','src/resident/physical_container_entry.S','src/resident/physical_probe.ld','src/resident/physical_container_export.c',
 'src/resident/physical_inventory.c','tools/prepare_si34_inner_inventory.py','tools/si34_inner_admission.py',
 'tools/si34_inner_audit.py','tools/si34_inner_inventory_capture.py','tools/run_si34_inner_capture.py',
 'tools/prepare_si34_inner_rel.py','tools/run_si34_inner_rel.py','tools/si34_inner_rel_worker.py',
 'tools/si34_inner_rel_inventory.py','tools/si34_inner_readonly_backend.py','tools/report_si34_inner_inventory.py',
 'tools/si34_inner_frozen_parent.py','tools/si34_inner_process_group.py',
 'tools/si34_inner_capacity.py',
 'tools/si34_manage.py','tools/lean/resource_profiles.py','tools/lean/sample_optional.py',
 'legacy/CM24/source/boot/tools/resource_payload.py',
 'src/stock_container/pnsc_transaction.c','src/stock_container/pnsc_transaction.h','tools/pnst_file.c')
FORENSIC_SHA='6ebcfcdca83bb39925ae992f51012bad6f3b6356b8491ac2cf6ab781537df4a2'
HOME_OBSERVER_SHA='f6279e307b5fa52f9aac947d0e4e4a43b9ea10fc201fc1527629a099b3054eb5'
REVIEW_SHA='d12a9dddb1c73c020fc29f28439adaf5fd76c5b2372057420d057c5ae569c726'
RESTORE=(0x10384d68,0x10387034,0x1038b1c4,0x1037ab2c,0x1037c2c0,0x10373f8c,
 0x103731a4,0x10371c90,0x10371d18,0x10370ebc,0x103743e8)

def source_paths():return [ROOT/name for name in SOURCE_NAMES]
def source_pins():return [pin(p)for p in source_paths()]

def source_stat(path):
 s=Path(path).stat();require(stat.S_ISREG(s.st_mode)and not s.st_mode&0o222,'readonly regular NAND required')
 return dict(device=s.st_dev,inode=s.st_ino,mode=oct(s.st_mode&0o777),nlink=s.st_nlink,
  ctime_ns=s.st_ctime_ns,mtime_ns=s.st_mtime_ns,shared_readonly_source_allowed=True,
  stat_not_an_execution_identity=True)

def inputs_for_home(base):
 from si34_inner_audit import safe_host
 safe_host()
 base=Path(base).resolve(strict=True);require(base==ROOT.parent,'fixed workspace required')
 result=base/'runs/integrated-standard-r6/welcome-r1/segment/RESULT.json'
 require(pin(result)['sha256']==HOME_SHA,'fixed original Home RESULT differs')
 home=json_file(result);pairs=home['paired_state']
 require(home['model_segment_accepted']and home['clean_model_segment']and not home['guest_registers_or_PC_changed'],
  'accepted original Home required')
 inputs={'Home_RESULT':pin(result),'snapshot':pairs['snapshot'],'NAND':pairs['NAND'],
  'PLAN':home['plan'],'EXECUTION':home['invocation'],'build':home['installed_launcher']['build'],
  'revision':pin(base/'recovery/installed-runtime-revision-r1/REVISION.json'),
  'root_review':pin(base/'recovery/STANDARD-R6-WELCOME-r1-ROOT-REVIEW.json'),
  'Home_observation':pin(base/'recovery/standard-r6-actual-Home-r1/SUMMARY.json')}
 require(inputs['build']['sha256']==BUILD_SHA and inputs['revision']['sha256']==REVISION_SHA and
  inputs['root_review']['sha256']==REVIEW_SHA and inputs['Home_observation']['sha256']==HOME_OBSERVER_SHA,
  'Home/build/revision/review identities differ')
 for value in inputs.values():checked(value)
 review=json_file(checked(inputs['root_review']))
 require(review['result']==inputs['Home_RESULT']and review['paired_state']==pairs and review['Home_visually_observed'],
  'Home review roles differ')
 original_plan=base/'recovery/promotion-r5-forensic/INVENTORY-PLAN.json'
 require(pin(original_plan)['sha256']==FORENSIC_SHA,'original native component input plan differs')
 inputs['component_input_plan']=pin(original_plan)
 for name,value in json_file(original_plan)['same_r2_probe_input_pins'].items():
  if name!='default_expected_manifest':inputs['component_'+name]=value
 build=json_file(checked(inputs['component_build']))
 inputs.update(original_raw=build['source'],resident_elf=build['elf'],profile_image=build['profile_image'])
 require(inputs['component_model']['sha256']==MODEL_SHA and inputs['original_raw']['sha256']==RAW_SHA,
  'original component identity differs')
 for value in inputs.values():checked(value)
 cfg=json_file(checked(inputs['component_device_config']))
 require(cfg['schema']=='phoe-si34-original31-device-configuration/1'and cfg['original_image_prefix_exact_match']
  and cfg['raw']['sha256']==RAW_SHA and cfg['reserved_prefix_bytes']==0x400000 and
  cfg['device_options']==[0x8fff1000,0x400000,0,0xffffffff] and cfg['disk_options']==[1000,3000,1000,32],
  'original configuration differs')
 return inputs,build,cfg

def compile_command(inputs,path):
 build=json_file(inputs['component_build']['path'])
 return [inputs['component_compiler']['path'],'-mcpu=arm926ej-s','-marm','-nostdlib','-O2',
  '-std=c11','-ffreestanding','-fno-builtin','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
  '-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
  '-Wl,--defsym,pnr_stats='+hex(build['symbols']['pnr_stats']),
  '-DPNR_RESET='+hex(build['symbols']['pnr_runtime_reset']),'-DPNR_PHYSICAL_ENTRY=0x1037ab2c',
  '-DPNR_PREFIX_BYTES=0x400000','-DPNR_SECOND_ARG=0','-DPNR_STAGE=6','-DPNR_DISK_OPT78=1000',
  '-DPNR_DISK_OPT7C=3000','-DPNR_DISK_OPT80=1000','-DPNR_DISK_OPT84=32',
  '-Wl,-T,'+str(ROOT/'src/resident/physical_probe.ld'),str(ROOT/'src/resident/physical_container_entry.S'),
  str(ROOT/'src/resident/physical_container_export.c'),'-o',str(path)]

def reconstructed_profile(inputs,symbols):
 image=bytearray(checked(inputs['profile_image']).read_bytes());raw=checked(inputs['original_raw']).read_bytes();patches=[]
 for pc in RESTORE:
  off=pc-0x10000000;before=bytes(image[off:off+8]);after=raw[off:off+8]
  require(before!=after,'expected original restoration missing')
  image[off:off+8]=after;patches.append(dict(address=pc,before=before.hex(),after=after.hex()))
 pc=0x103930c8;off=pc-0x10000000;before=bytes(image[off:off+8])
 after=struct.pack('<II',0xe51ff004,symbols['pnr_phys_deny_format']);image[off:off+8]=after
 patches.append(dict(address=pc,before=before.hex(),after=after.hex(),reason='existing BBM format denial retained'))
 return bytes(image),patches

def artifact_contract(request):
 from elftools.elf.elffile import ELFFile
 inputs=request['inputs'];out=Path(request['execution_directory']).parent
 actual=request['artifacts'];require(len({x['path']for x in actual})==len(actual),'duplicate artifact pin')
 resident=ELFFile(io.BytesIO(checked(inputs['resident_elf']).read_bytes()))
 parts={}
 for i,s in enumerate(resident.iter_segments()):
  if s['p_type']=='PT_LOAD':
   require(s['p_vaddr']+s['p_memsz']<=ARENA[0]or s['p_vaddr']>=ARENA[1],'resident arena overlap')
   if s['p_filesz']:parts['resident-'+str(i)+'.bin']=(s['p_vaddr'],s.data())
 required={'build.log','container-export.elf','container-export.bin','probe-image.bin',*parts}
 require({x['path']for x in actual}=={str(out/n)for n in required},'complete fixed artifact paths required')
 for value in actual:checked(value)
 require(request['build_command']==compile_command(inputs,out/'container-export.elf'),'compile command differs')
 # Recompile the frozen source, never trust an ELF/bin pair merely because both
 # attacker-selected hashes agree. ELF has no path-sensitive debug sections.
 from si34_inner_audit import fixed_environment
 with tempfile.TemporaryDirectory(prefix='inner-probe-readmit-',dir=out.parent)as tmp:
  expected=Path(tmp)/'probe.elf'
  proc=subprocess.run(compile_command(inputs,expected),env=fixed_environment(),capture_output=True,timeout=30)
  require(proc.returncode==0,'independent probe rebuild failed: '+proc.stderr.decode('utf-8','replace'))
  require(expected.read_bytes()==(out/'container-export.elf').read_bytes(),'probe differs from independently rebuilt frozen source')
 elf=ELFFile(io.BytesIO((out/'container-export.elf').read_bytes()))
 symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()}
 require(symbols==request['probe_symbols']and 'pnr_unused_inventory'not in symbols,'probe symbols differ')
 code=elf.get_section_by_name('.text');require(code['sh_addr']==0x11e10000 and code['sh_addr']+code['sh_size']<=0x11e20000,'probe bounds')
 require((out/'container-export.bin').read_bytes()==code.data(),'probe ELF/bin differs')
 loads=[(code['sh_addr'],out/'container-export.bin')]
 for name,(address,data)in parts.items():
  require((out/name).read_bytes()==data,'resident segment differs');loads.append((address,out/name))
 image,patches=reconstructed_profile(inputs,symbols)
 require((out/'probe-image.bin').read_bytes()==image and request['diagnostic_RAM_patches']==patches,
  'profile must equal original plus exact restorations and format-denial')
 return symbols,loads

def python_contract():
 import sys,platform,unicorn,elftools
 require(sys.flags.optimize==0,'optimized Python is not admitted')
 roots=[Path(unicorn.__file__).parent,Path(elftools.__file__).parent]
 files=[]
 for folder in roots:
  for p in sorted(folder.rglob('*')):
   if p.is_file()and (p.suffix=='.py'or '.so'in p.name):files.append(pin(p))
 require(files,'complete original ARM worker dependency files required')
 return dict(interpreter=pin(Path(sys.executable).resolve()),version=sys.version,
  implementation=platform.python_implementation(),optimization=0,files=files)


def complete_output_pins(rows,paths):
 """Bind the complete fixed original byte outputs, not only parsed summaries."""
 paths=[Path(p).absolute()for p in paths]
 expected={str(p)for p in paths}
 require(len(expected)==len(paths)and type(rows)is list and len(rows)==len(paths),
  'complete unique output pin set required')
 require(all(type(row)is dict and set(row)=={'path','bytes','sha256'}for row in rows),
  'exact output pin shape required')
 require(len({row['path']for row in rows})==len(rows)and {row['path']for row in rows}==expected,
  'complete unique output paths required')
 for path in paths:
  require(path.is_file()and not path.is_symlink(),'original regular output required')
 for row in rows:checked(row)
 return rows
