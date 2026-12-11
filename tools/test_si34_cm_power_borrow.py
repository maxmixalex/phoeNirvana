#!/usr/bin/env python3
"""Build and execute production SRAM borrowing C on host and actual ARM.

All data/MMIO/preconditions are declared component fixtures. No OS snapshot,
NAND, guest function substitution, PMU gating or sleep entry is performed.
"""
import argparse,gc,hashlib,json,os,struct,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_CPSR
from si34_usb_cable_profile import pin
ROOT=Path(__file__).resolve().parents[1]
GLOBAL=0x113f724c;WINDOW=0xa4001000;WINDOW_BYTES=0x9f4;STOP=0x0fff0000
STARTS=(0xa4004000,0xa4000000,WINDOW,0xa40019f4,0xa4012eb0)
SIZES=(0x4000,0x100,WINDOW_BYTES,0x101c,0x200)
BACKUPS=(0x11900000,0x11910000,0x11920000,0x11930000,0x11940000)

def crc(data):
 value=0xffffffff
 for x in data:
  value^=x<<24
  for _ in range(8):value=((value<<1)^((value>>31)*0x04c11db7))&0xffffffff
 return value^0xffffffff

def execute(elf,leaf,runtime,case):
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.mem_map(0x10000000,32<<20);u.mem_map(0xa4000000,0x20000)
 u.mem_write(0x10000000,runtime)
 u.mem_map(0x90030000,0x1000);u.mem_map(0x900b0000,0x1000)
 with elf.open('rb')as f:
  e=ELFFile(f);symbols={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
  for seg in e.iter_segments():
   if seg['p_type']=='PT_LOAD':u.mem_write(seg['p_vaddr'],seg.data())
 control=symbols['cm_component_control'];entry=symbols['cm_component_entry']
 def word(a,v):u.mem_write(a,struct.pack('<I',v))
 sram=bytes((i^(i>>9))&255 for i in range(0x20000));u.mem_write(0xa4000000,sram);word(0xa4004000,0xa4000c12)
 word(GLOBAL+0xac,5)
 for i,(start,n,backup)in enumerate(zip(STARTS,SIZES,BACKUPS)):
  u.mem_write(GLOBAL+0xb0+i*12,struct.pack('<3I',start,backup,n));u.mem_write(backup,bytes(u.mem_read(start,n)))
 for i,v in enumerate((0xb1a7e3b1,1,0x101072e4,0xa4004000,0xa4000c12,0x161002)):word(GLOBAL+0x10+4*i,v)
 word(0x900b0000,0x161002);pre=[0x101,0xd3,0xa4004000,0,0x12c,0x110,32<<20]
 c=[0]*6;expected=0
 if case=='IRQ_enabled':pre[1]&=~0x80;expected=-1
 elif case=='FIQ_enabled':pre[1]&=~0x40;expected=-1
 elif case=='CX_same_ASIC':pre[5]=0x100;expected=-1
 elif case=='64MiB':pre[6]=64<<20;expected=-1
 elif case=='DMA_active':pre[3]=1;expected=-1
 elif case=='LCD_enabled':pre[4]=0x92d;expected=-1
 elif case=='backup_mismatch':u.mem_write(BACKUPS[2]+7,b'\x99');expected=-1
 elif case=='save_table_overlap':word(GLOBAL+0xb4+24,BACKUPS[0]);expected=-1
 elif case=='write_failure_rollback':c[2]=17;expected=-3
 elif case=='publish_failure_rollback':c[3]=1;expected=-4
 elif case=='corrupt_write_rollback':c[4]=8;expected=-3
 elif case=='persistent_write_failure':c[5]=9;expected=-5
 header=bytearray(u.mem_read(GLOBAL+0x10,256));header[40:44]=bytes(4);header[40:44]=struct.pack('<I',crc(header))
 u.mem_write(GLOBAL+0x10,bytes(header));u.mem_write(0x90030000,bytes(header))
 if case=='header_CRC_bad':u.mem_write(0x90030028,bytes(4));expected=-1
 before=bytes(u.mem_read(0xa4000000,0x20000));u.mem_write(control,struct.pack('<6I',*c))
 u.mem_write(0x11f00000,struct.pack('<7I',*pre));u.mem_write(0x11f00100,bytes(16))
 bad=[];write_count=0
 def write(uc,access,a,n,v,user):
  nonlocal write_count
  write_count+=1
  if not(any(lo<=a and a+n<=hi for lo,hi in ((WINDOW,WINDOW+WINDOW_BYTES),(0x11ff0000,0x12000000),(0x11f00100,0x11f00110),(control,control+24)))):
   bad.append([a,n]);uc.emu_stop()
 hook=u.hook_add(UC_HOOK_MEM_WRITE,write)
 u.reg_write(UC_ARM_REG_CPSR,0xd3);u.reg_write(UC_ARM_REG_SP,0x11fff000);u.reg_write(UC_ARM_REG_LR,STOP)
 u.reg_write(UC_ARM_REG_R0,0x11f00000);u.reg_write(UC_ARM_REG_R1,0x11f00100)
 u.emu_start(entry,STOP,timeout=3000000,count=2000000)
 result=u.reg_read(UC_ARM_REG_R0);result=result-(1<<32)if result>>31 else result
 assert not bad and u.reg_read(UC_ARM_REG_PC)==STOP and result==expected,(case,result,expected,bad,hex(u.reg_read(UC_ARM_REG_PC)))
 after=bytes(u.mem_read(0xa4000000,0x20000));output=struct.unpack('<4I',u.mem_read(0x11f00100,16))
 counts=struct.unpack('<6I',u.mem_read(control,24))
 if expected==0:
  assert output==(1,BACKUPS[2],WINDOW+0x14,1004)
  assert after[0x1000:0x13ec]==leaf and after[:0x1000]==before[:0x1000]and after[0x13ec:]==before[0x13ec:]
 else:
  assert output==(0,0,0,0)
  if expected!=-5:assert after==before
  if expected==-1:assert counts[:2]==(0,0)
 assert u.reg_read(UC_ARM_REG_SP)==0x11fff000
 native_restore=None
 if expected==0:
  u.hook_del(hook);restore_writes=[]
  backups_before=[bytes(u.mem_read(a,n))for a,n in zip(BACKUPS,SIZES)]
  def restore_write(uc,access,a,n,v,user):
   assert any(lo<=a and a+n<=hi for lo,hi in [(s,s+n)for s,n in zip(STARTS,SIZES)]+[(0x11ff0000,0x12000000)]),(hex(a),n)
   restore_writes.append([a,n])
  u.hook_add(UC_HOOK_MEM_WRITE,restore_write)
  u.reg_write(UC_ARM_REG_SP,0x11fff000);u.reg_write(UC_ARM_REG_LR,STOP)
  u.emu_start(0x10106d74,STOP,timeout=3000000,count=2000000)
  assert u.reg_read(UC_ARM_REG_PC)==STOP and u.reg_read(UC_ARM_REG_SP)==0x11fff000
  assert bytes(u.mem_read(0xa4000000,0x20000))==before
  assert backups_before==[bytes(u.mem_read(a,n))for a,n in zip(BACKUPS,SIZES)]
  native_restore=dict(entry=0x10106d74,memcpy=0x10425c08,intercepted=False,entire_SRAM_restored=True,
   all_five_backups_preserved=True,write_count=len(restore_writes),SP_restored=True)
 return dict(case=case,returncode=result,write_count=write_count,copy_write_calls=counts[0],publish_calls=counts[1],
  output=list(output),unexpected_writes=bad,SRAM_unchanged=after==before,SP_restored=True,native_modern_restore=native_restore)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--leaf',type=Path,required=True);p.add_argument('--runtime-manifest',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 manifest=json.loads(a.runtime_manifest.read_text());runtime=Path(manifest['model_image']['path'])
 assert pin(runtime)==manifest['model_image']and manifest['stock_raw']['sha256']=='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
 raw=runtime.read_bytes()
 assert hashlib.sha256(raw[0x106d74:0x106db8]).hexdigest()=='f12544dedbb4b8a11538afa9c45013cd4c95ffd1f1bb4f433c033499f1e8ebac'
 sources=[ROOT/x for x in ('src/power/pn_cm_power_borrow.c','src/power/pn_cm_power_borrow.h','src/power/pn_cm_power_leaf.inc','tests/model/cm_power_borrow.c','tests/model/cm_power_borrow_arm.c','tests/model/cm_native_header_vector.inc')]+[Path(__file__),a.leaf]
 sources += [a.runtime_manifest,runtime];pins=[pin(x)for x in sources];a.output.mkdir(parents=True,exist_ok=False)
 host=a.output/'host';flags=['-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-I'+str(ROOT/'src/power')]
 subprocess.run(['cc',*flags,'-fsanitize=address,undefined','-fno-sanitize-recover=all',str(ROOT/'tests/model/cm_power_borrow.c'),'-o',str(host)],check=True)
 result=subprocess.run([str(host)],env={**os.environ,'ASAN_OPTIONS':'detect_leaks=0'},text=True,capture_output=True,check=True)
 elf=a.output/'borrow.elf'
 cmd=[str(a.compiler),'-mcpu=arm926ej-s','-marm','-Os','-std=c11','-Wall','-Wextra','-Werror','-ffreestanding','-fno-builtin','-fno-stack-protector','-nostdlib','-I'+str(ROOT/'src/power'),str(ROOT/'src/power/pn_cm_power_borrow.c'),str(ROOT/'tests/model/cm_power_borrow_arm.c'),'-Wl,-Ttext=0x11000000','-Wl,-Tdata=0x11010000','-Wl,-e,cm_component_entry','-o',str(elf)]
 subprocess.run(cmd,check=True,capture_output=True,text=True)
 cases=['success','IRQ_enabled','FIQ_enabled','CX_same_ASIC','64MiB','DMA_active','LCD_enabled','backup_mismatch','save_table_overlap','header_CRC_bad','write_failure_rollback','publish_failure_rollback','corrupt_write_rollback','persistent_write_failure']
 runs=[]
 for case in cases:
  runs.append(execute(elf,a.leaf.read_bytes(),raw,case));gc.collect()
 assert pins==[pin(x)for x in sources]
 j=dict(schema='si34-CM-modern-SRAM-borrow-component/1',passed=True,inputs=pins,host_stdout=result.stdout,host_stderr=result.stderr,
  host_sanitizers=['address','undefined'],compiler=pin(a.compiler),compile_command=cmd,ELF=pin(elf),ARM_cases=runs,
  native_callees_intercepted=False,input_files_unchanged=True,declared_fixtures=['32MiB RAM','128KiB SRAM','native-shaped five-row SRAM save table','CRC-bound fastboot header','PMU clock word','platform/precondition parameters','memory callbacks with failure injection','cache-publication recording callback'],
  actual_cache_maintenance_qualified=False,NAND_opened=False,sleep_entered=False,whole_power_backend_complete=False)
 (a.output/'RESULT.json').write_text(json.dumps(j,indent=2)+'\n');print(json.dumps(dict(passed=True,host=result.stdout.strip(),ARM_cases=len(runs),output=str(a.output))))
if __name__=='__main__':main()
