#!/usr/bin/env python3
"""Original LOGFS/LFTL/REL seed worker; inherited single-task component scope."""
from pathlib import Path
import argparse,hashlib,io,json,struct,sys,tempfile,time,collections,contextlib,os,zipfile,zlib,gzip,traceback,sqlite3
ap=argparse.ArgumentParser(description=__doc__)
ap.add_argument('--raw',type=Path,required=True)
ap.add_argument('--j4',type=Path,required=True)
ap.add_argument('--python-deps',type=Path,required=True)
ap.add_argument('--readonly',action='store_true')
ap.add_argument('--uuid')
ap.add_argument('--sectors',type=int,default=8192)
ap.add_argument('--seed',type=Path)
ap.add_argument('--resource-manifest',type=Path,required=True)
ap.add_argument('--elf',type=Path,required=True)
ap.add_argument('--logical-volume',type=Path,required=True)
ap.add_argument('--create',action='store_true')
ap.add_argument('--rtc-epoch',type=int,default=1700000000)
ap.add_argument('--log-phase',choices=('empty-create','empty-reopen','write','written-reopen','seed-import'),required=True)
ap.add_argument('--count-instructions',action='store_true')
ap.add_argument('--fail-first-read',action='store_true')
ap.add_argument('--output',type=Path,required=True)
ap.add_argument('--run-dir',type=Path,required=True)
cli=ap.parse_args()
from si34_log_resource_manifest import load_manifest
RESOURCE_FILES,RESOURCE_ADMISSION=load_manifest(cli.resource_manifest,cli.log_phase)
O=cli.output.resolve();O.mkdir(parents=True,exist_ok=False)
assert cli.create==(cli.log_phase=='empty-create') and cli.readonly==(cli.log_phase in ('empty-reopen','written-reopen'))
assert cli.sectors in (8192,16384,24576,32768)
sys.path[:0]=[str(cli.python_deps.resolve(strict=True)),str(Path(__file__).resolve().parents[1]/'host')]
from unicorn import *
from unicorn.arm_const import *
from elftools.elf.elffile import ELFFile
from phoedisk import VirtualDisk
from si34_log_seed_rtc import RTC,admit_request
class LogicalBlock(VirtualDisk):
 def __init__(self,path,*,create=False):
  super().__init__(path,create=create,sectors=cli.sectors,readonly=cli.readonly,expected_uuid=cli.uuid)
ELF=cli.elf.resolve(strict=True);RAW=cli.raw.resolve(strict=True)
e=ELFFile(io.BytesIO(ELF.read_bytes()));sym={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
raw=RAW.read_bytes();assert hashlib.sha256(raw).hexdigest()=='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
CTX=0x30000000;ADAPTER=0x30002000;DEV=0x30005000;OBJ=0x30005100;RET=0x30005400;REQ=0x30005500;SP=0x303fff00;STOP=0x21000000
def run(seed):
 assert seed=='existing-resource-volume'
 with contextlib.nullcontext(str(RUN))as td:
  opts={}
  db=LogicalBlock(cli.logical_volume,create=cli.create)
  u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM_926);u.ctl_set_tcg_buffer_size(16*1024*1024)
  u.mem_map(0x10000000,0x1600000);u.mem_write(0x10010000,raw[0x10000:])
  patches=[]
  if cli.create:
   old=cli.j4.read_bytes()
   assert hashlib.sha256(old).hexdigest()=='a5acac25926f27f8ea01aab2ad941a9d5f09d5dbc05e219f4065c8b322cb9139'
   for a,w in [(0x104cad58,'00482de9')]:
    assert old[a-0x10000000:a-0x10000000+4]==bytes.fromhex(w)
    u.mem_write(a,bytes.fromhex(w));patches.append({'address':hex(a),'restored':w,'scope':'fresh isolated logical namespace only'})

  for seg in e.iter_segments():
   if seg['p_type']=='PT_LOAD'and seg['p_filesz']:u.mem_write(seg['p_vaddr'],seg.data())
  for a,n in[(0x20000000,0x1000),(STOP,0x1000),(0x30000000,0x400000)]:u.mem_map(a,n)
  u.mem_write(0x20000000,bytes.fromhex('1eff2fe1'))
  state={'instruction_entries':0,'host_intercepts':0,'transport_failures':0,'seed':seed,'model_RAM_only_restorations':patches,'heap':0x30010000,'shims':collections.Counter(),'service':collections.Counter(),'transport':collections.Counter(),'calls':[],'invalid':[],'logs':[],'trace':[],'allocations':[],'frees':[],'options':[],'visited':collections.Counter(),'original_log_observations':[],'original_log_counts':collections.Counter(),'error':None}
  state['resource_admission']=RESOURCE_ADMISSION
  global LAST_STATE
  LAST_STATE=state
  semaphores={}
  ticket=hashlib.sha256(b'fresh-ARM-ZIP-timer-state-r6').digest()[:16]
  def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
  def put(a,v):u.mem_write(a,struct.pack('<I',v))
  def ret(v=0):
   
   if cli.count_instructions:
    pc=u.reg_read(UC_ARM_REG_PC);start,size=state['counting_block'];assert start<=pc<start+size and pc%4==0
    state['instruction_entries']-=(start+size-pc-4)//4
   state['host_intercepts']+=1;u.reg_write(UC_ARM_REG_R0,v&0xffffffff);u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
  TASK=0x3000d004;POOLS={0x3000c000:'general',0x3000c100:'ZIPFS',0x3000c200:'file-backed-device',0x3000c300:'LOGFS'}
  pool_allocations={};active_lock=None
  UNKNOWN={0x1042a31c:'task resume requires scheduler',0x103a9c64:'system timer handler requires scheduler/clock',0x103a3704:'RTOS fatal/system-error entry',0x1042c340:'contention/scheduling path',0x1042c090:'scheduler wake path'}
  def hook(uc,pc,n,d):
   nonlocal active_lock
   try:
    if pc==0x103a3948:
     group,mask,operation=[uc.reg_read(r)for r in REGS[:3]]
     assert group==0x114cb454 and operation in (0,2) and word(group+0xc)==0x45564e54 and word(group+0x1c)==0 and word(group+0x20)==0
     state['visited']['event_set_original_no_waiters']+=1
     return # Original ARM code updates exact event bits; not a success shim.
    if pc==0x100b5cb8:
     assert uc.reg_read(REGS[0]) in (0x23,0x24,0x25) and uc.reg_read(REGS[1])==0,'unknown pool identity/fallback'
     state['visited']['pool_lookup_original']+=1
     return # Execute original table lookup; no synthetic return.
    if pc==0x103a9404:
     pool,out,n,suspend=[uc.reg_read(r)for r in REGS]
     assert pool in POOLS and suspend==0 and 0<n<=0x100000
     assert 0x30000000<=out<=0x303ffffc and out%4==0
     a=state['heap'];state['heap']+=(n+7)&~7;assert state['heap']<0x30300000
     uc.mem_write(a,b'\xcd'*n);put(out,a);pool_allocations[a]=n
     state['allocations'].append({'address':a,'bytes':n,'pool':hex(pool),'explicit_model':'bounded single-thread OS allocation ABI'})
     state['shims']['OS_pool_allocate_checked']+=1;ret(0);return
    if pc==0x103a8eec:
     a=uc.reg_read(REGS[0]);assert a in pool_allocations,'free of unknown or already freed pool allocation'
     n=pool_allocations.pop(a);uc.mem_write(a,b'\xdd'*n);state['frees'].append(a);state['shims']['OS_pool_free_checked']+=1;ret(0);return
    if pc==0x1042c188:
     a=uc.reg_read(REGS[0]);assert a in (0x1149a558,0x1149a070,0x1148696c,0x11486a3c,0x1148697c) and active_lock is None and word(a)==0 and word(TASK+0x38)==0
     put(a,TASK);put(a+4,0);put(TASK+0x38,a);active_lock=a;state['shims']['single_thread_protect']+=1;ret(a);return
    if pc==0x1042c1f0:
     assert active_lock is not None and word(TASK+0x38)==active_lock and word(active_lock)==TASK and word(active_lock+4)==0
     put(active_lock,0);put(TASK+0x38,0);active_lock=None;state['shims']['single_thread_unprotect']+=1;ret(uc.reg_read(REGS[0]));return
    if pc==0x103a84a0:
     new=uc.reg_read(REGS[0]);assert new in (8,10);old=10 if bytes(uc.mem_read(TASK+0x1b,1))[0] else 8
     uc.mem_write(TASK+0x1b,bytes([int(new==10)]));state['shims']['single_thread_preemption_state']+=1;ret(old);return
    if pc in UNKNOWN:
     state['unknown_OS_stop']={'pc':hex(pc),'dependency':UNKNOWN[pc],'lr':hex(uc.reg_read(UC_ARM_REG_LR)),'registers':[hex(uc.reg_read(r))for r in REGS],'sp':hex(uc.reg_read(UC_ARM_REG_SP)),'stack_hex':bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_SP),96)).hex()}
     state['error']='STOP_UNMODELED_OS_SERVICE';uc.emu_stop();return
    if pc in (0x104ab130,0x104ab1b8,0x104aa35c):
     state['visited'][hex(pc)]+=1
     return # Execute the verified RAM-only ARM branch to compiled adapter.
    if pc==0x100754b0 and state.get('RTC_original_init_completed'):
     row=admit_request(word,uc.reg_read(REGS[0]),uc.reg_read(REGS[1]),uc.reg_read(UC_ARM_REG_LR))
     state['RTC_original_requests'].append(row)
     return # Guarded original RTC only: native dispatcher and driver execute.
    if pc in (0x1001b91c,0x100754b0):
     raise RuntimeError('unexpected NAND/VBF/trim boundary '+hex(pc))
    if pc==0x20000000:
     op,lba,count,buf=[uc.reg_read(r)for r in REGS]
     if op==1 and cli.fail_first_read and not state['transport_failures']:
      state['transport_failures']+=1;ret(-1);return
     if op==1:uc.mem_write(buf,db.read(lba,count))
     elif op==2:db.write(lba,bytes(uc.mem_read(buf,count*2048)))
     elif op==3:assert lba==count==buf==0;db.sync()
     elif op==4:assert buf==0;db.discard(lba,count)
     else:raise RuntimeError('unknown logical transport opcode')
     state['transport'][str(op)]+=1;state['trace'].append(db.trace[-1]);ret(0);return
    if pc==0x103a9614:
     out=uc.reg_read(UC_ARM_REG_R1);n=uc.reg_read(UC_ARM_REG_R2);assert n<0x100000
     a=state['heap'];state['heap']+=(n+7)&~7;assert state['heap']<0x30300000
     uc.mem_write(a,b'\xcd'*n);put(out,a);state['allocations'].append({'address':a,'bytes':n});state['shims']['REL_OS_allocate']+=1;ret();return
    if pc==0x10a4ce24:
     state['frees'].append(uc.reg_read(UC_ARM_REG_R0));state['shims']['REL_OS_free']+=1;ret();return
    if pc==0x10017dac:
     a=uc.reg_read(UC_ARM_REG_R0);state['logs'].append(bytes(uc.mem_read(a,256)).split(b'\0')[0].decode('ascii','replace'));state['shims']['console_log']+=1;ret();return
    if pc==0x104b9c0c:
     n=uc.reg_read(UC_ARM_REG_R0);assert n<0x100000
     a=state['heap'];state['heap']+=(n+7)&~7;assert state['heap']<0x30300000
     uc.mem_write(a,b'\xcd'*n);state['allocations'].append({'address':a,'bytes':n});state['shims']['OS_allocate']+=1;ret(a);return
    if pc==0x104b9c78:
     state['frees'].append(uc.reg_read(UC_ARM_REG_R0));state['shims']['OS_free']+=1;ret();return
    if pc==0x104b8990:
     a=uc.reg_read(UC_ARM_REG_R0);s=bytes(uc.mem_read(a,256)).split(b'\0')[0].decode('ascii','replace')
     state['logs'].append(s);state['shims']['diagnostic_log']+=1;ret();return
    if pc in (0x10a4d660,0x10a4d638,0x10a4d5d4,0x10a4d5ac,0x103a79dc,0x103a7b80,0x103a7aac,0x103a7964):
     a=uc.reg_read(UC_ARM_REG_R0);state['shims'][hex(pc)]+=1
     if pc in (0x10a4d660,0x103a79dc):
      assert a not in semaphores;semaphores[a]=uc.reg_read(UC_ARM_REG_R2)
     elif pc in (0x10a4d638,0x103a7b80):assert a in semaphores;del semaphores[a]
     elif pc in (0x10a4d5d4,0x103a7aac):assert semaphores.get(a,0)>0;semaphores[a]-=1
     else:assert a in semaphores;semaphores[a]+=1
     ret();return
    if pc==0x104b7378:state['options'].append({'option':uc.reg_read(UC_ARM_REG_R0),'device':uc.reg_read(UC_ARM_REG_R1),'bytes':uc.reg_read(UC_ARM_REG_R3)})
    if pc in (0x104cb0f4,0x104cb45c,0x104cb240,0x104cbc28,0x104caac8,0x104ca93c,0x104cad58,0x104caa24,0x104e37a4,0x104e0944,0x104e1088,0x104a9898,0x104a9994,0x104ab130,0x104ab1b8,0x104c0568,0x104c427c,0x104c5128,0x11533eac,0x104c6a14,0x104c09e8,0x104c12c8):state['visited'][hex(pc)]+=1
   except BaseException as ex:
    state['error']=repr(ex);state['hook_exception']={'pc':hex(pc),'lr':hex(uc.reg_read(UC_ARM_REG_LR)),'registers':[hex(uc.reg_read(r))for r in REGS],'traceback':traceback.format_exc()};uc.emu_stop()
  # Original ARM branches now enter the compiled C adapter directly. The
  # patch affects only this process's emulated RAM and never emits a raw image.
  for a,name in [(0x104ab130,'plb_read'),(0x104ab1b8,'plb_write'),(0x104aa35c,'plb_discard')]:
   original=raw[a-0x10000000:a-0x10000000+8]
   assert bytes(u.mem_read(a,8))==original
   replacement=bytes.fromhex('04f01fe5')+struct.pack('<I',sym[name])
   u.mem_write(a,replacement)
   patches.append({'address':hex(a),'original':original.hex(),'replacement':replacement.hex(),'symbol':name,'model_RAM_only':True})
  if cli.count_instructions:
   def counted_block(uc,pc,size,data):
    assert pc%4==size%4==0
    state['counting_block']=(pc,size);state['instruction_entries']+=size//4
   u.hook_add(UC_HOOK_BLOCK,counted_block)
  for pc in [0x104cb0f4,0x104cb45c,0x104cb240,0x104cbc28,0x104caac8,0x104ca93c,0x104cad58,0x104caa24,0x104e37a4,0x104e0944,0x104e1088,0x104a9898,0x104a9994,0x104ab130,0x104ab1b8,0x103a9614,0x10a4ce24,0x10017dac,0x103a79dc,0x103a7b80,0x103a7aac,0x103a7964,0x20000000,0x1001b91c,0x100754b0,0x104b9c0c,0x104b9c78,0x104b8990,0x104b7378,0x104c0568,0x104c427c,0x104c5128,0x11533eac,0x104c6a14,0x104c09e8,0x104c12c8,0x10a4d660,0x10a4d638,0x10a4d5d4,0x10a4d5ac]:u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)
  for pc in [0x104aa35c,*UNKNOWN,0x103a3948,0x100b5cb8,0x103a9404,0x103a8eec,0x1042c188,0x1042c1f0,0x103a84a0]:u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)
  def invalid(uc,access,a,n,value,data):
   state['invalid'].append({'pc':hex(uc.reg_read(UC_ARM_REG_PC)),'address':hex(a),'bytes':n,'access':access,'lr':hex(uc.reg_read(UC_ARM_REG_LR)),'registers':[hex(uc.reg_read(r))for r in REGS]});return False
  u.hook_add(UC_HOOK_MEM_INVALID,invalid)
  def call(name,*args):
   assert time.monotonic()-START<90,'total budget exceeded'
   pc=sym[name]if isinstance(name,str)else name
   u.reg_write(UC_ARM_REG_CPSR,0x10);u.reg_write(UC_ARM_REG_SP,SP);u.reg_write(UC_ARM_REG_LR,STOP)
   for reg,v in zip(SAVED,range(0xabb00000,0xabb00008)):u.reg_write(reg,v)
   for i,v in enumerate(args):
    if i<4:u.reg_write(REGS[i],v)
    else:put(SP+(i-4)*4,v)
   instr_start=state['instruction_entries']-state['host_intercepts'];t=time.monotonic();err=None;trace_start=len(state['trace']);transport_before=state['transport'].copy();generation_before=db.generation
   try:u.emu_start(pc,STOP,count=300000000,timeout=90000000 if pc==0x104cad58 else (50000000 if cli.count_instructions else 20000000))
   except UcError as ex:err=str(ex)
   done=u.reg_read(UC_ARM_REG_PC)==STOP
   rec={'entry':hex(pc),'name':str(name),'args':args,'return':u.reg_read(UC_ARM_REG_R0),'pc':hex(u.reg_read(UC_ARM_REG_PC)),'completed':done,'elapsed_seconds':time.monotonic()-t,'error':err or state['error'],'ABI_preserved':done and u.reg_read(UC_ARM_REG_SP)==SP and[u.reg_read(r)for r in SAVED]==list(range(0xabb00000,0xabb00008)),'mode':u.reg_read(UC_ARM_REG_CPSR)&31}
   rec.update({'ARM_instructions':state['instruction_entries']-state['host_intercepts']-instr_start if cli.count_instructions else None,'trace_start':trace_start,'trace_end':len(state['trace']),'transport_delta':dict(state['transport']-transport_before),'generation_before':generation_before,'generation_after':db.generation});state['calls'].append(rec)
   with (O/'call-journal.jsonl').open('a')as f:f.write(json.dumps(rec)+'\n');f.flush()
   return rec
  def ok(name,*args,nonzero=False):
   c=call(name,*args);assert c['completed']and c['ABI_preserved']and c['error']is None,c
   assert (c['return']!=0 if nonzero else c['return']==0),c
   return c['return']
  state['media_before']=db.state();state['generation_before']=db.generation
  disk,diskobj=0x30006000,0x30006100
  driver,private,descriptor=0x30007000,0x30007100,0x114cb478
  put(disk,diskobj);put(driver+8,diskobj);put(0x114ce738,driver);put(private,0)
  put(diskobj+0x28,2048);cap=db.sectors*2048
  ok(0x104b7614,diskobj+0x34,db.sectors,nonzero=True)
  ok('plb_init',0x20000000,driver+8,db.sectors,0x30000000,0x30400000)
  u.mem_write(descriptor,struct.pack('<11I',0x104a9714,0x104a97bc,0x104a9898,0x104a9994,0x104a9b74,0,1,0,0,0,0));u.mem_write(descriptor+0x24,b'fx0\0fx\0')
  registry=struct.pack('<7I',1,0,0,0,private,descriptor,0)+b'fx0\0'+b'\0'*4;u.mem_write(0x114cbb58,registry)
  # Explicit host-only single-task fixture; fields below are tied to saved
  # original instructions, not treated as recovered production RTOS state.
  for a in (0x11330390,0x114cc284,0x113e6744,0x113e6748):put(a,0x3000c000)
  put(0x113e6744+8+0x24*4,0x3000c100);put(0x113e6744+8+0x23*4,0x3000c200);put(0x113e6744+8+0x25*4,0x3000c300)
  u.mem_write(TASK-4,b'\0'*0x104);put(TASK-4,1);put(TASK+0xc,0x5441534b);u.mem_write(TASK+0x10,b'ZIPTEST\0')
  put(TASK+0x24,0x30300000);put(TASK+0x28,0x30400000);put(TASK+0x30,0x100000);put(TASK+0x34,0x100000)
  put(0x1149a060,TASK);put(0x1149a068,TASK);put(0x114c45c4+4,1)
  # Original descriptor allocator searches exactly50 entries for -1.
  u.mem_write(0x114cb29c,b'\xff'*200)
  for i in range(50):put(0x114c46cc+i*0x228,0xffffffff)
  state['explicit_fixture']={'task':hex(TASK),'POSIX_ID':1,'task_MAGIC':'TASK','task_stack':['0x30300000','0x30400000'],'pool_handles':{hex(k):v for k,v in POOLS.items()},'pool_lookup_runs_original':True,'descriptor_slots_initialized':50,'RTOS_scope':'single thread, no interrupt/scheduler/contended locks','not_recovered_full_RTOS':True}
  ok(0x10499c18,0x3000c000) # original VFS init: semaphores, descriptor state, task array, event group
  # Original init clears device slots. Reapply only previously bound virtual FX device.
  u.mem_write(0x114cbb58,registry)
  state['VFS_original_init_completed']=True
  # Original REL registration runs REL initialization and saves exact callbacks.
  relname=0x30007a00;u.mem_write(relname,b'REL\0');ok(0x104cd500,relname)
  if cli.create:
   mounttable=0x114cc7d8;u.mem_write(mounttable,bytes(40));put(mounttable+0xc,1)
   u.mem_write(mounttable+0x14,struct.pack('<HH',0,0));put(REQ,REQ+8);put(REQ+8,2048)
   state['format_call']=call(0x104cad58,0,REQ)
   assert state['format_call']['completed']and state['format_call']['return']==0,state['format_call']
   u.mem_write(mounttable,bytes(40))
  # No hand-written A mount entry: original generic mount invokes originalREL.
  drv,devname=0x30007a20,0x30007a40;u.mem_write(drv,b'A\0');u.mem_write(devname,b'fx0\0')
  state['A_mount_call']=call(0x1049a088,relname,drv,devname,0)
  assert state['A_mount_call']['completed']and state['A_mount_call']['return']==0 and state['error']is None
  state['REL_existing_volume_reopened']=True;state['capacity_bytes']=cap
  ok(0x10499518) # original allocation+zero of VFS taskarray
  ok(0x1049983c) # original current-task registration
  ok(0x10496be8,0) # original current-volume selection A
  state['task_and_VFS_after_init']={'task_hex':bytes(u.mem_read(TASK-4,0x104)).hex(),'task_array_pointer':hex(word(0x11415ce8)),'task_array_hex':bytes(u.mem_read(word(0x11415ce8),0x300)).hex(),'A_mount_hex':bytes(u.mem_read(0x114cc7d8,40)).hex()}
  # Separate fresh LOGFS component. The original adapter, LFTL and LOGFS
  # code run unchanged. Existing single-thread OS dependencies remain explicit.
  LOG_POINTS={0x114fa218:'prepare',0x114fa0e0:'adapter_erase',
      0x114fa180:'erase_fwrite_return',0x114fa2e0:'initial_fill_return',
      0x1007e49c:'LOGFS_format',0x114fa458:'LOGFS_format_return',
      0x10081344:'LFTL_open',0x10080f50:'LFTL_classify',0x10080600:'LFTL_erase_block',
      0x10080320:'LOGFS_mount',0x114fa418:'LOGFS_mount_return',
      0x114f9fec:'adapter_raw_io',0x114fa1ac:'adapter_raw_control',
      0x1007fd6c:'record_time_return',0x114f9ec4:'adapter_commit',0x114f9f90:'adapter_close'}
  def observe(uc,pc,size,data):
   assert len(state['original_log_observations'])<20000,'bounded log trace full'
   name=LOG_POINTS[pc];state['original_log_counts'][name]+=1
   state['original_log_observations'].append(dict(name=name,pc=hex(pc),
       registers=[uc.reg_read(r)for r in REGS],lr=hex(uc.reg_read(UC_ARM_REG_LR)),
       transport_ordinal=len(state['trace'])))
  for pc in LOG_POINTS:u.hook_add(UC_HOOK_CODE,observe,begin=pc,end=pc)
  # Explicit RTC MMIO matches retained model misc.c read/write semantics.
  # The component clock is a fixed external input, not emulated elapsed time.
  rtc=RTC(cli.rtc_epoch);state['RTC_mmio']=rtc.events;state['RTC_original_requests']=[]
  def rtc_read(uc,offset,size,data):return rtc.read(offset,size,uc.reg_read(UC_ARM_REG_PC))
  def rtc_write(uc,offset,size,value,data):rtc.write(offset,size,value,uc.reg_read(UC_ARM_REG_PC))
  u.mmio_map(0x90090000,0x1000,rtc_read,None,rtc_write,None)
  # Descriptor is the original RTC table member and has not been initialized.
  assert word(0x10af7d70)==0x10c5d0a4 and word(0x10c5d0a4+0x64)==5
  assert word(0x10c5d0a4+0xc)==0 and word(0x10c5d0a4+0x70)==0x10016c80
  assert word(0x10c5d0a4)==0x10075634 and word(0x10c5d0a4+0x84)==0x90090000
  state['RTC_descriptor_before']=bytes(u.mem_read(0x10c5d0a4,0x88)).hex()
  ok(0x10075634,0x10c5d0a4,0,0)
  assert word(0x10c5d0a4+0xc)==1 and word(0x10c5d0a4+0x40)==0x10c5d0a4
  assert word(0x10c5d0a4+0x44)==0x494f4452 and word(0x10c5d0a4+0x48)==0x10074aa8
  state['RTC_descriptor_after']=bytes(u.mem_read(0x10c5d0a4,0x88)).hex()
  state['RTC_original_init_completed']=True
  state['RTC_epoch_input']=cli.rtc_epoch
  if cli.log_phase=='seed-import':
   seed=cli.seed.read_bytes()
   assert len(seed)==2097152 and hashlib.sha256(seed).hexdigest()=='4bda3a28f4ffe603c0ec1258c0034d65a1a0d35ab7bd523a834608adabf03cc5'
   name,mode,buf=0x30007a00,0x30007b00,0x30008000
   u.mem_write(name,b'A:/phoe-log.bin\0');u.mem_write(mode,b'rb\0')
   c=call(0x104245bc,name,mode);assert c['completed']and c['error']is None
   if c['return']:
    ok(0x1042403c,c['return']);raise ValueError('existing phoe-log.bin must never be overwritten')
   errno=ok(0x1048e0e0,nonzero=True);assert word(errno)==2,'only ENOENT permits fresh seed import'
   state['seed_absence_proven']=True
   u.mem_write(mode,b'wb\0');fp=ok(0x104245bc,name,mode,nonzero=True)
   for offset in range(0,len(seed),8192):
    part=seed[offset:offset+8192];u.mem_write(buf,part)
    c=call(0x10424bf4,buf,1,len(part),fp)
    assert c['completed']and c['return']==len(part)and c['error']is None,c
   ok(0x1042403c,fp);state['seed_imported']=True
  ok(0x1007defc) # original LOGFS registration invokes its original initializer
  state['LOGFS_register_completed']=True
  state['before_prepare']={k:word(a)for k,a in {'backing':0x114fb63c,'prepared':0x114fb640,'created':0x114fb644}.items()}
  ok(0x114fa218)
  state['after_prepare']={k:word(a)for k,a in {'backing':0x114fb63c,'prepared':0x114fb640,'created':0x114fb644}.items()}
  assert state['after_prepare']['created']==int(cli.log_phase=='empty-create')
  ok(0x114fa3c4,nonzero=True)
  state['after_mount']={k:word(a)for k,a in {'backing':0x114fb63c,'prepared':0x114fb640,'created':0x114fb644}.items()}
  assert state['after_mount']['created']==0 and state['after_mount']['prepared']==1
  log_m=ok(0x1049abe8,11,nonzero=True)
  state['LOGFS_mount_hex']=bytes(u.mem_read(log_m,40)).hex()
  def inventory():
   dstat,pat=0x30008000,0x30007a00
   u.mem_write(dstat,bytes(0x134));u.mem_write(pat,b'L:\\*.*\0')
   rc=call(0x1049691c,dstat,pat);assert rc['completed']and rc['error']is None
   rows=[]
   while rc['return']==0:
    b=bytes(u.mem_read(dstat,0x134));name=b[13:269].split(b'\0')[0].decode('ascii')
    assert len(rows)<64 and name and name not in [x['name']for x in rows]
    rows.append(dict(name=name,bytes=struct.unpack_from('<I',b,0x120)[0],attributes=b[0x10d]))
    rc=call(0x104968bc,dstat);assert rc['completed']and rc['error']is None
   assert rc['return']==0xfffff430,rc # original LOGFS find-next has explicit EOF
   # LOGFS EOF frees its own cursor. Do not call close on an absent cursor.
   assert word(dstat+0x128)==0
   return rows
  before_inventory=inventory();state['log_inventory_before']=before_inventory
  payload=b'phoeNirvana original LOGFS persistence component\n'+bytes(range(256))*4
  name,mode,buf=0x30007a00,0x30007b00,0x30008000
  if cli.log_phase=='write':
   assert before_inventory==[]
   u.mem_write(name,b'L:/seed_probe.txt\0');u.mem_write(mode,b'wb\0')
   fp=ok(0x104245bc,name,mode,nonzero=True);u.mem_write(buf,payload)
   c=call(0x10424bf4,buf,1,len(payload),fp)
   assert c['completed']and c['return']==len(payload)and c['error']is None,c
   ok(0x1042403c,fp)
  if cli.log_phase in ('write','written-reopen'):
   u.mem_write(name,b'L:/seed_probe.txt\0');u.mem_write(mode,b'rb\0')
   fp=ok(0x104245bc,name,mode,nonzero=True);u.mem_write(buf,b'\xa5'*len(payload))
   c=call(0x10424760,buf,1,len(payload),fp)
   actual=bytes(u.mem_read(buf,len(payload)))
   assert c['completed']and c['return']==len(payload)and actual==payload and c['error']is None,c
   c=call(0x10424760,buf,1,1,fp);assert c['completed']and c['return']==0 and c['error']is None,c
   ok(0x1042403c,fp)
   state['log_payload']=dict(bytes=len(actual),sha256=hashlib.sha256(actual).hexdigest(),all_bytes_equal=True)
  state['log_inventory_after']=inventory()
  assert state['log_inventory_after']==([dict(name='seed_probe.txt',bytes=len(payload),attributes=0)]if cli.log_phase in ('write','written-reopen')else [])
  # Real generic unmount and device removal, preserving dependency order.
  u.mem_write(name,b'L\0');ok(0x10499c94,name)
  for device in (b'pnlog\0',b'pnraw\0'):
   u.mem_write(name,device);ok(0x10495b88,name)
  assert word(0x114fb63c)==word(0x114fb640)==0
  # Read the entire durable backing through original REL after real close.
  u.mem_write(name,b'A:\\phoe-log.bin\0');c=call(0x104cb0f4,0,name,0,0x100);assert c['completed']and c['return']<0x80000000 and c['error']is None;fd=c['return']
  backing=bytearray()
  for offset in range(0,2<<20,8192):
   u.mem_write(buf,b'\xa5'*8192);c=call(0x104cb240,fd,buf,8192)
   assert c['completed']and c['return']==8192 and c['error']is None,c
   backing.extend(u.mem_read(buf,8192))
  c=call(0x104cb240,fd,buf,1);assert c['completed']and c['return']==0 and c['error']is None,c
  ok(0x104cbc28,fd)
  (O/'phoe-log.bin').write_bytes(backing)
  state['backing_file']=dict(bytes=len(backing),sha256=hashlib.sha256(backing).hexdigest(),all_ff=all(b==255 for b in backing))
  # Read every original resource byte after seed work, through original REL.
  state['resource_files']=[]
  for item in RESOURCE_FILES:
   target=item['path'];size=item['bytes'];assert 0<size<16000000
   u.mem_write(name,target.encode()+b'\0');c=call(0x104cb0f4,0,name,0,0x100)
   assert c['completed']and c['return']<0x80000000 and c['error']is None;fd=c['return'];h=hashlib.sha256()
   for offset in range(0,size,8192):
    take=min(8192,size-offset);u.mem_write(buf,b'\xa5'*take);c=call(0x104cb240,fd,buf,take)
    assert c['completed']and c['return']==take and c['error']is None;h.update(u.mem_read(buf,take))
   c=call(0x104cb240,fd,buf,1);assert c['completed']and c['return']==0 and c['error']is None
   ok(0x104cbc28,fd);assert h.hexdigest()==item['sha256']
   state['resource_files'].append(dict(item,all_bytes_equal=True))
  u.mem_write(name,b'A\0');ok(0x10499c94,name);ok('plb_sync')
  ok(0x100755d8,0x10c5d0a4)
  assert word(0x10c5d0a4+0xc)==0
  state['RTC_original_close_completed']=True
  state['normal_close_complete']=True;state['log_phase']=cli.log_phase
  state['generation_after']=db.generation;state['media_after']=db.state();db.close()
  state['model_pool_live_allocations']={hex(k):v for k,v in pool_allocations.items()}
  state['active_model_lock']=hex(active_lock)if active_lock else None
  return state

def pin(p):
 with p.open('rb')as f:h=hashlib.file_digest(f,'sha256').hexdigest()
 return {'path':str(p),'bytes':p.stat().st_size,'sha256':h}

if __name__=='__main__':
 RUN=cli.run_dir.resolve();RUN.mkdir(parents=True,exist_ok=False)
 START=time.monotonic();LAST_STATE={}
 before=pin(RAW);source_before=None if cli.create else pin(cli.logical_volume)
 try:result=run('existing-resource-volume')
 except BaseException:result=LAST_STATE;result['fatal_error']=traceback.format_exc()
 result['elapsed_seconds_total']=time.monotonic()-START
 trace=result.pop('trace',[])
 with gzip.open(O/'logical-trace.jsonl.gz','wt')as f:
  for x in trace:f.write(json.dumps(x,separators=(',',':'))+'\n')
 result['ARM_instructions']=result.get('instruction_entries',0)-result.get('host_intercepts',0) if cli.count_instructions else None
 result['RAM_metrics']={'mapped_firmware_bytes':0x1600000,'mapped_work_bytes':0x400000,'guest_heap_high_water_bytes':result.get('heap',0)-0x30010000,'host_TCG_limit_bytes':16*1024*1024}
 result['trace_events']=len(trace);result['model_only']=True;result['no_physical_base']=True
 result['fresh_ARM_instance']=True;result['raw_unchanged']=pin(RAW)==before
 result['UI_resource_load_passed']=False;result['full_guest_boot_passed']=False
 result['raw']=before;result['adapter']=pin(ELF);result['script']=pin(Path(__file__))
 result['pass']=bool(not result.get('fatal_error')and not result.get('error')and not result.get('invalid')and result['raw_unchanged']and result.get('normal_close_complete')and all(x['completed']and x['ABI_preserved']and x['mode']==16 and x['error']is None for x in result.get('calls',[])))
 if cli.log_phase in ('empty-reopen','written-reopen'):
  result['pass']&=result['generation_before']==result['generation_after'] and result['media_before']==result['media_after'] and pin(cli.logical_volume)==source_before
 result['guest_time_seconds']=None
 result['guest_time_status']='Unicorn component has no emulated platform clock; host elapsed is not guest time.'
 result['native_SEM_qualified']=False
 result['worker_source']=pin(Path(__file__))
 result['RTC_support_source']=pin(Path(__file__).with_name('si34_log_seed_rtc.py'))
 result['resource_manifest']=pin(cli.resource_manifest)
 result['resource_manifest_unchanged']=result['resource_manifest']==RESOURCE_ADMISSION['manifest']
 result['resource_manifest_admission_source']=pin(Path(__file__).with_name('si34_log_resource_manifest.py'))
 result['pass']&=result['resource_manifest_unchanged']
 result['schema']='si34-native-log-seed-phase/1'
 result['logical_volume']=str(cli.logical_volume.resolve())
 result['logical_volume_before']=source_before
 result['logical_volume_after']=pin(cli.logical_volume)
 result['read_only']=cli.readonly
 result['seed_input']=pin(cli.seed) if cli.seed else None
 result['original_inputs']=[pin(p)for p in (RAW,cli.j4,ELF)]
 result['counting_method']='ARM basic-block instruction entries less unexecuted intercept tails and intercepted entries; successful completed calls only.'
 result['scope']='Original LOGFS/LFTL/REL in inherited explicit single-task fixture; no scheduler, UI, NAND or physical boot qualification.'
 (O/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({k:result.get(k)for k in ('pass','fatal_error','error','elapsed_seconds_total','files','transport','generation_before','generation_after','media_after','native_members')},indent=2),flush=True)
 if not result['pass']:sys.exit(1)
