#!/usr/bin/env python3
"""Reliance follow-on probe; separate from finalized VBF harness; host/model only."""
from pathlib import Path
import argparse,hashlib,io,json,struct,sys,tempfile,time,collections,contextlib,os,zipfile,zlib,gzip,traceback,sqlite3
ROOT=Path(__file__).resolve().parents[1]
ap=argparse.ArgumentParser(description='Original ARM ZIPFS and resource reader over a private copy of a known synthetic REL volume')
ap.add_argument('--historical-root',type=Path,required=True)
ap.add_argument('--elf',type=Path,required=True)
ap.add_argument('--virtual-cow',type=Path,required=True)
ap.add_argument('--resources',type=Path,required=True)
ap.add_argument('--resource-profile',type=Path,help='verified resource profile used by the original REL import')
ap.add_argument('--experimental-empty-copy-list',action='store_true',help='explicit exact experimental r1 H oracle; default PNRS archives unchanged')
ap.add_argument('--resource-import',type=Path,help='successful original REL RESULT.json pinning this fresh COW')
ap.add_argument('--raw',type=Path,help='relocated exact CM24 raw; SHA remains pinned')
ap.add_argument('--call-timeout-scale',type=int,choices=range(1,11),default=1,help='bounded host-speed adjustment; instructions fixed, 20s calls/60s total multiplied by scale')
ap.add_argument('--output',type=Path,required=True)
ap.add_argument('--run-dir',type=Path,required=True)
cli=ap.parse_args();R=cli.historical_root.resolve(strict=True);O=cli.output.resolve()
FIX=ROOT/'tests/fixtures/ffx'
from lean.runtime_oracles import load as load_runtime_oracles, check_proof as check_runtime_oracles
PROFILE,ORACLES,ORACLE_PROOF=load_runtime_oracles(cli.resources,cli.resource_profile,
    experimental_empty_copy_list=cli.experimental_empty_copy_list)
if cli.resource_profile:
 assert cli.resource_import is not None,'profile needs a completed native import receipt'
else:
 assert cli.resource_import is None,'resource import receipt requires explicit profile'
O.mkdir(parents=True,exist_ok=False)
sys.path[:0]=[str(R/'recovery/review-python-deps'),str(ROOT/'host')]
from unicorn import *
from unicorn.arm_const import *
from elftools.elf.elffile import ELFFile
from phoenand import Geometry,VirtualNand
from phoenand.protocol import decode_request
ELF=cli.elf.resolve(strict=True);assert hashlib.sha256(ELF.read_bytes()).hexdigest()=='f74ac96b89a8466d3296f9563893c60b69083b8fb518cf7da06873117d327a08';RAW=cli.raw or R/'cm24-work/build/runtime-r1/decoded-raw.bin'
e=ELFFile(io.BytesIO(ELF.read_bytes()));sym={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
raw=RAW.read_bytes();assert hashlib.sha256(raw).hexdigest()=='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
CTX=0x30000000;ADAPTER=0x30002000;DEV=0x30005000;OBJ=0x30005100;RET=0x30005400;REQ=0x30005500;SP=0x303fff00;STOP=0x21000000
fixture=json.loads((FIX/'model-device-fixture.json').read_text())
def run(seed):
 assert seed=='existing-resource-volume'
 with contextlib.nullcontext(str(RUN))as td:
  opts={}
  db=VirtualNand(Path(td)/'private.sqlite',create=False,max_live_pages=16384,**opts)
  u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM_926)
  u.mem_map(0x10000000,0x1600000);u.mem_write(0x10010000,raw[0x10000:])
  patches=[]
  # Keep all frozen CM24 format-denial guards; no RAM restorations.
  for seg in e.iter_segments():
   if seg['p_type']=='PT_LOAD'and seg['p_filesz']:u.mem_write(seg['p_vaddr'],seg.data())
  for a,n in[(0x20000000,0x1000),(STOP,0x1000),(0x30000000,0x400000)]:u.mem_map(a,n)
  u.mem_write(0x20000000,bytes.fromhex('1eff2fe1'))
  state={'seed':seed,'model_RAM_only_restorations':patches,'heap':0x30010000,'shims':collections.Counter(),'service':collections.Counter(),'transport':collections.Counter(),'calls':[],'invalid':[],'logs':[],'trace':[],'allocations':[],'frees':[],'options':[],'visited':collections.Counter(),'error':None}
  global LAST_STATE
  LAST_STATE=state
  semaphores={}
  ticket=hashlib.sha256(b'fresh-ARM-ZIP-timer-state-r6').digest()[:16]
  def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
  def put(a,v):u.mem_write(a,struct.pack('<I',v))
  def ret(v=0):u.reg_write(UC_ARM_REG_R0,v&0xffffffff);u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
  TASK=0x3000d004;POOLS={0x3000c000:'general',0x3000c100:'ZIPFS',0x3000c200:'file-backed-device'}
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
     assert uc.reg_read(REGS[0]) in (0x23,0x24) and uc.reg_read(REGS[1])==0,'unknown pool identity/fallback'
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
     a=uc.reg_read(REGS[0]);assert a in (0x1149a558,0x1149a070,0x1148696c,0x11486a3c) and active_lock is None and word(a)==0 and word(TASK+0x38)==0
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
    if pc==0x20000000:
     request,n,reply=[uc.reg_read(r)for r in REGS[1:]];sp=uc.reg_read(UC_ARM_REG_SP)
     f=decode_request(bytes(uc.mem_read(request,n)));state['transport'][hex(f.opcode)]+=1
     state['trace'].append({'op':f.opcode,'page':f.page,'column':f.column,'length':f.length,'request_sha256':hashlib.sha256(bytes(uc.mem_read(request,n))).hexdigest(),'request_hex':bytes(uc.mem_read(request,n)).hex()})
     response=db.exchange(bytes(uc.mem_read(request,n)),ticket=ticket)
     assert len(response)<=word(sp);uc.mem_write(reply,response);put(word(sp+4),len(response));ret();return
    if pc==0x1001b91c:state['shims']['NAND_handle_lookup']+=1;ret(ADAPTER);return
    if pc==0x100754b0:
     q=uc.reg_read(UC_ARM_REG_R1);state['service'][hex(word(q))]+=1
     uc.reg_write(UC_ARM_REG_R0,ADAPTER);uc.reg_write(UC_ARM_REG_PC,sym['pnvf_handler']);return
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
  for pc in [0x104cb0f4,0x104cb45c,0x104cb240,0x104cbc28,0x104caac8,0x104ca93c,0x104cad58,0x104caa24,0x104e37a4,0x104e0944,0x104e1088,0x104a9898,0x104a9994,0x104ab130,0x104ab1b8,0x103a9614,0x10a4ce24,0x10017dac,0x103a79dc,0x103a7b80,0x103a7aac,0x103a7964,0x20000000,0x1001b91c,0x100754b0,0x104b9c0c,0x104b9c78,0x104b8990,0x104b7378,0x104c0568,0x104c427c,0x104c5128,0x11533eac,0x104c6a14,0x104c09e8,0x104c12c8,0x10a4d660,0x10a4d638,0x10a4d5d4,0x10a4d5ac]:u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)
  for pc in [*UNKNOWN,0x103a3948,0x100b5cb8,0x103a9404,0x103a8eec,0x1042c188,0x1042c1f0,0x103a84a0]:u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)
  def invalid(uc,access,a,n,value,data):
   state['invalid'].append({'pc':hex(uc.reg_read(UC_ARM_REG_PC)),'address':hex(a),'bytes':n,'access':access,'lr':hex(uc.reg_read(UC_ARM_REG_LR)),'registers':[hex(uc.reg_read(r))for r in REGS]});return False
  u.hook_add(UC_HOOK_MEM_INVALID,invalid)
  def call(name,*args):
   assert time.monotonic()-START<60*cli.call_timeout_scale-1,'total budget exceeded'
   pc=sym[name]if isinstance(name,str)else name
   u.reg_write(UC_ARM_REG_CPSR,0x10);u.reg_write(UC_ARM_REG_SP,SP);u.reg_write(UC_ARM_REG_LR,STOP)
   for reg,v in zip(SAVED,range(0xabb00000,0xabb00008)):u.reg_write(reg,v)
   for i,v in enumerate(args):
    if i<4:u.reg_write(REGS[i],v)
    else:put(SP+(i-4)*4,v)
   t=time.monotonic();err=None;trace_start=len(state['trace']);transport_before=state['transport'].copy();generation_before=db.generation
   try:u.emu_start(pc,STOP,count=300000000,timeout=max(1,min(20000000*cli.call_timeout_scale,int((60*cli.call_timeout_scale-(time.monotonic()-START))*1000000))))
   except UcError as ex:err=str(ex)
   done=u.reg_read(UC_ARM_REG_PC)==STOP
   rec={'entry':hex(pc),'name':str(name),'args':args,'return':u.reg_read(UC_ARM_REG_R0),'pc':hex(u.reg_read(UC_ARM_REG_PC)),'completed':done,'elapsed_seconds':time.monotonic()-t,'error':err or state['error'],'ABI_preserved':done and u.reg_read(UC_ARM_REG_SP)==SP and[u.reg_read(r)for r in SAVED]==list(range(0xabb00000,0xabb00008)),'mode':u.reg_read(UC_ARM_REG_CPSR)&31}
   rec.update({'trace_start':trace_start,'trace_end':len(state['trace']),'transport_delta':dict(state['transport']-transport_before),'generation_before':generation_before,'generation_after':db.generation});state['calls'].append(rec)
   with (O/'call-journal.jsonl').open('a')as f:f.write(json.dumps(rec)+'\n');f.flush()
   return rec
  def ok(name,*args,nonzero=False):
   c=call(name,*args);assert c['completed']and c['ABI_preserved']and c['error']is None,c
   assert (c['return']!=0 if nonzero else c['return']==0),c
   return c['return']
  u.mem_write(0x30003000,ticket);u.mem_write(0x30003020,bytes.fromhex(db.image_uuid))
  state['generation_before']=db.generation
  ok('pnv_init',CTX,0x20000000,0,0x30003000,0x30003020,1,db.generation,65536)
  ok('pnvf_init',ADAPTER,CTX,0x30004000,0x30400000)
  put(DEV,OBJ);u.mem_write(OBJ,bytes.fromhex(fixture['object_hex']));put(0x113cf264,0)
  u.mem_write(REQ,struct.pack('<5I',1,0,0xdeadbeef,0,0));ok('pnvf_handler',ADAPTER,REQ)
  fim=ok(0x104b3fd4,DEV,0,nonzero=True)
  disk,diskobj=0x30006000,0x30006100
  df=json.loads((FIX/'model-disk-fixture.json').read_text());cfg=bytearray.fromhex(df['disk_object_hex'])
  cfg[:0x14]=b'\0'*0x14;cfg[0x34:0x78]=b'\0'*0x44;cfg[0x88:0x90]=b'\0'*8;struct.pack_into('<II',cfg,0x18,0,256)
  put(disk,diskobj);u.mem_write(diskobj,bytes(cfg))
  fml=ok(0x104b5768,disk,fim,0,0,256,nonzero=True);put(diskobj+8,fml)
  vh=ok(0x104ad434,fml,nonzero=True);put(diskobj+0xc,vh)
  driver,private,descriptor=0x30007000,0x30007100,0x114cb478
  put(driver+8,diskobj);put(0x114ce738,driver);put(private,0)
  cap=ok(0x104ac64c,vh,nonzero=True);ok(0x104b7614,diskobj+0x34,cap//2048,nonzero=True)
  u.mem_write(descriptor,struct.pack('<11I',0x104a9714,0x104a97bc,0x104a9898,0x104a9994,0x104a9b74,0,1,0,0,0,0));u.mem_write(descriptor+0x24,b'fx0\0fx\0')
  registry=struct.pack('<7I',1,0,0,0,private,descriptor,0)+b'fx0\0'+b'\0'*4;u.mem_write(0x114cbb58,registry)
  # Explicit host-only single-task fixture; fields below are tied to saved
  # original instructions, not treated as recovered production RTOS state.
  for a in (0x11330390,0x114cc284,0x113e6744,0x113e6748):put(a,0x3000c000)
  put(0x113e6744+8+0x24*4,0x3000c100);put(0x113e6744+8+0x23*4,0x3000c200)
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
  # No hand-written A mount entry: original generic mount invokes originalREL.
  drv,devname=0x30007a20,0x30007a40;u.mem_write(drv,b'A\0');u.mem_write(devname,b'fx0\0')
  state['A_mount_call']=call(0x1049a088,relname,drv,devname,0)
  assert state['A_mount_call']['completed']and state['A_mount_call']['return']==0 and state['error']is None
  state['REL_existing_volume_reopened']=True;state['capacity_bytes']=cap
  ok(0x10499518) # original allocation+zero of VFS taskarray
  ok(0x1049983c) # original current-task registration
  ok(0x10496be8,0) # original current-volume selection A
  state['task_and_VFS_after_init']={'task_hex':bytes(u.mem_read(TASK-4,0x104)).hex(),'task_array_pointer':hex(word(0x11415ce8)),'task_array_hex':bytes(u.mem_read(word(0x11415ce8),0x300)).hex(),'A_mount_hex':bytes(u.mem_read(0x114cc7d8,40)).hex()}
  registered=call(0x10082408);state['ZIPFS_register_call']=registered
  state['ZIPFS_registry_hex']=bytes(u.mem_read(0x114cc288,272)).hex()
  if registered['completed']and registered['return']==0 and state['error']is None:
   name,path=0x30007a60,0x30007b00;u.mem_write(name,b'E\0');u.mem_write(path,b'A:/phoe-os.tcc2\0')
   state['E_mount_call']=call(0x1007d244,name,path)
  state['timer_scope']='Original timer create/control/list code may run against explicit empty initial list; no virtual ticks advanced and scheduler callbacks stop. Does not prove timer delivery/flush/concurrency.'
  state['native_mounts']={};state['native_members']=[]
  if state.get('E_mount_call',{}).get('completed')and state['E_mount_call']['return']==1 and state['error']is None:
   for drive,backing in [('H','E:/samples.zip'),('J','E:/resources.zip')]:
    u.mem_write(name,drive.encode()+b'\0');u.mem_write(path,backing.encode()+b'\0')
    c=call(0x1007d244,name,path);state['native_mounts'][drive]=c
    if not c['completed']or c['return']!=1 or state['error']:break
   if state['error']is None:
    # Exact original I resource getter; host ZIP is only expected-byte oracle.
    for member in ['phoenix/scpd/locales/en/iconsColor.res','phoenix/clnk/locales/zh_CN/strings.res']:
     with zipfile.ZipFile(io.BytesIO(ORACLES['embedresources.zip']))as z:expected=z.read(member)
     assert 0<len(expected)<=8192;u.mem_write(path,member.encode()+b'\0');u.mem_write(0x30008000,b'\xa5'*len(expected))
     c=call(0x10a0db44,path,0x30008000,len(expected));actual=bytes(u.mem_read(0x30008000,len(expected)))
     state['native_members'].append({'path':'I:/'+member,'entry':'0x10a0db44','bytes':len(expected),'expected_sha256':hashlib.sha256(expected).hexdigest(),'actual_sha256':hashlib.sha256(actual).hexdigest(),'call':c,'passed':c['completed']and c['return']==1 and actual==expected})
     if not c['completed']or state['error']:break
   if state['error']is None:
    for drive,archive,member in [('J','resources.zip','phoenix/syst/locales/zh_CN/supportedLocales'),('H','samples.zip','copysamples')]:
     if not state['native_mounts'].get(drive,{}).get('completed')or state['native_mounts'][drive]['return']!=1:continue
     with zipfile.ZipFile(io.BytesIO(ORACLES[archive]))as z:expected=z.read(member)
     assert 0<len(expected)<=8192;u.mem_write(path,(drive+':/'+member).encode()+b'\0');u.mem_write(name,b'rb\0')
     op=call(0x104245bc,path,name)
     if not op['completed']or not op['return']or state['error']:break
     fp=op['return'];u.mem_write(0x30008000,b'\xa5'*len(expected));rd=call(0x10424760,0x30008000,1,len(expected),fp);actual=bytes(u.mem_read(0x30008000,len(expected)))
     if not rd['completed']or state['error']:break
     eof=call(0x10424760,0x30008000,1,1,fp);cl=call(0x1042403c,fp)
     state['native_members'].append({'path':drive+':/'+member,'bytes':len(expected),'expected_sha256':hashlib.sha256(expected).hexdigest(),'actual_sha256':hashlib.sha256(actual).hexdigest(),'read_call':rd,'EOF_call':eof,'close_call':cl,'passed':actual==expected and rd['return']==len(expected)and eof['completed']and eof['return']==0 and cl['completed']and cl['return']==0})
  state['model_pool_live_allocations']={hex(k):v for k,v in pool_allocations.items()};state['active_model_lock']=hex(active_lock)if active_lock else None
  state['generation_after']=db.generation;state['cow_pages']=db.db.execute('SELECT count(*) FROM pages').fetchone()[0];db.close()
  state['format_denial_words']={hex(a):bytes(u.mem_read(a,4)).hex()for a in (0x1049574c,0x104cad58,0x104bb550,0x104c6a14)}
  assert all(bytes(u.mem_read(a,4))==raw[a-0x10000000:a-0x10000000+4]for a in (0x1049574c,0x104cad58,0x104bb550,0x104c6a14))
  return state

def pin(p):
 with p.open('rb')as f:h=hashlib.file_digest(f,'sha256').hexdigest()
 return {'path':str(p),'bytes':p.stat().st_size,'sha256':h}

def media_pin(path):
 con=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)
 VirtualNand._check_schema(con)
 meta=dict(con.execute('SELECT key,value FROM meta'))
 assert json.loads(meta['identity'])['base_sha256']is None,'Real NAND seed is not accepted for resource functional tests'
 pages={};state=hashlib.sha256()
 for page,data,programs in con.execute('SELECT page,data,programs FROM pages ORDER BY page'):
  assert 0<=page<65536 and len(data)==2112 and 0<programs<=4
  pages[page]=data;state.update(struct.pack('<II',page,programs)+data)
 for(block,)in con.execute('SELECT block FROM erased ORDER BY block'):
  assert 0<=block<1024;state.update(struct.pack('<I',block))
 con.close();h=hashlib.sha256()
 for page in range(65536):h.update(pages.get(page,b'\xff'*2112))
 return {'raw_sha256':h.hexdigest(),'media_state_sha256':state.hexdigest(),'generation':int(meta['generation']),'pages':len(pages)}

if __name__=='__main__':
 import shutil,signal
 source=cli.virtual_cow.resolve(strict=True);source_pin=pin(source);source_media=media_pin(source)
 if PROFILE:
  imported=json.loads(cli.resource_import.read_text())
  assert imported['pass'] and imported['input_resources_unchanged'] and imported['frozen_raw_unchanged']
  assert imported['resource_profile']==PROFILE and imported['resource_profile_manifest']==pin(cli.resource_profile)
  assert source_pin in imported['sqlite_artifacts'],'COW does not match completed original REL import'
  expected={x['target'].replace('/','\\'):(x['bytes'],x['sha256'])for x in PROFILE['files']}
  actual={x['target']:(x['read_bytes'],x['readback_sha256'])for x in imported['resource_result']['files']}
  assert actual==expected and imported['resource_result']['verified']
 else:
  assert source_media['raw_sha256']=='d15f96b04dfdc034eaea0a18c11e6a778b570996426141792c35992218645904' and source_media['generation']==9493
 RUN=cli.run_dir.resolve();RUN.mkdir(parents=True,exist_ok=False);shutil.copyfile(source,RUN/'private.sqlite')
 assert pin(RUN/'private.sqlite')['sha256']==source_pin['sha256']
 START=time.monotonic();LAST_STATE={}
 try:result=run('existing-resource-volume')
 except BaseException:result=LAST_STATE;result['fatal_error']=traceback.format_exc()
 result['elapsed_seconds_total']=time.monotonic()-START;result['source_cow']=source_pin;result['source_unchanged']=pin(source)==source_pin
 trace=result.pop('trace',[]);tp=O/'probe-pnv-trace.jsonl.gz'
 with gzip.open(tp,'xt')as f:
  for x in trace:f.write(json.dumps(x,separators=(',',':'))+'\n')
 result['trace_artifact']=pin(tp);result['trace_events']=len(trace);result['probe_cow']=pin(RUN/'private.sqlite')
 result['raw_sha256']=hashlib.sha256(raw).hexdigest();result['adapter']=pin(ELF);result['script']=pin(Path(__file__))
 result['model_only']=True;result['no_physical_base']=True;result['fresh_ARM_instance']=True;result['UI_resource_load_passed']=False
 result['resource_profile']=PROFILE
 result['call_timeout_scale']=cli.call_timeout_scale
 result['resource_import']=pin(cli.resource_import)if cli.resource_import else None
 result['native_ZIP_mount_passed']=bool(result.get('E_mount_call',{}).get('completed')and result.get('E_mount_call',{}).get('return')==1)
 result['unknown_service_stopped_without_default_success']='unknown_OS_stop'in result
 result['media_before']=source_media;result['media_after']=media_pin(RUN/'private.sqlite')
 result['source_media_unchanged']=media_pin(source)==source_media
 result['pass']=bool(not result.get('fatal_error')and not result.get('error')and not result.get('invalid')and result.get('native_ZIP_mount_passed')and len(result.get('native_members',[]))==4 and all(x['passed']for x in result['native_members'])and all(x['completed']and x['ABI_preserved']and x['mode']==16 and x['error']is None for x in result.get('calls',[]))and all(x['op']in(1,6)for x in trace)and result['media_before']==result['media_after']and result['source_unchanged']and result['source_media_unchanged'])
 result['runtime_oracle_proof']=ORACLE_PROOF
 try:
  check_runtime_oracles(ORACLE_PROOF);result['runtime_oracle_inputs_unchanged']=True
 except (ValueError,OSError)as error:
  result['runtime_oracle_inputs_unchanged']=False;result['runtime_oracle_error']=repr(error)
 result['pass']=bool(result['pass']and result['runtime_oracle_inputs_unchanged'])
 (O/'PROBE-RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({k:result.get(k)for k in ('fatal_error','error','elapsed_seconds_total','REL_existing_volume_reopened','ZIPFS_register_call','E_mount_call','unknown_OS_stop','transport','generation_before','generation_after','native_ZIP_mount_passed')},indent=2),flush=True)

 if not result['pass']:sys.exit(1)
