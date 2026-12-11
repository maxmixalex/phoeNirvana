#!/usr/bin/env python3
"""Read-only REL component derived from the frozen resource harness.
Original harness SHA256 995ffdcd162b6003cf5a943b94f2e2fdbfc45de43ea3c31a40e5f4a9133c852e
Explicit OS allocation/semaphore fixtures remain; this never resumes Home CPU state.
"""
from pathlib import Path
import argparse,hashlib,io,json,struct,sys,tempfile,time,collections,contextlib,os,zipfile,zlib,gzip,traceback,sqlite3
ap=argparse.ArgumentParser(description='Original ARM readonly REL inventory on a captured Standard logical image')
ap.add_argument('--raw',type=Path,required=True)
ap.add_argument('--elf',type=Path,required=True)
ap.add_argument('--logical-volume',type=Path,required=True)
ap.add_argument('--output',type=Path,required=True)
ap.add_argument('--count-instructions',action='store_true')
ap.add_argument('--request',type=Path,required=True)
cli=ap.parse_args();cli.create=False;cli.fail_first_read=False
if sys.flags.optimize:raise RuntimeError('optimized Python is forbidden')
from run_si34_inner_rel import worker_admission
REQUEST=worker_admission(cli.request)
if [sys.executable,*sys.argv]!=REQUEST['worker_argv']:raise RuntimeError('actual worker argv differs')
O=cli.output.resolve();O.mkdir(parents=True,exist_ok=False)
R=O;RUN=O
from unicorn import *
from unicorn.arm_const import *
from elftools.elf.elffile import ELFFile
from si34_inner_readonly_backend import LogicalBlock
from si34_inner_rel_inventory import inventory,DirectoryTrace
import si34_inner_capacity as capacity
ELF=cli.elf.resolve(strict=True);RAW=cli.raw.resolve(strict=True)
e=ELFFile(io.BytesIO(ELF.read_bytes()));sym={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
raw=RAW.read_bytes();assert hashlib.sha256(raw).hexdigest()=='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
assert hashlib.sha256(ELF.read_bytes()).hexdigest()=='87092f8485d8fcf2cae9120c96ebd5ced4726d2351d06346b77cfc047c543ee5'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
CTX=0x30000000;ADAPTER=0x30002000;DEV=0x30005000;OBJ=0x30005100;RET=0x30005400;REQ=0x30005500;SP=0x303fff00;STOP=0x21000000
def run(seed):
 assert seed=='captured-Home-logical-volume'
 with contextlib.nullcontext(str(RUN))as td:
  opts={}
  db=LogicalBlock(cli.logical_volume);state_source=db.original
  u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM_926);u.ctl_set_tcg_buffer_size(16*1024*1024)
  u.mem_map(0x10000000,0x1600000);u.mem_write(0x10010000,raw[0x10000:])
  patches=[]

  for seg in e.iter_segments():
   if seg['p_type']=='PT_LOAD'and seg['p_filesz']:u.mem_write(seg['p_vaddr'],seg.data())
  for a,n in[(0x20000000,0x1000),(STOP,0x1000),(0x30000000,0x400000)]:u.mem_map(a,n)
  u.mem_write(0x20000000,bytes.fromhex('1eff2fe1'))
  state={'instruction_entries':0,'host_intercepts':0,'transport_failures':0,'seed':seed,'model_RAM_only_restorations':patches,'heap':0x30010000,'shims':collections.Counter(),'service':collections.Counter(),'transport':collections.Counter(),'calls':[],'invalid':[],'logs':[],'trace':[],'allocations':[],'frees':[],'options':[],'visited':collections.Counter(),'error':None}
  global LAST_STATE,LAST_DB
  LAST_DB=db
  LAST_STATE=state
  semaphores={}
  state['native_call_safe']=True
  ticket=hashlib.sha256(b'fresh-ARM-ZIP-timer-state-r6').digest()[:16]
  def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
  def put(a,v):u.mem_write(a,struct.pack('<I',v))
  def ret(v=0):
   state['host_intercepts']+=1;u.reg_write(UC_ARM_REG_R0,v&0xffffffff);u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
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
    if pc in (0x104ab130,0x104ab1b8,0x104aa35c):
     state['visited'][hex(pc)]+=1
     return # Execute the verified RAM-only ARM branch to compiled adapter.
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
   def counted_instruction(uc,pc,size,data):state['instruction_entries']+=1
   u.hook_add(UC_HOOK_CODE,counted_instruction)
  for pc in [0x104cb0f4,0x104cb45c,0x104cb240,0x104cbc28,0x104caac8,0x104ca93c,0x104cad58,0x104caa24,0x104e37a4,0x104e0944,0x104e1088,0x104a9898,0x104a9994,0x104ab130,0x104ab1b8,0x103a9614,0x10a4ce24,0x10017dac,0x103a79dc,0x103a7b80,0x103a7aac,0x103a7964,0x20000000,0x1001b91c,0x100754b0,0x104b9c0c,0x104b9c78,0x104b8990,0x104b7378,0x104c0568,0x104c427c,0x104c5128,0x11533eac,0x104c6a14,0x104c09e8,0x104c12c8,0x10a4d660,0x10a4d638,0x10a4d5d4,0x10a4d5ac]:u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)
  for pc in [0x104aa35c,*UNKNOWN,0x103a3948,0x100b5cb8,0x103a9404,0x103a8eec,0x1042c188,0x1042c1f0,0x103a84a0]:u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)
  state['capacity_contract']=capacity.contract(raw)
  state['capacity_events']=[];state['capacity_queries']=[];capacity_outputs=[]
  def capacity_lower_return(uc,pc,size,data):
   try:
    assert lower_trace.active and lower_trace.active[1]==capacity.API,'capacity lower event outside exact API'
    fp=uc.reg_read(UC_ARM_REG_R11)
    row=capacity.lower_event(len(state['calls']),pc,fp,uc.reg_read(UC_ARM_REG_SP),
        uc.reg_read(UC_ARM_REG_R0),bytes(uc.mem_read(fp-0x2c,24)))
    state['capacity_events'].append(row)
    assert len(state['capacity_events'])<=2,'extra capacity lower event'
    with (O/'capacity-events.jsonl').open('a')as f:f.write(json.dumps(row)+'\n');f.flush()
   except BaseException as ex:state['error']='capacity observation: '+repr(ex);uc.emu_stop()
  u.hook_add(UC_HOOK_CODE,capacity_lower_return,begin=capacity.LOWER_RETURN,end=capacity.LOWER_RETURN)
  lower_trace=DirectoryTrace();lower_calls=lower_trace.rows;state['lower_directory_returns']=lower_calls
  def lower_enter(uc,pc,size,data):
   try:
    returned=uc.reg_read(UC_ARM_REG_LR);sp=uc.reg_read(UC_ARM_REG_SP)
    row=lower_trace.enter(pc,returned,sp,[uc.reg_read(r)for r in REGS],word(sp)if pc==0x104d3110 else None)
    holder={}
    def observed_return(uc,pc,size,data):
     try:lower_trace.returned(row,pc,uc.reg_read(UC_ARM_REG_SP),uc.reg_read(UC_ARM_REG_R0))
     except BaseException as ex:state['error']='lower directory return: '+repr(ex);uc.emu_stop()
     finally:uc.hook_del(holder['handle'])
    holder['handle']=uc.hook_add(UC_HOOK_CODE,observed_return,begin=returned,end=returned)
   except BaseException as ex:state['error']='lower directory entry: '+repr(ex);uc.emu_stop()
  for pc in (0x104d3110,0x104d325c):u.hook_add(UC_HOOK_CODE,lower_enter,begin=pc,end=pc)
  def format_stop(uc,pc,size,data):
   state['format_attempt']=hex(pc);state['error']='FORMAT_FORBIDDEN';uc.emu_stop()
  for pc in (0x1049574c,0x104cad58,0x104bb550,0x104c6a14):
   u.hook_add(UC_HOOK_CODE,format_stop,begin=pc,end=pc)
  def invalid(uc,access,a,n,value,data):
   state['invalid'].append({'pc':hex(uc.reg_read(UC_ARM_REG_PC)),'address':hex(a),'bytes':n,'access':access,'lr':hex(uc.reg_read(UC_ARM_REG_LR)),'registers':[hex(uc.reg_read(r))for r in REGS]});return False
  u.hook_add(UC_HOOK_MEM_INVALID,invalid)
  def call(name,*args):
   assert state['native_call_safe']is True and state['error']is None and not state['invalid']and lower_trace.active is None and not lower_trace.stack,'previous native call incomplete; further ARM forbidden'
   state['native_call_safe']=False
   assert time.monotonic()-START<330,'total budget exceeded'
   pc=sym[name]if isinstance(name,str)else name
   lower_trace.begin(len(state['calls']),pc)
   u.reg_write(UC_ARM_REG_CPSR,0x10);u.reg_write(UC_ARM_REG_SP,SP);u.reg_write(UC_ARM_REG_LR,STOP)
   for reg,v in zip(SAVED,range(0xabb00000,0xabb00008)):u.reg_write(reg,v)
   for i,v in enumerate(args):
    if i<4:u.reg_write(REGS[i],v)
    else:put(SP+(i-4)*4,v)
   instr_start=state['instruction_entries']-state['host_intercepts'];t=time.monotonic();err=None;trace_start=len(state['trace']);transport_before=state['transport'].copy();generation_before=db.generation
   try:u.emu_start(pc,STOP,count=300000000,timeout=int(min(20,max(.001,330-(time.monotonic()-START)))*1000000))
   except UcError as ex:err=str(ex)
   done=u.reg_read(UC_ARM_REG_PC)==STOP
   rec={'entry':hex(pc),'name':str(name),'args':list(args),'return':u.reg_read(UC_ARM_REG_R0),'pc':hex(u.reg_read(UC_ARM_REG_PC)),'completed':done,'elapsed_seconds':time.monotonic()-t,'error':err or state['error'],'ABI_preserved':done and u.reg_read(UC_ARM_REG_SP)==SP and[u.reg_read(r)for r in SAVED]==list(range(0xabb00000,0xabb00008)),'mode':u.reg_read(UC_ARM_REG_CPSR)&31}
   rec.update(lower_trace.end())
   rec.update({'ARM_instructions':state['instruction_entries']-state['host_intercepts']-instr_start if cli.count_instructions else None,'trace_start':trace_start,'trace_end':len(state['trace']),'transport_delta':dict(state['transport']-transport_before),'generation_before':generation_before,'generation_after':db.generation});state['calls'].append(rec)
   with (O/'call-journal.jsonl').open('a')as f:f.write(json.dumps(rec)+'\n');f.flush()
   state['native_call_safe']=bool(rec['completed']and rec['ABI_preserved']and rec['error']is None and rec['mode']==16 and not state['invalid']and lower_trace.active is None and not lower_trace.stack)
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
  def observe_capacity(phase):
   before=len(state['capacity_events']);index=len(state['calls'])
   u.mem_write(capacity.ARENA,b'\xa5'*32)
   result=call(capacity.API,*capacity.ARGS)
   assert result['completed']and result['ABI_preserved']and result['error']is None and result['return']==0,result
   assert len(state['capacity_events'])==before+1,'exactly one original lower capacity return required'
   data=bytes(u.mem_read(capacity.ARENA,32));capacity.decode_output(data)
   state['capacity_queries'].append(dict(phase=phase,call_index=index,output_hex=data.hex(),lower_event=state['capacity_events'][-1]))
   capacity_outputs.append(data)
   (O/'capacity.ram.bin').write_bytes(b''.join(capacity_outputs))
  observe_capacity('after_native_mount_before_inventory')
  state['inventory']=inventory(call,u.mem_read,u.mem_write,lower_calls)
  observe_capacity('after_complete_inventory')
  state['native_capacity']=capacity.validate(state['calls'],state['capacity_queries'],state['capacity_events'],b''.join(capacity_outputs),db.sectors)
  state['active_model_lock']=hex(active_lock)if active_lock else None
  state['media_after']=db.state();state['generation_after']=db.generation
  state['logical_mutation_attempts']=db.mutation_attempts
  state['format_denial_words']={hex(a):bytes(u.mem_read(a,4)).hex()for a in (0x1049574c,0x104cad58,0x104bb550,0x104c6a14)}
  assert all(bytes(u.mem_read(a,4))==raw[a-0x10000000:a-0x10000000+4]for a in (0x1049574c,0x104cad58,0x104bb550,0x104c6a14))
  return state

def pin(p):
 with Path(p).open('rb')as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
 return dict(path=str(p),bytes=Path(p).stat().st_size,sha256=digest)

if __name__=='__main__':
 START=time.monotonic();LAST_STATE={};LAST_DB=None
 before=pin(RAW);logical_before=pin(cli.logical_volume)
 try:result=run('captured-Home-logical-volume')
 except BaseException:result=LAST_STATE;result['fatal_error']=traceback.format_exc()
 finally:
  if LAST_DB is not None:
   try:LAST_DB.close()
   except BaseException:LAST_STATE['source_close_error']=traceback.format_exc()
 result.update(schema='si34-captured-inner-REL-inventory/4-capacity',request=pin(cli.request),elapsed_seconds_total=time.monotonic()-START,
  raw=before,logical_before=logical_before,logical_after=pin(cli.logical_volume),
  raw_unchanged=pin(RAW)==before,script=pin(__file__),adapter=pin(ELF),
  original_snapshot_resumed=False,GUI_inventory=False,full_guest_boot=False,hardware=False,
  explicit_single_task_fixture=True,logical_transport='immutable host file; original ARM REL filesystem code',
  no_format_or_filesystem_write_allowed=True)
 trace=result.pop('trace',[])
 with gzip.open(O/'logical-trace.jsonl.gz','wt')as f:
  for row in trace:f.write(json.dumps(row,separators=(',',':'))+'\n')
 result['trace_events']=len(trace)
 result['passed']=bool(result.get('native_call_safe')is True and not any(result.get(k)for k in ('fatal_error','error','invalid','format_attempt','source_close_error','active_model_lock','logical_mutation_attempts'))
  and result['raw_unchanged']and result['logical_before']==result['logical_after']
  and result.get('inventory',{}).get('full_directory_and_file_reads')and result.get('native_capacity')
  and result.get('media_before')==result.get('media_after')
  and all(c['completed']and c['ABI_preserved']and c['error']is None and c['mode']==16 for c in result.get('calls',[])))
 (O/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({k:result.get(k)for k in ('passed','fatal_error','error','elapsed_seconds_total','trace_events')},indent=2))
 raise SystemExit(0 if result['passed']else 1)
