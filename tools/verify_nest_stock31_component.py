#!/usr/bin/env python3
"""Execute bounded Nest services against pinned original CM3.1 REL.

Requires privately supplied original firmware and independently built archived
service ELF. Only a newly created synthetic logical namespace is formatted.
No physical controller, existing media, whole-system or durability claim.
"""
from pathlib import Path
import sys,json,struct,hashlib,io,argparse,subprocess
S=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(S/'tools'),str(S/'host')]
from si2_stock31_service import OuterBackend,ServiceMachine,pin
from elftools.elf.elffile import ELFFile
from nest_rel31_observer_patch import observer_patches
import verify_si2_stock31_container as n
parser=argparse.ArgumentParser(description=__doc__)
for name in ('raw','stock-service-elf','compiler','output'):parser.add_argument('--'+name,type=Path,required=True)
args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
raw=args.raw.resolve(strict=True);compiler=args.compiler.resolve(strict=True)
assert pin(raw)['sha256']==n.RAW_SHA
history=out/'history';d=history/'cm21-work/review/nand-physical-model-r1';d.mkdir(parents=True)
(d/'cm31-snapshot107-main.bin').symlink_to(raw)
legacy=S/'legacy/CM24/source/boot/compressed'
sources=[S/'tests/model/nest_stock31_native.c',S/'src/nest/pn_nest_stock31.c',S/'src/nest/pn_nest_capacity.c',S/'src/nest/pn_nest_rel31.c',S/'src/nest/pn_nest_path.c',legacy/'vendor/7zip/Sha256.c',legacy/'memory.c']
linker=S/'tests/model/nest_stock31_native.ld';component=out/'component.elf'
command=[str(compiler),'-std=c11','-mcpu=arm926ej-s','-marm','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector','-fstack-usage','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror','-nostdlib','-DZ7_SFX','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',*[f'-Wl,-u,{name}'for name in ('probe_request','probe_fault_request','probe_size','probe_source_bind','probe_source_request','probe_source_fault_request','probe_nested_first','pnnest_rel31_first_lower','pnnest_rel31_next_lower')],'-Wl,-T,'+str(linker),'-I'+str(S/'src/nest'),'-I'+str(S/'src/virtual_disk'),'-I'+str(legacy),'-I'+str(legacy/'freestanding'),*map(str,sources),'-o',str(component)]
built=subprocess.run(command,capture_output=True,text=True,timeout=60);(out/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
b=OuterBackend(out/'fresh.sqlite',create=True);m=ServiceMachine(history,args.stock_service_elf.resolve(strict=True),b,out,format_new=True)
e=ELFFile(io.BytesIO(component.read_bytes()));symbols={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
for s in e.iter_segments():
 if s['p_type']=='PT_LOAD':m.u.mem_write(s['p_vaddr'],s.data()+bytes(s['p_memsz']-s['p_filesz']))
patches=observer_patches(raw.read_bytes(),symbols)
for row in patches:
 assert bytes(m.u.mem_read(row['address'],4)).hex()==row['before']
 m.u.mem_write(row['address'],bytes.fromhex(row['after']))
source_pins=[pin(p)for p in sources+[linker,Path(__file__),S/'tools/nest_rel31_observer_patch.py',S/'src/nest/pn_nest_capacity.h',S/'src/nest/pn_nest_stock31.h',S/'src/nest/pn_nest_stock31_protocol.h',S/'src/nest/pn_nest_rel31.h',S/'src/nest/pn_nest.h',S/'src/nest/pn_nest_utf8.h']]
r={'schema':'phoe-nest-stock31-component/2','model_only':True,'hardware':False,'source_deletion_allowed':False,'lower_barrier_qualified':False,'raw':pin(raw),'component':pin(component),'source_files':source_pins,'derived_observer_patches':patches,'command':command};seq=0;qaddr=0x1100b000
observed=[]
fault={'lower':None,'opens':0,'mkdirs':0}
def preflight_fault(uc,pc,size,unused):
 if pc==0x10395630:fault['opens']+=1
 elif pc==0x10396518:fault['mkdirs']+=1
 elif fault['lower'] is not None:m.ret(fault['lower']&0xffffffff)
for pc in (0x1039e9b4,0x10395630,0x10396518):
 m.u.hook_add(m.un.UC_HOOK_CODE,preflight_fault,begin=pc,end=pc)
capacity_control={'mode':None,'return':0,'pointers':[],'queries':0,'rows':[]}
def capacity_boundary(uc,pc,size,unused):
 if pc==0x10395410:
  capacity_control['queries']+=1
  capacity_control['return']=uc.reg_read(m.ar.UC_ARM_REG_LR)
  capacity_control['pointers']=[uc.reg_read(x)for x in m.regs[1:]]+[m.word(uc.reg_read(m.ar.UC_ARM_REG_SP))]
  if capacity_control['mode']=='query-error':m.ret(-1)
 elif pc==capacity_control['return']:
  p=capacity_control['pointers'];values=[bytes(uc.mem_read(p[0],1))[0],struct.unpack('<H',uc.mem_read(p[1],2))[0],m.word(p[2]),m.word(p[3])]
  if capacity_control['mode']=='insufficient':m.put(p[2],0)
  capacity_control['rows'].append(dict(native_result=uc.reg_read(m.regs[0]),native_geometry=values,injection=capacity_control['mode']))
  capacity_control['return']=0
m.u.hook_add(m.un.UC_HOOK_CODE,capacity_boundary,begin=0x10395410,end=0x10395410)
m.u.hook_add(m.un.UC_HOOK_CODE,capacity_boundary,begin=0x11e08000,end=0x11e10000)
observer_address=symbols['pnnest_rel31_observer'];observation={'mode':None,'pending':{},'abi_calls':0,'returns':0,'injected':0}
def observer_words():return list(struct.unpack('<9I',m.u.mem_read(observer_address,36)))
def observe_lower(uc,pc,size,unused):
 wrappers={symbols['pnnest_rel31_first_lower']:(1,0x1039d64c),symbols['pnnest_rel31_next_lower']:(2,0x1039d798)}
 if pc in wrappers:
  kind,lower=wrappers[pc];args=[uc.reg_read(x)for x in m.regs]
  if kind==1:args.append(struct.unpack('<I',uc.mem_read(uc.reg_read(m.ar.UC_ARM_REG_SP),4))[0])
  observation['pending'][kind]=args[:5 if kind==1 else 1]
  if observation['mode']=='nested' and observer_words()[0] and not observation['injected']:
   observation['injected']+=1;uc.reg_write(m.ar.UC_ARM_REG_PC,symbols['probe_nested_first'])
  elif observation['mode']=='busy' and observer_words()[0] and not observation['injected']:
   words=observer_words();words[4]=1;uc.mem_write(observer_address,struct.pack('<9I',*words));observation['injected']+=1
  if observation['mode']=='missing' and observer_words()[0]:
   observation['injected']+=1;uc.reg_write(m.ar.UC_ARM_REG_PC,lower)
 elif pc in (0x1039d64c,0x1039d798):
  kind=1 if pc==0x1039d64c else 2;args=[uc.reg_read(x)for x in m.regs]
  # The original lower first routine also invokes lower next internally.
  # Validate only entries reached from our exact two wrapper calls.
  if kind not in observation['pending']:return
  if kind==1:args.append(struct.unpack('<I',uc.mem_read(uc.reg_read(m.ar.UC_ARM_REG_SP),4))[0])
  assert args[:5 if kind==1 else 1]==observation['pending'].pop(kind)
  observation['abi_calls']+=1
  if observation['mode']==('first-error'if kind==1 else'next-error') and observer_words()[0]:
   observation['injected']+=1;m.ret(6)
 else:
  words=observer_words()
  if words[0] and observation['mode']!='missing':
   assert words[8]==uc.reg_read(m.regs[0]),'wrapper changed actual lower return'
   observation['returns']+=1
   if observation['mode'] in ('duplicate','wrong-kind','stale'):
    if observation['mode']=='duplicate':words[5]+=1
    elif observation['mode']=='wrong-kind':words[6]=3
    else:words[1]-=1
    uc.mem_write(observer_address,struct.pack('<9I',*words));observation['injected']+=1
for pc in (symbols['pnnest_rel31_first_lower'],symbols['pnnest_rel31_next_lower'],0x1039d64c,0x1039d798,0x10396b50,0x10396d94):
 m.u.hook_add(m.un.UC_HOOK_CODE,observe_lower,begin=pc,end=pc)
read_pages=set();write_pages=set()
def memread(uc,access,addr,size,value,unused):read_pages.update(range(addr&~4095,(addr+size+4095)&~4095,4096))
def memwrite(uc,access,addr,size,value,unused):write_pages.update(range(addr&~4095,(addr+size+4095)&~4095,4096))
m.u.hook_add(m.un.UC_HOOK_MEM_READ,memread,begin=0x10000000,end=0x10bfffff)
m.u.hook_add(m.un.UC_HOOK_MEM_WRITE,memwrite,begin=0x10000000,end=0x10bfffff)
def observe(uc,pc,sz,unused):
 if pc in n.API.values():observed.append([hex(pc),*[uc.reg_read(x)for x in m.regs]])
m.u.hook_add(m.un.UC_HOOK_CODE,observe,begin=0x10394e78,end=0x10396e34)
try:
 m.mount();r['mkdir']=m.call(0x10396518,m.path('A:\\documents'),expected=0)
 for name in ['A:\\missing\\*','A:\\documents\\*']:
  m.u.mem_write(n.INFO,bytes(320));ret=m.call('find_first',n.INFO,m.path(name));r['first_'+name]=ret
  if ret==0:m.call('find_close',n.INFO,expected=0)
 m.create_stream('A:\\documents\\source.txt',11,[b'SOURCE KEEP'])
 r['precise_preflight_faults']=[]
 for operation in (1,7):
  for lower in (4,6,10,18,19,21,24,25,30,34,49,100,-1):
   fault.update(lower=lower,opens=0,mkdirs=0)
   q=bytearray(1324);struct.pack_into('<2I',q,0,operation,1);q[20:32]=b'fault-target'
   m.u.mem_write(qaddr,bytes(q));before=dict(b.counts)
   ret=m.call(symbols['probe_fault_request'],qaddr);ret=ret-2**32 if ret>=2**31 else ret
   receipt=struct.unpack('<ii4I',m.u.mem_read(qaddr+1300,24))
   assert ret==-6102 and not fault['opens'] and not fault['mkdirs'],(operation,lower,ret,receipt)
   assert all(b.counts[k]==before.get(k,0)for k in ('write','sync'))
   r['precise_preflight_faults'].append(dict(operation=operation,lower_failure=lower,status=ret,receipt=receipt,
      opens=0,mkdirs=0,backend_write_or_sync=False,fresh_local_context=True))
 fault['lower']=None
 r['capacity_precreation_controls']=[]
 for op in (1,7):
  for mode,expected in (('insufficient',-6107),('query-error',-6102)):
   capacity_control['mode']=mode;fault.update(opens=0,mkdirs=0);before=dict(b.counts);queries=capacity_control['queries']
   q=bytearray(1324);struct.pack_into('<5I',q,0,op,1,1024 if op==7 else 0,1 if op==7 else 0,1 if op==7 else 1024);q[20:28]=b'capacity'
   m.u.mem_write(qaddr,bytes(q));ret=m.call(symbols['probe_fault_request'],qaddr);ret=ret-2**32 if ret>=2**31 else ret
   assert ret==expected and not fault['opens'] and not fault['mkdirs'],(op,mode,ret)
   assert capacity_control['queries']==queries+1 and all(b.counts[k]==before.get(k,0)for k in ('write','sync'))
   r['capacity_precreation_controls'].append(dict(operation=op,case=mode,status=ret,native_queries=1,opens=0,mkdirs=0,backend_write_or_sync=False))
 capacity_control['mode']=None
 r['open_absent']=m.call('open',0,m.path('A:\\documents\\absent.txt'),0,0x100)
 assert r['open_absent']>=0x80000000
 r['context_bytes']=m.call(symbols['probe_size']);m.call(symbols['probe_bind'],expected=0)
 def req(op,name='',offset=0,data=b'',total=0,expect=0,file_count=None):
  global seq
  seq+=1;q=bytearray(1324);struct.pack_into('<5I',q,0,op,seq,offset,len(data)if file_count is None else file_count,total);encoded=name.encode('utf-8');q[20:20+len(encoded)]=encoded;q[276:276+len(data)]=data;m.u.mem_write(qaddr,bytes(q));v=m.call(symbols['probe_request'],qaddr);v=v-2**32 if v>=2**31 else v
  result=struct.unpack('<ii4I',m.u.mem_read(qaddr+1300,24));assert v==expect,(op,v,result);assert result[0]==v and result[-1]==0;r.setdefault('requests',[]).append(dict(op=op,seq=seq,return_=v,receipt=result));return result
 payload=bytes((i*31)%256 for i in range(2301));req(1,'published.txt',total=len(payload))
 for i in range(0,len(payload),1024):req(2,offset=i,data=payload[i:i+1024])
 for i in range(3):req(3)
 req(4)
 for i in range(2):req(3)
 req(3,expect=2)
 r['published']=m.read_file('A:\\documents\\published.txt',len(payload));assert r['published']==hashlib.sha256(payload).hexdigest()
 r['source_retained']=m.read_file('A:\\documents\\source.txt',11)
 req(1,'PUBLISHED.TXT',total=0,expect=-6104)
 req(1,'raced.txt',total=0);req(3);m.create_stream('A:\\documents\\RACED.TXT',4,[b'KEEP']);req(4,expect=-6104)
 assert m.read_file('A:\\documents\\RACED.TXT',4)==hashlib.sha256(b'KEEP').hexdigest()
 req(7,'章节 乙',total=2,offset=len(payload),file_count=1);req(8,'第二节');req(1,'第二节/嵌套 笔记.tns',total=len(payload))
 for i in range(0,len(payload),1024):req(2,offset=i,data=payload[i:i+1024])
 for i in range(3):req(3)
 req(4)
 for i in range(2):req(3)
 req(3,expect=2);req(9,expect=2)
 r['published_tree_file']=m.read_file('A:\\documents\\章节 乙\\第二节\\嵌套 笔记.tns',len(payload))
 assert r['published_tree_file']==hashlib.sha256(payload).hexdigest()
 req(7,'章节 乙',total=2,offset=len(payload),file_count=1,expect=-6104)
 req(7,'cancelled tree',total=1);req(9,expect=-6101);req(10,expect=3)
 m.call(0x10396518,m.path('A:\\documents\\nest'),expected=0)
 m.create_stream('A:\\documents\\nest\\input.txt',len(payload),[payload]);m.call(symbols['probe_source_bind'],expected=0)
 cursor=0
 for enumseq in range(1,8):
  q=bytearray(1324);struct.pack_into('<6I',q,0,1,enumseq,cursor,0,0,0);m.u.mem_write(qaddr,bytes(q));m.call(symbols['probe_source_request'],qaddr,expected=0)
  listed=bytes(m.u.mem_read(qaddr,1324));r['listed_path']=listed[24:280].split(b'\0')[0].decode();cursor=struct.unpack_from('<I',listed,284)[0]
  if r['listed_path'].lower()=='input.txt':break
 else:raise AssertionError('no fixture listed')
 assert struct.unpack_from('<I',listed,288)[0]==len(payload)
 for i in range(0,len(payload),1024):
  q=bytearray(1324);nbytes=min(1024,len(payload)-i);struct.pack_into('<6I',q,0,2,10+i//1024,0,i,nbytes,len(payload));q[24:33]=b'input.txt';m.u.mem_write(qaddr,bytes(q));m.call(symbols['probe_source_request'],qaddr,expected=0)
  actual=bytes(m.u.mem_read(qaddr,1324));assert actual[300:300+nbytes]==payload[i:i+nbytes]
 r['read_service_bytes_verified']=len(payload)
 r['source_scope_controls']=[]
 for index,(mode,cursor,expected) in enumerate(((None,30,1),('first-error',0,-6102),('next-error',1,-6102),('missing',0,-6102),('duplicate',0,-6102),('wrong-kind',0,-6102),('stale',0,-6102),('nested',0,-6102),('busy',0,-6102),('counter-wrap',0,-6102),('stale-scope',0,-6102))):
  q=bytearray(1324);struct.pack_into('<6I',q,0,1,100+index,cursor,0,0,0);m.u.mem_write(qaddr,bytes(q))
  observation.update(mode=mode,injected=0);before=dict(b.counts);saved_observer=bytes(m.u.mem_read(observer_address,36))
  if mode in ('counter-wrap','stale-scope'):
   words=observer_words();words[5 if mode=='counter-wrap'else 2]=0xffffffff
   m.u.mem_write(observer_address,struct.pack('<9I',*words));observation['injected']+=1
  ret=m.call(symbols['probe_source_fault_request'],qaddr);ret=ret-2**32 if ret>=2**31 else ret
  counts=struct.unpack('<3I',m.u.mem_read(symbols['probe_source_counts'],12));words=observer_words()
  assert ret==expected,(mode,ret,expected,counts,words)
  assert counts[0]==counts[1] and counts[2]==int(expected==-6102),(mode,counts)
  assert words[0]==0 and (mode=='busy' or words[4]==0) and (mode is None or observation['injected']>0)
  if mode=='nested':assert m.word(symbols['probe_nested_status'])==(-6102&0xffffffff)
  assert all(b.counts[k]==before.get(k,0)for k in ('write','sync'))
  r['source_scope_controls'].append(dict(case=mode or 'actual-end-of-directory',status=ret,opened=counts[0],closed=counts[1],faulted=counts[2],observer=words,injections=observation['injected'],backend_write_or_sync=False))
  # Restore only explicitly injected private test state between isolated fresh
  # source instances. The production API has no observer/reset operation.
  if mode in ('busy','counter-wrap','stale-scope'):m.u.mem_write(observer_address,saved_observer)
 observation['mode']=None
 assert observation['abi_calls']>0 and observation['returns']>0 and not observation['pending']
 r['observer_abi']=dict(first_all_five_arguments_preserved=True,next_argument_preserved=True,lower_return_unchanged=True,calls=observation['abi_calls'],scoped_returns=observation['returns'],all_top_level_calls_checked_SP_and_r4_r11=True,negative_controls_checked_SP_and_r4_r11=True)
 r['capacity_queries']=capacity_control['rows'];assert capacity_control['queries']==len(capacity_control['rows'])
 r['native']=m.finish();r['backend']=b.finish()
 r['native']['original_code_bytes_patched']=True
 r['native']['derived_patch_scope']='Only two exact guarded BL words in this fresh in-memory image; original raw file unchanged'
 r['raw_unchanged']=pin(raw)==r['raw'];assert r['raw_unchanged']
 r['original_read_pages']=[hex(p)for p in sorted(read_pages)];r['original_write_pages']=[hex(p)for p in sorted(write_pages)]
except BaseException as ex:
 r['error']=repr(ex);r['observed']=observed;(out/'RESULT.json').write_text(json.dumps(r,indent=2,default=str));raise
(out/'RESULT.json').write_text(json.dumps(r,indent=2,default=str)+'\n');print(json.dumps({'result':str(out/'RESULT.json'),'copied_bytes':2301,'read_verified_bytes':r['read_service_bytes_verified'],'source_deletion_allowed':False}))
