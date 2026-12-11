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
import verify_si2_stock31_container as n
parser=argparse.ArgumentParser(description=__doc__)
for name in ('raw','stock-service-elf','compiler','output'):parser.add_argument('--'+name,type=Path,required=True)
args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
raw=args.raw.resolve(strict=True);compiler=args.compiler.resolve(strict=True)
assert pin(raw)['sha256']==n.RAW_SHA
history=out/'history';d=history/'cm21-work/review/nand-physical-model-r1';d.mkdir(parents=True)
(d/'cm31-snapshot107-main.bin').symlink_to(raw)
legacy=S/'legacy/CM24/source/boot/compressed'
sources=[S/'tests/model/nest_stock31_native.c',S/'src/nest/pn_nest_stock31.c',S/'src/nest/pn_nest_rel31.c',S/'src/nest/pn_nest_path.c',legacy/'vendor/7zip/Sha256.c',legacy/'memory.c']
linker=S/'tests/model/nest_stock31_native.ld';component=out/'component.elf'
command=[str(compiler),'-std=c11','-mcpu=arm926ej-s','-marm','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector','-fstack-usage','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror','-nostdlib','-DZ7_SFX','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',*[f'-Wl,-u,{name}'for name in ('probe_request','probe_size','probe_source_bind','probe_source_request')],'-Wl,-T,'+str(linker),'-I'+str(S/'src/nest'),'-I'+str(S/'src/virtual_disk'),'-I'+str(legacy),'-I'+str(legacy/'freestanding'),*map(str,sources),'-o',str(component)]
built=subprocess.run(command,capture_output=True,text=True,timeout=60);(out/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
b=OuterBackend(out/'fresh.sqlite',create=True);m=ServiceMachine(history,args.stock_service_elf.resolve(strict=True),b,out,format_new=True)
e=ELFFile(io.BytesIO(component.read_bytes()));symbols={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
for s in e.iter_segments():
 if s['p_type']=='PT_LOAD':m.u.mem_write(s['p_vaddr'],s.data()+bytes(s['p_memsz']-s['p_filesz']))
r={'schema':'phoe-nest-stock31-component/1','model_only':True,'hardware':False,'source_deletion_allowed':False,'lower_barrier_qualified':False,'raw':pin(raw),'component':pin(component),'source_files':[pin(p)for p in sources+[linker,Path(__file__),S/'src/nest/pn_nest_stock31.h',S/'src/nest/pn_nest_stock31_protocol.h',S/'src/nest/pn_nest_rel31.h',S/'src/nest/pn_nest.h']],'command':command};seq=0;qaddr=0x1100b000
observed=[]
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
 r['open_absent']=m.call('open',0,m.path('A:\\documents\\absent.txt'),0,0x100)
 assert r['open_absent']>=0x80000000
 r['context_bytes']=m.call(symbols['probe_size']);m.call(symbols['probe_bind'],expected=0)
 def req(op,name='',offset=0,data=b'',total=0,expect=0):
  global seq
  seq+=1;q=bytearray(1324);struct.pack_into('<5I',q,0,op,seq,offset,len(data),total);encoded=name.encode('utf-8');q[20:20+len(encoded)]=encoded;q[276:276+len(data)]=data;m.u.mem_write(qaddr,bytes(q));v=m.call(symbols['probe_request'],qaddr);v=v-2**32 if v>=2**31 else v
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
 req(7,'章节 乙',total=2);req(8,'第二节');req(1,'第二节/嵌套 笔记.tns',total=len(payload))
 for i in range(0,len(payload),1024):req(2,offset=i,data=payload[i:i+1024])
 for i in range(3):req(3)
 req(4)
 for i in range(2):req(3)
 req(3,expect=2);req(9,expect=2)
 r['published_tree_file']=m.read_file('A:\\documents\\章节 乙\\第二节\\嵌套 笔记.tns',len(payload))
 assert r['published_tree_file']==hashlib.sha256(payload).hexdigest()
 req(7,'章节 乙',total=2,expect=-6104)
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
 r['native']=m.finish();r['backend']=b.finish()
 r['original_read_pages']=[hex(p)for p in sorted(read_pages)];r['original_write_pages']=[hex(p)for p in sorted(write_pages)]
except BaseException as ex:
 r['error']=repr(ex);r['observed']=observed;(out/'RESULT.json').write_text(json.dumps(r,indent=2,default=str));raise
(out/'RESULT.json').write_text(json.dumps(r,indent=2,default=str)+'\n');print(json.dumps({'result':str(out/'RESULT.json'),'copied_bytes':2301,'read_verified_bytes':r['read_service_bytes_verified'],'source_deletion_allowed':False}))
