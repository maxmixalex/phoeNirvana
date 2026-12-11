#!/usr/bin/env python3
"""Frozen-r2 read-only comparison. No guest or media output; R1 stays frozen."""
from pathlib import Path
import argparse,json,sys,struct,gzip,collections,hashlib
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--workspace',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);args=ap.parse_args();B=args.workspace.resolve();sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram,Memory,pin,check
from report_si34_standard_boot_storage import STATS
seg=B/'runs/integrated-standard-r5/installed-standard-boot-r2/segment';r=json.loads((seg/'RESULT.json').read_text());s=r['summary'];check(pin(seg/'RESULT.json')['sha256']=='670c7636fdbc7845075ba4fe077ef1998938de5c5ddaa92e458c4aea72049389','r2 result');check(pin(seg/'final.snp')['sha256']=='4ddd7fd679f9aaf7f01c6e4ddd87a472a81f25ce732cb9e230769ba55aacd6e9','r2 snapshot');ram,layout=read_ram(seg/'final.snp',s);m=Memory(ram,s['ttbr']);raw=(B/'recovery/inputs/stock31/stock31-component/inputs/cm31-snapshot107-main.bin').read_bytes();cs=Cs(CS_ARCH_ARM,CS_MODE_ARM)
build=B/'builds/integrated-standard-r5/resident/BUILD.json';sy=json.loads(build.read_text())['symbols']
def words(a,n):return list(struct.unpack('<'+'I'*n,m.read(a,4*n)))
def dis(a,n):return [dict(pc=hex(i.address),instruction=i.mnemonic+' '+i.op_str,bytes=i.bytes.hex())for i in cs.disasm(m.read(a,n),a)]
def original(a,n):v=m.read(a,n);return dict(address=hex(a),bytes=n,original_equal=v==raw[a-0x10000000:a-0x10000000+n],sha256=hashlib.sha256(v).hexdigest())
service=dict(zip(STATS,words(sy['pnr_stats'],20)));physical=dict(zip(('state','failure_stage','fim','fml','vbf','capacity_bytes','sectors','syncs','format_denials'),words(sy['pnr_physical31_stats'],9)))
config=words(sy['pnr_configuration'],14);request=dict(zip(('magic','version','op','epoch','lba','count','payload','sequence','status','completed'),words(config[12],10)));request['status']=struct.unpack('<i',m.read(config[12]+32,4))[0]
a=sy['pnr_format3'];tw=words(a,18);tx=dict(state=tw[8],busy=tw[9],generation=tw[10],slot=tw[11],last_lba=tw[12],last_count=tw[13],last_crc=tw[14],last_txid=tw[16]+(tw[17]<<32));tail=words(a+2548,4)
frames=[];fp=s['registers'][11]
for _ in range(40):
 if not s['registers'][13]<=fp<0x11100000:break
 prev,lr=words(fp-4,2)
 if not 0x10000000<lr<0x12000000:break
 call=dis(lr-4,4);frames.append(dict(fp=hex(fp),saved_fp=hex(prev),return_pc=hex(lr),call=call,original=original(lr-4,4) if lr<0x11000000 else None))
 if prev<=fp:break
 fp=prev
counts=collections.Counter();first=None;last=None;summary=None
with gzip.open(seg/'nand.jsonl.gz','rt')as f:
 for line in f:
  x=json.loads(line);counts[x['kind']]+=1
  if x['kind']=='mutation-committed':first=first or x;last=x
  elif x['kind']=='summary':summary=x
old=json.loads((B/'standard-boot-static-r1/REPORT.json').read_text())
elf_path=B/'builds/integrated-standard-r5/resident/resident31.elf';runtime_path=B/'builds/integrated-standard-r5/runtime/runtime.json'
with elf_path.open('rb')as ef:
 e=ELFFile(ef);t=e.get_section_by_name('.text');text=bytearray(t.data());va=int(t['sh_addr']);functions={v.name:(int(v['st_value']),int(v['st_size']))for v in e.get_section_by_name('.symtab').iter_symbols()if v['st_info']['type']=='STT_FUNC'}
for patch in json.loads(runtime_path.read_text())['configuration_patches']:
 off=patch['address']-va;check(text[off:off+4]==bytes.fromhex(patch['before']),'ELF patch before');text[off:off+4]=bytes.fromhex(patch['after'])
check(b''.join(m.read(va+i,min(4096,len(text)-i))for i in range(0,len(text),4096))==text,'resident code differs')
for f in frames:
 check(f['original'] is None or f['original']['original_equal'],'original callsite differs')
optimized=[];sp=0x110ff6c0
for name,size,want in [('pnr_physical31_flush_file',24,0x11e0541c),('pnst_rel31_flush_commit',24,0x11e03bf4),('sync_file',0x830,0x11e02854),('replay.part.0',32,0x11e03614),('pnst_write',80,0x11e0235c),('pnr3_write',40,0x11e00d48)]:
 ret=words(sp+size-4,1)[0];check(ret==want,'optimized stack return differs '+name);entry,n=functions[name];optimized.append(dict(function=name,sp=hex(sp),stack_bytes=size,return_pc=hex(ret),call=dis(ret-4,4),prologue=dis(entry,min(80,n))));sp+=size
check(words(0x110fff48,8)==[3533,1,1,4355,1,0x3f55d17f,3533,0],'inflight record differs')
out={'schema':'si34-standard-r5-storage-r2-comparison/1','inputs':{p.name:pin(p)for p in (seg/'RESULT.json',seg/'final.snp',seg/'nand.jsonl.gz',build,Path(__file__))},'original_raw':pin(B/'recovery/inputs/stock31/stock31-component/inputs/cm31-snapshot107-main.bin'),'runtime':pin(runtime_path),'ELF':pin(elf_path),'R1_report':pin(B/'standard-boot-static-r1/REPORT.json'),'snapshot_reader':pin(Path(__file__).resolve().parent/'si34_launcher_handoff/read_stock_vfs.py'),'R1_reader_constants':pin(Path(__file__).resolve().parent/'report_si34_standard_boot_storage.py'),'resident_text_after_recorded_pointer_binding_equal':True,'guest_executed':False,'snapshot_layout':layout,'PC':{'decimal':s['registers'][15],'hex':hex(s['registers'][15]),'LR':hex(s['registers'][14]),'FP':hex(s['registers'][11]),'SP':hex(s['registers'][13]),'code':dis(s['registers'][15]-40,84),'original':original(s['registers'][15]-40,84)},'service':service,'physical':physical,'request':request,'transaction':tx,'format3_tail':tail,'change_since_r1':{k:service[k]-old['service'][k]for k in ('calls','reads','writes','syncs','lower_calls','allocation_calls','allocation_failures','diagnostics')},'transaction_advance':tx['last_txid']-old['transaction']['last_txid'],'original_fp_chain':frames,'optimized_stack':optimized,'phase':{'pending_txid':3533,'stage':'final logical-data sync inside replay; not yet remembered or acknowledged','proof':'replay return 11e02854 follows final io->sync, pnst_write return11e03614 follows replay','already_returned_in_control_flow':['payload sync','descriptor sync'],'journal_bytes_independently_extracted':False},'upper_stack_words':[(hex(a),hex(words(a,1)[0]))for a in range(0x110fff00,0x11100000,4)],'nand':{'counts':dict(counts),'summary':summary,'first_commit':first,'last_commit':last},'limits':['No new guest, RAM file, NAND copy or model change.','Current request is incomplete and endpoint is not Home.','Original FP chain and six optimized frames are checked; unrelated stale stack pointers are not promoted into call frames.','No outer PNSC/REL format observed; this does not exclude first initialization of the inner6.4 LOGFS, which the independent resource diagnosis observes.']}
p=args.output;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(dict(report=pin(p),completed_requests=service['calls'],pending_request=request['sequence'],pending_txid=3533,Home_qualified=False)))
