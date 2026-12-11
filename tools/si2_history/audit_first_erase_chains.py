#!/usr/bin/env python3
"""Actual frame-pointer chain audit for each completed matrix first erase."""
from pathlib import Path
import argparse,gzip,hashlib,json,struct,sys
from history import ROOT,OLD,pin,exclusive
from run_selection import select_runs,version_of
sys.path.insert(0,str(OLD/'recovery/review-python-deps'))
from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM

ENTRIES=[0x104c12c8,0x104bf3a0,0x104bfea0,0x104b52f0,0x104b47cc,0x104b65f0,0x104b605c,0x104c1ac4,0x104bd8ac,0x104bc3c4,0x104bc354,0x104b2ce4,0x104b2e74,0x104b2910,0x104acde4,0x104accd0,0x104bb420,0x104c35e4]

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--series',choices=['synthetic','post-reinstall'],default='synthetic');ap.add_argument('--output',type=Path);ap.add_argument('--run');ap.add_argument('--version');args=ap.parse_args();real=args.series=='post-reinstall';prefix='real-'if real else 'matrix-'
 inputs=json.loads((ROOT/'INPUTS.json').read_text());m=Cs(CS_ARCH_ARM,CS_MODE_ARM);rows=[]
 if args.run:
  assert args.version and '/'not in args.run;selected,incomplete=[ROOT/'runs'/args.run],[]
 else:selected,incomplete=select_runs(prefix)
 for d in selected:
  receipt=json.loads((d/'result.json').read_text());assert receipt['complete']
  version=args.version if args.run else version_of(d.name,prefix);v=inputs['versions'][version];p=Path(v['raw']['path'])
  if not p.exists():p=Path(v['runtime_manifest']['path']).with_name('decoded-raw.bin')
  raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()==v['raw']['sha256']
  data=lambda a,n:raw[a-0x10000000:a-0x10000000+n]
  ev=[json.loads(l)for l in gzip.open(d/'nand.jsonl.gz','rt')];captures=[x for x in ev if x['kind']=='first-erase-context'];assert len(captures)==1
  c=captures[0];words={x['va']:x for x in c['stack_words']};fp=c['regs'][11];frames=[]
  for i,entry in enumerate(ENTRIES):
   a=words[fp-4];b=words[fp];prev,lr=a['value'],b['value'];assert prev>fp and fp%4==0 and a['pa']==fp-4 and b['pa']==fp
   call=list(m.disasm(data(lr-4,4),lr-4))[0];rec={'index':i,'fp':hex(fp),'saved_fp':hex(prev),'saved_lr':hex(lr),'entry':hex(entry),'call_instruction':call.mnemonic+' '+call.op_str,'direct_target_verified':False}
   if call.mnemonic=='bl':rec['direct_target_verified']=int(call.op_str[1:],16)==entry;assert rec['direct_target_verified']
   elif call.mnemonic=='blx':rec['indirect_limit']='Live target register/table not captured; no claim of direct target verification.'
   else:assert i==17 and call.mnemonic=='ldr'and call.op_str=='pc, [r3, #0x5c]';rec['task_dispatch']=True
   frames.append(rec);fp=prev
  assert words[fp-4]['value']==0
  live=0
  for group in('pc_words','lr_words'):
   for w in c[group]:assert struct.pack('<I',w['value'])==data(w['va'],4);live+=1
  thread=data(0x10bb33f4,8).split(b'\0')[0].decode();assert thread=='FXTCMP%x'
  rows.append({'version':version,'raw':pin(p),'run_receipt':pin(d/'result.json'),'trace':pin(d/'nand.jsonl.gz'),'first_erase':{'actual_store':hex(c['pc_raw']-4),'row':c['regs'][0],'block':c['regs'][0]//64,'FP':hex(c['regs'][11]),'SP':hex(c['regs'][13])},'frames':frames,'terminal_saved_fp':words[fp-4]['value'],'terminal_saved_pc':hex(words[fp]['value']),'direct_calls_verified':sum(x['direct_target_verified']for x in frames),'live_code_words_verified':live,'worker':{'entry':'0x104bb420','thread_name':thread,'frozen_create_literal':hex(struct.unpack('<I',data(0x104bb178,4))[0])},'attribution':'This first erase follows the actual FlashFX background compaction worker/VBF/FML/NTM frame chain. Explicit format entries are absent from this first chain.','limits':['Not all erases are attributed by this single captured chain.','No causality from prior read failure, no original-document content inference, no physical-incident reconstruction.']})
 exclusive(args.output or ROOT/('REAL-FIRST-ERASE-CHAINS.json'if real else 'FIRST-ERASE-CHAINS.json'),{'schema':'si2-matrix-first-erase-frame-audit/1','runs':rows,'incomplete_attempts':incomplete,'method':'Live r11 then[FP-4]/[FP], actual saved LR instruction checked against exact frozen version; no scan for code-looking words.','script':pin(Path(__file__))})
 print(json.dumps([{'version':x['version'],'block':x['first_erase']['block'],'direct_calls':x['direct_calls_verified']}for x in rows],indent=2))

if __name__=='__main__':main()
