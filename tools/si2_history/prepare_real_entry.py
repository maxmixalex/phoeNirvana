#!/usr/bin/env python3
"""Declared post-reinstall-media substitution at a proven idle OS-entry state.

Preserve CPU/RAM/peripherals and actual known NAND command remainder. Remove
all synthetic host overlays, then bind a literal task-owned read-only copy of
the user's pinned post-reinstall backup. This is NOT a pre-incident snapshot.
"""
import gzip,hashlib,json,shutil,struct
from pathlib import Path
from history import ROOT,SI1,pin,exclusive

REAL_SHA='0c0f70748af6d8f92c73033093231601301f46a1fed5588e71c070315de5787c'
REAL=SI1/'nand_evidence/inputs/cm31-nand-2026-12-06T12-05-37-061Z.raw'

def settings(p):
 with p.open('rb')as f:b=f.read(4096)
 off=0x844;ext=off+20;product,revision=struct.unpack_from('<HH',b,off)
 signature,features,keypad=struct.unpack_from('<III',b,ext);clocks,sdram=struct.unpack_from('<II',b,ext+36)
 assert signature==0x4c9e5f91
 return {'product':product,'revision':revision,'combined_model_product':(product<<4)|revision,'features':features,'keypad':keypad,'lcd':list(struct.unpack_from('<4H',b,ext+12)),'partition_offsets':list(struct.unpack_from('<4I',b,ext+20)),'clocks':clocks,'sdram_config':sdram,'sdram_bytes':4194304<<((sdram&7)+((sdram>>3)&7))}

def main():
 original=pin(REAL);assert original['sha256']==REAL_SHA and original['bytes']==138412032
 outdir=ROOT/'inputs';copy=outdir/'post-reinstall-private.raw';assert not copy.exists()
 assert shutil.disk_usage(outdir).free>400*1024*1024,'Require headroom before independent132MiB copy'
 with REAL.open('rb')as f,copy.open('xb')as g:shutil.copyfileobj(f,g,1<<20)
 copy.chmod(0o444);cp=pin(copy);assert all(cp[k]==original[k]for k in('bytes','sha256'))and pin(REAL)==original
 exclusive(ROOT/'REAL-COPY.json',{'schema':'si2-post-reinstall-readonly-copy/1','original':original,'copy':cp,'original_unchanged':True,'copy_mode':'0444','role':'post-reinstall3.1 storage; not pre-incident original state'})
 source=ROOT/'runs/common-entry-r3/pre-entry-known-PN0106.snp';known=json.loads((ROOT/'KNOWN-ENTRY.json').read_text());assert pin(source)==known['converted_snapshot'];assert known['address_cycle_state']['remaining']==0 and known['address_cycle_state']['known']
 synthetic=ROOT/'inputs/effective-common.raw';sp=pin(synthetic);assert sp['sha256']==known['effective_initial_NAND_sha256']
 outputs=[outdir/'post-reinstall-entry-PN0106.snp',outdir/'post-reinstall-entry-PN0105-known0.snp']
 tail=hashlib.sha256();tailbytes=0;removed=[];dirty_hash=hashlib.sha256()
 with gzip.open(source,'rb')as f,synthetic.open('rb')as base,outputs[0].open('xb')as o6,outputs[1].open('xb')as o5,gzip.GzipFile(filename='',fileobj=o6,mode='wb',mtime=0)as g6,gzip.GzipFile(filename='',fileobj=o5,mode='wb',mtime=0)as g5:
  header=bytearray(f.read(1064));assert struct.unpack_from('<II',header)==(0xcafebee0,0x504e0106)
  state=bytearray(f.read(4232));before_state=bytes(state);assert(struct.unpack_from('<H',state,2)[0],state[4],struct.unpack_from('<I',state,8)[0])==(2112,6,65536)
  flags=state[49:2097];assert set(flags)<={0,1}and not any(flags[1024:])and sum(flags)==621
  extension=f.read(16);assert extension==struct.pack('<4I',0x31434e50,1,0,0)
  assert struct.unpack_from('<II',state,2100)==(0,0)and struct.unpack_from('<i',state,4228)[0]==0xff
  path=str(copy).encode();assert len(path)<512;header[520:1032]=path+b'\0'*(512-len(path));state[49:2097]=b'\0'*2048
  g6.write(header);g6.write(state);g6.write(extension);struct.pack_into('<I',header,4,0x504e0105);g5.write(header);g5.write(state)
  for block in range(1024):
   b=base.read(64*2112);assert len(b)==64*2112
   if flags[block]:
    old=f.read(len(b));assert old==b;dirty_hash.update(old);removed.append(block)
  assert not base.read(1)
  for b in iter(lambda:f.read(1<<20),b''):tail.update(b);tailbytes+=len(b);g6.write(b);g5.write(b)
 for i,p in enumerate(outputs):
  h=hashlib.sha256();n=0
  with gzip.open(p,'rb')as f:
   header=f.read(1064);st=f.read(4232);assert st==state and not any(st[49:2097]);assert struct.unpack_from('<I',header,4)[0]==(0x504e0106 if i==0 else 0x504e0105)
   if i==0:assert f.read(16)==extension
   for b in iter(lambda:f.read(1<<20),b''):h.update(b);n+=len(b)
  assert(n,h.hexdigest())==(tailbytes,tail.hexdigest())
 pages=hashlib.sha256();n=0;raw_hash=hashlib.sha256()
 with copy.open('rb')as f:
  for b in iter(lambda:f.read(2112),b''):assert len(b)==2112;pages.update(hashlib.sha256(b).digest());raw_hash.update(b);n+=1
 assert n==65536 and raw_hash.hexdigest()==REAL_SHA and pin(REAL)==original and pin(copy)==cp and pin(source)==known['converted_snapshot'] and pin(synthetic)==sp
 synsettings=settings(synthetic);realsettings=settings(copy)
 differences={k:[synsettings[k],realsettings[k]]for k in synsettings if synsettings[k]!=realsettings[k]}
 report={'schema':'si2-post-reinstall-media-entry-counterfactual/1','scope':'Controlled OS-entry media substitution. Same already-loaded CM24 CPU/RAM/peripherals, then per-version static-code intervention. Not historical launcher/cold-boot replay, not pre-incident NAND reconstruction.','source_known_entry':pin(source),'known_entry_proof':pin(ROOT/'KNOWN-ENTRY.json'),'real_copy_receipt':pin(ROOT/'REAL-COPY.json'),'outputs':[pin(p)for p in outputs],'initial_effective_NAND':{'sha256':REAL_SHA,'bytes':138412032,'pages':n,'all_pages_exact_literal_backup_bytes':True,'concatenated_page_sha256_digest':pages.hexdigest(),'no_serialized_dirty_overlays':True},'removed_synthetic_overlay_blocks':removed,'removed_overlay_bytes':len(removed)*64*2112,'removed_overlay_payload_sha256':dirty_hash.hexdigest(),'all_CPU_RAM_peripheral_suffix_bytes_unchanged':{'bytes':tailbytes,'sha256':tail.hexdigest()},'NAND_controller_state_except_host_dirty_flags_unchanged':True,'NAND_controller_state_before_sha256':hashlib.sha256(before_state).hexdigest(),'NAND_controller_state_after_sha256':hashlib.sha256(state).hexdigest(),'NAND_extension_unchanged_hex':extension.hex(),'known_address_remainder':0,'legacy_PN0105_use':'Only the same frozen historical binary with genuinely observed known-zero remainder, established by KNOWN-ENTRY; no general hidden-state recovery claim. Parent canonical model should use PN0106 output.','manufacturing_settings':{'synthetic':synsettings,'post_reinstall':realsettings,'differences':differences},'assumptions':['CPU/RAM and hardware identity reflect the common synthetic launcher handoff; this experiment substitutes storage only at OS entry.','NAND last actual command isRESET; row0/column0 and pendingaddress0. The unused NAND buffer and all other controller bytes are preserved, not guessed or zeroed.','Manufacturing revision differs0 vs16; the model combinedproduct, RAMsize, partition offsets, feature bits, keypad and LCD fields agree. No physical hardware-equivalence assertion.','Old OS3.1 media may lack the CM resource backing files; comparisons must distinguish missing content from an incomplete mount or low-level read failure.','Each run uses a separate process MAP_PRIVATE copy-on-write mapping over the task-owned readonly copied backup; no changes can save back to it.'],'original_and_all_source_inputs_unchanged':True,'tool':pin(Path(__file__))}
 exclusive(ROOT/'REAL-ENTRY.json',report)
 print(json.dumps({'outputs':report['outputs'],'initial_NAND_sha256':REAL_SHA,'settings_differences':differences,'removed_overlays':len(removed)},indent=2))

if __name__=='__main__':main()
