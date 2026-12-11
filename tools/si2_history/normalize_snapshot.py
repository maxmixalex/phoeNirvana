#!/usr/bin/env python3
"""Remove only redundant host NAND overlays after proving effective byte identity.

This is a PN0106/x86_64 model format tool, not a physical image repair tool.
The supplied old base plus every serialized overlay must equal the supplied flat
base byte for byte. CPU, RAM, controller and peripheral state are preserved.
"""
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from history import pin,exclusive

HEADER=1064
STATE=4232
FLAGS=49

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('snapshot','old-base','flat-base','output','receipt'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();assert not a.output.exists() and not a.receipt.exists()
 sources=[pin(x)for x in (a.snapshot,a.old_base,a.flat_base)]
 effective=hashlib.sha256();page_hashes=hashlib.sha256();tail=hashlib.sha256();tail_bytes=0;dirty=[]
 with gzip.open(a.snapshot,'rb')as f,a.old_base.open('rb')as base,a.flat_base.open('rb')as flat,a.output.open('xb')as out,gzip.GzipFile(filename='',fileobj=out,mode='wb',mtime=0)as g:
  header=bytearray(f.read(HEADER));assert struct.unpack_from('<II',header)==(0xcafebee0,0x504e0106)
  state=bytearray(f.read(STATE));assert len(state)==STATE
  page=struct.unpack_from('<H',state,2)[0];shift=state[4];pages=struct.unpack_from('<I',state,8)[0]
  assert(page,shift,pages)==(2112,6,65536)
  blocks=pages>>shift;blockbytes=page<<shift;flags=state[FLAGS:FLAGS+2048]
  assert set(flags)<={0,1}and not any(flags[blocks:]);assert sources[1]['bytes']==sources[2]['bytes']==page*pages
  extension=f.read(16);magic,version,remainder,reserved=struct.unpack('<4I',extension)
  assert(magic,version,reserved)==(0x31434e50,1,0)and remainder<=5
  old_path=bytes(header[520:1032]).split(b'\0',1)[0].decode()
  path=str(a.flat_base.resolve()).encode();assert len(path)<512;header[520:1032]=path+b'\0'*(512-len(path))
  state[FLAGS:FLAGS+2048]=b'\0'*2048;g.write(header);g.write(state);g.write(extension)
  for block in range(blocks):
   baseblock=base.read(blockbytes);flatblock=flat.read(blockbytes);assert len(baseblock)==len(flatblock)==blockbytes
   actual=f.read(blockbytes)if flags[block]else baseblock
   assert len(actual)==blockbytes and actual==flatblock,('effective NAND differs',block)
   if flags[block]:dirty.append(block)
   effective.update(actual)
   for off in range(0,blockbytes,page):page_hashes.update(hashlib.sha256(actual[off:off+page]).digest())
  assert not base.read(1)and not flat.read(1)
  for b in iter(lambda:f.read(1<<20),b''):tail.update(b);tail_bytes+=len(b);g.write(b)
 assert effective.hexdigest()==sources[2]['sha256']
 verify_tail=hashlib.sha256();verify_count=0
 with gzip.open(a.output,'rb')as f:
  h=f.read(HEADER);s=f.read(STATE);e=f.read(16)
  assert h==header and s==state and e==extension
  for b in iter(lambda:f.read(1<<20),b''):verify_tail.update(b);verify_count+=len(b)
 assert(verify_count,verify_tail.hexdigest())==(tail_bytes,tail.hexdigest())
 assert sources==[pin(x)for x in(a.snapshot,a.old_base,a.flat_base)]
 result={'schema':'si2-redundant-overlay-normalization/1','semantics_preserving':True,'counterfactual':False,'sources':sources,'output':pin(a.output),'geometry':{'page_bytes':page,'pages':pages,'block_bytes':blockbytes},'all_65536_pages_byte_equal':True,'effective_NAND_sha256':effective.hexdigest(),'concatenated_page_sha256_digest':page_hashes.hexdigest(),'removed_redundant_overlay_blocks':dirty,'removed_overlay_bytes':len(dirty)*blockbytes,'host_dirty_flags_cleared':len(dirty),'NAND_controller_extension_hex_unchanged':extension.hex(),'known_address_cycle_remainder':remainder,'all_post_NAND_CPU_RAM_peripheral_bytes_unchanged':{'bytes':tail_bytes,'sha256':tail.hexdigest()},'only_prefix_changes':['path_flash host pathname field520..1032','nand_block_modified host flags at state49..2097'],'old_snapshot_host_path':old_path,'tool':pin(Path(__file__))}
 exclusive(a.receipt,result)
 print(json.dumps({k:result[k]for k in('output','effective_NAND_sha256','removed_overlay_bytes','known_address_cycle_remainder','all_post_NAND_CPU_RAM_peripheral_bytes_unchanged')},indent=2))

if __name__=='__main__':main()
