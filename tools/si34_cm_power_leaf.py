#!/usr/bin/env python3
"""Derive the CM SRAM leaf from exact stock bytes with one modern TTBR literal.

The original deep entry is +0x14 and branches to ROM after ON. A capsule uses
only a verified native-saved modern SRAM window; it is not an arbitrary entry.
Outputs without LEAF.json are diagnostic partials, never an accepted component.
"""
import argparse,hashlib,json,os,struct
from pathlib import Path
from si34_usb_cable_profile import pin
STOCK='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
BASE=0x100b6db4;END=0x100b71a0;FIXUP=0x100b7198-BASE

def require(condition,message):
 if not condition:raise ValueError(message)

def read_exact(path,expected=None):
 before=pin(path)
 require(expected is None or before==expected,'initial input identity differs')
 raw=Path(path).read_bytes()
 require(len(raw)==before['bytes'] and hashlib.sha256(raw).hexdigest()==before['sha256'],
         'input bytes changed during read')
 require(pin(path)==before,'input identity changed during read')
 return before,raw

def bytes_pin(path,data):
 return dict(path=str(path.resolve()),bytes=len(data),sha256=hashlib.sha256(data).hexdigest())

def same_inode(path,owner):
 try:current=path.lstat()
 except FileNotFoundError:return False
 return (owner.st_dev,owner.st_ino)==(current.st_dev,current.st_ino)

def write_exclusive(path,data):
 with path.open('xb')as file:
  owner=os.fstat(file.fileno());file.write(data);file.flush();os.fsync(file.fileno())
 return owner

def unchanged(stock,before,artifacts):
 require(pin(stock)==before,'source changed before or during publication')
 for path,expected in artifacts:read_exact(path,expected)

def create(stock,output):
 stock=Path(stock);output=Path(output)
 before,raw=read_exact(stock)
 require(before['sha256']==STOCK,'original stock identity differs')
 code=bytearray(raw[BASE-0x10000000:END-0x10000000])
 require(len(code)==1004,'original leaf length differs')
 require(struct.unpack_from('<I',code,FIXUP)[0]==0x10afc000,'original TTBR literal differs')
 original=hashlib.sha256(code).hexdigest();struct.pack_into('<I',code,FIXUP,0xa4004000)
 lines=['/* Exact stock CM power leaves; one validated modern TTBR fixup. */','static const unsigned char pn_cm_power_leaf[1004] = {']
 for start in range(0,len(code),16):lines.append('    '+','.join('0x%02x'%x for x in code[start:start+16])+',')
 lines.append('};');include_bytes=('\n'.join(lines)+'\n').encode()
 require(pin(stock)==before,'source changed before output creation')
 output.mkdir(parents=True,exist_ok=False)
 binary=output/'cm-modern-power-leaf.bin';include=output/'pn_cm_power_leaf.inc'
 binary_pin=bytes_pin(binary,code);include_pin=bytes_pin(include,include_bytes)
 write_exclusive(binary,code);write_exclusive(include,include_bytes)
 artifacts=[(binary,binary_pin),(include,include_pin)]
 unchanged(stock,before,artifacts)
 record=dict(schema='si34-CM-modern-SRAM-leaf/1',source=before,original_range=[BASE,END],original_sha256=original,
  fixup=dict(offset=FIXUP,original=0x10afc000,modern_common_TTBR=0xa4004000),binary=binary_pin,
  runtime_window=[0xa4001000,0xa40019f4],entry=0xa4001014,
  requires_native_saved_window_and_masked_IRQ_FIQ=True,other_SRAM_leaves_not_exposed=True,
  whole_CM_power_backend_complete=False,guest_executed=False)
 metadata_bytes=(json.dumps(record,indent=2)+'\n').encode()
 temporary=output/'LEAF.json.tmp';published=output/'LEAF.json'
 owner=write_exclusive(temporary,metadata_bytes)
 temporary_pin=bytes_pin(temporary,metadata_bytes);published_pin=bytes_pin(published,metadata_bytes)
 try:
  unchanged(stock,before,artifacts)
  require(same_inode(temporary,owner),'temporary metadata inode changed')
  read_exact(temporary,temporary_pin)
  # Atomic no-replace publication. Record the owned inode BEFORE this call:
  # an interrupt after the link must still be able to revoke our publication.
  os.link(temporary,published,follow_symlinks=False)
  require(same_inode(published,owner),'published metadata inode changed')
  unchanged(stock,before,artifacts);read_exact(published,published_pin)
  require(same_inode(temporary,owner),'temporary metadata inode changed')
  temporary.unlink()
  unchanged(stock,before,artifacts);read_exact(published,published_pin)
  require(same_inode(published,owner),'published metadata inode changed')
 except BaseException:
  # Never remove a foreign publication. Binary/include/temp partials remain
  # diagnostics only; consumers require successfully published LEAF.json.
  if same_inode(published,owner):published.unlink()
  raise
 return record

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--stock',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
 a=p.parse_args();j=create(a.stock,a.output)
 print(json.dumps(dict(bytes=j['binary']['bytes'],sha256=j['binary']['sha256'],entry=hex(j['entry']))))
if __name__=='__main__':main()
