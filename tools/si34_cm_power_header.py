#!/usr/bin/env python3
"""Create an independent CM fastboot-header candidate from an exact runtime.

This preserves native modern record construction, CPU context, resume callback,
CRC and MMIO publication. It adapts only the platform word from CXII FTDDR to
the CM PMU clock format. A full CM power backend is still required; this output
is a component candidate and is not an install/whole-resume qualification.
"""
import argparse,hashlib,json,os,struct
from pathlib import Path
from si34_usb_cable_profile import pin
CM24='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
NATIVE_HEADER_SHA='4e16fbab0d77a5beeadae9bcbe0cd6ef55c464655918db37294bc9fbd183cddc'
PATCHES=((0x101071a8,0xe5910028,0xe5910000,'Read the CM clock load word at PMU+0'),
 (0x101071c4,0xe002e620,0xe1a0e000,'Preserve the complete CM clock word'),
 (0x10107200,0x90120000,0x900b0000,'Select CM PMU, never alias the CXII DDR window'))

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

def unchanged(manifest,manifest_pin,source,source_pin):
 require(pin(manifest)==manifest_pin,'input manifest changed before publication')
 require(pin(source)==source_pin,'input runtime changed before publication')

def create(manifest,out):
 manifest_pin,manifest_bytes=read_exact(manifest)
 m=json.loads(manifest_bytes);row=m['model_image']
 assert m['stock_raw']['sha256']==CM24 and m['all_resident_physical_pages_within_32MiB']and m['cpu_instances']==1
 assert m['schema']=='si3-native-resident-runtime/1'and m['physical_backend']
 source=Path(row['path']);before,source_bytes=read_exact(source,row);data=bytearray(source_bytes)
 for a,old,new,why in PATCHES:
  assert struct.unpack_from('<I',data,a-0x10000000)[0]==old,f'original word mismatch at {a:x}'
 require(hashlib.sha256(data[0x107188:0x107218]).hexdigest()==NATIVE_HEADER_SHA,
         'complete native header function differs')
 for a,old,new,why in PATCHES:struct.pack_into('<I',data,a-0x10000000,new)
 unchanged(manifest,manifest_pin,source,before)
 out.mkdir(parents=True,exist_ok=False)
 image=out/'runtime.cm-header-component.bin'
 with image.open('xb')as file:file.write(data)
 r=dict(schema='si34-CM-modern-fastboot-header-component/1',input_manifest=manifest_pin,input_runtime=before,
  model_image=pin(image),patches=[dict(address=a,before=f'{old:08x}',after=f'{new:08x}',reason=why)for a,old,new,why in PATCHES],
  preserves=['native region record constructors','native checksum100FEA98','modern callback101072E4','modern context save/restore','native 90030000 publication'],
  input_static_closure_claim=m['complete_static_closure'],no_CXII_MMIO_alias=True,CM_power_backend_complete=False,ordinary_Launcher_candidate=False,
  guest_executed=False,physical_execution=False,source_unchanged=True)
 require(r['model_image']['bytes']==len(data) and r['model_image']['sha256']==hashlib.sha256(data).hexdigest(),
         'new component bytes changed')
 # A partial image/temp record is diagnostic only. Publish success metadata
 # exclusively, only after the original manifest and image are rechecked.
 temporary=out/'HEADER.json.tmp';published=out/'HEADER.json'
 with temporary.open('x')as file:file.write(json.dumps(r,indent=2)+'\n')
 owner=temporary.stat()
 try:
  unchanged(manifest,manifest_pin,source,before)
  require(pin(image)==r['model_image'],'new component changed before publication')
  os.link(temporary,published)
  unchanged(manifest,manifest_pin,source,before)
  require(pin(image)==r['model_image'],'new component changed during publication')
  temporary.unlink()
 except BaseException:
  # Remove only this invocation's published inode, never an unrelated file.
  try:current=published.lstat()
  except FileNotFoundError:current=None
  if current is not None and (owner.st_dev,owner.st_ino)==(current.st_dev,current.st_ino):published.unlink()
  raise
 return r

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime-manifest',type=Path,required=True)
 p.add_argument('--output',type=Path,required=True);a=p.parse_args();r=create(a.runtime_manifest,a.output)
 print(json.dumps(dict(output=r['model_image'],patches=len(PATCHES),complete_CM_power_backend=False)))
if __name__=='__main__':main()
