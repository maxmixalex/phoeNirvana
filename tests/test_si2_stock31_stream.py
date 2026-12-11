from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from si2_stock31_stream import stream_request,TransferFailure
class Memory:
 def __init__(self,regions=None):self.data=bytearray(bytes(range(256))*64);self.regions=regions or[(0x11000000,0x11003fff,7)]
 def mem_regions(self):return self.regions
 def mem_read(self,a,n):return self.data[a-0x11000000:a-0x11000000+n]
 def mem_write(self,a,b):self.data[a-0x11000000:a-0x11000000+len(b)]=b
class Backend:
 sectors=100
 def __init__(self,fail=None):self.calls=[];self.fail=fail;self.fault=False
 def read(self,lba,n):
  if self.fault:raise IOError('sticky failure')
  self.calls.append(('read',lba,n));return b'R'*(n*2048)
 def write(self,lba,b):
  if self.fault:raise IOError('sticky failure')
  if len(self.calls)==self.fail:self.fault=True;raise IOError('injected failure')
  self.calls.append(('write',lba,len(b)//2048))
class Tests(unittest.TestCase):
 def test_six_sector_native_request_streams_four_plus_two(self):
  for op in['read','write']:
   b=Backend();events=[];n=stream_request(Memory(),b,op,3,6,0x11000000,lambda *x:events.append(x))
   self.assertEqual(n,6);self.assertEqual(b.calls,[(op,3,4),(op,7,2)]);self.assertTrue(all(len(x[3])<=8192 for x in events))
 def test_entire_range_and_mapping_validated_before_IO(self):
  cases=[(Memory(),99,2,0x11000000),(Memory([(0x11000000,0x11001fff,7)]),0,6,0x11000000),(Memory([(0x11000000,0x11003fff,0)]),0,6,0x11000000),(Memory(),0,6,0x113ff000)]
  for m,lba,n,buf in cases:
   b=Backend()
   with self.assertRaises(TransferFailure)as e:stream_request(m,b,'write',lba,n,buf,lambda*x:None)
   self.assertEqual(e.exception.completed_sectors,0);self.assertEqual(b.calls,[])
 def test_second_chunk_failure_preserves_prefix_without_retry_or_success(self):
  b=Backend(fail=1);events=[]
  with self.assertRaises(TransferFailure)as e:stream_request(Memory(),b,'write',3,6,0x11000000,lambda*x:events.append(x))
  self.assertEqual(e.exception.completed_sectors,4);self.assertEqual(b.calls,[('write',3,4)]);self.assertEqual(len(events),1)
  with self.assertRaises(TransferFailure):stream_request(Memory(),b,'write',3,6,0x11000000,lambda*x:None)
  self.assertEqual(b.calls,[('write',3,4)])
 def test_audit_failure_reports_successfully_returned_backend_prefix(self):
  b=Backend()
  def fail_record(*args):raise IOError('audit sink failure')
  with self.assertRaises(TransferFailure)as e:stream_request(Memory(),b,'write',3,6,0x11000000,fail_record)
  self.assertEqual(e.exception.completed_sectors,4);self.assertEqual(b.calls,[('write',3,4)])
if __name__=='__main__':unittest.main()
