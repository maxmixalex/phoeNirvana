"""Synthetic gzip/layout and real small host files; no model or historical media."""
import copy
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import host_paired_snapshot as subject


def cpu_record():
    cpu=bytearray(208)
    struct.pack_into('<16I',cpu,0,*range(16))
    struct.pack_into('<I',cpu,64,0x13);cpu[70]=1
    struct.pack_into('<II',cpu,72,5,0x10000)
    summary=dict(registers=list(range(16)),pc=15,cpsr=0x20000013,control=5,ttbr=0x10000,
                 fault_state=dict(address=0,data_status=0,instruction_status=0),interrupt_state=dict(cpu_events=0))
    return cpu,summary


def nand_record():
    nand=bytearray(4232);nand[0:2]=bytes((0xec,0xa1))
    struct.pack_into('<H',nand,2,2112);nand[4]=6;struct.pack_into('<I',nand,8,65536)
    nand[48]=1;nand[49+2]=1
    return nand


def write_snapshot(path, *, memory_bytes=subject.MEMORY_BYTES, mutate=None):
    cpu,summary=cpu_record()
    header=bytearray(struct.pack('<II',0xcafebee0,0x504e0106)+b'/old/boot1'.ljust(512,b'\0')+
                     b'/old/nand'.ljust(512,b'\0')+subject.IDENTITY_TAG)
    nand=nand_record();extension=bytearray(struct.pack('<4I',0x31434e50,1,3,0))
    if mutate: mutate(header,nand,extension,cpu)
    with path.open('wb') as raw, gzip.GzipFile(fileobj=raw,mode='wb',mtime=0) as zipped:
        for data in (header,nand,extension,b'X'*subject.BLOCK_BYTES,cpu,struct.pack('<I',subject.RAM_BYTES)):
            zipped.write(data)
        while memory_bytes:
            n=min(memory_bytes,65536);zipped.write(bytes(n));memory_bytes-=n
        zipped.write(b'opaque-peripherals')
    return summary


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name)
    def tearDown(self): self.tmp.cleanup()
    def inspect(self,path,summary,**kw):
        return subject.inspect(path,summary,dict(boot1='/old/boot1',NAND='/old/nand'),
                               lambda i:b'X'*subject.BLOCK_BYTES,**kw)
    def test_full_memory_overlay_and_exact_eof(self):
        p=self.base/'snapshot';s=write_snapshot(p);r=self.inspect(p,s)
        self.assertEqual(r['complete_memory_record_bytes'],65*1024*1024)
        self.assertEqual(r['dirty_indices'],[2]);self.assertEqual(r['CPU']['cpsr'],s['cpsr'])
        self.assertEqual(r['tail_bytes'],len(b'opaque-peripherals'))
        self.assertFalse(r['tail_semantics_decoded']);self.assertLess(p.stat().st_size,100000)
    def test_short_memory_is_not_accepted_as_tail(self):
        p=self.base/'short';s=write_snapshot(p,memory_bytes=subject.RAM_BYTES+0x80000)
        with self.assertRaisesRegex(ValueError,'short PN0106'): self.inspect(p,s)
    def test_parent_tail_length_is_required_on_final(self):
        p=self.base/'snapshot';s=write_snapshot(p)
        with self.assertRaisesRegex(ValueError,'tail length'): self.inspect(p,s,expected_tail=999)
    def test_overlay_byte_mismatch_rejected(self):
        p=self.base/'snapshot';s=write_snapshot(p)
        with self.assertRaisesRegex(ValueError,'overlay differs'):
            subject.inspect(p,s,dict(boot1='/old/boot1',NAND='/old/nand'),lambda i:b'Y'*subject.BLOCK_BYTES)
    def test_actual_extension_three_not_historical_reader_five(self):
        p=self.base/'snapshot';s=write_snapshot(p,mutate=lambda h,n,e,c:struct.pack_into('<I',e,8,4))
        with self.assertRaisesRegex(ValueError,'extension'): self.inspect(p,s)
    def test_register_and_flag_mutations(self):
        cpu,s=cpu_record();subject.cpu_fields(cpu,s)
        for offset,value in ((0,17),(68,2),(70,0),(64,0xff),(84,1)):
            with self.subTest(offset=offset):
                bad=bytearray(cpu);bad[offset]=value
                with self.assertRaises(ValueError):subject.cpu_fields(bad,s)
    def test_controller_resume_bounds(self):
        good=nand_record();subject.controller(good)
        for off,fmt,value in ((0,'B',0x20),(2100,'I',65536),(2104,'I',2113),(4224,'i',-1),(4224,'i',2113)):
            with self.subTest(off=off,value=value):
                bad=bytearray(good);struct.pack_into('<'+fmt,bad,off,value)
                with self.assertRaises(ValueError):subject.controller(bad)
        bad=bytearray(good);struct.pack_into('<I',bad,2104,2112);struct.pack_into('<2i',bad,4224,1,0x80)
        with self.assertRaises(ValueError):subject.controller(bad)
    def test_gzip_single_member_crc_and_no_padding(self):
        valid=gzip.compress(b'content')
        for raw in (valid[:-1],valid+b'\0',valid+gzip.compress(b'more'),valid[:-8]+b'\0'*8):
            with self.subTest(raw=raw),self.assertRaises((ValueError,subject.zlib.error)):
                stream=subject.StrictGzip(io.BytesIO(raw))
                while stream.read(3):pass
        s=subject.StrictGzip(io.BytesIO(valid));self.assertEqual(s.read(100),b'content');self.assertTrue(s.eof)
    def test_expansion_cap(self):
        s=subject.StrictGzip(io.BytesIO(gzip.compress(b'x'*1000)),limit=999)
        with self.assertRaisesRegex(ValueError,'expansion'):s.read(1000)
    def test_serialized_paths_exact(self):
        p=self.base/'snapshot';s=write_snapshot(p)
        with self.assertRaisesRegex(ValueError,'path binding'):
            subject.inspect(p,s,dict(boot1='/new/boot1',NAND='/old/nand'),lambda i:b'X'*subject.BLOCK_BYTES)


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name)
        self.request=dict(expanded_inputs=dict(frames_us=[2000000],keys=[],touch=[]))
        self.summary=dict(guest_elapsed_ns=5000000000,instructions=100,timed_key_events=[],timed_touch_events=[])
        self.trace=[dict(kind='observed-frame',index=0,requested_ns=2000000000,applied_ns=2000000001,step=40)]
        self.rec=dict(schema='phoeNirvana-continuous-observation-v1',checkpoint=False,requested_ns=2000000000,
            applied_ns=2000000001,instructions=40,unsupported_accesses=0,halted_exception=-1,
            machine_resets=0,scheduler_resets=0,guest_elapsed_ns=2000000001,
            fault_state=dict(address=0,data_status=0,instruction_status=0))
        for name in ('final.ppm','frame-000.ppm'):
            (self.base/name).write_bytes(subject.FRAME_HEADER+bytes(320*240*3))
    def tearDown(self):self.tmp.cleanup()
    def validate(self):
        (self.base/'trace.jsonl').write_text(''.join(json.dumps(x)+'\n' for x in self.trace))
        (self.base/'frame-000.json').write_text(json.dumps(self.rec))
        return subject.validate_outputs(self.base,self.summary,self.request)
    def test_valid_frames_and_no_unrequested_input(self):self.assertTrue(self.validate()['EOF_verified'])
    def test_frame_after_final_even_when_json_and_trace_agree(self):
        self.trace[0]['applied_ns']=self.rec['applied_ns']=self.rec['guest_elapsed_ns']=6000000000
        with self.assertRaises(ValueError):self.validate()
    def test_frame_instruction_after_final(self):
        self.trace[0]['step']=self.rec['instructions']=101
        with self.assertRaises(ValueError):self.validate()
    def test_frame_fault_or_time_disagreement(self):
        for key in ('address','data_status','instruction_status'):
            with self.subTest(key=key):
                self.rec['fault_state'][key]=1
                with self.assertRaises(ValueError):self.validate()
                self.rec['fault_state'][key]=0
        self.rec['guest_elapsed_ns']+=1
        with self.assertRaises(ValueError):self.validate()
    def test_frame_exact_rgb_and_eof(self):
        p=self.base/'final.ppm';p.write_bytes(p.read_bytes()+b'\0')
        with self.assertRaises(ValueError):self.validate()
    def test_missing_or_extra_frames(self):
        self.trace=[]
        with self.assertRaises(ValueError):self.validate()
    def test_nonempty_key_is_actually_delivered(self):
        planned=dict(keys=[[1000000,7,9,1]],touch=[])
        row=dict(requested_ns=1000000000,row=7,col=9,pressed=True)
        s=dict(self.summary,timed_key_events=[dict(row,applied=True)])
        event=dict(row,kind='guest-time-key-event',applied_ns=1000000001,step=3)
        subject.delivered_inputs(s,[event],planned)
        for change in ({'applied_ns':6000000000},{'step':101},{'pressed':False}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                subject.delivered_inputs(s,[dict(event,**change)],planned)
        s['timed_key_events'][0]['applied']=False
        with self.assertRaises(ValueError):subject.delivered_inputs(s,[event],planned)
    def test_float32_touch_printing_zero_and_one(self):
        planned=dict(keys=[],touch=[[1000000,0,1,1,0]])
        row=dict(requested_ns=1000000000,x=0,y=1,contact=True,down=False)
        s=dict(self.summary,timed_touch_events=[dict(row,applied=True)])
        event=dict(row,kind='guest-time-touch-event',applied_ns=1000000000,step=1)
        subject.delivered_inputs(s,[event],planned)
    def test_trace_must_finish_newline(self):
        (self.base/'trace.jsonl').write_text('{}')
        with self.assertRaisesRegex(ValueError,'complete record'):subject.outputs.read_audit(self.base/'trace.jsonl')

if __name__=='__main__':unittest.main()
