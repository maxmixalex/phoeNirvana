"""Small synthetic host protocol fixtures; no emulator or guest return injection."""
import copy
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import si34_native_sem as original
import si34_stdio_sem_ledger as ledger
import si34_tnoc_native_copier_sem as copier
from test_si34_native_sem import fixture, event, obj


def without_information():
    value=fixture();value['events']=[r for r in value['events']if r['operation']!='information']
    return value


class FileIOSemControls(unittest.TestCase):
    def streamed(self,record,directory):
        rows=record['events']
        for i,row in enumerate(rows):row['index']=i
        stream=ledger.Ledger(directory)
        try:
            for row in rows:stream.append(row)
        finally:receipt=stream.close()
        return {**record,'schema':ledger.SCHEMA,'events':[],
                'limits':dict(ledger.LIMITS),'ledger':receipt}

    def test_explicit_four_operation_scope_and_old_default_rejection(self):
        with tempfile.TemporaryDirectory()as d:
            record=self.streamed(without_information(),d)
            value=copier.validate_file_io(record,d)
            self.assertEqual(value['coverage'],'file_io');self.assertEqual(value['events'],5)
            self.assertEqual(value['required_operations'],['create','obtain','release','delete'])
            self.assertFalse(value['information_required']);self.assertFalse(value['information_executed'])
            self.assertFalse(value['complete_primitive_coverage']);self.assertTrue(value['complete_stream'])
            with self.assertRaisesRegex(ValueError,'complete original primitive coverage'):ledger.validate(record,d)

    def test_old_five_primitive_default_still_accepts_all_five(self):
        value=fixture();self.assertEqual(original.validate(value)['events'],6)
        with tempfile.TemporaryDirectory()as d:
            record=self.streamed(value,d)
            self.assertEqual(ledger.validate(record,d)['events'],6)
            explicit=copier.validate_file_io(record,d)
            self.assertTrue(explicit['information_executed'])
            self.assertFalse(explicit['complete_primitive_coverage'])

    def test_missing_each_required_operation_rejected_after_valid_stream_scan(self):
        for missing in copier.FILE_IO_OPERATIONS:
            record=without_information();rows=record['events']
            if missing=='create':rows=rows[:1]
            elif missing=='obtain':
                zero=obj(count=0);one=obj();free=obj(magic=0)
                create=event(original.CREATE,[],[zero],free,zero);create['args'][2]=0
                rows=[rows[0],create,event(original.RELEASE,[zero],[one],zero,one),rows[-1]]
            elif missing=='release':
                zero=obj(count=0);free=obj(count=0,magic=0)
                rows=rows[:3]+[event(original.DELETE,[zero],[],zero,free)]
            else:rows=rows[:-1]
            record['events']=rows;record['final_registry']=copy.deepcopy(rows[-1]['registry_after'])
            with self.subTest(missing=missing),tempfile.TemporaryDirectory()as d:
                record=self.streamed(record,d)
                self.assertNotIn(missing,ledger.scan(d,record['ledger'])['operations'])
                with self.assertRaisesRegex(ValueError,'required original file-I/O'):
                    copier.validate_file_io(record,d)

    def test_registry_continuity_ring_and_object_transition_all_rejected(self):
        for corruption in ('continuity','ring','count','return'):
            record=without_information();row=record['events'][2]
            if corruption=='continuity':row['registry_before']=[]
            elif corruption=='ring':
                bad=bytearray.fromhex(row['registry_before'][0]['bytes_hex'])
                struct.pack_into('<I',bad,4,0x30020020)
                row['registry_before'][0]['bytes_hex']=bad.hex()
            elif corruption=='count':row['object_after']=obj(count=7)
            else:row['return']=1
            with self.subTest(corruption=corruption),tempfile.TemporaryDirectory()as d:
                record=self.streamed(record,d)
                with self.assertRaises(ValueError):copier.validate_file_io(record,d)

    def test_record_final_registry_mismatch_rejected(self):
        with tempfile.TemporaryDirectory()as d:
            record=self.streamed(without_information(),d);record['final_registry']=[obj()]
            with self.assertRaisesRegex(ValueError,'final exact SEM registry'):copier.validate_file_io(record,d)

    def test_pending_error_limits_and_stub_claims_rejected(self):
        changes=({'pending':{'entry':original.OBTAIN}},{'error':'STOP'},{'initialized':False},
          {'events':[{}]},{'limits':{**ledger.LIMITS,'events':ledger.MAX_EVENTS+1}},
          {'success_return_stubs':1},{'success_return_stubs':False},{'objects_copied_from_snapshot':True})
        with tempfile.TemporaryDirectory()as d:
            record=self.streamed(without_information(),d)
            for change in changes:
                with self.subTest(change=change),self.assertRaises(ValueError):
                    copier.validate_file_io({**record,**change},d)

    def test_closed_receipt_or_incomplete_stream_rejected(self):
        with tempfile.TemporaryDirectory()as d:
            record=self.streamed(without_information(),d)
            for change in ({'closed':False},{'events':True},{'events':4},{'decoded_bytes':1}):
                with self.subTest(change=change),self.assertRaises(ValueError):
                    copier.validate_file_io({**record,'ledger':{**record['ledger'],**change}},d)
            path=Path(d)/ledger.NAME;path.write_bytes(path.read_bytes()[:-4])
            claimed={**record,'ledger':{**record['ledger'],**ledger.pin(path)}}
            with self.assertRaises((ValueError,EOFError,OSError)):copier.validate_file_io(claimed,d)

    def test_final_keeps_original_live_registry_and_pending_guard(self):
        observer=object.__new__(copier.NativeFileIOSem);observer.frame={};observer.live={}
        observer.registry=lambda:[]
        with self.assertRaisesRegex(ValueError,'final original SEM identity'):observer.final()
        observer.frame=None;observer.live={1:'wrong'}
        with self.assertRaisesRegex(ValueError,'final original SEM identity'):observer.final()
        with tempfile.TemporaryDirectory()as d:
            observer.record=self.streamed(without_information(),d);observer.live={}
            observer.ledger=SimpleNamespace(path=Path(d)/ledger.NAME)
            closed=[];observer.close_ledger=lambda:closed.append(True)
            self.assertEqual(observer.final()['coverage'],'file_io');self.assertEqual(closed,[True])

    def test_imports_no_emulator(self):self.assertNotIn('unicorn',sys.modules)


if __name__=='__main__':unittest.main(verbosity=2)
