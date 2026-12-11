"""Reject process/audit failures even when a component wrote its success word."""
import sys
import struct
from pathlib import Path
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from verify_si3_resident_physical_service import completion_failures, media_completion


class Completion(unittest.TestCase):
    def record(self):
        r={name:True for name in ('native_workload_completed','NAND_input_unchanged',
            'source_files_unchanged_during_run','execution_inputs_unchanged',
            'NAND_audit_complete','NAND_delta_complete','page_profile_complete')}
        r.update(returncode=0,NAND_mutation_intents=3,NAND_mutation_completions=3,
            summary=dict(stop_reason='stop-pc',unsupported_accesses=0,
                fault_state=dict(address=0,data_status=0,instruction_status=0),
                exception_counts=[0]*8))
        return r

    def test_complete(self):
        self.assertEqual(completion_failures(self.record()),[])

    def test_missing_or_false_proof(self):
        for key in ('native_workload_completed','NAND_input_unchanged',
                    'source_files_unchanged_during_run','execution_inputs_unchanged',
                    'NAND_audit_complete','NAND_delta_complete','page_profile_complete'):
            for value in (False,None,1):
                with self.subTest(key=key,value=value):
                    r=self.record();r[key]=value;self.assertTrue(completion_failures(r))

    def test_failed_process_or_partial_media(self):
        for key,value in [('returncode',-9),('returncode',1),('NAND_mutation_completions',2)]:
            r=self.record();r[key]=value;self.assertTrue(completion_failures(r))

    def test_missing_negative_or_noninteger_counts(self):
        for value in (None,-1,False,3.0,'3'):
            with self.subTest(value=value):
                r=self.record();r['NAND_mutation_intents']=r['NAND_mutation_completions']=value
                self.assertTrue(completion_failures(r))

    def test_media_footer_and_delta_geometry(self):
        events=[dict(kind='audit-coverage',complete=True,overflow=False),
            dict(kind='summary',dirty_blocks=1,program_attempts=0,erase_attempts=0),
            dict(kind='delta-export-complete',dirty_blocks=1)]
        data=b'PNDELTA1'+struct.pack('<5I',2112,65536,6,1,5)+bytes(135168)
        self.assertTrue(all(media_completion(events,data)[k] for k in ('NAND_audit_complete','NAND_delta_complete')))
        self.assertFalse(media_completion(events+[dict(kind='audit-coverage',complete=False)],data)['NAND_audit_complete'])
        for mutation in (data[:-1],data+b'x',data[:16]+struct.pack('<I',5)+data[20:],
                         data[:24]+struct.pack('<I',1024)+data[28:]):
            self.assertFalse(media_completion(events,mutation)['NAND_delta_complete'])
        changed=[dict(x) for x in events];changed[1]['dirty_blocks']=2
        self.assertFalse(media_completion(changed,data)['NAND_delta_complete'])
        changed[1]['dirty_blocks']=True
        self.assertFalse(media_completion(changed,data)['NAND_delta_complete'])
        changed=[dict(x) for x in events];changed[1]['program_attempts']=-1
        self.assertFalse(media_completion(changed,data)['NAND_audit_complete'])
        duplicate=b'PNDELTA1'+struct.pack('<4I',2112,65536,6,2)+(struct.pack('<I',5)+bytes(135168))*2
        changed=[dict(x) for x in events];changed[1]['dirty_blocks']=changed[2]['dirty_blocks']=2
        self.assertFalse(media_completion(changed,duplicate)['NAND_delta_complete'])

    def test_fault_and_early_stop(self):
        for key,value in [('stop_reason','guest-time-limit'),('unsupported_accesses',1),
                          ('fault_state',dict(address=0,data_status=5,instruction_status=0)),
                          ('exception_counts',[0,0,0,0,1,0,0,0])]:
            r=self.record();r['summary'][key]=value;self.assertTrue(completion_failures(r))


if __name__=='__main__':unittest.main()
