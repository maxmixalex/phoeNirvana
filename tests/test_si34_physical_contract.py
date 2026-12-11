"""Reject incomplete/off-owner physical evidence before admitting a resume."""
import copy
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from run_si34_physical_system import physical_media_proof,validate_backend
from build_si3_runtime import PHYSICAL_DEVICE_REGIONS

class PhysicalContract(unittest.TestCase):
    def setUp(self):
        self.ttbr=0x1153c000
        self.trace=[{'kind':'si34-initial-physical-media','exact_input_bytes':True},
            {'kind':'si34-physical-mutation-owner','allowed':True,'ttbr':self.ttbr,
             'pc_raw':0x103898ec,'cpsr':0xd3}]
        self.audit=[{'kind':'mutation-intent','pc_raw':0x103898ec,'write_enabled':True,
            'seq':1,'raw_offset':7745*2112,'bytes':2112,'row':7745,'column':0,'operation':'program'},
            {'kind':'mutation-committed','seq':2,'pc_raw':0x103898ec,'row':7745,'column':0},
            {'kind':'audit-coverage','complete':True,'overflow':False},
            {'kind':'summary','program_attempts':1,'erase_attempts':0,'dirty_blocks':1},
            {'kind':'delta-export-complete','dirty_blocks':1}]
    def result(self):return physical_media_proof(self.audit,self.trace,self.ttbr)
    def test_complete_owned_mutation(self):self.assertTrue(self.result()['passed'])
    def test_snapshot_overlay_cannot_change_seed(self):
        self.trace[0]['exact_input_bytes']=False;self.assertFalse(self.result()['passed'])
    def test_write_outside_gateway(self):
        for key,value in [('allowed',False),('ttbr',0x10afc000),('cpsr',0x13),('pc_raw',0x10000000)]:
            with self.subTest(key=key):
                old=self.trace[1][key];self.trace[1][key]=value
                self.assertFalse(self.result()['passed']);self.trace[1][key]=old
    def test_missing_or_extra_owner(self):
        self.trace.pop();self.assertFalse(self.result()['passed'])
    def test_missing_committed_write(self):
        self.audit.pop(1);self.assertFalse(self.result()['passed'])
    def test_prefix_intent_rejected_even_if_bytes_unchanged(self):
        self.audit[0]['raw_offset']=0;self.assertFalse(self.result()['passed'])
    def test_mismatched_completion(self):
        self.audit[1]['seq']=3;self.assertFalse(self.result()['passed'])
    def test_incomplete_audit_or_media_export(self):
        for index,key,value in [(2,'complete',False),(3,'program_attempts',0),(4,'dirty_blocks',2)]:
            with self.subTest(key=key):
                old=self.audit[index][key];self.audit[index][key]=value
                self.assertFalse(self.result()['passed']);self.audit[index][key]=old
    def test_host_transport_and_wrong_device_set_rejected(self):
        pin={'bytes':100,'sha256':'a'*64}
        build=dict(schema='si3-one-cpu-resident-model/1',physical_backend=True,cpu_instances=1,
            host_storage_transport_compiled=False,host_file_implementation=False,
            host_heap_implementation=False,host_lock_implementation=False,binary=pin,
            mutation_owner_guard={'initial_media_byte_comparison':'b'*64})
        runtime=dict(schema='si3-native-resident-runtime/1',physical_backend=True,cpu_instances=1,
            physical_admission_version=2,
            no_physical_storage_backend=False,all_resident_physical_pages_within_32MiB=True,
            outer_sectors=59008,sector_bytes=2048,container_format=3,
            service_symbols={'pnr_physical31_stats':0x110c3930},
            device_regions=[dict(va=a,pa=a,bytes=n,permissions='rw',kind='device')
                for a,n in PHYSICAL_DEVICE_REGIONS])
        validate_backend(build,runtime,pin)
        bad=copy.deepcopy(build);bad['host_storage_transport_compiled']=True
        with self.assertRaises(ValueError):validate_backend(bad,runtime,pin)
        bad=copy.deepcopy(runtime);bad['device_regions'].append(
            dict(va=0x90000000,pa=0x90000000,bytes=4096,permissions='rw',kind='device'))
        with self.assertRaises(ValueError):validate_backend(build,bad,pin)

if __name__=='__main__':unittest.main()
