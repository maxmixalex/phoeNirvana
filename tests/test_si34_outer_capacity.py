import pathlib,struct,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from si34_outer_capacity import decode,qualify
from verify_si3_resident_physical import validate_instruction_budget,validate_inventory_wall
class OuterCapacityTests(unittest.TestCase):
    def test_archived_inventory_budget_is_explicit_bounded_and_readonly_only(self):
        self.assertEqual(validate_instruction_budget('inventory',False,12000000000,True),12000000000)
        self.assertEqual(validate_inventory_wall('inventory',480,True),480)
        for stage,large,n,archived in [('inventory',False,12000000001,True),
                ('inventory',True,1,True),('inventory',False,8000000001,False),
                ('write',False,1,True),('cycle',False,1,True),('ntm',False,1,True),
                ('inventory',False,True,True),('inventory',False,0,True)]:
            with self.subTest(stage=stage,large=large,n=n),self.assertRaises(ValueError):
                validate_instruction_budget(stage,large,n,archived)
        for stage,seconds,archived in [('inventory',481,True),('inventory',361,False),
                ('write',480,True),('inventory',119,True),('inventory',120.0,True)]:
            with self.subTest(stage=stage,seconds=seconds),self.assertRaises(ValueError):
                validate_inventory_wall(stage,seconds,archived)
        self.assertEqual(validate_inventory_wall('write',120),360)
        self.assertEqual(validate_inventory_wall('inventory',360),360)
    def test_explicit_large_budget_cannot_expand_other_stages_or_default(self):
        self.assertEqual(validate_instruction_budget('inventory',False,6000000000),6000000000)
        self.assertEqual(validate_instruction_budget('inventory',True,8000000000),8000000000)
        for stage,large,n in [('inventory',False,6000000001),('inventory',True,8000000001),
                              ('write',True,1),('cycle',True,600000000),('ntm',True,1),('inventory',True,0)]:
            with self.subTest(stage=stage,large=large,n=n),self.assertRaises(ValueError):validate_instruction_budget(stage,large,n)
    def record(self,**changes):
        d=dict(magic=0x3343504e,status=0,spc=1,bps=2048,available=30000,total=59000,reserve=26,finished=1)
        d.update(changes);return struct.pack('<8I',*d.values())
    def test_reported_available_and_reserved_semantics(self):
        r=decode(self.record()*2,59008)
        self.assertEqual(r['before_inventory']['reported_available_bytes'],61440000)
        self.assertEqual(r['before_inventory']['reported_unavailable_bytes'],59392000)
        self.assertFalse(r['physical_erase_block_allocation_measured'])
        self.assertFalse(r['user_file_payload_sum_used_as_free_space'])
    def test_failure_unknown_geometry_overflow_and_changed_counts(self):
        for kw in (dict(magic=0),dict(status=0xffffffff),dict(finished=0),dict(reserve=0),
                   dict(spc=3),dict(bps=8192),dict(total=59009),dict(available=59001),dict(total=0)):
            with self.subTest(kw=kw),self.assertRaises(ValueError):decode(self.record(**kw)*2,59008)
        with self.assertRaises(ValueError):decode(self.record()+self.record(available=29999),59008)
        with self.assertRaises(ValueError):decode(self.record(),59008)
        with self.assertRaises(ValueError):decode(self.record()*2,8192)
    def test_query_requires_native_entries_and_readonly_audit(self):
        report=dict(summary=dict(pc_watches=[dict(pc=0x10395410,hits=2),dict(pc=0x10395614,hits=2)],
            stop_reason='stop-pc',unsupported_accesses=0,fault_state=dict(address=0,data_status=0,instruction_status=0)),
            returncode=0,inventory=dict(native_complete=True,exact_matches_baseline=False),native_geometry=dict(bounded=True),
            source_files_unchanged_during_run=True,NAND_input_unchanged=True,NAND_audit_complete=True,NAND_mutation_intents=0)
        obs=decode(self.record()*2,59008)
        self.assertTrue(qualify(obs,report)['readonly_original_ARM_query_verified'])
        self.assertFalse(qualify(obs,report)['complete_file_manifest_matches_expected'])
        report['NAND_mutation_intents']=1
        self.assertFalse(qualify(obs,report)['readonly_original_ARM_query_verified'])
        report['NAND_mutation_intents']=0;report['summary']['pc_watches'][0]['hits']=1
        self.assertFalse(qualify(obs,report)['readonly_original_ARM_query_verified'])
if __name__=='__main__':unittest.main()
