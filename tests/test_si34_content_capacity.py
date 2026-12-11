"""Actual completed inventory arithmetic and malformed receipt controls; no ARM."""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from report_si34_content_capacity import content,accounting
W=ROOT.parent

class ActualContent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=json.loads((W/'recovery/standard-r6-inner-capacity-r1/rel-stage/native/RESULT.json').read_text())
        cls.report=json.loads((W/'recovery/standard-r6-inner-capacity-r1/REPORT.json').read_text())
        cls.profile=json.loads((W/'recovery/lean-standard-r1/PROFILE.json').read_text())

    def test_actual_complete_breakdown(self):
        r=content(self.native,self.report,self.profile)
        self.assertEqual((r['directory_count_including_root'],r['file_count'],r['file_payload_bytes']),(15,9,8359600))
        self.assertEqual({k:v['bytes']for k,v in r['groups'].items()},
            dict(resource_E_I=5827138,legacy_log=2097152,copied_en_samples=434805,settings=505,zero_length_files=0))
        self.assertEqual(len(r['groups']['zero_length_files']['files']),3)

    def test_incomplete_reads_and_content_mismatch_rejected(self):
        for key,value in [('EOF',False),('close',1),('read_bytes',0),('sha256','0'*64)]:
            with self.subTest(key=key):
                n=copy.deepcopy(self.native);n['inventory']['files'][0][key]=value
                with self.assertRaises(ValueError):content(n,self.report,self.profile)
        n=copy.deepcopy(self.native);n['inventory']['files'].pop()
        with self.assertRaises(ValueError):content(n,self.report,self.profile)
        n=copy.deepcopy(self.native);n['inventory']['directories'][0]['clean_end']=False
        with self.assertRaises(ValueError):content(n,self.report,self.profile)

    def test_capacity_not_inferred_from_file_sum(self):
        r=accounting(self.native,8359600)
        self.assertEqual(r['native_query']['REL_reported_available_bytes'],8232960)
        self.assertEqual(r['arithmetic_only']['total_minus_file_payload_bytes'],8417616)
        self.assertIsNone(r['native_query']['filesystem_metadata_bytes'])
        self.assertFalse(r['physical_NAND_measurement'])

    def test_unknown_words_retained_not_capacity_stability_gate(self):
        n=copy.deepcopy(self.native);n['native_capacity']['after_inventory']['lower_unclassified_words']=[1,2]
        self.assertEqual(accounting(n,8359600)['native_query']['after_inventory']['lower_unclassified_words'],[1,2])
        n['native_capacity']['after_inventory']['reported_available_clusters']-=1
        with self.assertRaises(ValueError):accounting(n,8359600)

if __name__=='__main__':unittest.main()
