"""Actual resource inputs, host oracle/construction checks only; no ARM."""
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from lean import resource_profiles as profiles
from lean import runtime_oracles as oracle

W=Path(__file__).resolve().parents[2]
SOURCE=W/'recovery/lean-inputs/resource.pnrs.tns'
CODE=W/'recovery/inputs/history-entry/history/inputs/CM24.raw'
REFERENCE=W/'recovery/lean-inputs/library/files/reference/phoe-si2-logical-block-evidence/verify_logical_resources.py'

@unittest.skipUnless(SOURCE.is_file()and CODE.is_file(),'exact acquired resources/code required')
class OracleControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.directory=Path(cls.temp.name)/'profile'
        cls.record=profiles.build(SOURCE,cls.directory,'Standard',sample_policy='experimental-empty-copy-list',copy_code_source=CODE)
        cls.manifest=cls.directory/'PROFILE.json'
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def test_default_and_all_three_profiles_keep_original_oracles(self):
        base=oracle.load(SOURCE)[1]
        for name in('Full','Standard','Compact'):
            path=W/'recovery'/('lean-'+name.lower()+'-r1')/'PROFILE.json'
            if not path.is_file():self.fail('actual default profile unavailable: '+name)
            record,data,proof=oracle.load(SOURCE,path)
            self.assertEqual(record['profile'],name);self.assertEqual(data,base)
            self.assertEqual(proof['changed_oracle_members'],[])
            for member,body in data.items():self.assertEqual((len(body),hashlib.sha256(body).hexdigest()),profiles.RUNTIME_MEMBERS[member])

    def test_exact_experimental_H_and_all_retained_J_embed_I(self):
        record,data,proof=oracle.load(SOURCE,self.manifest,experimental_empty_copy_list=True)
        self.assertEqual(record['contract_sha256'],oracle.EXPERIMENTAL_CONTRACT)
        self.assertEqual(hashlib.sha256(data['samples.zip']).hexdigest(),oracle.SAMPLE_ZIP_SHA)
        with zipfile.ZipFile(io.BytesIO(data['samples.zip']))as z:self.assertEqual(z.read('copysamples'),b'\n')
        original=oracle.load(SOURCE)[1]
        for name in('resources.zip','embedresources.zip'):self.assertEqual(data[name],original[name])
        self.assertEqual((self.directory/'phoe-embed.zip').read_bytes(),original['embedresources.zip'])
        self.assertEqual(proof['changed_oracle_members'],['samples.zip']);oracle.check_proof(proof)
        self.assertFalse(proof['original_copy_parser_executed']);self.assertFalse(proof['GUI_qualified'])

    def test_explicit_option_required_and_cannot_apply_to_original_profiles(self):
        with self.assertRaises(ValueError):oracle.load(SOURCE,self.manifest)
        with self.assertRaises(ValueError):oracle.load(SOURCE,experimental_empty_copy_list=True)
        with self.assertRaises(ValueError):oracle.load(SOURCE,self.manifest,experimental_empty_copy_list=1)
        for name in('Full','Standard','Compact'):
            with self.assertRaises(ValueError):oracle.load(SOURCE,W/'recovery'/('lean-'+name.lower()+'-r1')/'PROFILE.json',experimental_empty_copy_list=True)

    def test_forged_manifest_contract_policy_and_source_refused(self):
        original=self.manifest.read_bytes();record=json.loads(original)
        for mutate in(lambda r:r.update(contract_sha256='0'*64),lambda r:r.update(sample_policy='retain'),
            lambda r:r.update(profile='Full'),lambda r:r['copy_code_source'].update(sha256='0'*64),
            lambda r:r['source_file'].update(sha256='0'*64)):
            changed=copy.deepcopy(record);mutate(changed)
            try:
                self.manifest.write_text(json.dumps(changed))
                with self.assertRaises(ValueError):oracle.load(SOURCE,self.manifest,experimental_empty_copy_list=True)
            finally:self.manifest.write_bytes(original)

    def test_changed_payload_inventory_and_dropped_proof_source_refused(self):
        for name in('phoe-os.tcc2','phoe-embed.zip','INVENTORY.json'):
            path=self.directory/name;original=path.read_bytes()
            try:
                path.write_bytes(original+b'x')
                with self.assertRaises(ValueError):oracle.load(SOURCE,self.manifest,experimental_empty_copy_list=True)
            finally:path.write_bytes(original)
        proof=oracle.load(SOURCE,self.manifest,experimental_empty_copy_list=True)[2]
        for field in('sources','protected_inputs'):
            bad=copy.deepcopy(proof);bad[field]=[]
            with self.assertRaises(ValueError):oracle.check_proof(bad)
        for i in range(len(proof['protected_inputs'])):
            bad=copy.deepcopy(proof);bad['protected_inputs'].pop(i)
            with self.assertRaises((ValueError,KeyError)):oracle.check_proof(bad)

    def test_frozen_parent_template_unique_anchors_and_compile_only(self):
        original=REFERENCE.read_bytes();text=original.decode()
        result=oracle.derive_experimental_harness(text,self.manifest,oracle.ROOT/'tools')
        compile(result,'derived-host-compile-only','exec')
        self.assertEqual(REFERENCE.read_bytes(),original)
        self.assertIn('experimental_empty_copy_list=True',result)
        self.assertIn("result['runtime_oracle_inputs_unchanged']",result)
        for bad in(text+oracle.ORACLE_ANCHOR,text.replace(oracle.RESULT_ANCHOR,'')):
            with self.assertRaises(ValueError):oracle.derive_experimental_harness(bad,self.manifest,oracle.ROOT/'tools')
        with self.assertRaises(ValueError):oracle.derive_experimental_harness(text,self.manifest,Path('/tmp/untrusted-tools'))

if __name__=='__main__':unittest.main()
