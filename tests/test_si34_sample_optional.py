"""Exact source/code and actual ZIP controls; no ARM or guest executes."""
import copy
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
from lean import resource_profiles as p
from lean import sample_optional as s
from lean.sample_package import export_samples
from si34_install import profile_inventory, source_paths


class OptionalPolicyGuards(unittest.TestCase):
    def test_bad_code_rejected(self):
        with self.assertRaisesRegex(ValueError, 'exact CM24'):
            s.code_contract(b'not original ARM')

    def test_legacy_profiles_cannot_select_experiment_implicitly(self):
        for profile in ('Full', 'Compact'):
            with self.assertRaisesRegex(ValueError, 'explicit Standard'):
                p.profile_data(b'unread', profile, s.POLICY)
        with self.assertRaisesRegex(ValueError, 'unknown sample'):
            p.profile_data(b'unread', 'Standard', 'omit')


@unittest.skipUnless(os.environ.get('PHOE_SAMPLE_SOURCE') and os.environ.get('PHOE_SAMPLE_CODE'),
                     'requires exact legally acquired resource and CM24 code paths')
class ActualOptionalSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = Path(os.environ['PHOE_SAMPLE_SOURCE'])
        cls.code = Path(os.environ['PHOE_SAMPLE_CODE'])
        cls.source_bytes = p.regular_bytes(cls.source)
        cls.raw = p.source_payload(cls.source_bytes)
        cls.code_bytes = p.regular_bytes(cls.code)
        cls.members = p.validated_members(cls.raw)
        cls.storage = tempfile.TemporaryDirectory(prefix='sample-optional-host-')
        cls.addClassCleanup(cls.storage.cleanup)
        cls.directory = Path(cls.storage.name)
        cls.manifest_path = cls.directory/'profile/PROFILE.json'
        cls.manifest = p.build(cls.source, cls.manifest_path.parent, 'Standard',
                              sample_policy=s.POLICY, copy_code_source=cls.code)
        cls.manifest_bytes = cls.manifest_path.read_bytes()

    def tearDown(self):
        self.assertEqual(self.manifest_path.read_bytes(), self.manifest_bytes)
        self.assertEqual(p.identity(p.regular_bytes(self.source)), p.identity(self.source_bytes))
        self.assertEqual(p.identity(p.regular_bytes(self.code)), p.identity(self.code_bytes))

    def test_exact_original_ARM_branches_support_LF_but_reject_zero(self):
        # Decode only fixed ARM B/BL words; this is a host static check, not CPU emulation.
        def word(pc): return struct.unpack_from('<I', self.code_bytes, pc-0x10000000)[0]
        def branch(pc, cond, link, target):
            w = word(pc)
            self.assertEqual((w>>28, (w>>25)&7, (w>>24)&1), (cond, 5, link))
            n = w&0xffffff
            if n&0x800000: n -= 1<<24
            self.assertEqual(pc+8+4*n, target)
        # malloc(size<=0) returns NULL, therefore a zero-byte copy list is not safe.
        self.assertEqual(word(0x10421124), 0xe2505000)  # subs r5,r0,#0
        self.assertEqual(word(0x1042112c), 0xd3a04000)  # movle r4,#0
        branch(0x10421130, 13, 0, 0x10421140)
        branch(0x1002db58, 14, 1, 0x10421120)
        branch(0x1002db60, 0, 0, 0x1002dbd8)  # NULL -> malloc error
        # LF is read/trimmed, then second read returns NULL; no locale/document call.
        for pc in (0x1002ddb8, 0x1002ddfc): branch(pc, 14, 1, 0x10424208)
        branch(0x1002ddcc, 14, 1, 0x1002dab8)
        branch(0x1002de04, 0, 0, 0x1002de68)
        branch(0x1002de6c, 14, 1, 0x1042403c)
        branch(0x1002de74, 14, 1, 0x104948cc)
        branch(0x1002de78, 14, 0, 0x1002dd64)
        self.assertEqual(word(0x10424294), 0x03a05000)  # first getc EOF -> NULL
        branch(0x10424298, 0, 0, 0x10424260)
        branch(0x104242bc, 0, 0, 0x10424258)  # LF -> terminate returned line
        branch(0x1002e394, 14, 1, 0x1002dccc)
        branch(0x10a3f018, 14, 1, 0x1002dccc)
        data = io.BytesIO(s.COPY_LIST)
        self.assertEqual(data.readline(), b'\n')
        self.assertEqual(data.readline(), b'')

    def test_exact_retained_content_and_only_manifest_proven_documents_removed(self):
        record = p.verify(self.manifest_path)
        selected = dict((i.filename,b) for i,b in p.read_members(
            (self.manifest_path.parent/'phoe-os.tcc2').read_bytes()))
        self.assertEqual(set(selected), set(p.RUNTIME_MEMBERS))
        for name in ('resources.zip','embedresources.zip'):
            self.assertEqual(selected[name], self.members[name])
        self.assertEqual((self.manifest_path.parent/'phoe-embed.zip').read_bytes(),
                         self.members['embedresources.zip'])
        before = {i.filename:b for i,b in p.read_members(self.members['samples.zip'])}
        after = {i.filename:b for i,b in p.read_members(selected['samples.zip'])}
        excluded = {e['resource'][1] for e in p.sample_dependencies(self.members)}
        self.assertEqual(set(before)-set(after), excluded)
        self.assertEqual(after['copysamples'], b'\n')
        self.assertEqual({n:b for n,b in after.items() if n != 'copysamples'},
                         {n:b for n,b in before.items() if n not in excluded and n != 'copysamples'})
        libs = {i.filename:b for i,b in p.read_members(selected['resources.zip'])
                if b.startswith(b'*TIMLP')}
        self.assertEqual(len(libs), 8)
        self.assertTrue(all(any('/'+x+'/' in '/'+n for x in ('MyLib','MyWidgets','PyLib')) for n in libs))
        self.assertFalse(record['samples_retained'])
        self.assertFalse(record['qualification']['native_ZIPFS_verified'])
        self.assertFalse(record['qualification']['whole_system_UI_verified'])

    def test_all_legacy_contracts_and_bytes_remain_identical(self):
        base = os.environ.get('PHOE_LEGACY_PROFILE_ROOT')
        if not base: self.skipTest('set base of actual historical Full/Standard/Compact profiles')
        for profile in p.PROFILES:
            path = Path(base)/('lean-'+profile.lower()+'-r1')/'PROFILE.json'
            old = json.loads(path.read_text())
            expected = p.profile_contract(self.raw, profile)
            self.assertEqual({k:old[k] for k in expected}, expected)
            self.assertEqual(p.digest(p.canonical(expected)), old['contract_sha256'])
            p.verify(path)

    def test_new_contract_metadata_cannot_be_forged_or_downgraded(self):
        changes = [('schema',p.SCHEMA), ('sample_policy','retain'),
                   ('samples_retained',True), ('profile','Full'),
                   ('all_runtime_nested_bytes_identical',True)]
        for key,value in changes:
            changed = copy.deepcopy(self.manifest);changed[key]=value
            try:
                self.manifest_path.write_bytes(p.canonical(changed))
                with self.subTest(key=key), self.assertRaises((ValueError,KeyError)):
                    p.verify(self.manifest_path)
            finally: self.manifest_path.write_bytes(self.manifest_bytes)
        changed = copy.deepcopy(self.manifest)
        changed['sample_optional']['selected_copy_list']['complete_source_destination_records']=1
        try:
            self.manifest_path.write_bytes(p.canonical(changed))
            with self.assertRaisesRegex(ValueError,'source-derived'): p.verify(self.manifest_path)
        finally: self.manifest_path.write_bytes(self.manifest_bytes)
        for role in ('source_file','copy_code_source'):
            changed=copy.deepcopy(self.manifest);changed[role]['verified']=True
            try:
                self.manifest_path.write_bytes(p.canonical(changed))
                with self.subTest(role=role),self.assertRaisesRegex(ValueError,'pin fields differ'):
                    p.verify(self.manifest_path)
            finally:self.manifest_path.write_bytes(self.manifest_bytes)

    def test_payload_tamper_rejected_by_actual_consumer(self):
        target=self.manifest_path.parent/'phoe-os.tcc2';before=target.read_bytes()
        try:
            target.write_bytes(before[:-1]+bytes([before[-1]^1]))
            with self.assertRaisesRegex(ValueError,'payload changed'):p.import_specs(self.manifest_path)
        finally:target.write_bytes(before)

    def test_modified_library_or_font_archive_is_never_declared_retained(self):
        for name in p.RUNTIME_MEMBERS:
            changed=dict(self.members);changed[name]=changed[name]+b'extra'
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'original runtime archive'):
                s.transform(changed)

    def test_code_and_source_are_required_before_output_creation(self):
        out=self.directory/'must-not-exist'
        for kwargs in ({}, {'copy_code_source':self.source}):
            with self.assertRaises(ValueError):
                p.build(self.source,out,'Standard',sample_policy=s.POLICY,**kwargs)
            self.assertFalse(out.exists())
        with self.assertRaisesRegex(ValueError,'retain policy'):
            p.build(self.source,out,'Standard',sample_policy='retain',copy_code_source=self.code)
        self.assertFalse(out.exists())

    def test_standard_default_and_legacy_none_retain_original_samples(self):
        expected,_=p.profile_data(self.raw,'Standard','retain')
        for name,kwargs in (('default-retained',{}),('legacy-none',{'sample_policy':None})):
            with self.subTest(policy=name):
                out=self.directory/name
                record=p.build(self.source,out,'Standard',**kwargs)
                self.assertTrue(record['samples_retained'])
                self.assertEqual(record['schema'],p.SCHEMA)
                self.assertNotIn('sample_policy',record)
                self.assertEqual(record['measurements']['selected_resource_logical_bytes'],5827138)
                for member,body in expected.items():
                    self.assertEqual((out/member).read_bytes(),body)

    def test_deterministic_rebuild_and_explicit_import_interface(self):
        expected,_=p.profile_data(self.raw,'Standard',s.POLICY)
        for name,body in expected.items():self.assertEqual((self.manifest_path.parent/name).read_bytes(),body)
        specs=p.import_specs(self.manifest_path)
        self.assertEqual({row['target'] for row in specs},{'A:\\phoe-os.tcc2','A:\\phoe-embed.zip'})
        stage,rows=profile_inventory(self.manifest_path)
        self.assertTrue(stage['experimental'])
        self.assertEqual(stage['copy_code_source'],self.manifest['copy_code_source'])
        self.assertIn('tools/lean/sample_optional.py', source_paths(stage,None))
        self.assertEqual(len(rows),4)
        with self.assertRaises(FileExistsError):
            p.build(self.source,self.manifest_path.parent,'Standard',
                    sample_policy=s.POLICY,copy_code_source=self.code)

    def test_optional_original_export_is_exact_and_cannot_overwrite_user_document(self):
        out=self.directory/'optional-export'
        result=export_samples(self.manifest_path,out,locales=['en','en_GB'])['manifest']
        self.assertEqual(result['schema'],'si34-original-sample-export/1')
        self.assertFalse(result['selected_profile_contains_samples'])
        self.assertFalse(result['inner_filesystem_import_implemented'])
        originals=dict((i.filename,b)for i,b in p.read_members(self.members['samples.zip']))
        for row in result['documents']:
            self.assertEqual((out/row['export_name']).read_bytes(),originals[row['source_member']])
        victim=out/'Getting Started.tns';victim.write_bytes(b'user-owned')
        with self.assertRaises(FileExistsError):export_samples(self.manifest_path,out)
        self.assertEqual(victim.read_bytes(),b'user-owned')


if __name__=='__main__':unittest.main()
