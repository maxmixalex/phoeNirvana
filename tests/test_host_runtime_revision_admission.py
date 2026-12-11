"""Pure controls plus opt-in original-byte runtime predicate controls.

Actual controls use restored immutable build artifacts only. The core image
test supplies a labelled storage-result fixture: it cannot qualify SQLite or
installation, and the public full verifier never uses that fixture.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zlib

TOOLS=Path(__file__).resolve().parents[1]/'tools'
sys.path.insert(0,str(TOOLS))
from host_evidence_resolver import EvidenceResolver,exact
from host_runtime_storage_admission import differences
from host_runtime_revision_admission import expected_identity
from host_runtime_payload import inspect_payload

class PureControls(unittest.TestCase):
    def test_bool_is_not_request_integer(self):
        self.assertTrue(differences({'x':True},{'x':1}))
    def test_unknown_request_field(self):
        self.assertTrue(differences({'x':1,'extra':0},{'x':1}))
    def test_missing_request_field(self):
        self.assertTrue(differences({}, {'x':1}))
    def test_typed_exact_comparison(self):
        self.assertFalse(exact({'x':True},{'x':1}))
    def test_payload_short(self):
        with self.assertRaises(ValueError):inspect_payload(b'PNCZ')
    def test_payload_wrong_header(self):
        with self.assertRaises(ValueError):inspect_payload(bytes(256))
    def test_zero_binding_rejects_short_image(self):
        with self.assertRaises(ValueError):expected_identity(b'\0'*128)
    def test_hash_named_source_loader_reads_exact_file(self):
        from host_runtime_storage_admission import pinned_module
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/('a'*64);p.write_text('ANSWER = 37\n')
            pin=dict(path=str(p),bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
            class Resolver:
                calls=0
                def verify(self,spec):
                    self.calls+=1
                    if spec!=pin or hashlib.sha256(p.read_bytes()).hexdigest()!=pin['sha256']:
                        raise ValueError('changed helper')
                    return dict(actual=pin)
                def read_bytes(self,spec):return p.read_bytes()
            resolver=Resolver();before=dict(sys.modules)
            old_flag=sys.dont_write_bytecode
            try:
                sys.dont_write_bytecode=False
                module=pinned_module(resolver,pin,'si34_test_private.source')
                self.assertIs(sys.dont_write_bytecode,False)
                self.assertEqual(list(Path(directory).iterdir()),[p])
            finally:
                sys.dont_write_bytecode=old_flag
            self.assertIs(sys.dont_write_bytecode,old_flag)
            self.assertEqual(module.ANSWER,37);self.assertEqual(resolver.calls,2)
            self.assertNotIn('si34_test_private.source',sys.modules)
            self.assertEqual(set(sys.modules)-set(before),set())
    def test_hash_named_source_loader_rechecks_source(self):
        from host_runtime_storage_admission import pinned_module
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/('b'*64);p.write_text('ANSWER = 37\n')
            pin=dict(path=str(p),bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
            class Resolver:
                calls=0
                def verify(self,spec):
                    self.calls+=1
                    if self.calls==2:raise ValueError('changed helper')
                    return dict(actual=pin)
                def read_bytes(self,spec):return p.read_bytes()
            with self.assertRaisesRegex(ValueError,'changed helper'):
                pinned_module(Resolver(),pin,'si34_test_private.source')
    def test_verified_source_ignores_untrusted_bytecode_cache(self):
        from host_runtime_storage_admission import pinned_module
        import importlib.util,marshal
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/('c'*64);p.write_text('ANSWER = 37\n')
            pin=dict(path=str(p),bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
            cache=Path(importlib.util.cache_from_source(str(p)));cache.parent.mkdir()
            body=importlib.util.MAGIC_NUMBER+struct.pack('<III',0,int(p.stat().st_mtime),p.stat().st_size)
            body+=marshal.dumps(compile('ANSWER = 999\n',str(p),'exec'))
            cache.write_bytes(body)
            class Resolver:
                def verify(self,spec):
                    if spec!=pin or hashlib.sha256(p.read_bytes()).hexdigest()!=pin['sha256']:
                        raise ValueError('changed helper')
                    return dict(actual=pin)
                def read_bytes(self,spec):self.verify(spec);return p.read_bytes()
            module=pinned_module(Resolver(),pin,'si34_test_private.source')
            self.assertEqual(module.ANSWER,37)
    def test_scope_constant_has_no_execution(self):
        from host_runtime_revision_admission import STANDARD_TUPLE
        self.assertEqual(STANDARD_TUPLE,'cm-cas-si34-standard8192-offline-r1')

@unittest.skipUnless(os.environ.get('SI34_RUNTIME_ACTUAL')=='1','requires explicit restored actual-byte fixture')
class ActualControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from host_runtime_evidence import HostDependencies,RuntimeEvidence
        def pin(p):
            p=Path(p);return dict(path=str(p),bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
        dep=Path('/tmp/phoe-si34-host-python-deps-20261209-r1')
        lz=Path('/tmp/phoe-si34-host-lz4-20261209-r1')
        cls.deps=HostDependencies(pin(dep/'MANIFEST.json'),pin(dep/'VALIDATED.json'),
            pin(lz/'prefix/usr/lib/liblz4.so.1.10.0'),pin(lz/'VALIDATED.json'))
        cls.context=cls.deps.parsers();cls.context.__enter__()
        cp=Path(os.environ.get('SI34_RUNTIME_CATALOG','/tmp/phoe-si34-runtime-revision-inputs-20261209-r1/CATALOG-r15-runtime.json'))
        cls.catalog_pin=pin(cp);cls.res=EvidenceResolver(cls.catalog_pin)
        cls.ev=RuntimeEvidence(cls.res,cls.deps)
        prefix='/path/to/private-workspace/builds/'
        cls.oldb=cls.res.read_json(cls.res.original_for_path(prefix+'integrated-standard-r5/launcher/BUILD.json'))
        cls.newb=cls.res.read_json(cls.res.original_for_path(prefix+'integrated-standard-r6/launcher/BUILD.json'))
        cls.old=cls.res.read_json(cls.oldb['runtime']);cls.new=cls.res.read_json(cls.newb['runtime'])
        cls.oi=cls.res.read_bytes(cls.old['model_image']);cls.ni=cls.res.read_bytes(cls.new['model_image'])
        cls.cap=cls.res.read_json(cls.new['bound_capsule'])
        cls.blob=cls.res.read_bytes(cls.new['bound_capsule_image'])
        cls.audit=cls.res.read_json(cls.newb['audit'])
        cls.log=cls.new['native_modules'][-1]['manifest']['path']
    @classmethod
    def tearDownClass(cls):
        cls.context.__exit__(None,None,None);cls.deps.finish();cls.res.finish()
    def delta(self,old=None,new=None,oi=None,ni=None):
        from host_runtime_revision_predicates import runtime_delta
        return runtime_delta(self.ev,old or self.old,new or self.new,
            self.oi if oi is None else oi,self.ni if ni is None else ni,self.log)
    def test_actual_full_PNCZ_payload(self):
        from host_runtime_revision_admission import verify_payload,expected_identity
        got=verify_payload(self.ev,self.newb['paired_payload'],expected_identity(self.ni))
        self.assertEqual(got,self.newb['payload_verification'])
    def test_actual_payload_corruption_rejected(self):
        from host_runtime_payload import unpack_payload
        blob=bytearray(self.res.read_bytes(self.newb['paired_payload']));blob[-1]^=1
        with self.assertRaises((ValueError,zlib.error)):unpack_payload(bytes(blob))
    def test_actual_compressed_SRAM_ELF(self):
        from host_runtime_revision_admission import auditor_for
        from host_runtime_revision_predicates import artifact
        from host_runtime_sram import inspect_sram,read_layout
        root=Path(auditor_for(self.res,self.newb,'new')['path']).parents[1]
        header=self.res.original_for_path(str(root/'legacy/CM24/source/boot/include/pn_sram_layout.h'))
        ep=artifact(self.ev,self.newb,'compressed-sram.elf')
        bp=artifact(self.ev,self.newb,'compressed-sram.bin')
        got=inspect_sram(self.ev,Path(ep['path']),self.res.read_bytes(bp),read_layout(self.ev,header['path']))
        self.assertEqual(got,self.newb['sram'])
    def test_actual_launcher_source_relation(self):
        from host_runtime_revision_predicates import launcher_sources
        self.assertTrue(launcher_sources(self.ev,self.oldb,self.newb))
    def test_actual_complete_original_revision(self):
        from host_runtime_revision_admission import verify_revision
        p=self.res.original_for_path('/path/to/private-workspace/recovery/installed-runtime-revision-r1/REVISION.json')
        result=verify_revision(self.res,p,self.deps)
        self.assertTrue(result['original_record_fully_recomputed'])
        self.assertEqual(result['revision_predicates'],self.res.read_json(p))
        for key in ['complete_installation_admission','ordinary_parent_admitted','model_execution_authorized','guest_executed','physical_execution_allowed']:
            self.assertIs(result[key],False)
    def test_actual_full_image_delta(self):
        self.assertEqual(self.delta()['changed_bytes'],4100)
    def test_reject_changed_unrelated_image_byte(self):
        ni=bytearray(self.ni);ni[256]^=1
        with self.assertRaisesRegex(ValueError,'outside exact hook'):self.delta(ni=ni)
    def test_reject_reordered_modules(self):
        new=copy.deepcopy(self.new);new['native_modules'][0:2]=reversed(new['native_modules'][0:2])
        with self.assertRaisesRegex(ValueError,'seven original'):self.delta(new=new)
    def test_reject_changed_Save_boot_pair(self):
        new=copy.deepcopy(self.new);new['native_modules'][6]['manifest']=new['native_modules'][5]['manifest']
        with self.assertRaisesRegex(ValueError,'seven original'):self.delta(new=new)
    def test_reject_old_page_not_canary(self):
        oi=bytearray(self.oi);oi[0x16d4000]=0
        with self.assertRaisesRegex(ValueError,'A7 canary'):self.delta(oi=oi)
    def test_reject_runtime_geometry(self):
        new=copy.deepcopy(self.new);new['sectors']+=1
        with self.assertRaisesRegex(ValueError,'geometry'):self.delta(new=new)
    def test_reject_extra_diagnostic_module(self):
        new=copy.deepcopy(self.new);new['native_modules'].append({'id':'native-OOM-pressure-diagnostic-cm24-v2'})
        with self.assertRaisesRegex(ValueError,'seven original'):self.delta(new=new)
    def test_reject_elf_binary_disagreement(self):
        from host_runtime_revision_predicates import artifact,elf_binary
        binary=bytearray(self.res.read_bytes(artifact(self.ev,self.newb,'launcher.bin')));binary[-1]^=1
        with self.assertRaisesRegex(ValueError,'ELF code/data'):elf_binary(self.ev,
            artifact(self.ev,self.newb,'launcher.elf')['path'],binary)
    def test_actual_all_font_streams(self):
        from host_runtime_modules.si34_font_pages_runtime import load
        self.assertEqual(len(load(self.ev,self.new['native_modules'][3]['manifest']['path'])['hooks']),26)
    def test_actual_predicate_source_set(self):
        from host_runtime_revision_admission import predicate_sources,auditor_for
        root=Path(auditor_for(self.res,self.newb,'new')['path']).parents[1]
        self.assertEqual(len(predicate_sources(self.res,root,self.new)),14)
    def test_actual_resource_contract(self):
        from host_runtime_storage_admission import resource_profile
        from host_runtime_revision_admission import auditor_for
        root=Path(auditor_for(self.res,self.newb,'new')['path']).parents[1]
        binding=self.res.read_json(self.new['storage_binding'])
        got=resource_profile(self.res,binding['inputs']['resource_profile'],root)
        self.assertEqual(got['contract_sha256'],'3c650f3c8f75700a9e955ce4403e3874ff07dbc9f75c427baf488db08cb3888a')
    def test_core_byte_checks_with_explicit_unvalidated_storage_fixture(self):
        from host_runtime_core import verify_runtime
        storage=self.audit['storage_binding']
        got=verify_runtime(self.ev,self.new,self.cap,self.ni,self.blob,storage=storage,
            storage_validator=lambda resolver,pin:storage)
        self.assertEqual(got,self.audit['integrity'])
    def test_core_rejects_corrupt_PTE_before_fixture_can_help(self):
        from host_runtime_core import verify_runtime
        image=bytearray(self.ni);image[0x153c000]^=1;storage=self.audit['storage_binding']
        with self.assertRaisesRegex(ValueError,'TTBR/coarse tables'):
            verify_runtime(self.ev,self.new,self.cap,image,self.blob,storage=storage,
                storage_validator=lambda resolver,pin:storage)

if __name__=='__main__':unittest.main()
