"""Tiny host seam fixtures; no current SNP read, ARM compile or model execution."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS=Path(__file__).resolve().parents[1]/'tools'
sys.path.insert(0,str(TOOLS))
import report_si34_native_save as m
import si34_ordinary_endpoint_admission as endpoint
import observe_si34_logfs_endpoint as logfs


class StopBeforeSemanticRead(Exception): pass


class SaveSchema2(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.module=self.root/'module.json';self.run=self.root/'RESULT.json';self.runtime=self.root/'runtime.json'
        self.starts=patch.object(m,'START',0x10000040);self.starts.start()
        def binary(name,data):
            p=self.root/name;p.write_bytes(data);return m.pin(p)
        self.page=b'only host fixture code'*4
        common=binary('source.h',b'host source fixture')
        self.menu=dict(elf=binary('menu.elf',b'not a real ELF'),page=binary('menu.bin',b'fixture'),sources=[common])
        menu=self.root/'menu.json';menu.write_text(json.dumps(self.menu))
        self.mod=dict(elf=binary('save.elf',b'not a real ELF'),pages=binary('save.bin',self.page),
            original=binary('original.raw',b'not original CM24'),compiler=binary('compiler',b'not executable'),
            sources=[common],return_module=m.pin(menu),module_bytes=len(self.page),symbols={},patches=[])
        self.module.write_text(json.dumps(self.mod))
        self.rt=dict(diagnostic_only=False,model_image=binary('image.bin',bytes(64)+self.page),native_modules=[
            dict(id='native-save-publication-cm24-v1',manifest=m.pin(self.module),physical_start=m.START,
                 bytes=len(self.page),pages=self.mod['pages'],symbols={},patches=[]),
            dict(id='native-return-cm24-v1',manifest=m.pin(menu)),
            *[dict(id='fixture-'+str(i)) for i in range(6)]])
        self.run.write_text('{}');(self.root/'trace.jsonl').write_text('');(self.root/'nand.jsonl').write_text('fixture audit')
        self.result=dict(schema=m.SCHEMA2,accepted=True,commits=4,mutation_intents=4)
        self.admissions=[]
        def admit(*args):
            a=endpoint.Admission();a.result={'fixture_only':True};self.admissions.append(a);return a
        self.admit=patch.object(endpoint,'admit_schema2',side_effect=admit);self.admit.start()
        self.counts=patch.object(logfs,'nand_counts',return_value={'completed_mutation_events':4});self.counts.start()
        self.ident=None;self.bind()
    def bind(self):
        self.runtime.write_text(json.dumps(self.rt))
        p=m.pin(self.runtime)
        if self.ident:self.ident.stop()
        self.ident=patch.object(m,'SCHEMA2_RUNTIME',(p['bytes'],p['sha256']));self.ident.start()
    def tearDown(self):
        self.ident.stop();self.counts.stop();self.admit.stop();self.starts.stop();self.tmp.cleanup()
    def call(self,**kw):
        return m.schema2_inputs(self.module,self.run,self.result,kw.get('runtime',self.runtime),kw.get('failed',False))
    def test_positive_tiny_seam(self):
        a,b,t,n=self.call();self.assertTrue(b['initial_save_pages_equal']);self.assertEqual(t,self.root/'trace.jsonl')
        self.assertEqual(n['counts']['completed_mutation_events'],4);self.assertTrue(a.finish()['inputs_rechecked'])
    def test_missing_runtime(self):
        with self.assertRaisesRegex(ValueError,'explicit --runtime'):self.call(runtime=None)
    def test_legacy_failed_flag_not_new_admission(self):
        with self.assertRaisesRegex(ValueError,'legacy diagnostic'):self.call(failed=True)
    def test_changed_runtime_identity(self):
        self.runtime.write_text(self.runtime.read_text()+' ')
        with self.assertRaisesRegex(ValueError,'exact reviewed'):self.call()
    def test_duplicate_module(self):
        self.rt['native_modules'][2]=copy.deepcopy(self.rt['native_modules'][0]);self.bind()
        with self.assertRaisesRegex(ValueError,'uniquely bound'):self.call()
    def test_wrong_selected_module(self):
        self.rt['native_modules'][0]['manifest']=m.pin(self.root/'menu.json');self.bind()
        with self.assertRaisesRegex(ValueError,'uniquely bound'):self.call()
    def test_wrong_shared_module(self):
        self.rt['native_modules'][1]['manifest']=m.pin(self.module);self.bind()
        with self.assertRaisesRegex(ValueError,'shared return'):self.call()
    def test_changed_page_pin(self):
        (self.root/'save.bin').write_bytes(b'changed')
        with self.assertRaises(ValueError):self.call()
    def test_image_pages_mismatch_even_with_matching_artifact_pin(self):
        p=self.root/'image.bin';p.write_bytes(bytes(64)+b'X'*len(self.page));self.rt['model_image']=m.pin(p);self.bind()
        with self.assertRaisesRegex(ValueError,'initial save page'):self.call()
    def test_audit_count_mismatch(self):
        self.result['commits']=5
        with self.assertRaisesRegex(ValueError,'audit counts'):self.call()
    def test_diagnostic_module_forbidden(self):
        self.rt['native_modules'][3]['id']='native-OOM-probe';self.bind()
        with self.assertRaisesRegex(ValueError,'production module'):self.call()
    def test_final_source_change_rejected(self):
        a,*_=self.call();(self.root/'source.h').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'changed before publication'):a.finish()
    def legacy(self,accepted=True):
        return dict(model_segment_accepted=accepted,source_inputs_unchanged=True,physical_hardware=False,
            guest_registers_or_PC_changed=False,returncode=0,clean_model_segment=True,
            child_unchanged_during_guest=True,NAND_audit_complete=True,NAND_intent_commit_order_valid=True,
            forced_stop=None,CP15_audit_coverage=dict(passed=True,final_coverage=True))
    def legacy_call(self,value,flag=False):
        self.run.write_text(json.dumps(value))
        with patch.object(m,'load_module',side_effect=StopBeforeSemanticRead):
            return m.report(self.module,self.run,flag)
    def test_legacy_accepted_gate_still_reaches_original_semantics(self):
        with self.assertRaises(StopBeforeSemanticRead):self.legacy_call(self.legacy())
        self.assertEqual(self.admissions,[])
    def test_legacy_failed_requires_explicit_flag(self):
        with self.assertRaises(ValueError):self.legacy_call(self.legacy(False))
        with self.assertRaises(StopBeforeSemanticRead):self.legacy_call(self.legacy(False),True)
    def test_legacy_failed_still_requires_CP15_complete(self):
        r=self.legacy(False);r['CP15_audit_coverage']['final_coverage']=False
        with self.assertRaises(ValueError):self.legacy_call(r,True)
    def test_legacy_injection_still_rejected(self):
        r=self.legacy();r['guest_registers_or_PC_changed']=True
        with self.assertRaises(ValueError):self.legacy_call(r)


class HistoricalLayout(unittest.TestCase):
    """Exact saved production artifacts; mutation fixtures never alter those files."""
    @classmethod
    def setUpClass(cls):
        cls.module_path=Path(m.HISTORICAL_LAYOUT_MODULE['path'])
        cls.proof_path=TOOLS.parent/'evidence/si34-save-publication/receipt-ABI-path-contract-r1/PRODUCTION-FIRST-SAVE.json'
        if not cls.module_path.exists() or not cls.proof_path.exists():
            raise unittest.SkipTest('exact historical artifacts unavailable; no fabricated positive')
        cls.module=json.loads(cls.module_path.read_text())
        cls.old=json.loads(cls.proof_path.read_text())
    def call(self,path=None,module=None):
        return m.revalidate_historical_layout(self.module_path,self.module if module is None else module,
                                             self.proof_path if path is None else path)
    def mutated_record(self,mutate,pattern):
        # Bind synthetic report identity only to reach deeper relationship gates.
        # Actual production proof/module files remain untouched.
        value=copy.deepcopy(self.old);mutate(value)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'changed-proof.json';p.write_text(json.dumps(value))
            identity=m.pin(p)
            with patch.object(m,'HISTORICAL_LAYOUT',(identity['bytes'],identity['sha256'])):
                with self.assertRaisesRegex(ValueError,pattern):self.call(p)
    def test_actual_historical_proof_without_compiler_or_SNP(self):
        with patch('subprocess.run',side_effect=AssertionError('no compilation permitted')):
            proof=self.call();m.finish_historical_layout(proof)
        self.assertFalse(proof['current_compilation']);self.assertFalse(proof['object_bytes_available'])
        self.assertTrue(proof['historical_ARM_evidence_revalidated']);self.assertEqual(proof['checked_constants'],399)
        self.assertEqual({k:v['bytes'] for k,v in proof['ELF_symbols'].items()},
                         dict(pnsp_cm24=2140,pnsp_serializer=84,pnsp_staging=100,pnq_cm24=108,pnft_cm24=384))
    def test_unrecognized_proof_hash_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'proof.json';p.write_bytes(self.proof_path.read_bytes()+b' ')
            with self.assertRaisesRegex(ValueError,'proof identity'):self.call(p)
    def test_wrong_current_module_tuple_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'module.json';p.write_bytes(self.module_path.read_bytes())
            with self.assertRaisesRegex(ValueError,'exact production module'):
                m.revalidate_historical_layout(p,self.module,self.proof_path)
    def test_changed_loaded_module_rejected(self):
        module=copy.deepcopy(self.module);module['command'].append('-DOTHER')
        with self.assertRaisesRegex(ValueError,'loaded content differs'):self.call(module=module)
    def test_wrong_old_module_ref_rejected(self):
        self.mutated_record(lambda v:v['module'].update(sha256='0'*64),'module tuple')
    def test_reordered_headers_rejected(self):
        def change(v):v['receipt_layout']['compiler_derived_layout']['frozen_headers'].reverse()
        self.mutated_record(change,'ordered headers')
    def test_wrong_compiler_rejected(self):
        self.mutated_record(lambda v:v['receipt_layout']['compiler_derived_layout']['compiler'].update(sha256='0'*64),
                            'headers/compiler')
    def test_missing_define_rejected(self):
        self.mutated_record(lambda v:v['receipt_layout']['compiler_derived_layout']['flags'].pop(),'flags/generated C')
    def test_generated_C_change_rejected(self):
        self.mutated_record(lambda v:v['receipt_layout']['compiler_derived_layout'].update(source=''), 'flags/generated C')
    def test_wrong_constant_rejected(self):
        self.mutated_record(lambda v:v['receipt_layout']['compiler_derived_layout']['actual'].update(
            {'pnsp_cm24_receipt.attempt.offset':8}),'constants/record')
    def test_boolean_constant_rejected(self):
        self.mutated_record(lambda v:v['receipt_layout']['compiler_derived_layout']['actual'].update(
            {'pnsp_cm24_receipt.magic.offset':False}),'constants/record')
    def test_wrong_recorded_object_rejected(self):
        self.mutated_record(lambda v:v['receipt_layout']['compiler_derived_layout'].update(object_SHA256='0'*64),
                            'object identity')
    def test_ABI_helper_change_rejected(self):
        original=m.pin
        def pin(p):
            result=original(p)
            if Path(p)==m.HISTORICAL_LAYOUT_HELPER_PATH:result['sha256']='0'*64
            return result
        with patch.object(m,'pin',side_effect=pin):
            with self.assertRaisesRegex(ValueError,'ABI helper changed'):self.call()
    def test_source_content_change_rejected(self):
        original=m.pin;source=self.module['sources'][0]['path']
        def pin(p):
            result=original(p)
            if str(p)==source:result['sha256']='0'*64
            return result
        with patch.object(m,'pin',side_effect=pin):
            with self.assertRaisesRegex(ValueError,'input identity differs'):self.call()
    def test_final_input_change_rejected(self):
        proof=self.call();original=m.pin;source=self.module['sources'][0]['path']
        def pin(p):
            result=original(p)
            if str(p)==source:result['sha256']='0'*64
            return result
        with patch.object(m,'pin',side_effect=pin):
            with self.assertRaisesRegex(ValueError,'before publication'):m.finish_historical_layout(proof)
    def test_ELF_address_or_size_change_rejected(self):
        from unittest.mock import MagicMock
        real=m.ELFFile
        for field in ('st_size','st_value'):
            with self.subTest(field=field):
                def altered(stream):
                    elf=real(stream);table=elf.get_section_by_name('.symtab');old=table.iter_symbols
                    def symbols():
                        for symbol in old():
                            if symbol.name=='pnsp_cm24':symbol.entry[field]+=4
                            yield symbol
                    table.iter_symbols=symbols
                    get=elf.get_section_by_name
                    elf.get_section_by_name=lambda name:table if name=='.symtab' else get(name)
                    return elf
                with patch.object(m,'ELFFile',side_effect=altered):
                    with self.assertRaisesRegex(ValueError,'symbol address/size'):self.call()
    def test_default_path_still_invokes_current_compiler_gate(self):
        import si34_save_receipt_abi as abi
        with patch.object(abi,'module_layout',side_effect=StopBeforeSemanticRead):
            with self.assertRaises(StopBeforeSemanticRead):m.elf_layout(self.module,self.module['symbols'])
    def test_explicit_path_preserves_ELF_and_call_shape_checks(self):
        import si34_save_receipt_abi as abi
        proof=self.call()
        with patch.object(abi,'module_layout',side_effect=AssertionError('must not compile in explicit path')):
            layout=m.elf_layout(self.module,self.module['symbols'],proof)
        self.assertEqual(layout,self.old['receipt_layout'])


if __name__=='__main__':unittest.main()
