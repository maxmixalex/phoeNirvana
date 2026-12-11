import copy
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]/'host'))
from phoeplatform import PlatformError, catalog, diagnose, example_request, require_offline_build, require_physical_launch


class PlatformSelection(unittest.TestCase):
    def test_physical_model_tuple_is_distinct_from_hardware_permission(self):
        request=example_request('cm-cas-observed-si34-physical-1792-r1')
        report=diagnose(request)
        self.assertTrue(report['configuration_recognized'])
        self.assertEqual(report['qualified_tuple_id'],'cm-cas-observed-si34-physical-1792-r1')
        self.assertTrue(report['historically_observed_capabilities']['single_CPU_resident_boot_with_original_physical_backend'])
        self.assertFalse(report['historically_observed_capabilities']['complete_static_resident_closure'])
        self.assertFalse(report['offline_model_build_allowed'])
        self.assertFalse(report['model_execution_authorized'])
        self.assertFalse(report['physical_launch_allowed'])
        with self.assertRaises(PlatformError):require_physical_launch(request)
        for target in ('cm','cx','cx-cas'):
            mutated=copy.deepcopy(request);mutated['platform']=target
            self.assertFalse(diagnose(mutated)['configuration_recognized'])
        for field,value in [('ram_bytes',67108864),('revision_scope','unobserved')]:
            mutated=copy.deepcopy(request);mutated['identity'][field]=value
            self.assertFalse(diagnose(mutated)['configuration_recognized'])
        with self.assertRaises(PlatformError):example_request('unknown-physical-tuple')

    def test_catalog_evidence_is_exact_and_available(self):
        import hashlib
        root=pathlib.Path(__file__).resolve().parents[1]
        data=catalog()
        for item in [data['qualified_offline_tuple'],*data['additional_offline_tuples']]:
            self.assertLessEqual(item['layout']['resident_end'],0x12000000)
            self.assertEqual(item['layout']['unclassified_reclaimed_bytes'],0)
            for evidence in item['evidence']:
                content=(root/evidence['path']).read_bytes()
                self.assertEqual(len(content),evidence['bytes'])
                self.assertEqual(hashlib.sha256(content).hexdigest(),evidence['sha256'])

    def test_power_stack_candidate_cannot_borrow_previous_adapter_evidence(self):
        from phoeplatform import file_pin
        from phoeplatform.storage import CM_POWER_TUPLE, CM_POWER_STACK_TUPLE, runtime_binding
        root=pathlib.Path(__file__).resolve().parents[1]
        previous=example_request(CM_POWER_TUPLE)
        current=example_request(CM_POWER_STACK_TUPLE)
        self.assertNotEqual(previous['layout_id'],current['layout_id'])
        self.assertEqual(previous['storage'],current['storage'])
        self.assertEqual(diagnose(previous)['qualified_tuple_id'],CM_POWER_TUPLE)
        self.assertEqual(diagnose(current)['qualified_tuple_id'],CM_POWER_STACK_TUPLE)
        for tuple_id,generation,wrong_generation in (
                (CM_POWER_TUPLE,'r2','r3'),(CM_POWER_STACK_TUPLE,'r3','r2')):
            item=next(x for x in catalog()['additional_offline_tuples'] if x['id']==tuple_id)
            platform=dict(qualified_tuple_id=tuple_id,requested=item['request'],
                          evidence_files=[file_pin(root/x['path']) for x in item['evidence']])
            manifest=root/f'evidence/si34-cm-power-functional/20261209/modern-adapter-{wrong_generation}/MODULE.json'
            runtime=dict(native_modules=[dict(id='native-cm-power-adapter-v1',manifest=file_pin(manifest))])
            with self.subTest(tuple_id=tuple_id), patch('phoeplatform.storage.verify_binding') as binding:
                with self.assertRaisesRegex(ValueError,'runtime differs from the catalog component evidence'):
                    runtime_binding(platform,runtime)
                binding.assert_not_called()

    def test_modified_evidence_cannot_authorize_an_offline_build(self):
        for tuple_id in ('cm-cas-observed-si3-logical-r1','cm-cas-observed-si34-physical-1792-r1'):
            with self.subTest(tuple_id=tuple_id), patch('phoeplatform.file_pin',
                    return_value={'path':'modified-evidence','bytes':1,'sha256':'0'*64}):
                with self.assertRaises(PlatformError) as error:
                    require_offline_build(example_request(tuple_id),{})
                self.assertEqual(error.exception.code,'EVIDENCE_MISMATCH')

    def test_power_irq_tuple_has_distinct_identity_and_component_scope(self):
        from phoeplatform.storage import CM_POWER_IRQ_TUPLE, CM_POWER_STACK_TUPLE
        old=example_request(CM_POWER_STACK_TUPLE);new=example_request(CM_POWER_IRQ_TUPLE)
        self.assertNotEqual(old['layout_id'],new['layout_id'])
        self.assertEqual(old['storage'],new['storage'])
        result=diagnose(new)
        self.assertEqual(result['qualified_tuple_id'],CM_POWER_IRQ_TUPLE)
        self.assertFalse(result['model_execution_authorized'])
        self.assertFalse(result['physical_launch_allowed'])
        capabilities=result['historically_observed_capabilities']
        self.assertTrue(capabilities['postwake_VIC_enable_ARM_component_verified'])
        for field in ('modern_deep_sleep_whole_system_qualified','postwake_ordinary_input_qualified',
                      'new_136_byte_finalizer_replay_qualified','native_header_private_stack_component_verified'):
            self.assertFalse(capabilities[field])

    def test_three_power_generations_bind_only_their_exact_evidence(self):
        from phoeplatform import file_pin
        from phoeplatform.storage import CM_POWER_EVIDENCE, runtime_binding
        root=pathlib.Path(__file__).resolve().parents[1]
        entries={x['id']:x for x in catalog()['additional_offline_tuples']}
        manifests={k:file_pin(root/f'evidence/si34-cm-power-functional/{v}/MODULE.json')
                   for k,v in CM_POWER_EVIDENCE.items()}
        for tuple_id in CM_POWER_EVIDENCE:
            item=entries[tuple_id]
            platform=dict(qualified_tuple_id=tuple_id,requested=item['request'],
                          evidence_files=[file_pin(root/x['path']) for x in item['evidence']])
            for module_id,manifest in manifests.items():
                runtime=dict(native_modules=[dict(id='native-cm-power-adapter-v1',manifest=manifest)],
                             storage_binding=manifest)
                with self.subTest(tuple=tuple_id,module=module_id), patch('phoeplatform.storage.verify_binding') as binding:
                    if module_id==tuple_id:
                        # Only the source/module gate is exercised. The real
                        # container/SQLite gate is deliberately not executed.
                        binding.return_value={'storage':item['request']['storage']}
                        self.assertEqual(runtime_binding(platform,runtime),binding.return_value)
                        binding.assert_called_once_with(pathlib.Path(manifest['path']))
                    else:
                        with self.assertRaisesRegex(ValueError,'runtime differs from the catalog component evidence'):
                            runtime_binding(platform,runtime)
                        binding.assert_not_called()

    def test_power_irq_missing_duplicate_and_changed_evidence_rejected(self):
        from phoeplatform import file_pin
        from phoeplatform.storage import CM_POWER_IRQ_TUPLE, CM_POWER_EVIDENCE, runtime_binding
        root=pathlib.Path(__file__).resolve().parents[1]
        item=next(x for x in catalog()['additional_offline_tuples'] if x['id']==CM_POWER_IRQ_TUPLE)
        platform=dict(qualified_tuple_id=CM_POWER_IRQ_TUPLE,requested=item['request'],
                      evidence_files=[file_pin(root/x['path']) for x in item['evidence']])
        manifest=file_pin(root/f'evidence/si34-cm-power-functional/{CM_POWER_EVIDENCE[CM_POWER_IRQ_TUPLE]}/MODULE.json')
        runtime=dict(native_modules=[dict(id='native-cm-power-adapter-v1',manifest=manifest)])
        cases=[]
        for name,rows in [('missing',[]),('duplicate',runtime['native_modules']*2)]:
            cases.append((name,platform,dict(native_modules=rows)))
        for name,rows in [('missing_evidence',[p for p in platform['evidence_files'] if p!=manifest]),
                          ('duplicate_evidence',platform['evidence_files']+[manifest])]:
            q=copy.deepcopy(platform);q['evidence_files']=rows;cases.append((name,q,runtime))
        for name,p,r in cases:
            with self.subTest(name=name),patch('phoeplatform.storage.verify_binding') as binding:
                with self.assertRaisesRegex(ValueError,'unique catalog module evidence'):
                    runtime_binding(p,r)
                binding.assert_not_called()
        with tempfile.TemporaryDirectory() as folder:
            changed=pathlib.Path(folder)/'MODULE.json'
            changed.write_bytes(pathlib.Path(manifest['path']).read_bytes()+b' ')
            r=copy.deepcopy(runtime);r['native_modules'][0]['manifest']=file_pin(changed)
            with patch('phoeplatform.storage.verify_binding') as binding:
                with self.assertRaisesRegex(ValueError,'runtime differs from the catalog component evidence'):
                    runtime_binding(platform,r)
                binding.assert_not_called()

    def test_diagnostic_never_permits_execution(self):
        for target in ('cm','cm-cas','cx','cx-cas','unknown'):
            request=example_request();request['platform']=target
            result=diagnose(request)
            self.assertFalse(result['offline_model_build_allowed'])
            self.assertFalse(result['model_execution_authorized'])
            self.assertFalse(result['physical_launch_allowed'])
        self.assertEqual({x['id']:x['model_declared_ram_bytes'] for x in catalog()['targets']},
            {'cm':33554432,'cm-cas':33554432,'cx':67108864,'cx-cas':67108864})

    def test_wrong_identity_capacity_revision_firmware_layout_reject(self):
        changes=[(('platform',),'cx'),(('identity','ram_bytes'),67108864),
            (('identity','revision_scope'),'unknown-revision'),(('identity','asic_user_lo'),0),
            (('firmware','target_os'),'6.5'),(('firmware','stock31_raw_sha256'),'0'*64),
            (('layout_id',),'guessed-layout')]
        for keys,value in changes:
            request=example_request();at=request
            for key in keys[:-1]:at=at[key]
            at[keys[-1]]=value
            with self.subTest(keys=keys),self.assertRaises(PlatformError) as error:
                require_offline_build(request,{})
            self.assertEqual(error.exception.code,'UNSUPPORTED_CONFIGURATION')
        request=example_request();request['allow_unknown_revision']=True
        with self.assertRaises(PlatformError):require_offline_build(request,{})

    def test_actual_bytes_required_and_physical_always_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            raw=pathlib.Path(directory)/'wrong.bin';raw.write_bytes(b'not a firmware image')
            with self.assertRaises(PlatformError) as error:
                require_offline_build(example_request(),{k:raw for k in catalog()['qualified_offline_tuple']['input_files']})
            self.assertEqual(error.exception.code,'INPUT_MISMATCH')
        with self.assertRaises(PlatformError) as error:require_physical_launch(example_request())
        self.assertEqual(error.exception.code,'PHYSICAL_NOT_QUALIFIED')


if __name__=='__main__':unittest.main()
