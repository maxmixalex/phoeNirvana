"""Read-only host component controls; no compiler, ARM, image output or NAND."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import si34_diagnostic_after_log as d
import plan_si34_diagnostic_after_log as p
import build_si34_diagnostic_after_log as entry
import admit_si34_diagnostic_after_log as admission


class DiagnosticDeltaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work=ROOT.parent
        cls.runtime=d.read(cls.work/'builds/integrated-standard-r6/runtime/runtime.json')
        cls.original=d.checked(cls.runtime['model_image']).read_bytes()
        cls.save=cls.work/p.MODULES['native_save'][0]
        cls.boot=cls.work/p.MODULES['native_boot_recovery'][0]
        cls.probe=cls.work/p.MODULES['native_oom_probe'][0]
        cls.expected,rows,cls.contract=d.replay(cls.runtime,cls.original,cls.save,cls.boot,cls.probe)
        cls.new=copy.deepcopy(cls.runtime)
        cls.new.update(native_modules=rows,diagnostic_only=True,
                       used_resident_bytes=0x116d7000-cls.runtime['reserved_start'],
                       tail_canary=cls.contract['new_tail_canary'])
        provenance=d.expected_runtime_provenance(cls.runtime,cls.new['elf']['path'])
        cls.new.update(command=provenance['command'],sources=provenance['sources'])

    def delta(self,new=None,image=None):
        return d.runtime_delta(self.runtime,new if new is not None else self.new,self.original,
                               image if image is not None else self.expected,self.save,self.boot,self.probe)

    def test_complete_actual_module_and_PTE_comparison_in_host_RAM(self):
        proof=self.delta()
        self.assertTrue(proof['exact_full_image_reconstruction'])
        self.assertTrue(proof['new_complete_PTE_and_ABI_proof']['private_tables_verified'])
        self.assertEqual(proof['module_contract']['new_tail_canary']['bytes'],151552)
        self.assertEqual(len(self.new['native_modules']),9)
        self.assertFalse(proof['ordinary_execution_admission'])

    def test_baseline_is_exact_production_not_prior_diagnostic(self):
        for key,value in [('diagnostic_only',True),('sectors',15555),('cpu_instances',2),('reserved_end',0x11700000)]:
            with self.subTest(key=key):
                bad=copy.deepcopy(self.runtime);bad[key]=value
                with self.assertRaises(ValueError):d.production_shape(bad)

    def test_unchanged_metadata_is_not_a_broad_ignore_list(self):
        mutations=[('sectors',4096),('private_ttbr',0x11540000),('physical_pages',[]),
                   ('device_regions',[]),('service_symbols',{}),('table_sha256','0'*64),
                   ('storage_identity',{}),('compatibility_patches',[])]
        for key,value in mutations:
            with self.subTest(key=key):
                bad=copy.deepcopy(self.new);bad[key]=value
                with self.assertRaisesRegex(ValueError,'undeclared runtime'):self.delta(bad)

    def test_field_invention_refused(self):
        bad=copy.deepcopy(self.new);bad['hidden_override']=True
        with self.assertRaisesRegex(ValueError,'field set'):self.delta(bad)

    def test_scope_extent_or_any_unchanged_row_refused(self):
        for transform in (lambda x:x.update(diagnostic_only=False),
                          lambda x:x.update(used_resident_bytes=x['used_resident_bytes']+4096),
                          lambda x:x['native_modules'][0].update(bytes=8192),
                          lambda x:x['native_modules'][7].update(symbols={}),
                          lambda x:x['native_modules'].pop()):
            bad=copy.deepcopy(self.new);transform(bad)
            with self.assertRaisesRegex(ValueError,'row/extent/scope'):self.delta(bad)

    def test_bit_changes_outside_or_inside_declared_regions_are_rejected(self):
        for address in (0x10000000,0x10329064,0x110fb000,0x1153c000,0x116cc000,0x116d2000,0x116d4000,0x116d5000,0x116d7000):
            with self.subTest(address=hex(address)):
                bad=bytearray(self.expected);bad[address-d.BASE]^=1
                with self.assertRaisesRegex(ValueError,'exact module/branch reconstruction'):self.delta(image=bad)

    def test_boot_paired_to_production_Save_is_rejected(self):
        old_boot=d.checked(self.runtime['native_modules'][6]['manifest'])
        with self.assertRaisesRegex(ValueError,'pairing'):d.module_contract(self.runtime,self.save,old_boot,self.probe)

    def test_other_trigger_allocator_and_layout_rejected(self):
        module=d.read(self.probe)
        with tempfile.TemporaryDirectory(prefix='diagnostic-module-negative-')as directory:
            path=Path(directory)/'module.json'
            for key,value in [('trigger_attempt',1),('final_pressure_allocator','low-level'),
                              ('diagnostic_pressure_layout','legacy'),('actual_native_NULL_observed',True)]:
                with self.subTest(key=key):
                    bad=copy.deepcopy(module);bad[key]=value;path.write_text(json.dumps(bad))
                    with self.assertRaises(ValueError):d.module_contract(self.runtime,self.save,self.boot,path)

    def test_old_seven_to_eight_revision_still_rejects_nine(self):
        sys.path.insert(0,str(ROOT/'tools/si34_launcher_handoff'))
        import installed_runtime_revision as old
        log=d.checked(self.runtime['native_modules'][7]['manifest'])
        with self.assertRaisesRegex(ValueError,'seven original module'):
            old.runtime_delta(self.runtime,self.new,self.original,self.expected,log)

    def test_new_schema_is_not_legacy_revision(self):
        self.assertNotEqual(d.SCHEMA,'si34-installed-runtime-revision/1')
        self.assertEqual(d.PROBE,'native-OOM-pressure-diagnostic-cm24-v2')

    def test_exact_build_recipe_keeps_storage_and_diagnostic_roles(self):
        candidate=d.read(self.work/'builds/integrated-standard-r6/CANDIDATE.json')
        features=dict(candidate['features'])
        for role,(relative,_)in p.MODULES.items():features[role]=d.pin(self.work/relative)
        features={role:features[role]for role in p.FEATURE_ORDER}
        recipe=p.build_recipe(d.checked(candidate['inputs']),features,Path('/not-created/diagnostic-build'))
        self.assertEqual(list(recipe['stage_commands']),['resident','capsule','runtime','audit','payload','launcher'])
        runtime=recipe['stage_commands']['runtime']
        self.assertEqual(runtime[runtime.index('--sectors')+1],'8192')
        self.assertEqual(runtime[runtime.index('--native-save')+1],str(self.save))
        self.assertEqual(runtime[runtime.index('--native-oom-probe')+1],str(self.probe))
        self.assertFalse(Path('/not-created/diagnostic-build').exists())


class HostEntryTests(unittest.TestCase):
    """Synthetic host control records; no claim of a real diagnostic BUILD."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='diagnostic-entry-host-')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.request_path=self.root/'REQUEST.json';self.request_path.write_text('{}')
        self.request=dict(candidate_output=str(self.root/'not-built'),diagnostic_only=True,
                          ordinary_execution_admission=False,old_installed_revision_schema_reused=False,
                          build_argv=[sys.executable,str(ROOT/'tools/build_si34_candidate.py'),
                                      '--inputs','fixed-inputs','--output',str(self.root/'not-built')])

    def attempt(self,value=None):
        with patch.object(entry,'validate_request',return_value=value or self.request), \
             patch.object(entry.os,'chdir') as chdir,patch.object(entry.os,'execvpe') as execute:
            with self.assertRaises((ValueError,RuntimeError)) as error:entry.build(self.request_path)
            return str(error.exception),chdir,execute

    def test_explicit_entry_executes_only_exact_existing_builder_after_validation(self):
        error,chdir,execute=self.attempt()
        self.assertEqual(error,'exec unexpectedly returned')
        chdir.assert_called_once_with(ROOT)
        execute.assert_called_once()
        args=execute.call_args.args
        self.assertEqual(args[:2],(sys.executable,self.request['build_argv']))
        self.assertEqual(args[2]['PYTHONDONTWRITEBYTECODE'],'1')
        self.assertFalse(Path(self.request['candidate_output']).exists())

    def test_invalid_scope_or_builder_never_executes(self):
        for key,value in [('diagnostic_only',False),('ordinary_execution_admission',True),
                          ('old_installed_revision_schema_reused',True),
                          ('build_argv',[sys.executable,'/another/builder.py'])]:
            bad=copy.deepcopy(self.request);bad[key]=value
            with self.subTest(key=key):
                _,chdir,execute=self.attempt(bad)
                execute.assert_not_called();chdir.assert_not_called()

    def test_existing_output_and_change_during_validation_never_execute(self):
        Path(self.request['candidate_output']).mkdir()
        _,_,execute=self.attempt();execute.assert_not_called()
        Path(self.request['candidate_output']).rmdir()
        def changed(_):
            self.request_path.write_text('{"changed":true}');return self.request
        with patch.object(entry,'validate_request',side_effect=changed), \
             patch.object(entry.os,'execvpe') as execute:
            with self.assertRaisesRegex(ValueError,'identity'):entry.build(self.request_path)
            execute.assert_not_called()

    def test_validation_failure_never_enters_build(self):
        with patch.object(entry,'validate_request',side_effect=ValueError('bad source')), \
             patch.object(entry.os,'execvpe') as execute:
            with self.assertRaisesRegex(ValueError,'bad source'):entry.build(self.request_path)
            execute.assert_not_called()

    def test_new_postbuild_revision_cannot_verify_old_schema(self):
        self.request_path.write_text(json.dumps(dict(schema='si34-installed-runtime-revision/1')))
        with self.assertRaisesRegex(ValueError,'schema/reader'):admission.verify(self.request_path)

    def test_request_regeneration_rejects_unknown_fields_and_type_changes(self):
        base=dict(schema=p.SCHEMA,candidate_output='not-created',diagnostic_only=True)
        for update in ({'unknown':True},{'diagnostic_only':1}):
            bad={**base,**update};self.request_path.write_text(json.dumps(bad))
            with patch.object(p,'request_value',return_value=base):
                with self.assertRaisesRegex(ValueError,'complete diagnostic build request'):
                    p.validate_request(self.request_path)

    def test_publication_rechecks_original_input_and_source_pins(self):
        original=d.pin(self.request_path)
        with patch.object(p,'source_tree',return_value={'source':'before'}):
            p.final_inputs([original],{'source':'before'})
            self.request_path.write_text('{"changed":true}')
            with self.assertRaisesRegex(ValueError,'exact diagnostic input changed'):
                p.final_inputs([original],{'source':'before'})
            with self.assertRaisesRegex(ValueError,'source changed'):
                p.final_inputs([d.pin(self.request_path)],{'source':'after'})


class CandidateLineageTests(unittest.TestCase):
    """Tiny synthetic files exercise host lineage, not ELF/PTE admission."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='diagnostic-lineage-host-')
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        def put(name,value):
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(value if isinstance(value,bytes) else json.dumps(value).encode())
            return d.pin(path)
        image=put('runtime/runtime.model.bin',b'host fixture, not runtime')
        runtime=put('runtime/runtime.json',dict(model_image=image))
        payload=put('payload.pncz.tns',b'host fixture, not PNCZ')
        audit=put('AUDIT.json',{})
        launcher=put('launcher/launcher-live-vfs-experimental.tns',b'host fixture, not PRG')
        build=put('launcher/BUILD.json',dict(runtime=runtime,audit=audit,paired_payload=payload))
        self.request=dict(candidate_output=str(self.root),source=dict(commit='host-fixture'),
                          inputs=put('INPUTS.json',{}),features={},
                          build_recipe=dict(input_files=[],stage_commands={}))
        stages=[]
        for name in ('resident','capsule','runtime','audit','payload','launcher'):
            command=['not-executed',name]
            self.request['build_recipe']['stage_commands'][name]=command
            stages.append(dict(name=name,returncode=0,log=put(name+'.log',b'host fixture'),command=command))
        self.candidate=dict(schema='phoe-si34-offline-candidate-build/1',build_complete=True,
            inputs_unchanged=True,source_tracked_clean=True,diagnostic_only=True,source_commit='host-fixture',
            inputs=self.request['inputs'],features={},input_files=[],stages=stages,
            runtime=runtime,runtime_image=image,payload=payload,audit=audit,launcher=launcher,launcher_build=build)
        for field in ('whole_system_accepted','normal_return_accepted','Ndless_installation_proven',
                      'hardware_admitted','model_executed','NAND_written'):self.candidate[field]=False
        self.path=self.root/'CANDIDATE.json'

    def check_lineage(self,candidate=None):
        self.path.write_text(json.dumps(candidate or self.candidate))
        return admission.candidate_lineage(self.request,self.path)

    def test_exact_host_artifact_graph_is_only_lineage_not_full_admission(self):
        candidate,_,_=self.check_lineage()
        self.assertFalse(candidate['model_executed'])

    def test_missing_stages_wrong_argv_claimed_execution_and_role_swap_rejected(self):
        mutations=[lambda x:x['stages'].pop(),lambda x:x['stages'][0].update(returncode=False),
                   lambda x:x['stages'][1].update(command=['different']),
                   lambda x:x.update(diagnostic_only=False),lambda x:x.update(model_executed=True),
                   lambda x:x.update(runtime_image=x['payload']),
                   lambda x:x['input_files'].append(x['inputs']),
                   lambda x:x.update(source_commit='different')]
        for index,mutate in enumerate(mutations):
            bad=copy.deepcopy(self.candidate);mutate(bad)
            with self.subTest(index=index):
                with self.assertRaises(ValueError):self.check_lineage(bad)

    def test_stage_log_replacement_rejected(self):
        Path(self.candidate['stages'][2]['log']['path']).write_text('replaced')
        with self.assertRaisesRegex(ValueError,'exact diagnostic input changed'):self.check_lineage()


class ProvenanceMetadataTests(unittest.TestCase):
    """Actual source pins; capsule JSON fixtures only, no new built artifacts."""
    @classmethod
    def setUpClass(cls):
        cls.old = d.read(ROOT.parent/'builds/integrated-standard-r6/runtime/runtime.json')
        cls.expected = d.expected_runtime_provenance(cls.old, cls.old['elf']['path'])

    def test_exact_source_order_and_compiler_recipe(self):
        new = copy.deepcopy(self.old)
        new.update(command=self.expected['command'], sources=self.expected['sources'])
        result = d.runtime_provenance(self.old, new)
        self.assertEqual(len(result['sources']), 20)
        self.assertEqual(result['appended_source_role'], 'tools/build_si34_native_oom_probe.py')
        self.assertEqual(len(result['replaced_source_roles']), 2)
        for key, value in [('command',['false-unrelated-compiler-argv']), ('sources',[]),
                           ('sources',self.expected['sources'][:-1]),
                           ('sources',self.expected['sources'] + [self.expected['sources'][0]]),
                           ('sources',list(reversed(self.expected['sources'])))]:
            bad = copy.deepcopy(new); bad[key] = value
            with self.subTest(key=key, count=len(value)), self.assertRaises(ValueError):
                d.runtime_provenance(self.old, bad)

    def capsule_fixture(self):
        output = Path('/not-created/diagnostic-metadata-fixture')
        old_root = Path(self.old['sources'][0]['path']).parents[2]
        old_output = Path(self.old['model_image']['path']).parent.parent
        before = d.read(self.old['capsule']['path'])
        old_bound = d.read(self.old['bound_capsule']['path'])
        old_build = d.read(before['build_receipt']['path'])
        new = copy.deepcopy(self.old)
        for role, relative in dict(capsule='capsule/capsule.json', bound_capsule='runtime/resident-bound-capsule.json',
                                   capsule_image='capsule/pages.bin', bound_capsule_image='runtime/resident-bound-pages.bin',
                                   elf='runtime/gateway.elf', model_image='runtime/runtime.model.bin').items():
            new[role]['path'] = str(output/relative)
        after = copy.deepcopy(before)
        after['source'] = d.pin(ROOT/'tools/publish_si3_resident_physical.py')
        for role, relative in [('initial_elf','resident/resident31.elf'), ('initial_profile_image','resident/profile-image.bin'),
                               ('build_receipt','resident/BUILD.json')]:
            after[role]['path'] = str(output/relative)
        new_build = d.relocate_metadata(old_build, old_root, ROOT, old_output, output)
        new_bound = copy.deepcopy(old_bound)
        for role in ('initial_elf','initial_profile_image','build_receipt','source'):
            new_bound[role] = copy.deepcopy(after[role])
        new_bound['gateway_binding'].update(source_capsule=new['capsule'], source_image=new['capsule_image'], gateway_elf=new['elf'])
        objects = {self.old['capsule']['path']:before, self.old['bound_capsule']['path']:old_bound,
                   before['build_receipt']['path']:old_build,
                   new['capsule']['path']:after, new['bound_capsule']['path']:new_bound,
                   after['build_receipt']['path']:new_build}
        return output, new, objects

    def test_exact_capsule_json_relocation_and_changed_semantics(self):
        # Heavy file pin reading is explicitly mocked: this tests metadata
        # relation semantics and cannot stand in for postbuild admission.
        output, new, objects = self.capsule_fixture()
        def invoke(runtime, data):
            with patch.object(d, 'checked', side_effect=lambda ref:Path(ref['path'])), \
                 patch.object(d, 'read', side_effect=lambda path:data[str(path)]):
                return d.capsule_provenance(self.old, runtime, output)
        result = invoke(new, objects)
        self.assertTrue(result['exact_resident_BUILD_relocation'])
        self.assertFalse(output.exists())
        mutations = [
            lambda runtime,data:runtime['elf'].update(path=self.old['elf']['path']),
            lambda runtime,data:data[runtime['capsule']['path']].update(complete_static_closure=not data[runtime['capsule']['path']]['complete_static_closure']),
            lambda runtime,data:data[runtime['capsule']['path']]['source'].update(sha256='0'*64),
            lambda runtime,data:data[str(output/'resident/BUILD.json')].update(command=['unrelated']),
            lambda runtime,data:data[runtime['bound_capsule']['path']]['gateway_binding'].update(payload=0),
        ]
        for index, mutate in enumerate(mutations):
            runtime, data = copy.deepcopy(new), copy.deepcopy(objects)
            mutate(runtime, data)
            with self.subTest(index=index), self.assertRaises(ValueError):
                invoke(runtime, data)


if __name__=='__main__':unittest.main()
