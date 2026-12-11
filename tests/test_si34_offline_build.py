"""Admission, relocation and false-success boundaries; no compiler/guest runs."""
from contextlib import ExitStack, redirect_stdout, redirect_stderr
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import build_si34_offline as build
from build_si3_model import reproducible_environment
from publish_si3_resident_physical import PinnedResolver
from phoeplatform import PlatformError, example_request


class RelocationTests(unittest.TestCase):
    def test_explicit_relocation_preserves_original_receipt_and_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);old=root/'old';new=root/'new';old.mkdir();new.mkdir()
            (old/'x').write_bytes(b'original');(new/'x').write_bytes(b'original')
            expected=build.file_pin(old/'x');frozen=copy.deepcopy(expected)
            resolver=PinnedResolver([str(old)+'='+str(new)])
            self.assertEqual(resolver.resolve(expected),new/'x')
            self.assertEqual(expected,frozen)
            self.assertEqual(resolver.records[0]['original_pin'],frozen)
            self.assertEqual(resolver.records[0]['resolved_pin'],build.file_pin(new/'x'))
            (new/'x').write_bytes(b'changed!')
            with self.assertRaises(ValueError):resolver.resolve(expected)
            (new/'x').unlink()
            with self.assertRaises(OSError):resolver.resolve(expected)
            self.assertEqual((old/'x').read_bytes(),b'original')  # no fallback or mutation

    def test_prefix_boundary_specificity_and_invalid_rules(self):
        r=PinnedResolver(['/old=/new','/old/nested=/elsewhere'])
        self.assertEqual(r.path('/old/nested/file'),Path('/elsewhere/file'))
        self.assertEqual(r.path('/oldish/file'),Path('/oldish/file'))
        for values in [['relative=/new'],['/old=relative'],['/old/../x=/new'],
                       ['/old=/new','/old=/other'],['/old=/old/sub'],['/old'],['/old=']]:
            with self.subTest(values=values),self.assertRaises(ValueError):PinnedResolver(values)

    def test_malformed_pin_and_default_compatibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'x';p.write_bytes(b'x');expected=build.file_pin(p)
            r=PinnedResolver();self.assertEqual(r.resolve(expected),p)
            for key,value in [('bytes',True),('bytes',-1),('sha256','bad'),('path','relative')]:
                bad={**expected,key:value}
                with self.subTest(key=key,value=value),self.assertRaises(ValueError):r.resolve(bad)


class BuildBoundaries(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        paths={}
        for name in ['stock31_raw','cm24_raw','cm24_captured_raw','arm_compiler','reference_capsule']:
            p=self.base/name;p.write_bytes(b'fixture-'+name.encode());paths[name]=p
        request=self.base/'request.json';request.write_text(json.dumps(example_request(build.TUPLE)))
        self.args=types.SimpleNamespace(**paths,request=request,reference_model=None,
            relocate_prefix=[],output=self.base/'fresh',plan_only=False,reproducible=False)
        self.platform=dict(qualified_tuple_id=build.TUPLE,storage_backend='original-physical',
            input_files={k:build.file_pin(paths[k]) for k in ['stock31_raw','cm24_raw','cm24_captured_raw']},
            evidence_files=[],layout=dict(ram_base=0x10000000,ram_bytes=32<<20,gateway_start=0x11538000,
                gateway_end=0x1153c000,resident_start=0x1153c000,resident_end=0x116fc000,
                resident_reservation_bytes=1792<<10,cpu_instances=1))
        self.observations=dict(reference=build.file_pin(paths['reference_capsule']),
            profiles=[paths['reference_capsule']]*9,logical=[paths['reference_capsule']],
            original_profiles=['/old/profile']*9,original_logical=['/old/logical'],
            reference_elf=paths['reference_capsule'])
        self.output=io.StringIO()

    def fake_admission(self):
        stack=ExitStack()
        stack.enter_context(patch.object(build,'exact_platform',return_value=self.platform))
        stack.enter_context(patch.object(build,'observation_inputs',return_value=self.observations))
        stack.enter_context(patch.object(build,'source_paths',return_value=[]))
        stack.enter_context(patch.object(build.shutil,'disk_usage',return_value=types.SimpleNamespace(free=4<<30)))
        stack.enter_context(redirect_stdout(self.output))
        return stack

    def completed_stage(self,name,command,out):
        files={'resident':'resident/resident31.elf','capsule':'capsule/pages.bin',
            'runtime':'runtime/runtime.model.bin','model':'model/headless-usb-pmu-pl022-v2/phoe-harness'}
        p=out/files[name];p.parent.mkdir(parents=True);p.write_bytes(b'fresh-'+name.encode())
        if name=='runtime':
            (out/'runtime/runtime.json').write_text(json.dumps(dict(resident_reservation_kib=1792,
                reserved_start=0x1153c000,reserved_end=0x116fc000,complete_static_closure=False,
                lower_barrier_qualified=False,physical_barrier_value=2)))
        return dict(name=name,command=command,returncode=0,timed_out=False)

    def test_unknown_request_and_wrong_firmware_never_start_stages(self):
        for bad_request in [True,False]:
            with self.subTest(bad_request=bad_request):
                args=copy.deepcopy(self.args);args.output=self.base/str(bad_request)
                if bad_request:
                    request=example_request(build.TUPLE);request['identity']['ram_bytes']+=1
                    args.request.write_text(json.dumps(request))
                else:args.request.write_text(json.dumps(example_request(build.TUPLE)))
                with patch.object(build,'run_stage') as run,redirect_stdout(self.output):
                    self.assertEqual(build.build(args),1);run.assert_not_called()
                result=build.read_json(args.output/'RESULT.json')
                self.assertEqual(result['status'],'FAIL');self.assertFalse(result['build_completed'])
                self.assertEqual(result['error_type'],'PlatformError')

    def test_registered_logical_tuple_and_different_layout_reject(self):
        for changed in [{'qualified_tuple_id':'cm-cas-observed-si3-logical-r1'},
                        {'layout':{**self.platform['layout'],'resident_end':0x1173c000}}]:
            with patch.object(build,'require_offline_build',return_value={**self.platform,**changed}):
                with self.assertRaises(PlatformError):build.exact_platform({}, {})

    def test_plan_has_only_four_build_stages_and_no_acceptance(self):
        self.args.plan_only=True
        with self.fake_admission(),patch.object(build,'run_stage') as run:
            self.assertEqual(build.build(self.args),0);run.assert_not_called()
        result=build.read_json(self.args.output/'RESULT.json')
        self.assertEqual(result['status'],'PLAN_READY')
        self.assertFalse(result['build_completed']);self.assertFalse(result['byte_identity_passed'])
        self.assertEqual([r['stage'] for r in result['commands']],['resident','capsule','runtime','model'])
        commands=[r['argv'] for r in result['commands']]
        self.assertIn('--physical',commands[0]);self.assertIn('--cleanup-fix',commands[2])
        self.assertEqual(commands[2][commands[2].index('--resident-kib')+1],'1792')
        self.assertIn('--physical-backend',commands[3]);self.assertIn('--sparse-host-flags',commands[3])
        for key in ['stage_acceptance','guest_executed','model_executed','physical_execution_allowed']:
            self.assertFalse(result[key])

    def test_reproducible_flag_is_explicit_and_does_not_change_old_expected_hashes(self):
        old=copy.deepcopy(build.EXPECTED)
        plain=build.stage_plan(self.args,self.args.output,self.platform,self.observations)
        self.assertNotIn('--reproducible',plain[-1][1])
        self.args.reproducible=True
        changed=build.stage_plan(self.args,self.args.output,self.platform,self.observations)
        self.assertIn('--reproducible',changed[-1][1]);self.assertEqual(changed[:3],plain[:3])
        self.assertEqual(build.EXPECTED,old)

    def test_debug_path_mapping_preserves_flags_and_quotes_space(self):
        import shlex
        original={'CFLAGS':'-fno-omit-frame-pointer','CXXFLAGS':'-O1','PATH':'preserve'}
        env,receipt=reproducible_environment(self.base/'a path',original)
        self.assertEqual(original,{'CFLAGS':'-fno-omit-frame-pointer','CXXFLAGS':'-O1','PATH':'preserve'})
        self.assertEqual(env['PATH'],'preserve')
        for key in ['CFLAGS','CXXFLAGS']:
            flags=shlex.split(env[key]);self.assertEqual(flags[-1],receipt['compiler_flag'])
            self.assertEqual(flags[:-1],shlex.split(original[key]))
            self.assertNotIn('-g0',flags);self.assertNotIn('-s',flags)
        self.assertTrue(receipt['debug_information_retained']);self.assertFalse(receipt['stage_acceptance'])

    def test_stage_failure_is_saved_and_stops_following_stages(self):
        def execute(name,command,out):
            if name=='capsule':return dict(name=name,returncode=7,timed_out=False)
            return self.completed_stage(name,command,out)
        with self.fake_admission(),patch.object(build,'run_stage',side_effect=execute) as run:
            self.assertEqual(build.build(self.args),1)
        self.assertEqual(run.call_count,2)
        result=build.read_json(self.args.output/'RESULT.json')
        self.assertEqual(result['stages'][-1]['returncode'],7)
        self.assertFalse(result['build_completed']);self.assertFalse(result['byte_identity_passed'])

    def test_zero_exit_codes_cannot_hide_output_byte_mismatch(self):
        with self.fake_admission(),patch.object(build,'run_stage',side_effect=self.completed_stage),\
             patch.object(build,'elf_difference',return_value={'PT_LOAD_identity_equal':True}):
            self.assertEqual(build.build(self.args),1)
        result=build.read_json(self.args.output/'RESULT.json')
        self.assertTrue(result['build_completed']);self.assertFalse(result['byte_identity_passed'])
        self.assertEqual(result['status'],'FAIL');self.assertFalse(result['stage_acceptance'])
        self.assertEqual(len(result['artifacts']),4)

    def test_mid_build_input_change_is_failure_even_when_artifacts_match(self):
        def execute(name,command,out):
            stage=self.completed_stage(name,command,out)
            if name=='resident':self.args.cm24_raw.write_bytes(b'changed during build')
            return stage
        def matched(path,expected):return dict(actual=build.file_pin(path),expected=expected,bytes_equal=True,sha256_equal=True)
        with self.fake_admission(),patch.object(build,'run_stage',side_effect=execute),\
             patch.object(build,'artifact_comparison',side_effect=matched):
            self.assertEqual(build.build(self.args),1)
        result=build.read_json(self.args.output/'RESULT.json')
        self.assertFalse(result['input_and_source_bytes_unchanged'])
        self.assertFalse(result['byte_identity_passed']);self.assertEqual(result['status'],'FAIL')

    def test_existing_output_is_never_reused(self):
        self.args.output.mkdir();marker=self.args.output/'RESULT.json';marker.write_bytes(b'preserved')
        with self.assertRaises(FileExistsError):build.build(self.args)
        self.assertEqual(marker.read_bytes(),b'preserved')

    def test_changed_since_admission_is_rejected_before_compiler(self):
        self.args.cm24_raw.write_bytes(b'changed after admitted pin')
        with self.fake_admission(),patch.object(build,'run_stage') as run:
            self.assertEqual(build.build(self.args),1);run.assert_not_called()
        self.assertIn('between admission',build.read_json(self.args.output/'RESULT.json')['error'])

    def test_stage_records_actual_control_process_exit_and_log(self):
        self.args.output.mkdir()
        stage=build.run_stage('fixture',[sys.executable,'-c','print("build-control fixture"); raise SystemExit(7)'],self.args.output)
        self.assertEqual(stage['returncode'],7);self.assertFalse(stage['timed_out'])
        self.assertEqual((self.args.output/'fixture.log').read_text(),'build-control fixture\n')
        self.assertEqual(stage['log'],build.file_pin(self.args.output/'fixture.log'))

    def test_low_space_rejects_before_compiler(self):
        with self.fake_admission(),patch.object(build.shutil,'disk_usage',return_value=types.SimpleNamespace(free=1<<30)),\
             patch.object(build,'run_stage') as run:
            self.assertEqual(build.build(self.args),1);run.assert_not_called()
        self.assertIn('1.3GiB',build.read_json(self.args.output/'RESULT.json')['error'])


if __name__=='__main__':unittest.main()
