import copy
import gzip
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch, Mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import standard_cold_installation as install
import standard_cold_control as control
import standard_cold_evidence as evidence
import execute_standard_cold_control as executor


def ref(name, size=1, sha='0'*64):
    return dict(path='/fixture/'+name,bytes=size,sha256=sha)


def cold_plan():
    roles=dict(model=ref('model',3027552,install.MODEL_SHA),boot1=ref('boot1',524288,install.BOOT1_SHA),fixed_time=ref('time'))
    source=dict(schema='si34-standard-committed-control-source/1',roles=roles,
        source_media=ref('parent.raw',install.MEDIA_BYTES),purpose='ordinary-committed-control',
        log_interruption=False,first_format_cut_qualified=False)
    out=Path('/fixture/new-run'); child=out/'media.child.raw'
    return dict(schema=control.PLAN_SCHEMA,source=source,inputs=roles,run_directory=str(out),
        expected_child=dict(source['source_media'],path=str(child)),argv=control.cold_argv(roles,child,out),
        environment=control.environment(roles,child,out),source_pins=control.sources(),kind='fresh-Boot1',
        snapshot_input=None,raw_payload_input=None,ordinary_input_events=[],CPU_RAM_controller_from_source=False,
        log_interruption=False,first_format_cut_qualified=False,guest_executed=False,physical_execution_allowed=False,
        budgets=dict(initial_free_MiB=2200,minimum_free_MiB=1050,RSS_MiB=768,external_wall_seconds=360,
                     guest_us=60000000,instructions=8000000000))


class ColdTests(unittest.TestCase):
    def test_exact_cold_command_has_no_volatile_or_UI_inputs(self):
        plan=cold_plan();control.cold_shape(plan)
        self.assertNotIn('--snapshot-in',plan['argv'])
        self.assertEqual(plan['argv'][plan['argv'].index('--entry')+1],'0')

    def test_first_prefill_rejected_before_file_read(self):
        with patch.object(install,'installation',side_effect=AssertionError('must reject first')):
            with self.assertRaisesRegex(ValueError,'remains disabled'):
                install.ordinary_source('/missing','/missing','/missing',purpose='first-prefill-cut')

    def test_run_without_execute_never_opens_plan_or_process(self):
        with patch.object(executor,'read',side_effect=AssertionError('must reject first')), \
             patch.object(executor.subprocess,'Popen',side_effect=AssertionError('no model')):
            with self.assertRaisesRegex(ValueError,'explicit'):
                executor.run('/missing',None,False)

    def test_actual_CLI_requires_execute(self):
        result=subprocess.run([sys.executable,str(ROOT/'tools/execute_standard_cold_control.py'),
            'run','--plan','/nonexistent'],capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('run --execute',result.stderr)
        self.assertNotIn('FileNotFoundError',result.stderr)

    def test_input_symlink_and_FIFO_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory);(p/'file').write_bytes(b'x');(p/'link').symlink_to(p/'file');os.mkfifo(p/'fifo')
            with self.assertRaises(ValueError):install.pin(p/'link')
            with self.assertRaises(ValueError):install.pin(p/'fifo')

    def test_foreign_frozen_module_cache_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'tools').mkdir();(root/'tools/installed_launcher.py').write_text('')
            with patch.dict(sys.modules,installed_launcher=types.SimpleNamespace(__file__='/foreign/helper.py')):
                with self.assertRaisesRegex(ValueError,'foreign cached'):
                    install.no_foreign_modules(root)


COLD_NEGATIVE={
    'snapshot_argument':lambda p:p['argv'].extend(['--snapshot-in','/old.snp']),
    'snapshot_role':lambda p:p['inputs'].update(snapshot=ref('old.snp')),
    'false_cold_boolean':lambda p:p.update(snapshot_input=ref('old.snp')),
    'entry_6_4':lambda p:p['argv'].__setitem__(p['argv'].index('--entry')+1,'0x10000000'),
    'second_entry':lambda p:p['argv'].extend(['--entry','0']),
    'raw_payload':lambda p:p['argv'].extend(['--load','0x10000000','/payload.bin']),
    'register_write':lambda p:p['argv'].extend(['--register','16','0x13']),
    'created_write':lambda p:p['argv'].extend(['--store','0x114fb644','0']),
    'cold_key':lambda p:p['argv'].extend(['--key-at-us','1','0','1','1']),
    'OS_install':lambda p:p['argv'].extend(['--send-os','/os.tcc']),
    'new_GPIO_model':lambda p:p['inputs']['model'].update(sha256='f'*64),
    'CPU_only':lambda p:p.update(kind='cpu-only'),
    'whole_machine_event_reset':lambda p:p.update(kind='whole-model'),
    'source_RAM_inheritance':lambda p:p.update(CPU_RAM_controller_from_source=True),
    'first_prefill_claim':lambda p:p['source'].update(purpose='first-prefill-cut'),
    'hidden_log_interruption':lambda p:p['source'].update(log_interruption=True),
    'weakened_space':lambda p:p['budgets'].update(initial_free_MiB=1400),
    'writable_parent':lambda p:p['environment'].update(PN_NAND_READONLY='0'),
    'hidden_reset_event':lambda p:p['environment'].update(PN_SI34_ACTION='cpu-only'),
    'wrong_expected_media':lambda p:p['expected_child'].update(sha256='f'*64),
    'source_manifest_dropped':lambda p:p.update(source_pins=[]),
}
for name,mutate in COLD_NEGATIVE.items():
    def test(self, mutate=mutate):
        p=cold_plan();mutate(p)
        with self.assertRaises(ValueError):control.cold_shape(p)
    setattr(ColdTests,'test_reject_'+name,test)


class UIAndInventoryTests(unittest.TestCase):
    def setUp(self):
        self.parent=ref('RESULT.json');self.anchor=ref('ANCHOR.json');self.frame=ref('final.ppm')
        self.review=dict(schema='si34-standard-cold-UI-review/1',parent_result=self.parent,anchor=self.anchor,
            frame=self.frame,reviewer='root',direct_visual_inspection=True,purpose='open-launcher',
            state='stock-exact-r6-launcher-selected',target_native_path=install.MANAGED['candidate'],
            guest_state_modified=False,UI=dict(seconds=1,keys=[[100,0,1,1],[10000,0,1,0]]))
        self.identity=dict(candidate=ref('candidate',47300,'1'*64),payload=ref('payload',7173111,'2'*64),container_bytes=16799744)
        self.rows=[dict(path=install.MANAGED[k],bytes=self.identity[k]['bytes'],sha256=self.identity[k]['sha256'],attr=32)
                   for k in ('candidate','payload')]
        self.rows.append(dict(path=install.CONTAINER,bytes=16799744,sha256='3'*64,attr=32))

    def test_frame_bound_UI_and_current_files(self):
        control.review_ui(self.review,self.parent,self.anchor,self.frame)
        value=install.inventory_shape(self.rows,self.identity)
        self.assertFalse(value['inner_container_parsed'])

    def test_old_completion_payload_rejected(self):
        self.rows[1].update(bytes=6729203,sha256='16af5e45a7974f9a41741dd7864195b245ff2badc4115bcfc79137f422ffdcb3')
        with self.assertRaises(ValueError):install.inventory_shape(self.rows,self.identity)

    def test_case_collision_and_staged_container_rejected(self):
        with self.subTest('collision'):
            with self.assertRaises(ValueError):install.inventory_shape(self.rows+[dict(self.rows[0],path=self.rows[0]['path'].lower())],self.identity)
        with self.subTest('staged'):
            with self.assertRaises(ValueError):install.inventory_shape(self.rows+[dict(self.rows[2],path='A:\\documents\\phoe-os.pnsc.tns')],self.identity)

    def test_correct_length_is_not_old_initial_container_hash(self):
        # A control preserves the current committed object, not an older initial
        # seed hash. This helper explicitly does not infer internal format/UUID.
        self.rows[2]['sha256']='4'*64
        self.assertEqual(install.inventory_shape(self.rows,self.identity)['canonical']['sha256'],'4'*64)

    def test_UI_cannot_swap_time_Boot1_or_model_paths(self):
        roles=cold_plan()['inputs'];anchor=dict(source=dict(roles=roles))
        for name in ('model','boot1','fixed_time'):
            plan=dict(inputs=copy.deepcopy(roles));plan['inputs'][name]['path']='/unrelated'
            with self.subTest(name=name):
                with self.assertRaises(ValueError):control.ui_input_binding(plan,anchor)


UI_NEGATIVE={
    'old_frame':lambda r:r.update(frame=ref('different.ppm')),
    'different_parent':lambda r:r.update(parent_result=ref('other.json')),
    'different_anchor':lambda r:r.update(anchor=ref('other-anchor.json')),
    'no_direct_review':lambda r:r.update(direct_visual_inspection=False),
    'unreviewed_author':lambda r:r.update(reviewer='generated'),
    'selected_wrong_file':lambda r:r.update(target_native_path='A:\\documents\\other.tns'),
    'generic_Home_enter':lambda r:r.update(state='stock-home'),
    'state_injection':lambda r:r.update(guest_state_modified=True),
    'unbounded_duration':lambda r:r['UI'].update(seconds=91),
    'GET_or_PUT':lambda r:r['UI'].update(USB=['put-file']),
    'unreleased_key':lambda r:r['UI'].update(keys=[[100,0,1,1]]),
    'release_without_press':lambda r:r['UI'].update(keys=[[100,0,1,0]]),
    'late_key':lambda r:r['UI'].update(keys=[[100,0,1,1],[1000000,0,1,0]]),
    'observe_with_keys':lambda r:r.update(purpose='observe',state='observe-exact-r6-result'),
}
for name,mutate in UI_NEGATIVE.items():
    def test(self,mutate=mutate):
        mutate(self.review)
        with self.assertRaises(ValueError):control.review_ui(self.review,self.parent,self.anchor,self.frame)
    setattr(UIAndInventoryTests,'test_reject_'+name,test)


class BinaryTests(unittest.TestCase):
    def test_serialized_paths_require_bounded_exact_invocation_names(self):
        header=bytearray(1064)
        for offset,value in ((8,b'/boot1.img\0'),(520,b'/run/media.child.raw\0')):
            header[offset:offset+len(value)]=value
        value=evidence.header_paths(header,'/boot1.img','/run/media.child.raw')
        self.assertFalse(value['header_modified'])
        self.assertEqual(value['paths']['NAND'],'/run/media.child.raw')
        for offset in (8,520):
            for problem in ('unterminated','wrong-path','invalid-utf8'):
                bad=bytearray(header)
                if problem=='unterminated':bad[offset:offset+512]=b'x'*512
                elif problem=='wrong-path':bad[offset:offset+8]=b'/source\0'
                else:bad[offset]=255
                with self.subTest(offset=offset,problem=problem):
                    with self.assertRaises(ValueError):evidence.header_paths(bad,'/boot1.img','/run/media.child.raw')
        with self.assertRaises(ValueError):evidence.header_paths(header[:-1],'/boot1.img','/run/media.child.raw')

    @unittest.skipUnless(os.environ.get('CM_COLD_WORKSPACE'),'set CM_COLD_WORKSPACE for existing serialized header')
    def test_actual_r6_final_header_records_relocated_child_not_parent(self):
        base=Path(os.environ['CM_COLD_WORKSPACE'])/'runs/integrated-standard-r6/first-font-r1/segment'
        plan=json.loads((base/'PLAN.json').read_text());result=json.loads((base/'RESULT.json').read_text())
        with gzip.open(result['paired_state']['snapshot']['path'],'rb') as stream:header=stream.read(1064)
        expected=plan['environment']['PN_AUDIT_SNAPSHOT_FLASH']
        boot1=plan['environment']['PN_AUDIT_SNAPSHOT_BOOT1']
        self.assertEqual(evidence.header_paths(header,boot1,expected)['paths']['NAND'],expected)
        with self.assertRaises(ValueError):
            evidence.header_paths(header,boot1,plan['inputs']['snapshot']['path'])

    def test_real_format_small_delta_and_bad_variants(self):
        valid=b'PNDELTA1'+struct.pack('<4I',2112,65536,6,1)+struct.pack('<I',4)+b'x'*135168
        self.assertEqual(list(evidence.delta_records(io.BytesIO(valid)))[0],(4,b'x'*135168))
        cases=[valid[:-1],valid+b'x',b'PNDELTA0'+valid[8:],valid[:8]+struct.pack('<4I',2048,65536,6,1)+valid[24:],
               valid[:24]+struct.pack('<I',1024)+valid[28:],
               valid[:20]+struct.pack('<I',2)+valid[24:]+valid[24:]]
        for value in cases:
            with self.subTest(size=len(value)):
                with self.assertRaises(ValueError):list(evidence.delta_records(io.BytesIO(value)))

    def test_all_registers_and_split_CPSR_flags(self):
        cpu=bytearray(204);regs=list(range(16));struct.pack_into('<16I',cpu,0,*regs)
        struct.pack_into('<I',cpu,64,0xd3);cpu[68:72]=bytes([1,0,1,0]);struct.pack_into('<II',cpu,72,0x50078,0x10004000)
        s=dict(registers=regs,pc=15,cpsr=0xa00000d3,control=0x50078,ttbr=0x10004000)
        self.assertTrue(evidence.cpu_identity(cpu,s)['CPSR_equal'])
        for position in [0,60,64,68,69,70,71,72,76]:
            bad=bytearray(cpu);bad[position]^=1
            with self.subTest(position=position):
                with self.assertRaises(ValueError):evidence.cpu_identity(bad,s)
        bad=bytearray(cpu);bad[68]=2
        with self.assertRaises(ValueError):evidence.cpu_identity(bad,s)

    @unittest.skipUnless(os.environ.get('CM_COLD_WORKSPACE'),'set CM_COLD_WORKSPACE for original header/trace controls')
    def test_actual_frozen_CPU_header_layout(self):
        workspace=Path(os.environ['CM_COLD_WORKSPACE'])
        header=workspace/'recovery/ordinary-base/cp15-model/core-usb-pmu-pl022-v2'
        with tempfile.TemporaryDirectory() as directory:
            binary=Path(directory)/'layout'
            result=subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-I',str(header),
                str(ROOT/'tests/cm_cold_cpu_layout.c'),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            layout=json.loads(subprocess.check_output([str(binary)],text=True))
        self.assertEqual(layout,dict(arm_bytes=204,registers=0,cpsr_low28=64,NZCV=[68,69,70,71],control=72,ttbr=76))

    @unittest.skipUnless(os.environ.get('CM_COLD_WORKSPACE'),'set CM_COLD_WORKSPACE for preserved audit text')
    def test_actual_historical_cold_audit_and_mutated_prefix(self):
        # Existing old model observation only: no media is read, and this is not
        # evidence of a new current-r6 cold run.
        sys.path.insert(0,str(ROOT/'tools/si34_launcher_handoff'))
        from live_model_profile import cp15_coverage
        p=Path(os.environ['CM_COLD_WORKSPACE'])/'reset-transaction-r1/cut-descriptor-r1/segment-1-cold-boot1/nand.jsonl'
        rows=evidence.read_rows(p);count=next(r['dirty_blocks'] for r in rows if r['kind']=='summary')
        blocks=sorted({r['block'] for r in rows if r['kind']=='mutation-intent'})
        self.assertEqual(len(blocks),count)
        delta=dict(blocks=[dict(index=i) for i in blocks])
        self.assertTrue(evidence.audit_rows(rows,delta,cp15_coverage,True)['actual_fresh_initialize'])
        with self.assertRaises(ValueError):
            evidence.audit_rows(rows,dict(blocks=[dict(index=(i+1)%1024) for i in blocks]),cp15_coverage,True)
        for change in ('resume','gap','no_footer','wrong_command','wrong_count'):
            bad=copy.deepcopy(rows)
            if change=='resume':bad[1]['kind']='snapshot-resume-begin'
            elif change=='gap':bad[1]['seq']=2
            elif change=='no_footer':bad.pop()
            elif change=='wrong_command':next(r for r in bad if r['kind']=='mutation-committed')['value']=0xff
            else:next(r for r in bad if r['kind']=='summary')['program_attempts']+=1
            with self.subTest(change=change):
                with self.assertRaises(ValueError):evidence.audit_rows(bad,delta,cp15_coverage,True)

    @unittest.skipUnless(os.environ.get('CM_COLD_WORKSPACE'),'set CM_COLD_WORKSPACE for preserved trace/Boot1')
    def test_actual_Boot1_first_instruction_and_no_resume_substitution(self):
        root=Path(os.environ['CM_COLD_WORKSPACE'])
        base=root/'reset-transaction-r1/cut-descriptor-r1/segment-1-cold-boot1'
        rows=evidence.read_rows(base/'trace.jsonl');summary=json.loads((base/'summary.json').read_text())
        boot1=install.pin(root/'recovery/inputs/history-entry/history/inputs/boot1.img')
        self.assertTrue(control.boot_entry_trace(rows,summary,boot1)['initial_reset_CPU_fields_observed'])
        first=next(r for r in rows if r['kind']=='pc-watch' and r['pc']==0)
        for name,value in [('step',1),('cpsr',0x13),('control',0),('ttbr',0x10004000),('opcode',0)]:
            old=first[name];first[name]=value
            with self.subTest(name=name):
                with self.assertRaises(ValueError):control.boot_entry_trace(rows,summary,boot1)
            first[name]=old

    @unittest.skipUnless(os.environ.get('CM_COLD_WORKSPACE'),'set CM_COLD_WORKSPACE for preserved ordinary audit')
    def test_actual_r6_resume_audit_uses_inherited_dirty_flags(self):
        sys.path.insert(0,str(ROOT/'tools/si34_launcher_handoff'))
        from live_model_profile import cp15_coverage
        base=Path(os.environ['CM_COLD_WORKSPACE'])/'runs/integrated-standard-r6/first-font-r1/segment'
        plan=json.loads((base/'PLAN.json').read_text())
        # Existing compressed snapshot header only; no RAM/media output.
        flags=evidence.initial_dirty_blocks(plan['inputs']['snapshot']['path'])
        rows=evidence.read_rows(base/'nand.jsonl.gz')
        blocks=sorted(set(flags)|{r['block'] for r in rows if r['kind']=='mutation-intent'})
        delta=dict(blocks=[dict(index=i) for i in blocks])
        result=evidence.audit_rows(rows,delta,cp15_coverage,False,flags)
        self.assertFalse(result['actual_fresh_initialize'])
        self.assertEqual(result['counts']['mutation-committed'],1298)
        with self.assertRaises(ValueError):evidence.audit_rows(rows,delta,cp15_coverage,True)
        with self.assertRaises(ValueError):evidence.audit_rows(rows,delta,cp15_coverage,False,())


class AncestryTests(unittest.TestCase):
    """Small actual JSON/pin chain; expensive byte validator is an explicit stub.

    These test graph/marker binding only. No synthetic pair is admitted by the
    real model/storage validator or presented as a cold observation.
    """
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.base=Path(self.temp.name)
        self.roles=cold_plan()['inputs'];self.anchor_ref=ref('anchor.json')
        self.pair=dict(snapshot=ref('cold.snp'),NAND=ref('cold.raw',install.MEDIA_BYTES))
        self.cold=self.write('cold-result.json',dict(schema=control.RESULT_SCHEMA,summary={}))
        self.anchor=dict(source=dict(roles=self.roles),cold=dict(result=self.cold,paired_state=self.pair,frame=ref('cold.ppm')))

    def write(self,name,value):
        p=self.base/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(value));return install.pin(p)

    def plan(self,parent,pair,frame,label):
        ui=dict(seconds=1,keys=[]);out=self.base/label
        review=dict(schema='si34-standard-cold-UI-review/1',parent_result=parent,anchor=self.anchor_ref,
            frame=frame,reviewer='root',direct_visual_inspection=True,purpose='observe',
            state='observe-exact-r6-result',target_native_path=install.MANAGED['candidate'],guest_state_modified=False,UI=ui)
        inputs=dict(self.roles,snapshot=pair['snapshot'])
        return dict(schema=control.UI_PLAN_SCHEMA,anchor=self.anchor_ref,parent_result=parent,parent_pair=pair,
            review=self.write(label+'-review.json',review),UI=ui,inputs=inputs,run_directory=str(out),
            source_pins=control.sources(),expected_child=dict(pair['NAND'],path=str(out/'media.child.raw')),
            argv=control.ui_argv(inputs,out,ui),environment=control.environment(self.roles,out/'media.child.raw',out),
            guest_executed=False,physical_execution_allowed=False,new_installation_allowed=False,log_interruption=False,
            budgets=dict(initial_free_MiB=2200,minimum_free_MiB=1050,RSS_MiB=768,external_wall_seconds=360,
                         guest_us=1000000,instructions=12000000000))

    def test_actual_small_json_chain_and_role_frame_forks(self):
        first=self.plan(self.cold,self.pair,self.anchor['cold']['frame'],'one')
        first_ref=self.write('one-plan.json',first)
        next_pair=dict(snapshot=ref('one.snp'),NAND=ref('one.raw',install.MEDIA_BYTES))
        proof=dict(paired_state=next_pair,frame=ref('one.ppm'))
        result=self.write('one/RESULT.json',dict(schema=control.UI_RESULT_SCHEMA,plan=first_ref,summary={},
            model_segment_accepted=True,original_inputs_still_unchanged=True,
            independent_storage_checks=control.storage_proof(proof)))
        proof.update(result=result,plan=first_ref)
        second=self.plan(result,next_pair,ref('one.ppm'),'two')
        with patch.object(control,'episode',return_value=proof) as recompute:
            control._validate_ui_chain(second,self.anchor_ref,self.anchor,0)
            self.assertEqual(recompute.call_count,1)
        for kind in ('foreign_anchor','wrong_pair','role_swap','different_frame'):
            bad=copy.deepcopy(second)
            if kind=='foreign_anchor':bad['anchor']=ref('foreign')
            elif kind=='wrong_pair':bad['parent_pair']['NAND']['sha256']='f'*64
            elif kind=='role_swap':
                bad['inputs']['fixed_time']=ref('foreign-preload')
                bad['environment']['LD_PRELOAD']='/fixture/foreign-preload'
            else:
                review=install.read(bad['review']['path']);review['frame']=ref('old.ppm')
                bad['review']=self.write('bad-review.json',review)
            with self.subTest(kind=kind), patch.object(control,'episode',return_value=proof):
                with self.assertRaises(ValueError):control._validate_ui_chain(bad,self.anchor_ref,self.anchor,0)

    def test_old_live_result_schema_cannot_enter_new_lane(self):
        old=self.write('old-live.json',dict(schema='si34-live-launcher-model-result/2',summary={}))
        plan=self.plan(old,self.pair,ref('old.ppm'),'old')
        with self.assertRaisesRegex(ValueError,'foreign UI parent'):
            control._validate_ui_chain(plan,self.anchor_ref,self.anchor,0)

    def test_ancestry_bound_precedes_file_IO(self):
        with patch.object(control,'ui_shape',side_effect=AssertionError('must reject first')):
            with self.assertRaisesRegex(ValueError,'explicit bound'):
                control._validate_ui_chain({},self.anchor_ref,self.anchor,8)


class FinalReceiptTests(unittest.TestCase):
    """Only receipt binding is stubbed; small files/pins are actual bytes."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.base=Path(self.temp.name)
        self.plan=self.base/'PLAN.json';self.plan.write_text(json.dumps(dict(run_directory=str(self.base))))
        self.result=self.base/'RESULT.json'
        self.log=self.base/'model.log';self.log.write_text('first raw execution log\n')
        self.proof=dict(plan=install.pin(self.plan),paired_state={},audit={'count':1},
                        outputs={'model.log':install.pin(self.log)})
        self.receipt=dict(model_segment_accepted=True,original_inputs_still_unchanged=True,
                          independent_storage_checks=control.storage_proof(self.proof))
        self.result.write_text(json.dumps(self.receipt));self.proof['result']=install.pin(self.result)

    def test_exact_final_receipt_matches_recomputed_evidence(self):
        with patch.object(control,'episode',return_value=self.proof):
            self.assertEqual(control.final_episode(self.plan,self.result),self.proof)

    def test_internal_process_and_observed_paths_never_admitted(self):
        for name in ('PROCESS-RESULT.json','OBSERVED-PAIR.json','renamed-result.json'):
            path=self.base/name;path.write_text(json.dumps(self.receipt))
            with self.subTest(name=name),patch.object(control,'episode',side_effect=AssertionError('must reject first')):
                with self.assertRaisesRegex(ValueError,'final accepted RESULT'):
                    control.final_episode(self.plan,path)

    def test_incomplete_acceptance_or_original_stability_rejected(self):
        for key in ('model_segment_accepted','original_inputs_still_unchanged'):
            for value in (False,None,1):
                record=dict(self.receipt);record[key]=value;self.result.write_text(json.dumps(record))
                with self.subTest(key=key,value=value),patch.object(control,'episode',side_effect=AssertionError('must reject first')):
                    with self.assertRaisesRegex(ValueError,'final accepted RESULT'):
                        control.final_episode(self.plan,self.result)

    def test_same_derived_counts_cannot_replace_raw_log(self):
        self.log.write_text('replacement with identical derived count\n')
        self.proof['outputs']['model.log']=install.pin(self.log)
        with patch.object(control,'episode',return_value=self.proof):
            with self.assertRaisesRegex(ValueError,'recomputed bytes'):
                control.final_episode(self.plan,self.result)

    def test_receipt_changed_during_recomputation_is_rejected(self):
        self.result.write_text(json.dumps(dict(self.receipt,extra='later replacement')))
        with patch.object(control,'episode',return_value=self.proof):
            with self.assertRaisesRegex(ValueError,'recomputed bytes'):
                control.final_episode(self.plan,self.result)


class ProcessLifetimeTests(unittest.TestCase):
    """No guest process: fake Popen exercises the actual monitor/finally path."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.base=Path(self.temp.name)
        self.proc=Mock(pid=999999999);self.proc.poll.return_value=None
        def waited(timeout=None):
            self.proc.poll.return_value=-15
            return -15
        self.proc.wait.side_effect=waited

    def test_host_IO_error_reaps_live_process_before_log_close(self):
        with patch.object(executor.subprocess,'Popen',return_value=self.proc) as launched, \
             patch.object(executor.shutil,'disk_usage',side_effect=OSError('host disk query failed')):
            with self.assertRaisesRegex(OSError,'host disk query failed'):
                executor.monitored_process(['/never-executed-model'],{},self.base,cold_plan()['budgets'],executor.time.monotonic())
            self.proc.terminate.assert_called_once();self.proc.wait.assert_called_once_with(timeout=3)
            self.assertTrue(launched.call_args.kwargs['stdout'].closed)

    def test_keyboard_interrupt_reaps_live_process(self):
        with patch.object(executor.subprocess,'Popen',return_value=self.proc), \
             patch.object(executor.shutil,'disk_usage',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                executor.monitored_process(['/never-executed-model'],{},self.base,cold_plan()['budgets'],executor.time.monotonic())
            self.proc.terminate.assert_called_once();self.proc.wait.assert_called_once_with(timeout=3)

    def test_termination_timeout_kills_and_reaps(self):
        self.proc.wait.side_effect=[subprocess.TimeoutExpired('fake',3),-9]
        executor.stop_process(self.proc)
        self.proc.terminate.assert_called_once();self.proc.kill.assert_called_once()
        self.assertEqual(self.proc.wait.call_count,2)

    def test_already_exited_process_not_signaled(self):
        self.proc.poll.return_value=0;executor.stop_process(self.proc)
        self.proc.terminate.assert_not_called();self.proc.kill.assert_not_called();self.proc.wait.assert_not_called()


if __name__=='__main__':unittest.main()
