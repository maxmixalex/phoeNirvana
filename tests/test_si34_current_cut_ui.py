# SPDX-License-Identifier: MIT
"""Synthetic admission tests; no proprietary input, model or guest execution."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
spec=importlib.util.spec_from_file_location('current_cut_ui',ROOT/'tools/si34_current_cut_ui.py')
M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)


class CurrentCutTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.ui={'seconds':4,'usb_protocol':'nnse','keys':[[100000,0,9,1],[190000,0,9,0]]}
        self.roles={}
        for key in ('binary','boot1','fixed_time','snapshot','media'):
            p=self.root/key;p.write_bytes(('synthetic '+key).encode());self.roles[key]=M.pin(p)
        self.pair={key:self.roles[key]for key in ('snapshot','media')}
        self.roles={key:self.roles[key]for key in ('binary','boot1','fixed_time')}

    def test_minimal_plan_is_action_none_no_injection(self):
        p=M.invocation(self.ui,self.pair,self.roles,self.root/'output')
        self.assertEqual((p['action'],p['trigger'],p['trigger_value']),('none','none',0))
        self.assertFalse(p['cold_boot1_start']);self.assertFalse(p['raw_payload_intervention'])
        self.assertTrue(p['cpu_state_from_snapshot'])
        for flag in ('--load','--entry','--set32','--reg','--stop-after-usb','--send-file','--get-file'):
            self.assertNotIn(flag,p['argv'])
        self.assertEqual((p['minimum_free_MiB'],p['running_free_MiB']),(2200,1050))
        self.assertFalse((self.root/'output').exists())

    def test_unknown_fields_and_reset_or_payload_refused(self):
        for key in ('action','trigger','entry','payload','snapshot','nand','usb_actions','send','get','execute'):
            with self.subTest(key=key),self.assertRaises(ValueError):M.ui_contract(dict(self.ui,**{key:'unsafe'}))

    def test_protocol_missing_unknown_refused(self):
        for value in (None,'auto','NNSE',True):
            with self.subTest(value=value),self.assertRaises(ValueError):M.ui_contract(dict(self.ui,usb_protocol=value))
        x=dict(self.ui);del x['usb_protocol']
        with self.assertRaises(ValueError):M.ui_contract(x)

    def test_limits_types_and_order(self):
        changes=[('seconds',0),('seconds',91),('seconds',True),('rss_mib',769),('wall_seconds',361),
                 ('keys',[[2,0,1,1],[1,0,1,0]]),('keys',[[1,16,1,1]]),('keys',[[1,0,1,True]]),
                 ('touch',[[1,float('nan'),.5,1,0]]),('touch',[[1,True,.5,1,0]]),
                 ('watch_pc',[[1]]),('watch_pc',[0x10000001]),('watch_pc',[0x10000000]*2),('vbus',[[1,1],[1,0]])]
        for key,value in changes:
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):M.ui_contract(dict(self.ui,**{key:value}))

    def test_vbus_separate_and_touch_plan(self):
        with self.assertRaises(ValueError):M.ui_contract(dict(self.ui,vbus=[[500000,1]]))
        p=M.invocation({'seconds':2,'usb_protocol':'native','vbus':[[500000,1]]},self.pair,self.roles,self.root/'output')
        self.assertIn('--usb-vbus-at-us',p['argv'])
        p=M.invocation({'seconds':2,'usb_protocol':'nnse','touch':[[500000,.3,.7,1,0]]},self.pair,self.roles,self.root/'output')
        self.assertIn('--touch-at-us',p['argv'])

    def test_bad_pin_missing_symlink_and_wrong_media(self):
        row=dict(self.pair['media'],sha256='0'*64)
        with self.assertRaises(ValueError):M.checked(row)
        link=self.root/'link';link.symlink_to(self.root/'media')
        with self.assertRaises(ValueError):M.pin(link)
        for key,value in [('path','relative'),('bytes',True),('extra',1)]:
            with self.subTest(key=key),self.assertRaises(ValueError):M.checked(dict(self.pair['media'],**{key:value}))
        bad=copy.deepcopy(self.pair);bad['media']=row
        with self.assertRaises(ValueError):M.invocation(self.ui,bad,self.roles,self.root/'out')

    def test_duplicate_json_refused(self):
        p=self.root/'bad.json';p.write_text('{"a":1,"a":2}')
        with self.assertRaises(ValueError):M.load(p)

    def anchor(self):
        a=dict(schema=M.ANCHOR_SCHEMA,passed=False,final_pair=self.pair,interrupted_pair={'snapshot':{}})
        for k in ('original_failure_preserved','control_full_state_comparison_recomputed',
                  'cold_snapshot_full_media_delta_RAM_SRAM_Boot_suffix_verified','model_cut_and_clean_cold_Boot1_completed',
                  'committed_NAND_only','strict_reopen_pending','semantic_file_comparison_pending'):a[k]=True
        for k in ('source_deletion_allowed','whole_system_durability_qualified','physical_execution',
                  'guest_or_model_executed_by_revalidation','guest_memory_or_NAND_modified','original_evidence_modified'):a[k]=False
        return a

    def test_anchor_must_preserve_failure_and_unqualified_scope(self):
        a=self.anchor();M.anchor_header(a)
        for key,value in [('schema','si34-wfi-stock-segment/3'),('passed',True),('committed_NAND_only',False),
                          ('original_failure_preserved',False),('source_deletion_allowed',True),
                          ('strict_reopen_pending',False),('final_pair',a['interrupted_pair'])]:
            with self.subTest(key=key),self.assertRaises(ValueError):M.anchor_header(dict(a,**{key:value}))

    def test_original_parent_and_refusal_cannot_be_relabelled(self):
        for schema in ('si34-wfi-stock-segment/3','si34-v3-save-reset-segment/1',M.ANCHOR_SCHEMA):
            with self.subTest(schema=schema),self.assertRaises(ValueError):M.parent_header({'schema':schema,'clean':True},{})
        result={k:None for k in M.RESULT_FIELDS};result.update(schema=M.RESULT_SCHEMA,clean=False,SI5_qualified=False,
            strict_reopen_qualified=False,physical_execution=False,semantic_file_comparison_pending=True)
        with self.assertRaises(ValueError):M.parent_header(result,{})
        result['clean']=True;result['unexpected']=1
        with self.assertRaises(ValueError):M.parent_header(result,{})

    def test_wrong_anchor_in_own_request_refused(self):
        request={k:None for k in M.REQUEST_FIELDS};request.update(schema=M.REQUEST_SCHEMA,anchor={'wrong':True})
        p=self.root/'request.json';p.write_text(json.dumps(request))
        result={k:None for k in M.RESULT_FIELDS};result.update(schema=M.RESULT_SCHEMA,request=M.pin(p),clean=True,
            SI5_qualified=False,strict_reopen_qualified=False,physical_execution=False,semantic_file_comparison_pending=True)
        with self.assertRaises(ValueError):M.parent_header(result,{'correct':True})

    def summary(self):
        return dict(machine_resets=0,scheduler_resets=0,exception_counts=[0]*8,usb_pmu={'fault_count':0},
            usb_actions_started=False,usb_actions=[],usb_protocol='nnse',timed_touch_events=[],
            timed_key_events=[dict(requested_ns=x[0]*1000,row=x[1],col=x[2],pressed=bool(x[3]),applied=True)for x in self.ui['keys']],
            usb_vbus_events=[],usb_vbus_events_complete=True,pc_watches=[])

    def test_all_requested_inputs_must_apply_no_reset_or_queue(self):
        s=self.summary();M.inputs_applied(M.ui_contract(self.ui),s)
        for key,value in [('machine_resets',1),('machine_resets',False),('pc_watches',[dict(pc=1,hits=1,records=1)]),('usb_actions_started',True),('usb_protocol','navnet'),
                          ('usb_vbus_events_complete',False),('timed_key_events',[])]:
            with self.subTest(key=key),self.assertRaises(ValueError):M.inputs_applied(M.ui_contract(self.ui),dict(s,**{key:value}))
        s['timed_key_events'][0]['applied']=False
        with self.assertRaises(ValueError):M.inputs_applied(M.ui_contract(self.ui),s)

    def test_changed_invocation_action_refused_before_execution(self):
        u=M.ui_contract(self.ui);out=self.root/'out'
        request=dict(ui=u,input_pair=self.pair,roles=self.roles,invocation=M.invocation(u,self.pair,self.roles,out))
        request['invocation']['action']='continue'
        result=dict(request={'path':str(out/'REQUEST.json')})
        with self.assertRaises(ValueError):M.verify_child(result,request,mock.Mock(),mock.Mock())

    def test_wrong_pair_in_ancestry_refused_before_segment(self):
        anchor_path=self.root/'anchor.json';anchor_path.write_text('{}');anchor=M.pin(anchor_path)
        request=dict(schema=M.REQUEST_SCHEMA,anchor=anchor,parent=None,input_pair=dict(self.pair,media=self.pair['snapshot']),
                     roles=self.roles,ui=M.ui_contract(self.ui),invocation={},tool=M.pin(M.__file__))
        rp=self.root/'REQUEST.json';rp.write_text(json.dumps(request))
        result={k:None for k in M.RESULT_FIELDS};result.update(schema=M.RESULT_SCHEMA,request=M.pin(rp),clean=True,
            SI5_qualified=False,strict_reopen_qualified=False,physical_execution=False,semantic_file_comparison_pending=True,
            tool=M.pin(M.__file__))
        parent=self.root/'RESULT.json';parent.write_text(json.dumps(result))
        with mock.patch.object(M,'read_anchor',return_value=({},self.pair,self.roles)),self.assertRaises(ValueError):
            M.lineage(anchor_path,parent,mock.Mock(),mock.Mock())

    def test_default_main_is_plan_only(self):
        ui=self.root/'ui.json';ui.write_text(json.dumps(self.ui));anchor=self.root/'anchor.json';anchor.write_text('{}')
        execute=mock.Mock();v=mock.Mock(execute_segment=execute)
        with mock.patch.object(M,'dependencies',return_value=(v,object())),mock.patch.object(M,'lineage',
            return_value=(M.pin(anchor),None,self.pair,self.roles)):
            M.main(['--anchor',str(anchor),'--ui',str(ui),'--output',str(self.root/'plan')])
        execute.assert_not_called();self.assertTrue((self.root/'plan/REQUEST.json').is_file())
        self.assertFalse((self.root/'plan/media.input.raw').exists())

    def test_real_host_cpu_layout_with_independently_emitted_synthetic_state(self):
        # Emitted by a C program using the frozen model's actual x86_64 cpu.h,
        # sizeof(arm_state), offsetof assertions, and named fields. These are
        # synthetic constants, not captured CPU/firmware bytes or parser output.
        cpu=bytes.fromhex(
            '4030201041312111423222124333231344342414453525154636261647372717'
            '48382818493929194a3a2a1a4b3b2b1b4c3c2c1c4d3d2d1d4e3e2e1e4f3f2f1f'
            'd3000000010001007f1005000000b01003000000070500004433221121436587'
            '0000000000000000000000000000000000000000000000000000000000000000'
            '000000000000000000000000ddccbbaa00000000000000000000000000000000'
            '9200000000000000000000000000000000000000000000000000000000000000'
            '000000000000000040000000')
        self.assertEqual(len(cpu),204)
        observation=dict(registers=[0x10203040+i*0x01010101 for i in range(16)],
                         pc=0x1f2f3f4f,cpsr=0xa00000d3,control=0x5107f,ttbr=0x10b00000,domain=3)
        state=dict(PC=observation['pc'],CPSR=observation['cpsr'],CPU_SHA256=hashlib.sha256(cpu).hexdigest())
        parsed=dict(cpu=cpu,state=state)
        def independent_metadata(actual, expected):
            self.assertEqual((actual['PC'],actual['CPSR']),(expected['pc'],expected['cpsr']))
        v=mock.Mock(cpu_matches_metadata=independent_metadata)
        M.cpu_observation_matches(parsed,observation,v)
        for size in (64,203,205,208):
            b=(cpu+bytes(4))[:size]
            with self.subTest(size=size),self.assertRaises(ValueError):
                M.cpu_observation_matches(dict(cpu=b,state=dict(state,CPU_SHA256=hashlib.sha256(b).hexdigest())),observation,v)
        for field in ('control','ttbr','domain'):
            with self.subTest(field=field),self.assertRaises(ValueError):
                M.cpu_observation_matches(parsed,dict(observation,**{field:observation[field]^1}),v)
        bad=copy.deepcopy(observation);bad['registers'][7]^=1
        with self.assertRaises(ValueError):M.cpu_observation_matches(parsed,bad,v)
        bad=bytearray(cpu);bad[200]^=1
        with self.assertRaises(ValueError):M.cpu_observation_matches(dict(parsed,cpu=bytes(bad)),observation,v)
        for field in ('pc','cpsr'):
            with self.subTest(field=field),self.assertRaises(AssertionError):
                M.cpu_observation_matches(parsed,dict(observation,**{field:observation[field]^1}),v)


if __name__=='__main__':unittest.main()
