"""Host-only corruption controls. No firmware/model launch or NAND creation."""
import copy
import gzip
import io
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import cm_prefetch_contract as c
import execute_cm_boot2_dma as x


def fixture():
    stop=dict(kind='observer-prefetch-stop',step=1,pc=0x10000000,
        fetch_address=0x10000000,width=4,cpsr=0xd3,instruction_fetched=False,
        instruction_executed=False,guest_state_modified=False)
    config=dict(kind='prefetch-guard-configuration',enabled=True,allow_ranges=copy.deepcopy(c.RANGES),
        before_alignment_and_instruction_fetch=True,virtual_addresses=True,
        whole_fetch_must_fit_one_range=True,translated_execution_supported=False)
    events=[dict(kind='configuration',initial_state='synthetic-reset',entry=0,product=0x110),
        dict(kind='canonical-model-profile',profile=c.PROFILE),config,
        dict(kind='pc-watch',pc=0,step=0,opcode=0xe59ff018,width=4),stop]
    guard={k:stop[k]for k in ('step','pc','fetch_address','width','cpsr')}
    guard.update(enabled=True,allow_ranges=copy.deepcopy(c.RANGES),checks=2,stopped=True,
        instruction_fetched_at_stop=False,guest_state_modified_by_guard=False)
    summary=dict(canonical_model_profile=c.PROFILE,prefetch_guard=guard,instructions=1,
        mmio_accesses=0,unsupported_accesses=0,machine_resets=0,timed_key_events=[],
        timed_touch_events=[],usb_actions=[],usb_actions_started=False,halted_exception=-1,
        exception_counts=[0]*8,stop_reason='observer-prefetch-range',pc=stop['pc'],
        registers=[0]*15+[stop['pc']],cpsr=stop['cpsr'],pc_watches=[dict(pc=0,hits=1,records=1)])
    return events,summary,{0:0xe59ff018}


def unsupported(address=0xbc00001c,kind='bad-access'):
    events,summary,opcodes=fixture();events.pop()
    event=dict(kind=kind,step=1,pc=0x118c5984,address=address,value=0,width=4,write=False)
    events.extend([event,dict(event,kind='mmio')])
    summary.update(instructions=2,mmio_accesses=1,unsupported_accesses=1,stop_reason=kind)
    summary['prefetch_guard'].update(stopped=False,step=0,pc=0,fetch_address=0,width=0,cpsr=0)
    return events,summary,opcodes


class TraceTests(unittest.TestCase):
    def run_trace(self,rows,summary,opcodes):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)/'trace.jsonl';p.write_text(''.join(json.dumps(r)+'\n'for r in rows))
            return c.trace_contract(p,summary,opcodes)

    def assert_rejected(self,rows,summary,opcodes):
        with self.assertRaises((ValueError,KeyError,TypeError)):self.run_trace(rows,summary,opcodes)

    def test_arm_forbidden_entry(self):
        r=self.run_trace(*fixture())
        self.assertEqual(r['outcome'],'prefetch-window-exit')
        self.assertFalse(r['whole_system_qualified'])

    def test_thumb_raw_pc_preserved(self):
        e,s,o=fixture();e[-1].update(pc=0x10000001,width=2,cpsr=0xf3)
        for k in ('pc','width','cpsr'):s['prefetch_guard'][k]=e[-1][k]
        s.update(pc=0x10000001,cpsr=0xf3);s['registers'][15]=s['pc']
        self.assertEqual(self.run_trace(e,s,o)['guard_stop']['fetch_address'],0x10000000)

    def test_guard_configuration_corruptions(self):
        for field,value in [('enabled',False),('allow_ranges',[[0,0x100000000]]),
            ('before_alignment_and_instruction_fetch',False),('translated_execution_supported',True)]:
            with self.subTest(field=field):
                e,s,o=fixture();e[2][field]=value;self.assert_rejected(e,s,o)
        for mode in ('missing','duplicate','unknown'):
            with self.subTest(mode=mode):
                e,s,o=fixture()
                if mode=='missing':e.pop(2)
                elif mode=='duplicate':e.insert(2,copy.deepcopy(e[2]))
                else:e[2]['kind']='prefetch-unreviewed-event'
                self.assert_rejected(e,s,o)

    def test_old_profile_and_non_cold_source(self):
        for target,key,value in [(1,'profile','old-ec552'),(0,'initial_state','snapshot'),
            (0,'entry',0x11800000),(0,'product',0x10)]:
            with self.subTest(key=key):
                e,s,o=fixture();e[target][key]=value;self.assert_rejected(e,s,o)

    def test_stop_record_and_summary_corruptions(self):
        for mode in ('missing','duplicate','wrong-pc','wrong-cpsr','wrong-step','opcode',
                     'fetched','executed','mutation','allowed-pc','unaligned','width'):
            with self.subTest(mode=mode):
                e,s,o=fixture()
                if mode=='missing':e.pop()
                elif mode=='duplicate':e.append(copy.deepcopy(e[-1]))
                elif mode=='wrong-pc':s['registers'][15]+=4
                elif mode=='wrong-cpsr':s['cpsr']^=0x80
                elif mode=='wrong-step':e[-1]['step']=2
                elif mode=='opcode':e[-1]['opcode']=0xe1a00000
                elif mode=='fetched':e[-1]['instruction_fetched']=True
                elif mode=='executed':e[-1]['instruction_executed']=True
                elif mode=='mutation':e[-1]['guest_state_modified']=True
                elif mode=='allowed-pc':e[-1]['pc']=0x11800000
                elif mode=='unaligned':e[-1]['fetch_address']+=1
                elif mode=='width':e[-1]['width']=2
                self.assert_rejected(e,s,o)

    def test_post_stop_work_and_forbidden_postfetch(self):
        for mode in ('mmio','watch','forbidden-watch','instruction','injection'):
            with self.subTest(mode=mode):
                e,s,o=fixture()
                if mode=='mmio':
                    e.append(dict(kind='mmio',step=1,pc=0x11800000,address=0x900b0018,value=0,width=4,write=False));s['mmio_accesses']=1
                elif mode in ('watch','forbidden-watch'):
                    pc=0 if mode=='watch'else 0x10000000;o[pc]=0xe59ff018
                    e.append(dict(kind='pc-watch',step=1,pc=pc,opcode=o[pc],width=4))
                    if mode=='watch':s['pc_watches'][0].update(hits=2,records=2)
                    else:s['pc_watches'].append(dict(pc=pc,hits=1,records=1))
                elif mode=='instruction':e.append(dict(kind='instruction',step=0))
                else:e.append(dict(kind='injected-pc-redirection',step=0))
                self.assert_rejected(e,s,o)

    def test_original_opcode_and_watch_coverage(self):
        for mode in ('opcode','records','duplicate','missing'):
            with self.subTest(mode=mode):
                e,s,o=fixture()
                if mode=='opcode':e[3]['opcode']^=1
                elif mode=='records':s['pc_watches'][0]['records']=2
                elif mode=='duplicate':s['pc_watches'].append(copy.deepcopy(s['pc_watches'][0]))
                else:s['pc_watches']=[]
                self.assert_rejected(e,s,o)

    def test_first_bc_placeholder_is_not_hardware_state(self):
        r=self.run_trace(*unsupported())
        self.assertEqual(r['outcome'],'first-BC-unsupported')
        self.assertEqual(r['first_BC']['value'],0)
        self.assertFalse(r['unsupported_values_are_hardware_state'])

    def test_earlier_controller_faults_are_distinct(self):
        for kind in sorted(c.UNSUPPORTED-{'bad-access'}):
            with self.subTest(kind=kind):
                r=self.run_trace(*unsupported(0xb00001a4,kind))
                self.assertEqual(r['outcome'],'earlier-unsupported');self.assertIsNone(r['first_BC'])

    def test_unsupported_coverage_and_continuation(self):
        for mode in ('continued','missing-io','missing-bad','reason','later-bc','fault'):
            with self.subTest(mode=mode):
                e,s,o=unsupported()
                if mode=='continued':s['instructions']=3;s['prefetch_guard']['checks']=3
                elif mode=='missing-io':e.pop()
                elif mode=='missing-bad':e.pop(-2)
                elif mode=='reason':s['stop_reason']='instruction-limit'
                elif mode=='later-bc':e[-2]['address']=0xb00001a4
                else:e.append(dict(kind='cpu-exception',step=2,vector=4));s['exception_counts'][4]=1
                self.assert_rejected(e,s,o)

    def test_bc_without_unknown_stop_is_rejected(self):
        e,s,o=fixture();e.insert(-1,dict(kind='mmio',step=0,pc=0,address=0xbc00001c,value=0,width=4,write=False));s['mmio_accesses']=1
        self.assert_rejected(e,s,o)

    def test_bounds_and_cpu_fault_are_limited_outcomes(self):
        for reason in ('instruction-limit','guest-time-limit','cpu-fault-before-vector'):
            with self.subTest(reason=reason):
                e,s,o=fixture();e.pop();s['stop_reason']=reason;s['prefetch_guard']['stopped']=False
                if reason=='cpu-fault-before-vector':
                    e.append(dict(kind='cpu-exception',step=1,vector=3));s['halted_exception']=3;s['exception_counts'][3]=1
                r=self.run_trace(e,s,o);self.assertFalse(r['controller_subtype_established'])
        e,s,o=fixture();e.pop();s['stop_reason']='wall-time-limit';s['prefetch_guard']['stopped']=False
        self.assert_rejected(e,s,o)

    def test_reset_inputs_and_missing_fault_record(self):
        for key,value in [('machine_resets',1),('timed_key_events',[1]),('timed_touch_events',[1]),
            ('usb_actions',[1]),('usb_actions_started',True),('exception_counts',[0,1,0,0,0,0,0,0])]:
            with self.subTest(key=key):
                e,s,o=fixture();s[key]=value;self.assert_rejected(e,s,o)


class SnapshotTests(unittest.TestCase):
    def test_compiler_offset_cpu_comparison_and_negative_controls(self):
        layout=dict(bytes=204,offsets=dict(reg=0,cpsr_low28=64,cpsr_n=68,cpsr_z=69,cpsr_c=70,cpsr_v=71))
        raw=bytearray(204);registers=list(range(16));struct.pack_into('<16I',raw,0,*registers)
        struct.pack_into('<I',raw,64,0xd3);raw[68:72]=bytes([1,0,1,0])
        summary=dict(registers=registers,cpsr=0xa00000d3)
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)/'synthetic.snp'
            def call():return c.snapshot_cpu(p,dict(layout=dict(cpu_offset=16)),summary,layout)
            with gzip.open(p,'wb')as f:f.write(b'0'*16+raw)
            self.assertTrue(call()['all_16_registers_equal'])
            for mode in ('register','flags','invalidflag','truncated'):
                with self.subTest(mode=mode):
                    bad=bytearray(raw)
                    if mode=='register':bad[8]^=1
                    elif mode=='flags':bad[69]=1
                    elif mode=='invalidflag':bad[70]=2
                    else:bad=bad[:-1]
                    with gzip.open(p,'wb')as f:f.write(b'0'*16+bad)
                    with self.assertRaises(ValueError):call()


class PreflightTests(unittest.TestCase):
    def test_failed_observation_has_nonzero_cli_status(self):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)/'synthetic-request.json';p.write_text('{}')
            for complete in (True,False):
                with self.subTest(complete=complete),patch.object(sys,'argv',['executor','--execute-request',str(p)]),patch.object(x,'execute',return_value=dict(observation_complete=complete)),redirect_stdout(io.StringIO()):
                    self.assertEqual(x.main(),0 if complete else 1)

    def test_missing_review_before_any_output_or_process(self):
        with tempfile.TemporaryDirectory()as d:
            path=Path(d)/'REQUEST.json';path.write_text('{}');out=Path(d)/'never-created'
            with patch.object(x,'validate_request',return_value=dict(future_output=str(out))),patch.object(x.subprocess,'Popen')as launch:
                with self.assertRaisesRegex(ValueError,'independent execution review'):x.execute(path,None)
                launch.assert_not_called();self.assertFalse(out.exists())

    def test_review_is_exact_request_and_model_scope(self):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)/'REQUEST.json';p.write_text('{}');q=Path(d)/'synthetic-review.json'
            request=dict(model=dict(build=dict(sha256='synthetic-build'),tests=dict(sha256='synthetic-tests')))
            review=dict(schema='cm-prefetch-Boot2-execution-review/1',request=x.pin(p),
                build=request['model']['build'],components=request['model']['tests'],reviewed_by='/root',
                source_and_contract_reviewed=True,one_bounded_cold_observation_authorized=True,
                physical_execution_authorized=False,GPIO_fix_included=False,whole_system_qualified=False)
            q.write_text(json.dumps(review));self.assertEqual(x.execution_review(q,p,request),x.pin(q))
            for field,value in [('whole_system_qualified',True),('GPIO_fix_included',True),
                ('physical_execution_authorized',True),('reviewed_by','assumed'),('request',{}),('build',{})]:
                with self.subTest(field=field):
                    bad=dict(review);bad[field]=value;q.write_text(json.dumps(bad))
                    with self.assertRaises(ValueError):x.execution_review(q,p,request)

    def test_old_plan_schema_cannot_reach_prepare(self):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)/'REQUEST.json';p.write_text(json.dumps(dict(schema='cm-Boot2-DMA-host-plan/1')))
            with patch.object(x,'prepare')as prepare:
                with self.assertRaisesRegex(ValueError,'new executor schema'):x.validate_request(p)
                prepare.assert_not_called()

    @unittest.skipUnless(os.environ.get('CM_PREFETCH_REQUEST'),'exact prepared model fixture optional')
    def test_real_prepared_request_validation_and_no_review_cli_gate(self):
        path=Path(os.environ['CM_PREFETCH_REQUEST']);request=x.validate_request(path)
        self.assertFalse(Path(request['future_output']).exists())
        with patch.object(x.subprocess,'Popen')as launch:
            with self.assertRaisesRegex(ValueError,'independent execution review'):x.execute(path,None)
            launch.assert_not_called()
        self.assertFalse(Path(request['future_output']).exists())


if __name__=='__main__':unittest.main()
