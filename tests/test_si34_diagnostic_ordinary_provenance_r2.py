"""Host-only policy/process controls. No native binary, volume or ARM execution."""
import copy,json,os,signal,subprocess,sys,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch,Mock
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import si34_diagnostic_ordinary_provenance_r2 as c
import execute_si34_diagnostic_ordinary_provenance_r2 as e


def ui():return dict(seconds=5,keys=[],watch_pc=[],stop_before_pc=None,document_exports=[],usb_after_us=1000000)
def pin(name='fixture'):return dict(path='/host-fixture/'+name,bytes=1,sha256='1'*64)
def inputs():return {k:pin(k)for k in ('model','boot1','snapshot','candidate','payload','fixed_time')}


class PolicyTests(unittest.TestCase):
    def test_upload_is_exact_two_put_two_get_with_original_limits(self):
        x=inputs();argv=c.argv_for('upload',x,Path('/new-child'),ui())
        transfers=[argv[n:n+3]for n,s in enumerate(argv)if s in('--send-file','--get-file')]
        self.assertEqual(transfers,[['--send-file',x['payload']['path'],'/payload.pncz.tns'],
            ['--get-file','/payload.pncz.tns','/new-child/readback-payload.pncz.tns'],
            ['--send-file',x['candidate']['path'],'/si34-live-v2.tns'],
            ['--get-file','/si34-live-v2.tns','/new-child/readback-v2.tns']])
        self.assertEqual(argv[argv.index('--max-wall-seconds')+1],'330')
        self.assertEqual(argv[argv.index('--max-instructions')+1],'12000000000')
        self.assertEqual(argv[-1],'--stop-after-usb')
        self.assertFalse(any(flag in argv for flag in('--entry','--memory-write','--pc','--register','--payload')))

    def test_balanced_keys_and_exact_observer_allowlist(self):
        value=ui();value['keys']=[[100,1,2,1],[200,1,2,0]];value['watch_pc']=[0x10329064]
        c.ui_shape(value,[0x10329064])
        changes=[dict(seconds=91),dict(keys=[[100,1,2,1]]),dict(keys=[[True,1,2,1],[200,1,2,0]]),
                 dict(watch_pc=[0x10000000]),dict(watch_pc=[0x10329064,0x10329064]),dict(stop_before_pc=0x10000000)]
        for fields in changes:
            with self.subTest(fields=fields),self.assertRaises(ValueError):c.ui_shape({**value,**fields},[0x10329064])

    def test_document_get_is_bounded_and_never_another_upload(self):
        value=ui();value['document_exports']=[dict(remote='/documents/old.tns',file='download-old.tns',max_bytes=4096)]
        c.ui_shape(value,[]);argv=c.argv_for('ui',inputs(),Path('/future'),value)
        self.assertNotIn('--send-file',argv);self.assertIn('nnse',argv)
        for bad in ('/../old.tns','//old.tns','/a/../old.tns','/old.bin'):
            changed=copy.deepcopy(value);changed['document_exports'][0]['remote']=bad
            with self.subTest(path=bad),self.assertRaises(ValueError):c.ui_shape(changed,[])
        value['stop_before_pc']=0x10329064
        with self.assertRaisesRegex(ValueError,'interrupt GET'):c.ui_shape(value,[0x10329064])

    def review(self,phase='upload'):
        return dict(schema=c.REVIEW,parent=pin('parent'),frame=pin('frame'),revision=pin('revision'),reviewer='root',
                    direct_visual_inspection=True,purpose='upload-diagnostic-pair'if phase=='upload'else'observe',
                    diagnostic_only=True,guest_state_modified=False,UI=ui())

    def test_review_binds_actual_parent_frame_revision_and_diagnostic_scope(self):
        review=self.review();args=(pin('parent'),pin('frame'),pin('revision'),'upload',[])
        c.review_shape(review,*args)
        for name,value in [('schema','si34-standard-cold-UI-review/1'),('parent',pin('other')),
                           ('frame',pin('another-frame')),('revision',pin('old-production')),
                           ('reviewer','not-root'),('direct_visual_inspection',False),('diagnostic_only',False),
                           ('guest_state_modified',True),('purpose','format-container')]:
            with self.subTest(field=name),self.assertRaises(ValueError):c.review_shape({**review,name:value},*args)
        review['UI']['keys']=[[100,1,2,1],[200,1,2,0]]
        with self.assertRaisesRegex(ValueError,'only two PUT'):c.review_shape(review,*args)

    def test_new_schema_never_consumes_legacy_plan_or_result(self):
        with tempfile.TemporaryDirectory()as td:
            path=Path(td)/'old.json';path.write_text(json.dumps(dict(schema='si34-live-launcher-execution-plan/2')))
            with self.assertRaisesRegex(ValueError,'separate diagnostic'):c.validate_plan(path)
            path.write_text(json.dumps(dict(schema='si34-live-launcher-model-result/2')))
            with self.assertRaisesRegex(ValueError,'final diagnostic'):c.completed(path)

    def test_public_completed_gate_rejects_internal_observation(self):
        with tempfile.TemporaryDirectory()as td:
            path=Path(td)/'OBSERVED-PAIR.json';path.write_text(json.dumps(dict(schema=c.RESULT,model_segment_accepted=False)))
            with self.assertRaisesRegex(ValueError,'final diagnostic'):c.completed(path)

    def test_outputs_pin_every_native_role_and_declared_get(self):
        plan=dict(phase='upload',run_directory='/future',UI=ui());roles=c.output_roles(plan)
        self.assertEqual(set(roles),set(c.FILES)|{'readback-payload.pncz.tns','readback-v2.tns'})
        self.assertEqual(roles['media.delta']['max_bytes'],138416152)
        plan['phase']='ui';plan['UI']['document_exports']=[dict(remote='/a.tns',file='download-a.tns',max_bytes=100)]
        self.assertEqual(set(c.output_roles(plan)),set(c.FILES)|{'download-a.tns'})

    def test_explicit_execute_flag_is_required_before_any_validation_or_copy(self):
        with patch.object(c,'validate_plan')as validator:
            with self.assertRaisesRegex(ValueError,'explicit'):e.run(Path('/not-read'),False)
            validator.assert_not_called()

    def test_model_and_space_budgets_are_original(self):
        self.assertEqual(c.BUDGET,dict(copy_free_MiB=1400,start_free_MiB=1200,running_free_MiB=1050,
            RSS_MiB=768,model_wall_seconds=330,external_wall_seconds=360,instructions=12000000000))


class ProcessTests(unittest.TestCase):
    def test_TERM_error_does_not_skip_KILL_and_final_wait(self):
        proc=Mock(pid=12345);calls=[]
        def kill(pid,sig):
            calls.append(sig)
            if sig==signal.SIGTERM:raise OSError('TERM failed')
        with patch.object(e.os,'killpg',side_effect=kill):
            with self.assertRaisesRegex(RuntimeError,'cleanup failed'):e.stop_group(proc)
        self.assertEqual(calls,[signal.SIGTERM,signal.SIGKILL]);self.assertEqual(proc.wait.call_count,2)

    def test_wait_interrupt_still_KILL_and_wait(self):
        proc=Mock(pid=12345);proc.wait.side_effect=[KeyboardInterrupt(),0]
        with patch.object(e.os,'killpg')as kill:
            with self.assertRaisesRegex(RuntimeError,'cleanup failed'):e.stop_group(proc)
            self.assertEqual(kill.call_args_list[-1].args,(12345,signal.SIGKILL))
        self.assertEqual(proc.wait.call_count,2)

    def monitor(self,error=None,free=2<<30,poll=0,rss=1):
        with tempfile.TemporaryDirectory()as td:
            proc=Mock(pid=12345);proc.poll.return_value=poll;proc.wait.return_value=0
            plan=dict(argv=['host-fixture-never-executed'],phase='ui',run_directory=td,UI=ui())
            with patch.object(e.subprocess,'Popen',return_value=proc)as popen,patch.object(e,'group_rss',return_value=rss), \
                 patch.object(e.shutil,'disk_usage',side_effect=error,return_value=SimpleNamespace(free=free)), \
                 patch.object(e,'stop_group')as cleanup:
                if error:
                    with self.assertRaises(type(error)):e.monitor(plan,Path(td),{})
                    result=None
                else:result=e.monitor(plan,Path(td),{})
                self.assertTrue(popen.call_args.kwargs['start_new_session'])
                cleanup.assert_called_with(proc)
                return result,cleanup.call_count

    def test_monitor_exception_and_interrupt_always_cleanup(self):
        for error in (OSError('disk stat failed'),KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):self.monitor(error=error)

    def test_terminated_leader_is_cleaned_before_postchecks(self):
        result,count=self.monitor();self.assertEqual(count,1);self.assertEqual(result['returncode'],0)
        self.assertTrue(result['owned_group_terminated_and_reaped'])

    def test_running_disk_and_RSS_limits_force_cleanup(self):
        for kwargs,message in [({'free':1049*1024**2},'remaining disk'),({'rss':768*1024+1},'RSS')]:
            with self.subTest(kwargs=kwargs):
                result,count=self.monitor(**kwargs);self.assertIn(message,result['forced_stop']);self.assertEqual(count,2)



class CopyBoundaryTests(unittest.TestCase):
    """Tiny cooperative filesystem fixtures; admission mocked, no model process."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='diagnostic-copy-host-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.out=self.root/'future';self.source=self.root/'source.bin'
        self.source.write_bytes(b'actual tiny host copy fixture');self.source.chmod(0o444)
        def file(name):
            path=self.root/name;path.write_text('{}');return c.pin(path)
        self.path=self.root/'PLAN.json';self.path.write_text('{}')
        self.plan=dict(run_directory=str(self.out),parent_pair=dict(NAND=c.pin(self.source)),
            expected_child=dict(c.pin(self.source),path=str(self.out/'media.child.raw')),
            revision=file('revision.json'),parent=file('parent.json'),review=file('review.json'),
            inputs={},source=dict(files=[]),production_BOOT=None,argv=['never-run'],environment={},phase='ui',UI=ui())
        self.plan['source']['postbuild_admission']=dict(revision=self.plan['revision'],monitor=file('monitor.json'))

    def test_changed_postbuild_monitor_rejected_before_child_copy(self):
        Path(self.plan['source']['postbuild_admission']['monitor']['path']).write_text('{"changed":true}')
        with patch.object(c,'validate_plan',return_value=self.plan), \
             patch.object(e.shutil,'disk_usage',return_value=SimpleNamespace(free=1500*1024**2)), \
             patch.object(e,'monitor')as monitor:
            with self.assertRaises(ValueError):e.run(self.path,True)
            self.assertFalse(self.out.exists());monitor.assert_not_called()

    def test_copy_gate_creates_no_directory(self):
        with patch.object(c,'validate_plan',return_value=self.plan),patch.object(e.shutil,'disk_usage',return_value=SimpleNamespace(free=1400*1024**2)), \
             patch.object(e,'monitor')as monitor:
            with self.assertRaisesRegex(ValueError,'1400 MiB'):e.run(self.path,True)
            self.assertFalse(self.out.exists());monitor.assert_not_called()

    def test_start_gate_retains_independent_readonly_copy_and_failure(self):
        before=self.source.read_bytes()
        with patch.object(c,'validate_plan',return_value=self.plan),patch.object(e.shutil,'disk_usage',side_effect=[SimpleNamespace(free=1500*1024**2),SimpleNamespace(free=1200*1024**2)]), \
             patch.object(e,'monitor')as monitor:
            with self.assertRaisesRegex(ValueError,'1200 MiB'):e.run(self.path,True)
            monitor.assert_not_called()
        child=self.out/'media.child.raw'
        self.assertEqual(child.read_bytes(),before);self.assertEqual(self.source.read_bytes(),before)
        self.assertNotEqual(child.stat().st_ino,self.source.stat().st_ino)
        self.assertEqual(child.stat().st_mode&0o222,0)
        self.assertTrue((self.out/'FAILURE.json').is_file());self.assertFalse((self.out/'RESULT.json').exists())

    def test_external_source_change_during_copy_rejected(self):
        real=e.shutil.copyfileobj
        def changed(src,dst,size):
            real(src,dst,size)
            self.source.chmod(0o600);self.source.write_bytes(b'changed by temporary fixture writer');self.source.chmod(0o444)
        with patch.object(c,'validate_plan',return_value=self.plan),patch.object(e.shutil,'disk_usage',return_value=SimpleNamespace(free=1500*1024**2)), \
             patch.object(e.shutil,'copyfileobj',side_effect=changed),patch.object(e,'monitor')as monitor:
            with self.assertRaisesRegex(ValueError,'identity differs'):e.run(self.path,True)
            monitor.assert_not_called()
        self.assertTrue((self.out/'FAILURE.json').is_file());self.assertFalse((self.out/'RESULT.json').exists())



class PlanPolicyTests(unittest.TestCase):
    """Synthetic future BUILD/parent metadata with real existing model-role pins.

    Only plan_policy is exercised; not diagnostic admission, native pair or run.
    """
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='diagnostic-policy-host-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        work=ROOT.parent
        parent=c.read(work/'runs/integrated-standard-r6/return-stock-r2/segment/RESULT.json')
        inv=c.read(c.checked(parent['invocation']))
        self.inputs={k:inv['inputs'][k]for k in ('model','boot1','fixed_time')}
        def put(name,value):
            p=self.root/name;p.write_bytes(value if isinstance(value,bytes)else json.dumps(value).encode());return c.pin(p)
        for role in ('snapshot','candidate','payload','model_build','encoding_tests','model_source_comparison'):
            self.inputs[role]=put(role+'.bin',b'host fixture')
        invocation=put('INVOCATION.json',dict(inputs={k:self.inputs[k]for k in ('model','boot1','fixed_time')}))
        media=put('media.bin',b'host fixture');self.pair=dict(snapshot=self.inputs['snapshot'],NAND=media)
        parent_pin=put('PARENT.json',dict(invocation=invocation,paired_state=self.pair))
        put('final.ppm',b'P6\n320 240\n255\n'+b'\0'*230400)
        revision_pin=put('REVISION.json',{});self.revision=dict(new_BUILD=put('BUILD.json',dict(
            artifacts=[dict(self.inputs['candidate'],path=self.inputs['candidate']['path'])],paired_payload=self.inputs['payload'])),
            runtime_delta=dict(module_contract=dict(probe_symbols={name:0x116d5000+4*i for i,name in enumerate((
                'pnmp_archive_allocate','pnmp_original_return_observed','pnmp_before_ledger_release',
                'pnmp_after_ledger_release','pnmp_pressure_allocate','pnmp_terminal'))})),old_BUILD=pin('production'),
            production_revision=pin('production-revision'),production_completion=pin('completion'))
        # The artifact's basename is itself a required BUILD role.
        candidate=Path(self.inputs['candidate']['path']);renamed=self.root/'launcher-live-vfs-experimental.tns';candidate.rename(renamed)
        self.inputs['candidate']=c.pin(renamed)
        self.revision['new_BUILD']=put('BUILD.json',dict(artifacts=[self.inputs['candidate']],paired_payload=self.inputs['payload']))
        review=dict(schema=c.REVIEW,parent=parent_pin,frame=c.pin(self.root/'final.ppm'),revision=revision_pin,
            reviewer='root',direct_visual_inspection=True,purpose='upload-diagnostic-pair',diagnostic_only=True,
            guest_state_modified=False,UI=ui())
        self.review_path=self.root/'REVIEW.json';review_pin=put('REVIEW.json',review)
        out=self.root/'future';self.plan=dict(schema=c.PLAN,phase='upload',revision=revision_pin,parent=parent_pin,
            parent_pair=self.pair,production_stock_anchor=dict(production_BUILD=self.revision['old_BUILD'],
                production_revision=self.revision['production_revision'],completion=self.revision['production_completion']),
            production_BOOT=pin('boot'),upload_result=None,UI_ancestry=[],review=review_pin,UI=ui(),inputs=self.inputs,
            model_transition={'host-fixture':True},warning_byte_contract={'explicit-host-byte-fixture':True},
            source={},run_directory=str(out),expected_child=dict(media,path=str(out/'media.child.raw')),
            argv=c.argv_for('upload',self.inputs,out,ui()),environment=c.environment(self.inputs,out),budgets=c.BUDGET,
            diagnostic_only=True,production_acceptance_inherited=False,guest_executed=False,
            physical_execution_allowed=False,new_installation_allowed=False,guest_state_injection=False)
        self.plan['output_roles']=c.output_roles(self.plan)

    def validate(self,value=None):
        with patch.object(c,'model_profile',return_value={'host-fixture':True}), \
             patch.object(c,'byte_contract',return_value={'explicit-host-byte-fixture':True}):
            c.plan_policy(value or self.plan,self.revision)

    def test_exact_host_policy_positive(self):self.validate()

    def test_argv_budget_scope_roles_and_identity_negatives(self):
        mutators=[lambda x:x['argv'].extend(['--pc','0x10000000']),lambda x:x['budgets'].update(copy_free_MiB=1),
            lambda x:x.update(schema='si34-live-launcher-execution-plan/2'),lambda x:x.update(production_acceptance_inherited=True),
            lambda x:x.update(new_installation_allowed=True),lambda x:x['inputs'].update(extra=pin('extra')),
            lambda x:x['expected_child'].update(path=x['parent_pair']['NAND']['path']),
            lambda x:x['output_roles'].pop('trace.jsonl'),lambda x:x['production_stock_anchor'].update(completion=pin('wrong')),
            lambda x:x['warning_byte_contract'].update(unknown=True)]
        for i,mutate in enumerate(mutators):
            changed=copy.deepcopy(self.plan);mutate(changed)
            with self.subTest(index=i),self.assertRaises(ValueError):self.validate(changed)

    def test_changed_review_cannot_be_rebound_to_a_different_parent(self):
        review=c.read(self.review_path);review['parent']=pin('different-parent');self.review_path.write_text(json.dumps(review))
        self.plan['review']=c.pin(self.review_path)
        with self.assertRaisesRegex(ValueError,'actual parent frame'):self.validate()



class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.plan=dict(phase='ui',UI=ui())
        self.summary=dict(model='cm-cas',product=0x110,ram_mib=32,sram_bytes=0x20000,
            stop_reason='guest-time-limit',unsupported_accesses=0,halted_exception=-1,machine_resets=0,
            fault_state=dict(address=0,data_status=0,instruction_status=0),instructions=1000,guest_elapsed_ns=5000000000,
            timed_key_events=[],timed_touch_events=[],usb_actions=[],pc_watches=[],usb_actions_started=False,
            os_transfer_progress=-2,usb_descriptors=[])

    def test_clean_ordinary_time_limit(self):self.assertTrue(c.summary_check(self.summary,self.plan))

    def test_fault_reset_incomplete_time_or_extra_USB_rejected(self):
        cases=[('machine_resets',False),('machine_resets',1),('unsupported_accesses',1),('halted_exception',0),('guest_elapsed_ns',4000000000),
               ('instructions',12000000001),('usb_actions_started',True),('os_transfer_progress',0),
               ('usb_actions',[dict(kind='put-file',remote='/unexpected.tns',finished=True,progress=100)])]
        for field,value in cases:
            with self.subTest(field=field),self.assertRaises(ValueError):c.summary_check({**self.summary,field:value},self.plan)

    def test_upload_requires_four_completed_exact_transfers(self):
        self.plan['phase']='upload';self.summary.update(stop_reason='usb-actions-complete',usb_actions_started=True)
        self.summary['usb_actions']=[dict(kind=kind,remote=remote,finished=True,progress=100)for kind,remote in c.expected_actions(self.plan)]
        c.summary_check(self.summary,self.plan)
        self.summary['usb_actions'][1]['progress']=99
        with self.assertRaisesRegex(ValueError,'USB actions'):c.summary_check(self.summary,self.plan)

    def test_stop_is_observation_at_declared_PC_only(self):
        self.plan['UI']['stop_before_pc']=0x10329064
        self.summary.update(stop_reason='stop-pc',pc=0x10329064,guest_elapsed_ns=100000)
        c.summary_check(self.summary,self.plan)
        self.summary['pc']+=4
        with self.assertRaisesRegex(ValueError,'stop PC'):c.summary_check(self.summary,self.plan)



class OOMObserverTests(unittest.TestCase):
    """Synthetic classification/link controls, never native NULL evidence."""
    def fixtures(self):
        base=dict(result=pin('before'),state=dict(magic=0x504d4f50,stage=6,fault=0,task=1,ledger=2,
            record_count=3,pressure_bytes=100,original_request=52,original_result=0,original_returned=1,
            ledger_free_called=0,ledger_free_returned=0,ledger_free_verified=0,bypass_calls=0),
            all_pressure_records_freed_at_retained_ledger_endpoint=True,native_52_byte_NULL_receipt=True,
            native_52_byte_NULL_PC_watch=True,ledger_record=dict(free_called=0,free_returned=0,free_verified=0),
            save=dict(model_segment_accepted=True,retryable_failure_receipt=True,completed_save_receipt=False,
                receipt=dict(attempt=2,document=123),paths=dict(target=dict(text='/Doc.tns')),
                snapshot=pin('before-snapshot'),NAND=pin('before-NAND')))
        after=copy.deepcopy(base);after.update(result=pin('after'),all_pressure_records_freed_at_retained_ledger_endpoint=False)
        after['state'].update(stage=8,ledger_free_called=1,ledger_free_returned=1,ledger_free_verified=1,bypass_calls=1)
        after['ledger_record'].update(free_called=1,free_returned=1,free_verified=1)
        after['save'].update(retryable_failure_receipt=False,completed_save_receipt=True,
                             snapshot=pin('after-snapshot'),NAND=pin('after-NAND'))
        after['save']['receipt']['attempt']=3
        return base,after

    def test_native_NULL_release_retry_does_not_claim_old_file_or_reopen(self):
        import report_si34_diagnostic_oom_provenance_r2 as observer
        proof=observer.classify(self.fixtures())
        self.assertTrue(proof['allocator_Save_retry_sequence_observed'])
        for field in ('old_saved_document_bytes_verified','native_document_reopen_verified','complete_user_second_overwrite_workflow_qualified'):
            self.assertFalse(proof[field])

    def test_missing_actual_NULL_watch_or_release_or_retry_is_not_sequence(self):
        import report_si34_diagnostic_oom_provenance_r2 as observer
        before,after=self.fixtures()
        for mutate in (lambda a,b:a.update(native_52_byte_NULL_PC_watch=False),
                       lambda a,b:b['state'].update(ledger_free_verified=0),
                       lambda a,b:b['save']['receipt'].update(attempt=2),
                       lambda a,b:b['save']['paths']['target'].update(text='/other.tns')):
            a,b=copy.deepcopy(before),copy.deepcopy(after);mutate(a,b)
            self.assertFalse(observer.classify([a,b])['allocator_Save_retry_sequence_observed'])

    def test_new_parent_pair_and_delta_are_required_without_legacy_alias(self):
        import report_si34_diagnostic_oom_provenance_r2 as observer
        before,after=self.fixtures();plan=dict(schema=c.PLAN,parent=before['result'],
            parent_pair=dict(snapshot=before['save']['snapshot'],NAND=before['save']['NAND']),
            inputs=dict(snapshot=before['save']['snapshot']))
        proof=dict(delta=dict(source_sha256=before['save']['NAND']['sha256'],final_sha256=after['save']['NAND']['sha256']))
        observer.link(before,after,plan,proof)
        changed=copy.deepcopy(plan);changed['parent']=pin('other')
        with self.assertRaisesRegex(ValueError,'continuation pair'):observer.link(before,after,changed,proof)
        bad=copy.deepcopy(proof);bad['delta']['source_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'media proof'):observer.link(before,after,plan,bad)
        changed=copy.deepcopy(after);changed['state']['ledger']+=4
        with self.assertRaisesRegex(ValueError,'one-shot'):observer.link(before,changed,plan,proof)


if __name__=='__main__':unittest.main()
