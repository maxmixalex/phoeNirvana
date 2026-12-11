"""Host-only monitor controls: fake Popen; no ARM or logical volume."""
import copy
import errno
import gzip
import importlib.util
import json
from pathlib import Path
import signal
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('sample_monitor',ROOT/'tools/run_si34_sample_logical.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class FakeProcess:
    pid=8675309
    returncode=0
    def poll(self):return self.returncode
    def wait(self,timeout=None):return self.returncode

class MonitorControls(unittest.TestCase):
    def call(self,**overrides):
        defaults=dict(Popen=FakeProcess(),rss=1,free=2<<30,size=0,clock=1.0)
        defaults.update(overrides)
        with tempfile.TemporaryDirectory()as directory:
            out=Path(directory);worker=out/'absent-worker'
            pop=defaults['Popen']
            def factory(*a,**kw):
                self.assertTrue(kw['start_new_session']);self.assertEqual(kw['cwd'],m.FROZEN)
                if isinstance(pop,BaseException):raise pop
                return pop
            def value(x):
                if isinstance(x,BaseException):raise x
                return x
            with patch.object(m.subprocess,'Popen',side_effect=factory),patch.object(m,'group_rss',side_effect=lambda _:value(defaults['rss'])),\
                 patch.object(m.shutil,'disk_usage',return_value=types.SimpleNamespace(free=defaults['free'])),\
                 patch.object(m,'sampled_output_size',side_effect=lambda _:value(defaults['size'])),\
                 patch.object(m.time,'monotonic',side_effect=(defaults['clock']if isinstance(defaults['clock'],list)else lambda:defaults['clock'])),\
                 patch.object(m.os,'killpg')as killed:
                result=m.monitor(['never-executed'],out,worker,{})
                self.assertTrue((out/'builder.stdout').exists());self.assertTrue((out/'builder.stderr').exists())
                self.assertFalse(worker.exists())
                return result,killed.call_args_list

    def test_normal_also_cleans_exited_leader_group(self):
        r,k=self.call(clock=[0,1,2]);self.assertIsNone(r['forced_stop'])
        self.assertTrue(r['process_group_signalled_and_leader_reaped']);self.assertEqual([x.args[1]for x in k],[signal.SIGTERM,signal.SIGKILL])
        m.check_process(r)

    def test_RSS_disk_output_and_wall_bounds(self):
        cases=[dict(rss=768*1024+1),dict(free=1050*1024**2-1),dict(size=128*1024**2+1),dict(clock=[0,931,932])]
        for values in cases:
            with self.subTest(values=values):
                r,k=self.call(**values);self.assertIsNotNone(r['forced_stop']);self.assertEqual(len(k),2)
                with self.assertRaises(ValueError):m.check_process(r)

    def test_exception_interrupt_and_spawn_failure(self):
        for values in [dict(rss=OSError('proc read failed')),dict(size=KeyboardInterrupt()),dict(Popen=OSError('spawn failed'))]:
            with self.subTest(values=values):
                r,k=self.call(**values);self.assertIsNotNone(r['forced_stop'])
                self.assertEqual(len(k),0 if 'Popen'in values else 2)

    def test_cleanup_failure_still_KILL_and_wait(self):
        p=FakeProcess();p.wait=unittest.mock.Mock(side_effect=[KeyboardInterrupt(),0])
        with patch.object(m.os,'killpg',side_effect=[PermissionError('TERM denied'),None])as kill:
            with self.assertRaises(RuntimeError):m.stop_group(p)
        self.assertEqual([r.args[1]for r in kill.call_args_list],[signal.SIGTERM,signal.SIGKILL]);self.assertEqual(p.wait.call_count,2)

    def test_TERM_wait_timeout_escalates(self):
        p=FakeProcess();p.wait=unittest.mock.Mock(side_effect=[subprocess.TimeoutExpired('fake',3),0])
        with patch.object(m.os,'killpg')as kill:m.stop_group(p)
        self.assertEqual(len(kill.call_args_list),2);self.assertEqual(p.wait.call_count,2)

    def test_cleanup_crossing_deadline_fails(self):
        r,_=self.call(clock=[0,1,931]);self.assertIsNotNone(r['forced_stop'])

    def test_aggregate_process_group_RSS(self):
        with tempfile.TemporaryDirectory()as d:
            paths=[]
            for pid,group,rss in [(1,10,400),(2,10,900),(3,20,2000)]:
                p=Path(d)/str(pid);p.mkdir();(p/'stat').write_text(f'{pid} (name with spaces) S 0 {group} 0\n');(p/'status').write_text(f'Name: fake\nVmRSS:\t{rss} kB\n');paths.append(p)
            with patch.object(m.Path,'glob',return_value=paths):self.assertEqual(m.group_rss(10),1300)

    def test_output_symlink_rejected(self):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d);(p/'link').symlink_to('/dev/null')
            with self.assertRaises(ValueError):m.output_size([p])

    def test_mixed_request_rejected_before_run(self):
        exact=dict(argv=['python','fixed.py','--wall-seconds','900'],bounds=m.BOUNDS,protected_inputs=[dict(path='original')])
        variants=[]
        for field,value in [('argv',['python','other.py']),('bounds',dict(m.BOUNDS,maximum_RSS_MiB=1024)),('protected_inputs',[])]:
            r=copy.deepcopy(exact);r[field]=value;variants.append(r)
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)/'REQUEST.json'
            with patch.object(m,'request_value',return_value=exact):
                for r in variants:
                    p.write_text(json.dumps(r))
                    with self.assertRaises(ValueError):m.validate_request(p)

    def test_low_prepare_space_never_spawns_or_creates_output(self):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)/'REQUEST.json';p.write_text('{}')
            with patch.object(m,'safe_host'),patch.object(m.shutil,'disk_usage',return_value=types.SimpleNamespace(free=1400*1024**2-1)),\
                 patch.object(m,'validate_request')as validate,patch.object(m.subprocess,'Popen')as pop:
                with self.assertRaises(ValueError):m.run(p)
            validate.assert_not_called();pop.assert_not_called();self.assertEqual(list(Path(d).iterdir()),[p])

    def test_native_postcheck_failure_leaves_receipt_and_stderr(self):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)/'REQUEST.json';p.write_text('{}');out=Path(d)/'execution';worker=Path(d)/'absent-worker'
            r=dict(monitor_output=str(out),worker_output=str(worker),argv=['never-executed'],environment={},cwd=str(m.FROZEN),source={})
            with patch.object(m,'safe_host'),patch.object(m,'validate_request',return_value=r),\
                 patch.object(m.shutil,'disk_usage',return_value=types.SimpleNamespace(free=2<<30)),\
                 patch.object(m.subprocess,'Popen',return_value=FakeProcess()),patch.object(m,'group_rss',return_value=1),\
                 patch.object(m.os,'killpg'),patch.object(m,'native_results',side_effect=ValueError('incomplete native result')):
                result=m.run(p)
            self.assertFalse(result['passed']);self.assertTrue((out/'RESULT.json').is_file());self.assertTrue((out/'builder.stderr').is_file())
            self.assertFalse(worker.exists());self.assertIn('incomplete native',result['error']['message'])

    def test_empty_completed_output_pins_rejected(self):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)/'REQUEST.json';p.write_text('{}');out=Path(d)/'execution';out.mkdir();worker=Path(d)/'absent-worker'
            r=dict(monitor_output=str(out),worker_output=str(worker),argv=['never-executed'],environment={},cwd=str(m.FROZEN),source={})
            e=dict(schema='si34-experimental-logical-execution/1',request=m.pin(p),command=r['argv'],environment={},cwd=r['cwd'],bounds=m.BOUNDS,source={},process_group='new builder-owned session; child harnesses inherit',old_volume_or_NAND_input=False)
            (out/'EXECUTION.json').write_text(json.dumps(e));(out/'builder.stdout').write_text('');(out/'builder.stderr').write_text('retained raw stderr')
            v=dict(schema='si34-experimental-logical-monitor-result/1',passed=True,request=m.pin(p),execution=m.pin(out/'EXECUTION.json'),post_run_inputs_rechecked=True,
                process=dict(returncode=0,forced_stop=None,process_group_signalled_and_leader_reaped=True,peak_process_group_RSS_KiB=1,process_wall_seconds=1,
                    output_accounting=m.OUTPUT_ACCOUNTING,peak_sampled_new_output_bytes=0),
                complete_elapsed_seconds=1,output_files=[],scope=dict(experimental_resource_component_only=True,first_copy_GUI=False,ordinary_install=False,physical_device=False))
            (out/'RESULT.json').write_text(json.dumps(v))
            with patch.object(m,'validate_request',return_value=r):
                with self.assertRaisesRegex(ValueError,'fixed complete output'):m.validate_completed(p)

    def test_all_fixed_output_roles_required(self):
        out=Path('/explicit-host-fixture/monitor');worker=Path('/explicit-host-fixture/worker')
        expected=sorted([out/n for n in m.MONITOR_ROLES]+[worker/n for n in m.WORKER_ROLES])
        with patch.object(m,'output_files',return_value=expected),patch.object(m,'pin',side_effect=lambda p:str(p)):
            self.assertEqual(len(m.exact_outputs(out,worker)),20)
        for missing in expected:
            with self.subTest(missing=missing),patch.object(m,'output_files',return_value=[p for p in expected if p!=missing]):
                with self.assertRaises(ValueError):m.exact_outputs(out,worker)
        with patch.object(m,'output_files',return_value=sorted(expected+[worker/'undeclared.log'])):
            with self.assertRaises(ValueError):m.exact_outputs(out,worker)

    def test_actual_historical_trace_and_journal_closure(self):
        base=ROOT.parent/'recovery/lean-logical-8192-r1'
        for phase in ('create','reopen'):
            with self.subTest(phase=phase):
                result=json.loads((base/phase/'RESULT.json').read_text())
                proof=m.trace_closure(base/phase,result,phase=='reopen')
                self.assertEqual(proof['trace_events'],result['trace_events'])
                self.assertEqual(proof['calls'],len(result['calls']))

    def test_trace_journal_counts_ranges_and_mutation_rejected(self):
        base=ROOT.parent/'recovery/lean-logical-8192-r1/reopen'
        original=json.loads((base/'RESULT.json').read_text())
        rows=list(m.jsonlines(base/'logical-trace.jsonl.gz',True))
        cases=('missing trace','truncated count','unknown op','readonly mutation','call range','journal changed','wrong generation')
        for case in cases:
            with self.subTest(case=case),tempfile.TemporaryDirectory()as d:
                p=Path(d);r=copy.deepcopy(original);events=copy.deepcopy(rows)
                shutil.copyfile(base/'call-journal.jsonl',p/'call-journal.jsonl')
                if case=='truncated count':events.pop()
                if case=='unknown op':events[0]['op']='unknown'
                if case=='readonly mutation':events[0]['op']='write'
                if case=='call range':
                    r['calls'][0]['trace_end']=r['trace_events']+1
                    (p/'call-journal.jsonl').write_text(''.join(json.dumps(x)+'\n'for x in r['calls']))
                if case=='journal changed':(p/'call-journal.jsonl').write_text('')
                if case=='wrong generation':events[0]['generation']+=1
                if case!='missing trace':
                    with gzip.open(p/'logical-trace.jsonl.gz','wt')as f:
                        for x in events:f.write(json.dumps(x)+'\n')
                with self.assertRaises((ValueError,OSError)):m.trace_closure(p,r,True)

class ActiveOutputControls(unittest.TestCase):
    def test_SQLite_journal_removed_after_enumeration_is_live_ENOENT_only(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d);db=root/'resources.sqlite';db.write_bytes(b'database')
            journal=root/'resources.sqlite-journal';journal.write_bytes(b'transient')
            actual_lstat=Path.lstat;removed=[]
            def raced(path,*args,**kwargs):
                if path==journal and not removed:
                    journal.unlink();removed.append(str(path))
                return actual_lstat(path,*args,**kwargs)
            with patch.object(m.Path,'lstat',raced):self.assertEqual(m.sampled_output_size([root]),len(b'database'))
            self.assertEqual(removed,[str(journal)]);self.assertFalse(journal.exists())
            self.assertEqual(m.output_size([root]),len(b'database'))

    def test_missing_directory_between_lstat_and_iteration_is_ENOENT(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d);child=root/'vanishing';child.mkdir();original=Path.iterdir
            def raced(path):
                if path==child:child.rmdir()
                return original(path)
            with patch.object(m.Path,'iterdir',raced):self.assertEqual(m.sampled_output_size([root]),0)

    def test_other_stat_errors_and_namespace_anomalies_remain_failures(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d)
            for error in (PermissionError(errno.EACCES,'denied'),OSError(errno.EIO,'I/O error'),NotADirectoryError(errno.ENOTDIR,'changed type')):
                with self.subTest(error=error),patch.object(m.Path,'lstat',side_effect=error):
                    with self.assertRaises(OSError):m.sampled_output_size([root])
            (root/'link').symlink_to('/dev/null')
            with self.assertRaisesRegex(ValueError,'symlink'):m.sampled_output_size([root])
            (root/'link').unlink();m.os.mkfifo(root/'fifo')
            with self.assertRaisesRegex(ValueError,'special file'):m.sampled_output_size([root])

    def test_final_missing_required_output_is_not_tolerated(self):
        with tempfile.TemporaryDirectory()as d:
            out=Path(d)/'monitor';worker=Path(d)/'worker';out.mkdir();worker.mkdir()
            for root,names in ((out,m.MONITOR_ROLES),(worker,m.WORKER_ROLES)):
                for name in names:
                    p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'fixture')
            self.assertEqual(len(m.exact_outputs(out,worker)),20)
            (worker/'create/logical-trace.jsonl.gz').unlink()
            self.assertGreater(m.sampled_output_size([out,worker]),0)
            with self.assertRaisesRegex(ValueError,'fixed complete output'):m.exact_outputs(out,worker)
            finalfile=worker/'resources.sqlite'
            with patch.object(m,'output_files',return_value=[finalfile]):
                finalfile.unlink()
                with self.assertRaises(FileNotFoundError):m.output_size([out,worker])

    def test_new_command_changes_only_output_and_never_uses_failed_volume(self):
        old=m.read(m.PREDECESSOR_REQUEST)['argv'];new,proof=m.successor_command(old)
        self.assertEqual([i for i,(a,b)in enumerate(zip(old,new))if a!=b],[old.index('--directory')+1])
        self.assertEqual(new[new.index('--wall-seconds')+1],'900')
        self.assertEqual(Path(new[proof['index']]),m.NEW_WORKER)
        self.assertTrue(proof['old_partial_volume_not_opened_or_reused'])
        altered=old.copy();altered[altered.index('--wall-seconds')+1]='901'
        with self.assertRaisesRegex(ValueError,'immutable original argv'):m.successor_command(altered)

    def test_sampling_receipt_is_explicit_and_cannot_claim_hard_peak(self):
        result=dict(returncode=0,forced_stop=None,process_group_signalled_and_leader_reaped=True,
                    peak_process_group_RSS_KiB=1,process_wall_seconds=1,
                    output_accounting=m.OUTPUT_ACCOUNTING,peak_sampled_new_output_bytes=42)
        m.check_process(result);self.assertIn('not a hard continuous peak',result['output_accounting'])
        result['peak_sampled_new_output_bytes']=128*1024**2+1
        with self.assertRaises(ValueError):m.check_process(result)

if __name__=='__main__':unittest.main()
