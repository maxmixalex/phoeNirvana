"""Host processes only. Never import, invoke or mock acceptance of the model."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import host_owned_model_process as process


class TestClock:
    def __init__(self, seconds=5):
        self.stop = time.monotonic()+seconds
    def check(self, post=False):
        if not post and time.monotonic() >= self.stop:
            raise TimeoutError('tiny host control deadline')
    def cleanup_window(self):
        pass


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.records = {}
    def tearDown(self):
        self.tmp.cleanup()
    def publish(self, name, record):
        if name in self.records:
            raise AssertionError('duplicate publication')
        self.records[name] = record
    def run_host(self, code, clock=None, free=None, publisher=None):
        return process.run_owned([sys.executable, '-I', '-c', code],
            {'PATH':'/usr/bin:/bin', 'LANG':'C', 'LC_ALL':'C'}, '/tmp', self.base/'log',
            clock or TestClock(), free or (lambda:2000*process.MIB), publisher or self.publish)
    def assert_reaped(self):
        result = self.records['PROCESS-RESULT.json']
        self.assertTrue(result['cleanup']['leader_reaped'])
        self.assertFalse(result['cleanup']['remaining'])
        pid = self.records['PROCESS.json']['pid']
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_PID, pid, os.WEXITED|os.WNOHANG|os.WNOWAIT)
    def test_success_observed_without_poll_then_reaped(self):
        result = self.run_host('print("host control")')
        self.assertEqual(result['observed_returncode'], 0)
        self.assertIsNone(result['forced_stop'])
        self.assert_reaped()
    def test_nonzero_not_accepted_even_clean_cleanup(self):
        with self.assertRaisesRegex(ValueError, 'exit cleanly'):
            self.run_host('raise SystemExit(7)')
        self.assertEqual(self.records['PROCESS-RESULT.json']['returncode'], 7)
        self.assert_reaped()
    def test_budget_kills_sleeping_child(self):
        with self.assertRaises(TimeoutError):
            self.run_host('import time; time.sleep(30)', TestClock(.2))
        self.assert_reaped()
    def test_floor_cancels_and_reaps(self):
        with self.assertRaisesRegex(ValueError, '1050'):
            self.run_host('import time; time.sleep(30)', free=lambda:1049*process.MIB)
        self.assert_reaped()
    def test_rss_cancels_and_reaps(self):
        with patch.object(process, 'own_rss', return_value=769*process.MIB):
            with self.assertRaisesRegex(ValueError, '768'):
                self.run_host('import time; time.sleep(30)')
        self.assert_reaped()
    def test_publication_exception_still_cleans_group(self):
        def publish(name, row):
            self.publish(name, row)
            if name == 'PROCESS.json':
                raise KeyboardInterrupt('interrupted publication')
        with self.assertRaises(KeyboardInterrupt):
            self.run_host('import time; time.sleep(30)', publisher=publish)
        self.assert_reaped()
    def test_live_descendant_after_exit_is_not_success(self):
        with self.assertRaisesRegex(ValueError, 'live descendant'):
            self.run_host('import subprocess,sys; subprocess.Popen([sys.executable,"-c",'
                          '"import time; time.sleep(30)"])')
        self.assert_reaped()
    def test_echild_refuses_signal(self):
        proc = Mock(pid=12345, returncode=None)
        with patch.object(process.os, 'waitid', side_effect=ChildProcessError), \
                patch.object(process.os, 'killpg') as kill:
            with self.assertRaises(ChildProcessError):
                process.owned_signal(proc, signal.SIGTERM)
        kill.assert_not_called()
    def test_already_reaped_refuses_signal(self):
        proc = Mock(pid=12345, returncode=0)
        with patch.object(process.os, 'killpg') as kill:
            with self.assertRaises(ValueError):
                process.owned_signal(proc, signal.SIGTERM)
        kill.assert_not_called()
    def test_term_exception_does_not_skip_kill_or_wait(self):
        proc = Mock(pid=12345, returncode=None)
        calls = []
        def sig(p, s):
            calls.append(s)
            if s == signal.SIGTERM:
                raise OSError('TERM failure')
        def wait(**kwargs):
            calls.append('wait'); proc.returncode = -9
        proc.wait.side_effect = wait
        with patch.object(process, 'owned_signal', side_effect=sig), \
                patch.object(process, 'group_members', return_value=[]):
            result = process.cleanup(proc)
        self.assertEqual(calls, [signal.SIGTERM, signal.SIGKILL, 'wait'])
        self.assertTrue(result['errors'])
        self.assertTrue(result['leader_reaped'])
    def test_reap_alarm_retried_after_all_signals(self):
        proc = Mock(pid=12345, returncode=None)
        calls = []
        def wait(**kwargs):
            calls.append('wait')
            if calls.count('wait') == 1:
                raise TimeoutError('one alarm')
            proc.returncode = 0
        proc.wait.side_effect = wait
        with patch.object(process, 'owned_signal', side_effect=lambda p,s:calls.append(s)), \
                patch.object(process, 'group_members', return_value=[]):
            result = process.cleanup(proc)
        self.assertEqual(calls, [signal.SIGTERM, signal.SIGKILL, 'wait', 'wait'])
        self.assertTrue(result['errors'])
        self.assertTrue(result['leader_reaped'])
    def test_real_leader_exit_remains_waitable_until_cleanup(self):
        proc = subprocess.Popen([sys.executable, '-I', '-c', 'pass'], start_new_session=True)
        try:
            end = time.monotonic()+5
            while process.peek_exit(proc) is None:
                self.assertLess(time.monotonic(), end); time.sleep(.01)
            self.assertIsNone(proc.returncode)
            result = process.cleanup(proc)
            self.assertTrue(result['leader_reaped'])
            self.assertEqual(proc.returncode, 0)
        finally:
            if proc.returncode is None:
                process.cleanup(proc)
    def test_existing_alarm_is_not_overwritten(self):
        original = signal.getsignal(signal.SIGALRM)
        signal.signal(signal.SIGALRM, lambda *args:None)
        try:
            with self.assertRaisesRegex(ValueError, 'inherited alarm'):
                with process.Deadline():
                    pass
        finally:
            signal.signal(signal.SIGALRM, original)


class ResourceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def test_all_host_phase_sampling_and_handler_restoration(self):
        prior=signal.getsignal(signal.SIGUSR1)
        with process.ResourceGuard(self.base) as guard:
            guard.check();time.sleep(.12);self.assertGreater(guard.record()['sampled_peak_RSS_bytes'],0)
        self.assertFalse(guard.thread.is_alive());self.assertEqual(signal.getsignal(signal.SIGUSR1),prior)
    def test_thread_sampler_exception_interrupts_once_and_exits(self):
        original=process.ResourceGuard.sample;calls=[]
        def sampler(guard):
            calls.append(1)
            if len(calls)>1:raise OSError('sample-failed')
            return original(guard)
        with patch.object(process.ResourceGuard,'sample',sampler):
            with self.assertRaisesRegex(RuntimeError,'sample-failed'):
                with process.ResourceGuard(self.base) as guard:time.sleep(1)
        self.assertEqual(len(calls),2);self.assertFalse(guard.thread.is_alive())
        self.assertEqual(signal.getsignal(signal.SIGUSR1),signal.SIG_DFL)
    def test_resource_interrupt_reaps_real_owned_host_child(self):
        original=process.ResourceGuard.sample;records={}
        def sampler(guard):
            if guard.group is not None:raise OSError('owned-sample-failed')
            return original(guard)
        with patch.object(process.ResourceGuard,'sample',sampler):
            with self.assertRaisesRegex(RuntimeError,'owned-sample-failed'):
                with process.ResourceGuard(self.base) as guard:
                    process.run_owned([sys.executable,'-I','-c','import time;time.sleep(30)'],
                        {'PATH':'/usr/bin:/bin'},'/tmp',self.base/'log',TestClock(),
                        lambda:2000*process.MIB,lambda n,r:records.update({n:r}),guard)
        self.assertTrue(records['PROCESS-RESULT.json']['cleanup']['leader_reaped'])
        self.assertFalse(records['PROCESS-RESULT.json']['cleanup']['remaining'])
        self.assertFalse(guard.thread.is_alive());self.assertIsNone(guard.group)
    def test_initial_resource_failure_restores_handler(self):
        with patch.object(process,'own_rss',return_value=769*process.MIB):
            with self.assertRaises(ValueError):
                with process.ResourceGuard(self.base):pass
        self.assertEqual(signal.getsignal(signal.SIGUSR1),signal.SIG_DFL)
    def test_shutdown_racing_sampler_cannot_signal_restored_handler(self):
        guard=process.ResourceGuard(self.base)
        started=threading.Event();release=threading.Event()
        def late_sample():
            started.set();release.wait(2);raise OSError('late-sample')
        guard.sample=late_sample
        guard.previous=signal.SIG_DFL
        signal.signal(signal.SIGUSR1,guard.interrupt)
        guard.thread=threading.Thread(target=guard.watch)
        with patch.object(process.os,'kill') as kill:
            guard.thread.start();self.assertTrue(started.wait(1))
            timer=threading.Timer(.05,release.set);timer.start()
            try:
                with self.assertRaisesRegex(ValueError,'late-sample'):guard.__exit__(None,None,None)
            finally:timer.join()
            kill.assert_not_called()
        self.assertFalse(guard.thread.is_alive())
        self.assertEqual(signal.getsignal(signal.SIGUSR1),signal.SIG_DFL)
    def test_pending_resource_signal_after_spawn_is_owned_and_reaped(self):
        real=process.subprocess.Popen;created=[];records={}
        def spawn(*args,**kwargs):
            proc=real(*args,**kwargs);created.append(proc)
            os.kill(os.getpid(),signal.SIGUSR1)
            time.sleep(.05)  # let an unmasked sampler thread receive process-directed signal
            return proc
        with process.ResourceGuard(self.base) as guard:
            with patch.object(process.subprocess,'Popen',side_effect=spawn):
                with self.assertRaisesRegex(RuntimeError,'resource monitor interrupted'):
                    process.run_owned([sys.executable,'-I','-c','import time;time.sleep(30)'],
                        {'PATH':'/usr/bin:/bin'},'/tmp',self.base/'log',TestClock(),
                        lambda:2000*process.MIB,lambda n,r:records.update({n:r}),guard)
        self.assertTrue(records['PROCESS-RESULT.json']['cleanup']['leader_reaped'])
        self.assertFalse(records['PROCESS-RESULT.json']['cleanup']['remaining'])
        with self.assertRaises(ChildProcessError):os.waitid(os.P_PID,created[0].pid,os.WEXITED|os.WNOHANG)
    def test_native_child_does_not_inherit_supervisor_masks(self):
        records={}
        with process.ResourceGuard(self.base) as guard:
            process.run_owned([sys.executable,'-I','-c',
                'import signal; print(sorted(int(x) for x in signal.pthread_sigmask(signal.SIG_BLOCK, [])))'],
                {'PATH':'/usr/bin:/bin'},'/tmp',self.base/'log',TestClock(),
                lambda:2000*process.MIB,lambda n,r:records.update({n:r}),guard)
        self.assertEqual((self.base/'log').read_text().strip(),'[]')
    def test_deadline_signal_during_spawn_is_deferred_then_reaped(self):
        real=process.subprocess.Popen;created=[];records={}
        def spawn(*args,**kwargs):
            proc=real(*args,**kwargs);created.append(proc)
            os.kill(os.getpid(),signal.SIGALRM);time.sleep(.05)
            return proc
        try:
            with process.Deadline() as clock,process.ResourceGuard(self.base) as guard:
                with patch.object(process.subprocess,'Popen',side_effect=spawn):
                    with self.assertRaisesRegex(TimeoutError,'during process creation'):
                        process.run_owned([sys.executable,'-I','-c','import time;time.sleep(30)'],
                            {'PATH':'/usr/bin:/bin'},'/tmp',self.base/'log',clock,
                            lambda:2000*process.MIB,lambda n,r:records.update({n:r}),guard)
            self.assertTrue(records['PROCESS-RESULT.json']['cleanup']['leader_reaped'])
            self.assertFalse(records['PROCESS-RESULT.json']['cleanup']['remaining'])
        finally:
            for proc in created:
                if proc.returncode is None:process.cleanup(proc)
    def test_join_failure_still_restores_signal_handler(self):
        guard=process.ResourceGuard(self.base);guard.previous=signal.SIG_DFL
        guard.thread=Mock();guard.thread.join.side_effect=RuntimeError('join-failed')
        signal.signal(signal.SIGUSR1,guard.interrupt)
        with self.assertRaisesRegex(RuntimeError,'join-failed'):guard.__exit__(None,None,None)
        self.assertEqual(signal.getsignal(signal.SIGUSR1),signal.SIG_DFL)


if __name__ == '__main__':
    unittest.main()
