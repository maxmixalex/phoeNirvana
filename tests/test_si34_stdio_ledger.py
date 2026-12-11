"""Original observed SEM rows + real host child controls. No ARM is executed."""
from pathlib import Path
import copy
import gzip
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import si34_stdio_sem_ledger as ledger
import si34_native_sem as original
import si34_stdio_owned_monitor as monitor
import run_si34_stdio_comparison as runner
ACTUAL=Path('/tmp/phoe-fresh-sample-candidate-lmrjz3zj/stdio-prepared-r2/standard-read/RESULT.json')

class StreamControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result=json.loads(ACTUAL.read_text())
        cls.rows=cls.result['native_SEM']['events']
        assert len(cls.rows)==8192
    def make(self,d,rows):
        stream=ledger.Ledger(d)
        try:
            for row in rows:stream.append(row)
        finally:receipt=stream.close()
        return receipt
    def test_all_8192_actual_events_preserved_and_revalidated(self):
        with tempfile.TemporaryDirectory()as d:
            receipt=self.make(d,self.rows);value=ledger.scan(d,receipt)
            self.assertEqual(value['events'],8192)
            self.assertEqual(value['operations'],dict(create=15,init=1,obtain=4088,release=4088))
            self.assertEqual(value['final_registry'],self.result['native_SEM']['final_registry'])
            self.assertLess(receipt['bytes'],1024**2)
            # The old partial record must not become a completed lifecycle by compressing it.
            record=copy.deepcopy(self.result['native_SEM']);record.update(schema=ledger.SCHEMA,events=[],limits=ledger.LIMITS,ledger=receipt)
            with self.assertRaisesRegex(ValueError,'completed streamed'):ledger.validate(record,d)
    def test_complete_synthetic_protocol_preserves_old_default(self):
        from test_si34_native_sem import fixture
        record=fixture()
        self.assertEqual(original.validate(record)['events'],6)
        with tempfile.TemporaryDirectory()as d:
            receipt=self.make(d,record['events'])
            streamed={**record,'schema':ledger.SCHEMA,'events':[],
                      'limits':dict(ledger.LIMITS),'ledger':receipt}
            self.assertEqual(ledger.validate(streamed,d)['events'],6)
            with self.assertRaises(ValueError):original.validate(streamed)
    def test_ledger_crc_truncation_and_receipt_tamper(self):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)/ledger.NAME;r=self.make(d,self.rows[:3]);data=p.read_bytes()
            for damaged in (data[:-4],data[:-8]+bytes([data[-8]^1])+data[-7:]):
                p.write_bytes(damaged);claimed={**r,**ledger.pin(p)}
                with self.assertRaises((ValueError,EOFError,OSError)):ledger.scan(d,claimed)
            p.write_bytes(data)
            for bad in ({**r,'events':True},{**r,'events':r['events']+1},{**r,'extra':0},{**r,'decoded_bytes':1}):
                with self.assertRaises(ValueError):ledger.scan(d,bad)
    def test_original_event_corruption_and_order_rejected(self):
        for change in ('unknown','boolean_index','call_order','registry','object_count'):
            rows=copy.deepcopy(self.rows[:3])
            if change=='unknown':rows[-1]['unknown']=0
            if change=='boolean_index':rows[0]['index']=False
            if change=='call_order':rows[-1]['call_index']=0
            if change=='registry':rows[-1]['registry_before']=[]
            if change=='object_count':rows[-1]['return']=1
            with self.subTest(change=change),tempfile.TemporaryDirectory()as d:
                with self.assertRaises(ValueError):
                    r=self.make(d,rows);ledger.scan(d,r)
    def test_fixed_finite_event_line_and_total_limits(self):
        self.assertEqual(original.MAX_EVENTS,8192);self.assertEqual(ledger.MAX_EVENTS,32768)
        with tempfile.TemporaryDirectory()as d:
            stream=ledger.Ledger(d)
            stream.count=ledger.MAX_EVENTS
            with self.assertRaisesRegex(ValueError,'event limit'):stream.append({'index':ledger.MAX_EVENTS})
            stream.count=0
            with self.assertRaisesRegex(ValueError,'row limit'):stream.append({'index':0,'padding':'x'*ledger.MAX_LINE})
            stream.decoded=ledger.MAX_DECODED
            with self.assertRaisesRegex(ValueError,'decoded byte limit'):stream.append(self.rows[0])
            stream.close()
    def test_pending_and_event_limit_reasons_separate_before_memory_access(self):
        observer=object.__new__(original.NativeSem);observer.record={'events':[None]*8192};observer.frame={}
        with self.assertRaisesRegex(ValueError,'already pending'):observer.enter(original.OBTAIN)
        observer.frame=None
        with self.assertRaisesRegex(ValueError,'event limit exceeded'):observer.enter(original.OBTAIN)
    def test_required_native_stream_role(self):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)
            for n in runner.NATIVE_ROLES:(p/n).write_bytes(b'x')
            with self.assertRaisesRegex(ValueError,'required output roles'):runner.exact_files(p,runner.NATIVE_ROLES+(ledger.NAME,))

class RealHostProcessControls(unittest.TestCase):
    def test_real_creation_window_signals_register_then_reap(self):
        real=subprocess.Popen;env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}
        before={sig:signal.getsignal(sig)for sig in monitor.CreationSignals.SIGNALS}
        mask_before=signal.pthread_sigmask(signal.SIG_BLOCK,set())
        for sig in monitor.CreationSignals.SIGNALS:
            child=[]
            def create(*a,**k):
                self.assertNotIn('preexec_fn',k)
                p=real(*a,**k);child.append(p)
                os.kill(os.getpid(),sig) # after OS child exists, before caller assignment
                return p
            with self.subTest(signal=sig),tempfile.TemporaryDirectory()as temp:
                d=Path(temp)
                with patch.object(monitor.subprocess,'Popen',side_effect=create):
                    r=monitor.run_owned([sys.executable,'-I','-B','-c','import time;time.sleep(30)'],d,d/'monitor',env,
                        wall=10,rss_limit=768*1024**2,output_limit=128*1024**2,free_floor=1050*1024**2)
                self.assertFalse(r['passed']);self.assertIn('deferred creation signal',r['error'])
                self.assertEqual(r['cleanup']['remaining'],[]);self.assertTrue(r['cleanup']['leader_reaped'])
                self.assertIsNotNone(child[0].returncode);self.assertFalse(Path('/proc',str(child[0].pid)).exists())
                self.assertTrue(r['creation_signals']['child_registered'])
                self.assertEqual(r['creation_signals']['pending'],[sig])
                self.assertTrue((d/'monitor/PROCESS.json').is_file())
        self.assertEqual({sig:signal.getsignal(sig)for sig in before},before)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK,set()),mask_before)
    def test_real_normal_child_original_mask_and_no_preexec(self):
        before=signal.pthread_sigmask(signal.SIG_BLOCK,set())
        with tempfile.TemporaryDirectory()as temp:
            d=Path(temp)
            script='import signal,json;print(json.dumps(sorted(int(x)for x in signal.pthread_sigmask(signal.SIG_BLOCK,set()))))'
            r=monitor.run_owned([sys.executable,'-I','-B','-c',script],d,d/'monitor',{'PATH':'/usr/bin:/bin'},
                wall=10,rss_limit=768*1024**2,output_limit=128*1024**2,free_floor=1050*1024**2)
            self.assertTrue(r['passed']);self.assertEqual(json.loads((d/'monitor/stdout').read_text()),sorted(int(x)for x in before))
            self.assertEqual(r['creation_signals']['delivered'],[])
    def test_spawn_failure_has_no_owned_child_and_restores_handlers(self):
        before={s:signal.getsignal(s)for s in monitor.CreationSignals.SIGNALS}
        with tempfile.TemporaryDirectory()as temp:
            d=Path(temp)
            with patch.object(monitor.subprocess,'Popen',side_effect=OSError('explicit host launch failure')):
                r=monitor.run_owned(['/nonexistent'],d,d/'monitor',{},wall=10)
            self.assertFalse(r['passed']);self.assertIsNone(r['cleanup']);self.assertFalse(r['creation_signals']['child_registered'])
        self.assertEqual({s:signal.getsignal(s)for s in before},before)

if __name__=='__main__':unittest.main(verbosity=2)
