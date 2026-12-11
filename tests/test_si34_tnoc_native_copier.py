"""Concrete host namespace and wb guards. No emulator or native return mocks."""
import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import traceback
from types import SimpleNamespace
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import si34_tnoc_native_copier as copier
import run_si34_tnoc_native_copier as runner
import prepare_si34_tnoc_native_copier as prepare
from prepare_si34_stdio_comparison import pin


class CopierHostControls(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='si34-tnoc-copier-host-',dir=ROOT.parent)
        self.root=Path(self.temp.name);self.source=self.root/'source.sqlite'
        db=sqlite3.connect(self.source)
        db.executescript("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);"
          "INSERT INTO meta VALUES('uuid','0123456789abcdef0123456789abcdef');"
          "INSERT INTO meta VALUES('generation','7');INSERT INTO meta VALUES('identity','host-control');"
          "CREATE TABLE payload(data BLOB);INSERT INTO payload VALUES(X'000aff');")
        db.commit();db.close();self.before=pin(self.source);self.dest='A:/tnoc-'+'a'*24+'.bin'

    def tearDown(self):self.temp.cleanup()

    def test_new_clone_changes_only_ownership_metadata(self):
        target=self.root/'new.sqlite';r=runner.clone_owned(self.before,target,'f'*32)
        self.assertEqual(pin(self.source),self.before)
        self.assertNotEqual(r['source']['stat']['st_ino'],r['owned_clone']['stat']['st_ino'])
        self.assertEqual(r['exact_copy']['sha256'],self.before['sha256'])
        db=sqlite3.connect(target.as_uri()+'?mode=ro&immutable=1',uri=True)
        self.assertEqual(db.execute('SELECT data FROM payload').fetchone(),(b'\x00\x0a\xff',))
        self.assertEqual(dict(db.execute('SELECT key,value FROM meta')),r['meta_after']);db.close()
        self.assertEqual(r['meta_after'],{**r['meta_before'],'uuid':'f'*32})

    def test_existing_target_never_overwritten(self):
        target=self.root/'existing';target.write_bytes(b'keep exactly')
        with self.assertRaisesRegex(ValueError,'existing destination'):
            runner.clone_owned(self.before,target,'f'*32)
        self.assertEqual(target.read_bytes(),b'keep exactly')

    def test_symlink_destination_and_parent_rejected(self):
        target=self.root/'link';target.symlink_to(self.source)
        with self.assertRaisesRegex(ValueError,'symlink'):runner.clone_owned(self.before,target,'f'*32)
        real=self.root/'real';real.mkdir();alias=self.root/'alias';alias.symlink_to(real,target_is_directory=True)
        with self.assertRaisesRegex(ValueError,'symlink'):runner.clone_owned(self.before,alias/'new.sqlite','f'*32)
        self.assertEqual(pin(self.source),self.before)

    def test_hardlinked_source_rejected(self):
        os.link(self.source,self.root/'link.sqlite')
        with self.assertRaisesRegex(ValueError,'hardlinked'):runner.clone_owned(pin(self.source),self.root/'new.sqlite','f'*32)
        self.assertFalse((self.root/'new.sqlite').exists())

    def test_modified_source_rejected_before_copy(self):
        with self.source.open('ab')as out:out.write(b'changed')
        with self.assertRaisesRegex(ValueError,'pinned'):runner.clone_owned(self.before,self.root/'new.sqlite','f'*32)
        self.assertFalse((self.root/'new.sqlite').exists())

    def test_live_sidecars_and_invalid_uuid_rejected(self):
        Path(str(self.source)+'-wal').write_bytes(b'live')
        with self.assertRaisesRegex(ValueError,'sidecar'):runner.clone_owned(self.before,self.root/'new.sqlite','f'*32)
        self.assertFalse((self.root/'new.sqlite').exists())
        for bad in ('0'*32,'not-a-uuid',True):
            with self.subTest(bad=bad),self.assertRaisesRegex(ValueError,'UUID'):
                runner.clone_owned(self.before,self.root/'new.sqlite',bad)

    def test_wb_needs_exact_single_new_target(self):
        args=dict(absence_proved=True,writes=0,copying=True);copier.admit_write(self.dest,'wb',self.dest,**args)
        for change in ({'absence_proved':False},{'absence_proved':1},{'writes':1},{'writes':False},{'copying':False}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                copier.admit_write(self.dest,'wb',self.dest,**{**args,**change})
        for path in ('A:/documents/user.tns','H:/copysamples','A:/../tnoc-'+'a'*24+'.bin',self.dest.lower()):
            with self.subTest(path=path),self.assertRaises(ValueError):copier.admit_write(path,'wb',self.dest,**args)
        for mode in ('w','ab','wb+','rb'):
            with self.subTest(mode=mode),self.assertRaises(ValueError):copier.admit_write(self.dest,mode,self.dest,**args)

    def test_ambiguous_json_control_records_rejected(self):
        p=self.root/'bad.json'
        for body in ('{"allow":false,"allow":true}','{"count":NaN}'):
            p.write_text(body)
            with self.assertRaises(ValueError):runner.load_json(p)

    def test_host_preparation_imports_no_emulator(self):self.assertNotIn('unicorn',sys.modules)

    def test_review_identity_cannot_be_rebound_after_edit(self):
        p=self.root/'review.json';p.write_text('{"allowed_phases":["standard-copy"]}')
        original=pin(p);runner.load_json(p);runner.recheck([original])
        p.write_text('{"allowed_phases":["standard-copy","lf-copy"]}')
        with self.assertRaisesRegex(ValueError,'pinned'):runner.recheck([original])

    def test_active_tree_module_cannot_claim_frozen_inventory(self):
        with self.assertRaisesRegex(ValueError,'CLI must execute from frozen'):
            runner.loaded_source_closure({'frozen_sources':[]},self.root/'other-plan')


class FailurePublicationControls(unittest.TestCase):
    def publish_failure(self,operation,secondary=()):
        # Only the production host terminal block runs. No emulator import,
        # native return records, RAM fixture, run_leaf, call or fclose is used.
        with tempfile.TemporaryDirectory(prefix='si34-tnoc-publication-',dir=ROOT.parent)as tmp:
            folder=Path(tmp);output=folder/'out';output.mkdir();source=folder/'input'
            source.write_bytes(b'host-only immutable input');before=source.read_bytes();events=[]
            state=dict(native_call_safe=False,error='original unsafe latch',invalid=[],
              native_members=[dict(passed=True)]*4,trace=[dict(host_fixture=True)],
              tnoc_native_copier=dict(passed=False,failure=dict(message='original leaf failure')))
            env=dict(__name__='__main__',__file__=__file__,Path=Path,time=time,traceback=traceback,
              json=json,sys=sys,gzip=gzip,pin=pin,RAW=source,ELF=source,O=output,ORACLE_PROOF={},
              cli=SimpleNamespace(run_dir=folder/'run',logical_volume=source,count_instructions=False))
            def run(seed):
                events.append(('run',seed));env['LAST_STATE']=state
                raise RuntimeError('primary run failure before generation_after')
            def close_ledger():
                events.append(('ledger_close',))
                if 'ledger' in secondary:raise OSError('secondary ledger close failure')
            def check_proof(proof):
                events.append(('proof_check',))
                if 'oracle' in secondary:raise ValueError('secondary oracle identity failure')
            def forbidden(*args):
                events.append(('unexpected_validation_or_ARM',));raise AssertionError('must not run')
            if 'trace' in secondary:
                def trace_error(*args):raise OSError('secondary trace publication failure')
                env['gzip']=SimpleNamespace(open=trace_error)
            env.update(run=run,SEM_OBSERVERS=[SimpleNamespace(close_ledger=close_ledger)],
              check_proof=check_proof,validate_leaf=forbidden,validate_sem=forbidden,call=forbidden)
            with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(SystemExit)as end:
                exec(compile(prepare.worker_finish(operation),'actual-derived-worker-terminal','exec'),env)
            self.assertEqual(end.exception.code,1);self.assertEqual(source.read_bytes(),before)
            result=json.loads((output/'RESULT.json').read_text())
            self.assertIs(env['LAST_STATE'],state)
            self.assertEqual(events,[('run','existing-resource-volume'),('ledger_close',),('proof_check',)])
            self.assertFalse(result['pass']);self.assertFalse(result['native_call_safe'])
            self.assertIn('RuntimeError: primary run failure before generation_after',result['fatal_error'])
            self.assertNotIn('generation_after',result)
            self.assertEqual(result['tnoc_native_copier']['failure'],dict(message='original leaf failure'))
            self.assertNotIn('stdio_validation',result);self.assertNotIn('SEM_validation',result)
            return result

    def test_missing_generation_after_still_publishes_first_fatal(self):
        for operation in ('copy','reopen'):
            with self.subTest(operation=operation):
                result=self.publish_failure(operation)
                self.assertEqual(result['publication_errors'],[])
                self.assertTrue(result['logical_trace_complete'])

    def test_secondary_failures_cannot_hide_fatal_or_claim_trace_complete(self):
        result=self.publish_failure('copy',secondary=('ledger','trace','oracle'))
        self.assertEqual([x['stage']for x in result['publication_errors']],
                         ['SEM_ledger_close','logical_trace','oracle_identity'])
        self.assertFalse(result['logical_trace_complete'])
        self.assertFalse(result['runtime_oracle_inputs_unchanged'])
        self.assertNotIn('secondary',result['fatal_error'])


if __name__=='__main__':unittest.main()
