"""Explicitly marked external-tool fixtures, never real execution receipts."""
import copy
import json
from pathlib import Path
import shlex
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import host_execution_completion as subject


class CompletionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name)
        self.segment=self.base/'run/segment';self.segment.mkdir(parents=True)
        self.result=self.make('run/segment/RESULT.json',{'synthetic_fixture':True})
        self.request_pin=self.make('request.json',{'synthetic_fixture':True})
        self.review_pin=self.make('review.json',{'synthetic_fixture':True})
        self.request=dict(host_profile=dict(snapshot=dict(python=dict(executable=dict(path=sys.executable)))),
                          future=dict(root=str(self.segment.parent),run=str(self.segment)))
        self.issued=subject.expected_invocation(self.request_pin,self.review_pin,self.request)
        self.args=dict(cmd=shlex.join(self.issued['argv']),workdir='/tmp',login=False)
        self.final=dict(chunk_id='fixture-final',wall_time_seconds=.01,exit_code=0,
                        output=json.dumps(dict(result=self.result,completed=True))+'\n')
        self.record=dict(schema=subject.RECORDING,provider=subject.PROVIDER,
            origin='root-observed-external-tool-results',test_fixture=True,issued=self.issued,
            request=self.request_pin,root_review=self.review_pin,calls=[])
    def tearDown(self):self.tmp.cleanup()
    def make(self,name,obj):
        p=self.base/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(obj)+'\n')
        return subject.outputs.pin(p)
    def validate(self,record=None,allow_fixture=True):
        r=copy.deepcopy(record or self.record)
        if not r['calls']:
            r['calls']=[dict(tool='exec_command',arguments=self.args,response=self.make('response.json',self.final))]
        pin=self.make('recording.json',r)
        return subject.validate_recording(pin,self.request_pin,self.review_pin,self.request,allow_fixture=allow_fixture)
    def test_terminal_fixture_structurally_closes_but_is_not_actual(self):
        got=self.validate();self.assertTrue(got['test_fixture']);self.assertFalse(got['model_execution_authorized'])
        self.assertFalse(got['executor_self_report_only'])
    def test_fixture_refused_by_default_actual_collector(self):
        with self.assertRaisesRegex(ValueError,'fixture'):self.validate(allow_fixture=False)
    def test_running_nonzero_or_unknown_terminal_refused(self):
        for change in ({'session_id':9},{'exit_code':1},{'exit_code':None}):
            old=self.final;self.final=dict(old,**change)
            with self.subTest(change=change),self.assertRaises(ValueError):self.validate()
            self.final=old
    def test_exact_issued_argv_cwd_and_login(self):
        for change in ({'cmd':self.args['cmd']+'; echo 0'},{'workdir':'/'},{'login':True}):
            old=self.args;self.args=dict(old,**change)
            with self.subTest(change=change),self.assertRaises(ValueError):self.validate()
            self.args=old
    def test_external_running_session_then_passive_terminal_poll(self):
        first=self.make('start.json',dict(chunk_id='fixture-start',wall_time_seconds=.01,session_id=45,output=''))
        last=self.make('end.json',self.final)
        self.record['calls']=[dict(tool='exec_command',arguments=self.args,response=first),
            dict(tool='write_stdin',arguments=dict(session_id=45,chars=''),response=last)]
        self.assertEqual(self.validate()['external_terminal_exit_code'],0)
        self.record['calls'][1]['arguments']['session_id']=46
        with self.assertRaises(ValueError):self.validate()
    def test_poll_input_or_missing_session_forbidden(self):
        first=self.make('start.json',dict(chunk_id='fixture-start',wall_time_seconds=.01,session_id=45,output=''))
        last=self.make('end.json',self.final)
        self.record['calls']=[dict(tool='exec_command',arguments=self.args,response=first),
            dict(tool='write_stdin',arguments=dict(session_id=45,chars='execute\n'),response=last)]
        with self.assertRaises(ValueError):self.validate()
    def test_completed_stdout_and_result_path_are_exact(self):
        for output in ('',json.dumps(dict(result=self.result,completed=False)),
                       json.dumps(dict(result=dict(self.result,path='/wrong/RESULT.json'),completed=True))):
            self.final['output']=output
            with self.subTest(output=output),self.assertRaises(ValueError):self.validate()
    def test_result_mutation_and_truncated_transcript(self):
        Path(self.result['path']).write_text('changed')
        with self.assertRaises(ValueError):self.validate()
        self.final['output']='output truncated\n'+self.final['output']
        with self.assertRaises(ValueError):self.validate()
    def test_unknown_provider_or_unattested_origin_refused(self):
        for change in ({'provider':'bridge-wait-unknown'},{'origin':'executor-self-report'}):
            with self.subTest(change=change),self.assertRaises(ValueError):self.validate(dict(self.record,**change))

if __name__=='__main__':unittest.main()
